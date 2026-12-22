mod leases;
mod recovery;
use super::leases::RATE_LIMIT_BURST;
use super::store::{load_records, load_revocations};
use super::*;
use crate::advertisement::{build_advertisement, load_signer};
use crate::common::{make_candidate, sort_candidates, MAX_PAYLOAD_BYTES};
use std::time::Duration;

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn candidates(port: &str) -> Value {
    json!([{
        "scope": "near-local",
        "address": "192.168.1.20",
        "port": port,
        "priority": "250",
        "generation": "1",
    }])
}

fn register_message(node: &str, seq: &str, candidates: Value) -> Value {
    let now = epoch_seconds();
    json!({
        "type": "register",
        "node_id": node,
        "seq": seq,
        "issued_at": now.saturating_sub(10).to_string(),
        "expires_at": (now + 600).to_string(),
        "candidates": candidates,
    })
}

#[test]
fn register_lookup_and_revocation_threshold() {
    let mut state = State::default();
    let node_addr = address(40000);
    let other_addr = address(40001);
    let register = register_message("alice", "1", candidates("7810"));
    let replies = handle(&mut state, &register, node_addr);
    assert_eq!(replies[0].0["type"], "registered");
    assert_eq!(replies[0].0["observed"]["port"], 40000);
    let lookup = handle(
        &mut state,
        &json!({"type": "lookup", "peer": "alice"}),
        other_addr,
    );
    assert_eq!(lookup[0].0["type"], "record");
    assert_eq!(lookup[0].0["candidates"][0]["port"], "7810");

    let wrong_source = handle(
        &mut state,
        &json!({"type": "revoke", "node_id": "alice", "seq": "1"}),
        other_addr,
    );
    assert_eq!(wrong_source[0].0["reason"], "forbidden");
    let revoked = handle(
        &mut state,
        &json!({"type": "revoke", "node_id": "alice", "seq": "1"}),
        node_addr,
    );
    assert_eq!(revoked[0].0["type"], "revoked");
    let gone = handle(
        &mut state,
        &json!({"type": "lookup", "peer": "alice"}),
        other_addr,
    );
    assert_eq!(gone[0].0["type"], "not_found");
    let stale = handle(&mut state, &register, node_addr);
    assert_eq!(stale[0].0["reason"], "revoked");
    let mut newer = register.clone();
    newer["seq"] = json!("2");
    let accepted = handle(&mut state, &newer, node_addr);
    assert_eq!(accepted[0].0["type"], "registered");
}

#[test]
fn relay_forwards_with_source_and_quota_checks() {
    let mut state = State::default();
    let alice = address(40010);
    let bob = address(40011);
    let intruder = address(40012);
    handle(
        &mut state,
        &json!({"type": "attach", "node_id": "alice"}),
        alice,
    );
    handle(
        &mut state,
        &json!({"type": "attach", "node_id": "bob"}),
        bob,
    );
    let allocate = json!({
        "type": "allocate", "session": "bob.op.relay",
        "initiator": "bob", "peer": "alice", "quota_bytes": 200,
    });
    let allocated = handle(&mut state, &allocate, bob);
    assert_eq!(allocated[0].0["type"], "allocated");

    let small = json!({
        "type": "data", "session": "bob.op.relay", "from": "bob",
        "payload": {"type": "op", "op_id": "op", "payload": {"cmd": "hi"}},
    });
    let forwarded = handle(&mut state, &small, bob);
    assert_eq!(forwarded[0].0["type"], "data");
    assert_eq!(forwarded[0].1, alice);

    let spoofed = handle(&mut state, &small, intruder);
    assert_eq!(spoofed[0].0["reason"], "forbidden");

    let mut huge = small.clone();
    huge["payload"] = json!({"type": "op", "pad": "x".repeat(MAX_PAYLOAD_BYTES + 1)});
    let too_large = handle(&mut state, &huge, bob);
    assert_eq!(too_large[0].0["reason"], "quota");

    let mut second = small.clone();
    second["session"] = json!("bob.op2.relay");
    let mut allocate2 = allocate.clone();
    allocate2["session"] = json!("bob.op2.relay");
    handle(&mut state, &allocate2, bob);
    let mut big = second.clone();
    big["payload"] = json!({"type": "op", "pad": "y".repeat(150)});
    let first = handle(&mut state, &big, bob);
    assert_eq!(first[0].0["type"], "data");
    let second_over = handle(&mut state, &big, bob);
    assert_eq!(second_over[0].0["reason"], "quota");
}

#[test]
fn bounds_and_unknown_messages_are_rejected() {
    let mut state = State::default();
    let addr = address(40020);
    let too_many = register_message(
        "alice",
        "1",
        Value::Array(vec![candidates("1")[0].clone(); MAX_CANDIDATES + 1]),
    );
    assert_eq!(
        handle(&mut state, &too_many, addr)[0].0["reason"],
        "invalid"
    );
    let bad_id = register_message("Bad Id!", "1", candidates("1"));
    assert_eq!(handle(&mut state, &bad_id, addr)[0].0["reason"], "invalid");
    let zero_seq = register_message("alice", "0", candidates("1"));
    assert_eq!(
        handle(&mut state, &zero_seq, addr)[0].0["reason"],
        "invalid"
    );
    assert!(handle(&mut state, &json!({"type": "unknown"}), addr).is_empty());
    let missing = handle(
        &mut state,
        &json!({"type": "lookup", "peer": "nobody"}),
        addr,
    );
    assert_eq!(missing[0].0["type"], "not_found");
}

#[test]
fn node_candidates_validate_filter_and_sort() {
    let mut list = vec![
        make_candidate("near-local", "192.168.1.20", 7810, 250, 1).unwrap(),
        make_candidate("ipv4", "8.8.8.8", 7810, 180, 1).unwrap(),
        make_candidate("global-v6", "2001:4860:4860::8888", 7810, 200, 1).unwrap(),
    ];
    list.push(json!({
        "scope": "ipv4", "address": "10.0.0.5", "port": "1", "priority": "1", "generation": "1"
    }));
    let mut accepted: Vec<_> = list.into_iter().filter(candidate_ok).collect();
    sort_candidates(&mut accepted);
    assert_eq!(accepted.len(), 3);
    assert_eq!(accepted[0]["address"], "2001:4860:4860::8888");
    assert_eq!(accepted[1]["address"], "8.8.8.8");
    assert_eq!(accepted[2]["address"], "192.168.1.20");
    assert!(candidate_ok(
        &make_candidate("relay", "127.0.0.1", 9000, 50, 1).unwrap()
    ));
    assert!(make_candidate("ipv4", "10.0.0.5", 7810, 1, 1).is_none());
}

#[test]
fn signed_advertisement_register_and_revoke() {
    use wrp_protocol::connectivity::{Advertisement, Candidate, Scope};

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    let seed: [u8; 32] =
        decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .unwrap();
    let public: [u8; 32] =
        decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
    let now = epoch_seconds();
    let mut ad = Advertisement {
        profile: wrp_protocol::connectivity::PROFILE.into(),
        node_id: crate::common::hex_encode(&public),
        service_profiles: vec!["wrp-world/1".into()],
        advertisement_id: "22".repeat(32),
        seq: "1".into(),
        issued_at: (now - 60).to_string(),
        expires_at: (now + 600).to_string(),
        signing_key: "00".repeat(32),
        signature: "00".repeat(64),
        candidates: vec![Candidate {
            scope: Scope::NearLocal,
            address: "192.168.1.20".into(),
            port: "7810".into(),
            priority: "250".into(),
            generation: "1".into(),
        }],
    };
    ad.sign(&seed, &public).unwrap();
    let node_id = ad.node_id.clone();
    let signing_key = ad.signing_key.clone();
    let advertisement_id = ad.advertisement_id.clone();
    let ad_value = serde_json::to_value(&ad).unwrap();
    let node_addr = address(40100);
    let other = address(40101);
    let mut state = State {
        trust_keys: vec![signing_key],
        ..State::default()
    };
    let register = json!({"type": "register", "advertisement": ad_value.clone()});
    let replies = handle(&mut state, &register, node_addr);
    assert_eq!(replies[0].0["type"], "registered");
    let lookup = handle(
        &mut state,
        &json!({"type": "lookup", "peer": node_id}),
        other,
    );
    assert_eq!(lookup[0].0["type"], "record");
    assert_eq!(
        lookup[0].0["advertisement"]["advertisement_id"],
        advertisement_id
    );
    assert_eq!(lookup[0].0["candidates"][0]["address"], "192.168.1.20");

    let mut untrusted = State {
        trust_keys: vec!["ab".repeat(32)],
        ..State::default()
    };
    let rejected = handle(&mut untrusted, &register, node_addr);
    assert_eq!(rejected[0].0["reason"], "forbidden");

    let mut tampered = ad_value.clone();
    tampered["candidates"][0]["priority"] = json!("251");
    let bad = handle(
        &mut state,
        &json!({"type": "register", "advertisement": tampered}),
        node_addr,
    );
    assert_eq!(bad[0].0["reason"], "invalid");

    let legacy = json!({"type":"revoke","advertisement":ad_value});
    assert_eq!(
        handle(&mut state, &legacy, other)[0].0["reason"],
        "forbidden"
    );
    assert!(handle(
        &mut state,
        &json!({"type":"revoke_sync","advertisement":ad_value}),
        other
    )
    .is_empty());
    assert!(state.records.contains_key(&node_id));
    let proof = Withdrawal::issue(&seed, 1).unwrap();
    let revoke = json!({"type":"withdraw","withdrawal":proof});
    // A publisher may withdraw from another endpoint after a network change.
    let revoked = handle(&mut state, &revoke, other);
    assert_eq!(revoked[0].0["type"], "revoked");
    let replayed_revoke = handle(&mut state, &revoke, node_addr);
    assert_eq!(replayed_revoke[0].0["type"], "revoked");
    assert_eq!(replayed_revoke.len(), 1);
    let gone = handle(
        &mut state,
        &json!({"type": "lookup", "peer": node_id}),
        other,
    );
    assert_eq!(gone[0].0["type"], "not_found");
    let replayed = handle(&mut state, &register, node_addr);
    assert_eq!(replayed[0].0["reason"], "revoked");
}

#[test]
fn attach_hijack_session_overwrite_and_expiry_are_rejected() {
    let mut state = State::default();
    let alice = address(40200);
    let bob = address(40201);
    let intruder = address(40202);
    handle(
        &mut state,
        &json!({"type": "attach", "node_id": "alice"}),
        alice,
    );
    let hijack = handle(
        &mut state,
        &json!({"type": "attach", "node_id": "alice"}),
        intruder,
    );
    assert_eq!(hijack[0].0["reason"], "forbidden");
    assert_eq!(state.endpoint("alice"), Some(alice));
    handle(
        &mut state,
        &json!({"type": "attach", "node_id": "bob"}),
        bob,
    );

    let allocate = json!({
        "type": "allocate", "session": "bob.s1.relay",
        "initiator": "bob", "peer": "alice", "quota_bytes": 512,
    });
    assert_eq!(handle(&mut state, &allocate, bob)[0].0["type"], "allocated");
    let overwrite = handle(
        &mut state,
        &json!({
            "type": "allocate", "session": "bob.s1.relay",
            "initiator": "bob", "peer": "alice", "quota_bytes": 1048576,
        }),
        bob,
    );
    assert_eq!(overwrite[0].0["reason"], "session");

    if let Some(session) = state.sessions.get_mut("bob.s1.relay") {
        session.expires = Instant::now() - Duration::from_secs(1);
    }
    let expired = handle(
        &mut state,
        &json!({
            "type": "data", "session": "bob.s1.relay", "from": "bob",
            "payload": {"type": "op"},
        }),
        bob,
    );
    assert_eq!(expired[0].0["reason"], "expired");
    assert!(!state.sessions.contains_key("bob.s1.relay"));
}

#[test]
fn invalid_candidates_expired_records_and_rate_limits_are_enforced() {
    let mut state = State::default();
    let addr = address(40300);
    let bad = register_message(
        "alice",
        "1",
        json!([{
            "scope": "ipv4", "address": "10.0.0.5", "port": "7810",
            "priority": "100", "generation": "1"
        }]),
    );
    assert_eq!(handle(&mut state, &bad, addr)[0].0["reason"], "invalid");
    let expired_register = register_message("old", "1", candidates("7810"));
    handle(&mut state, &expired_register, addr);
    if let Some(record) = state.records.get_mut("old") {
        record["expires_at"] = json!("1");
    }
    let lookup = handle(&mut state, &json!({"type": "lookup", "peer": "old"}), addr);
    assert_eq!(lookup[0].0["type"], "not_found");
    assert!(!state.records.contains_key("old"));

    let mut limiter = RateLimiter::default();
    let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    for _ in 0..(RATE_LIMIT_BURST as usize) {
        assert!(limiter.allow(ip));
    }
    assert!(!limiter.allow(ip));
}

#[test]
fn signed_revocation_propagates_and_persists() {
    let dir = std::env::temp_dir().join(format!(
        "wrp-zeroconf-revocation-store-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store_a = dir.join("a.json");
    let store_b = dir.join("b.json");

    let signer =
        load_signer("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    let public = signer.public.clone();
    let candidate = json!([{
        "scope": "near-local",
        "address": "192.168.1.20",
        "port": "7810",
        "priority": "250",
        "generation": "1",
    }]);
    let advertisement =
        build_advertisement(&signer, 1, candidate.as_array().unwrap(), epoch_seconds()).unwrap();
    let advertisement = serde_json::to_value(&advertisement).unwrap();
    let register = json!({"type": "register", "advertisement": advertisement.clone()});

    let node_addr = address(40400);
    let other_addr = address(40401);
    let peer_server = address(40402);
    let mut state_a = State {
        trust_keys: vec![public.clone()],
        revocation_store: Some(store_a.clone()),
        propagate: vec![peer_server],
        ..State::default()
    };
    assert_eq!(
        handle(&mut state_a, &register, node_addr)[0].0["type"],
        "registered"
    );

    let withdrawal = signer.withdrawal(1).unwrap();
    let revoke = json!({"type":"withdraw","withdrawal":withdrawal});
    let replies = handle(&mut state_a, &revoke, other_addr);
    assert_eq!(replies[0].0["type"], "revoked");
    assert_eq!(replies[0].1, other_addr);
    let sync = replies
        .iter()
        .find(|(value, target)| value["type"] == "withdraw_sync" && *target == peer_server)
        .expect("revocation must be propagated to configured peers");
    assert_eq!(sync.0["withdrawal"]["node_id"], public);
    let stored: Value = serde_json::from_slice(&std::fs::read(&store_a).unwrap()).unwrap();
    assert_eq!(stored[public.as_str()], 1);

    let mut state_b = State {
        trust_keys: vec![public.clone()],
        revocation_store: Some(store_b.clone()),
        propagate: vec![other_addr, address(40403)],
        ..State::default()
    };
    handle(&mut state_b, &register, node_addr);
    let tampered = json!({
        "type": "withdraw_sync",
        "withdrawal": {
            "profile": withdrawal.profile,
            "node_id": public,
            "through": "2",
            "signature": "00".repeat(64),
        },
    });
    assert!(handle(&mut state_b, &tampered, other_addr).is_empty());
    assert!(!state_b.revocations.contains_key(&public));

    let sync_message = sync.0.clone();
    let forwarded = handle(&mut state_b, &sync_message, other_addr);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0].0["type"], "withdraw_sync");
    assert_eq!(forwarded[0].1, address(40403));
    assert_eq!(state_b.revocations.get(&public), Some(&1));
    let lookup_b = handle(
        &mut state_b,
        &json!({"type": "lookup", "peer": public}),
        other_addr,
    );
    assert_eq!(lookup_b[0].0["type"], "not_found");

    let mut reloaded = State {
        trust_keys: vec![public.clone()],
        revocations: load_revocations(&store_b).unwrap(),
        ..State::default()
    };
    assert_eq!(reloaded.revocations.get(&public), Some(&1));
    let replay = handle(&mut reloaded, &register, node_addr);
    assert_eq!(replay[0].0["reason"], "revoked");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn turn_listen_and_permit_are_forwarded() {
    let mut state = State::default();
    let host = address(41000);
    let client = address(41001);
    let listen = handle(
        &mut state,
        &json!({"type": "turn_listen", "node_id": "alice"}),
        host,
    );
    assert_eq!(listen[0].0["type"], "turn_listened");
    assert_eq!(listen[0].0["node_id"], "alice");
    let forwarded = handle(
        &mut state,
        &json!({"type": "turn_permit", "target": "alice", "peer": "203.0.113.10:50000"}),
        client,
    );
    assert_eq!(forwarded.len(), 2);
    assert_eq!(forwarded[0].0["type"], "turn_permit_forwarded");
    assert_eq!(forwarded[0].1, client);
    assert_eq!(forwarded[1].0["type"], "turn_permit");
    assert_eq!(forwarded[1].0["node_id"], "alice");
    assert_eq!(forwarded[1].0["peer"], "203.0.113.10:50000");
    assert_eq!(forwarded[1].1, host);
    let missing = handle(
        &mut state,
        &json!({"type": "turn_permit", "target": "nobody", "peer": "203.0.113.10:50000"}),
        client,
    );
    assert_eq!(missing[0].0["type"], "error");
    assert_eq!(missing[0].0["reason"], "unattached");
    let multicast = handle(
        &mut state,
        &json!({"type": "turn_permit", "target": "alice", "peer": "224.0.0.1:50000"}),
        client,
    );
    assert_eq!(multicast[0].0["type"], "error");
    assert_eq!(multicast[0].0["reason"], "invalid");
}

#[test]
fn persisted_records_are_atomic_and_drop_revoked_entries() {
    let dir = std::env::temp_dir().join(format!("wrp-record-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.json");
    let mut state = State {
        record_store: Some(store.clone()),
        ..State::default()
    };
    let node_addr = address(42000);
    let register = register_message("alice", "1", candidates("7810"));
    let replies = handle(&mut state, &register, node_addr);
    assert_eq!(replies[0].0["type"], "registered");
    assert!(store.is_file());
    assert!(!dir.join("records.json.tmp").exists());
    let (loaded, sources) = load_records(&store, &mut state.revocations, &[], false).unwrap();
    assert!(loaded.contains_key("alice"));
    assert_eq!(sources.get("alice"), Some(&node_addr));
    let revoked = handle(
        &mut state,
        &json!({"type": "revoke", "node_id": "alice", "seq": "1"}),
        node_addr,
    );
    assert_eq!(revoked[0].0["type"], "revoked");
    let (loaded, _) = load_records(&store, &mut state.revocations, &[], false).unwrap();
    assert!(loaded.is_empty());
    std::fs::write(&store, b"{\"records\":{\"bad\":{}}}").unwrap();
    assert!(load_records(&store, &mut BTreeMap::new(), &[], false).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
