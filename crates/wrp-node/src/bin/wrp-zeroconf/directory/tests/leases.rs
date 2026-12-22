use super::super::leases::{ATTACH_TTL, MAX_RATE_BUCKETS};
use super::*;
use crate::common::MAX_SESSIONS;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn full_rate_table_reuses_only_replenished_slots() {
    let source = |i| IpAddr::V4(Ipv4Addr::from(i as u32));
    let now = Instant::now();
    let mut limiter = RateLimiter::default();
    for i in 0..MAX_RATE_BUCKETS {
        assert!(limiter.allow_at(source(i), now));
    }
    assert!(!limiter.allow_at(source(MAX_RATE_BUCKETS), now));
    for _ in 1..RATE_LIMIT_BURST as usize {
        assert!(limiter.allow_at(source(0), now));
    }
    let later = now + Duration::from_secs(3);
    assert!(limiter.allow_at(source(MAX_RATE_BUCKETS), later));
    assert!(limiter.allow_at(source(0), later));
}

#[test]
fn expired_attachments_free_capacity_and_do_not_inherit_listening_sessions() {
    let now = Instant::now();
    let mut state = State::default();
    for i in 0..MAX_ATTACHED {
        state
            .attach_at(&format!("peer{i}"), address(i as u16 + 1), now)
            .unwrap();
    }
    assert!(state.listen("peer1", address(2)));
    assert_eq!(state.attach_at("new", address(5), now), Err("quota"));
    assert!(state
        .attach_at("peer1", address(2), now + Duration::from_secs(1))
        .is_ok());
    assert_eq!(state.listener("peer1"), Some(address(2)));
    state
        .attach_at("new", address(5), now + ATTACH_TTL)
        .unwrap();
    assert_eq!(state.attached.len(), 2);
    state
        .attach_at(
            "peer1",
            address(222),
            now + ATTACH_TTL + Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(state.listener("peer1"), None);
    assert_eq!(state.endpoint("peer1"), Some(address(222)));
}

#[test]
fn expired_endpoint_cannot_receive_data_or_hand_off_an_existing_session() {
    let mut state = State::default();
    let now = Instant::now();
    state.attach_at("a", address(10), now).unwrap();
    state.attach_at("b", address(11), now).unwrap();
    let alloc = json!({"type":"allocate","session":"once","initiator":"a","peer":"b"});
    assert_eq!(
        handle(&mut state, &alloc, address(12))[0].0["reason"],
        "unattached"
    );
    assert_eq!(
        handle(&mut state, &alloc, address(10))[0].0["type"],
        "allocated"
    );
    state
        .attach_at("a", address(10), now + Duration::from_secs(1))
        .unwrap();
    state.attach_at("b", address(12), now + ATTACH_TTL).unwrap();
    assert!(!state.sessions.contains_key("once"));
    let data = json!({"type":"data","session":"once","from":"a","payload":{"cmd":"ping"}});
    assert_eq!(
        handle(&mut state, &data, address(10))[0].0["reason"],
        "session"
    );

    let mut stale = State::default();
    stale.attach_at("b", address(11), now - ATTACH_TTL).unwrap();
    assert!(stale.endpoint("b").is_none());
    assert!(!stale.listen("b", address(11)));
}

#[test]
fn allocations_share_one_budget_and_expired_entries_are_reclaimed() {
    let mut state = State::default();
    let now = Instant::now();
    state.attach_at("a", address(10), now).unwrap();
    state.attach_at("b", address(11), now).unwrap();
    for i in 1..MAX_SESSIONS {
        state.sessions.insert(
            format!("expired{i}"),
            Session {
                a: "a".into(),
                b: "b".into(),
                bytes: 0,
                quota: 100,
                expires: now + ATTACH_TTL,
            },
        );
    }
    state.tunnels.insert(
        "shared".into(),
        TunnelEntry {
            peer: "b".into(),
            peer_control: address(11),
            client_port: 1,
            peer_port: 2,
            expires: now + ATTACH_TTL,
        },
    );
    let mut alloc = json!({"type":"allocate","session":"shared","initiator":"a","peer":"b"});
    assert_eq!(
        handle(&mut state, &alloc, address(10))[0].0["reason"],
        "session"
    );
    alloc["session"] = json!("free");
    assert_eq!(
        handle(&mut state, &alloc, address(10))[0].0["reason"],
        "quota"
    );
    for old in state.sessions.values_mut() {
        old.expires = now;
    }
    assert_eq!(
        handle(&mut state, &alloc, address(10))[0].0["type"],
        "allocated"
    );
    assert_eq!(state.sessions.len(), 1);
    assert_eq!(state.tunnels.len(), 1);
}

#[test]
fn an_auto_session_waits_for_a_live_listener_before_allocating_ports() {
    let now = Instant::now();
    let mut state = State::default();
    state.attach_at("a", address(100), now).unwrap();
    state.attach_at("b", address(101), now).unwrap();
    let cmd = json!({"type":"tunnel_open","session":"auto-1","initiator":"a","peer":"b","require_listener":true});
    let control = std::sync::Arc::new(UdpSocket::bind(address(0)).unwrap());
    let reply = open_tunnel(&mut state, &cmd, address(100), &control);
    assert_eq!(reply[0].0["reason"], "unattached");
    assert!(state.tunnels.is_empty());
}
