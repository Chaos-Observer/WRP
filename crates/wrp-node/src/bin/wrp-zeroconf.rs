//! Rendezvous + relay service for `wrp-zero-config/1` §6.1 control messages.
//!
//! Prototype-grade Rust server wire-compatible with `tools/wrp_zeroconf.py`:
//! `register`/`lookup`/`revoke`/`attach`/`allocate`/`data`/`error` over one
//! bound UDP socket. It validates ids, candidate counts, payload sizes, session
//! quotas and attached source addresses. It does not verify signed
//! advertisements, provide TLS/QUIC, or implement TURN/MASQUE adapters; these
//! remain production work.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::{SystemTime, UNIX_EPOCH},
};

pub const PROFILE: &str = "wrp-zero-config/1";
pub const MAX_CONTROL_BYTES: usize = 4096;
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_PAYLOAD_BYTES: usize = 2048;
pub const DEFAULT_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_QUOTA: u64 = 1024 * 1024;

struct Session {
    a: String,
    b: String,
    bytes: u64,
    quota: u64,
}

#[derive(Default)]
struct State {
    records: BTreeMap<String, Value>,
    record_sources: BTreeMap<String, SocketAddr>,
    revocations: BTreeMap<String, u64>,
    attached: BTreeMap<String, SocketAddr>,
    sessions: BTreeMap<String, Session>,
}

fn valid_id(value: Option<&Value>) -> Option<&str> {
    let text = value?.as_str()?;
    (!text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
    .then_some(text)
}

fn valid_session(value: Option<&Value>) -> Option<&str> {
    let text = value?.as_str()?;
    (!text.is_empty()
        && text.len() <= 96
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)))
    .then_some(text)
}

fn error(session: Option<&str>, reason: &str) -> Value {
    json!({"type": "error", "session": session.unwrap_or(""), "reason": reason})
}

fn decimal(value: Option<&Value>) -> Option<u64> {
    value?.as_str()?.parse::<u64>().ok()
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Process one control message and return the datagrams to send back.
fn handle(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    match msg.get("type").and_then(Value::as_str) {
        Some("register") => register(state, msg, addr),
        Some("lookup") => {
            let reply = msg
                .get("peer")
                .and_then(Value::as_str)
                .and_then(|peer| state.records.get(peer).cloned())
                .unwrap_or_else(|| json!({"type": "not_found"}));
            vec![(reply, addr)]
        }
        Some("revoke") => revoke(state, msg, addr),
        Some("attach") => {
            let Some(node) = valid_id(msg.get("node_id")) else {
                return vec![];
            };
            state.attached.insert(node.to_owned(), addr);
            vec![(json!({"type": "attached", "node_id": node}), addr)]
        }
        Some("allocate") => allocate(state, msg, addr),
        Some("data") => data(state, msg, addr),
        _ => vec![],
    }
}

fn register(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    let Some(candidates) = msg.get("candidates").and_then(Value::as_array) else {
        return vec![(error(None, "invalid"), addr)];
    };
    if candidates.is_empty() || candidates.len() > MAX_CANDIDATES {
        return vec![(error(None, "invalid"), addr)];
    }
    let Some(seq) = msg
        .get("seq")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|seq| *seq > 0)
    else {
        return vec![(error(None, "invalid"), addr)];
    };
    if state
        .revocations
        .get(node)
        .is_some_and(|revoked_seq| seq <= *revoked_seq)
    {
        return vec![(error(None, "revoked"), addr)];
    }
    let record = json!({
        "type": "record",
        "node_id": node,
        "seq": seq.to_string(),
        "issued_at": msg.get("issued_at").and_then(Value::as_str).unwrap_or("0"),
        "expires_at": msg.get("expires_at").and_then(Value::as_str).unwrap_or("0"),
        "candidates": candidates,
    });
    state.records.insert(node.to_owned(), record);
    state.record_sources.insert(node.to_owned(), addr);
    vec![(
        json!({
            "type": "registered",
            "ttl_seconds": DEFAULT_TTL_SECONDS,
            "observed": {"address": addr.ip().to_string(), "port": addr.port()},
        }),
        addr,
    )]
}

fn revoke(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "forbidden"), addr)];
    };
    let Some(seq) = decimal(msg.get("seq")) else {
        return vec![(error(None, "forbidden"), addr)];
    };
    let Some(record) = state.records.get(node) else {
        return vec![(error(None, "forbidden"), addr)];
    };
    let current_seq = record
        .get("seq")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok());
    if current_seq != Some(seq) || state.record_sources.get(node) != Some(&addr) {
        return vec![(error(None, "forbidden"), addr)];
    }
    let threshold = state.revocations.entry(node.to_owned()).or_insert(0);
    *threshold = (*threshold).max(seq);
    state.records.remove(node);
    state.record_sources.remove(node);
    vec![(
        json!({"type": "revoked", "node_id": node, "seq": seq.to_string()}),
        addr,
    )]
}

fn allocate(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "unattached"), addr)];
    };
    let (Some(initiator), Some(peer)) = (valid_id(msg.get("initiator")), valid_id(msg.get("peer")))
    else {
        return vec![(error(Some(session), "unattached"), addr)];
    };
    if !state.attached.contains_key(initiator) || !state.attached.contains_key(peer) {
        return vec![(error(Some(session), "unattached"), addr)];
    }
    let quota = msg
        .get("quota_bytes")
        .and_then(Value::as_u64)
        .map(|q| q.min(MAX_SESSION_QUOTA))
        .unwrap_or(MAX_SESSION_QUOTA);
    if quota == 0 {
        return vec![(error(Some(session), "quota"), addr)];
    }
    state.sessions.insert(
        session.to_owned(),
        Session {
            a: initiator.to_owned(),
            b: peer.to_owned(),
            bytes: 0,
            quota,
        },
    );
    vec![(
        json!({
            "type": "allocated",
            "session": session,
            "expires_at": (epoch_seconds() + MAX_SESSION_TTL_SECONDS).to_string(),
        }),
        addr,
    )]
}

fn data(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(session_id) = valid_session(msg.get("session")) else {
        return vec![(error(None, "session"), addr)];
    };
    let Some(sender) = valid_id(msg.get("from")) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    let Some(payload) = msg.get("payload") else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    let Some(session) = state.sessions.get(session_id) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    let target = if sender == session.a {
        session.b.clone()
    } else if sender == session.b {
        session.a.clone()
    } else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    if state.attached.get(sender) != Some(&addr) {
        return vec![(error(Some(session_id), "forbidden"), addr)];
    }
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if size > MAX_PAYLOAD_BYTES {
        return vec![(error(Some(session_id), "quota"), addr)];
    }
    let Some(session) = state.sessions.get_mut(session_id) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    if session.bytes + size as u64 > session.quota {
        return vec![(error(Some(session_id), "quota"), addr)];
    }
    session.bytes += size as u64;
    let Some(target_addr) = state.attached.get(&target).copied() else {
        return vec![(error(Some(session_id), "unattached"), addr)];
    };
    vec![(
        json!({"type": "data", "session": session_id, "from": sender, "payload": payload}),
        target_addr,
    )]
}

fn parse_listen(args: &[String]) -> Option<String> {
    let mut listen = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "serve" => {}
            "--listen" => {
                listen = args.get(index + 1).cloned();
                index += 1;
            }
            "--help" | "-h" => {
                return Some(String::new());
            }
            other => {
                eprintln!("unexpected argument: {other}");
                return None;
            }
        }
        index += 1;
    }
    Some(listen.unwrap_or_else(|| "0.0.0.0:9000".into()))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(listen) = parse_listen(&args) else {
        std::process::exit(2);
    };
    if listen.is_empty() {
        println!(
            "wrp-zeroconf serve --listen HOST:PORT\nRendezvous + relay for wrp-zero-config/1 §6.1 over one UDP socket. Prototype: no signed advertisements, TLS/QUIC or TURN/MASQUE adapters."
        );
        return;
    }
    let bind = listen
        .parse::<SocketAddr>()
        .or_else(|_| {
            listen
                .to_socket_addrs()
                .map_err(|_| ())
                .and_then(|mut iter| iter.next().ok_or(()))
        })
        .unwrap_or_else(|_| {
            eprintln!("invalid --listen address: {listen}");
            std::process::exit(2);
        });
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("bind failed: {error}");
            std::process::exit(1);
        }
    };
    let local = socket.local_addr().expect("bound socket has local address");
    println!(
        "{}",
        json!({
            "profile": PROFILE,
            "event": "listening",
            "listen": local.to_string(),
            "port": local.port(),
        })
    );
    let _ = std::io::stdout().flush();
    let mut buffer = [0u8; MAX_CONTROL_BYTES + 1];
    let mut state = State::default();
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((size, addr)) => {
                if size == 0 || size > MAX_CONTROL_BYTES {
                    continue;
                }
                let Ok(msg) = serde_json::from_slice::<Value>(&buffer[..size]) else {
                    continue;
                };
                if !msg.is_object() {
                    continue;
                }
                for (reply, target) in handle(&mut state, &msg, addr) {
                    if let Ok(bytes) = serde_json::to_vec(&reply) {
                        let _ = socket.send_to(&bytes, target);
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => {
                eprintln!("{}", json!({"error": error.to_string()}));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn register_lookup_and_revocation_threshold() {
        let mut state = State::default();
        let node_addr = address(40000);
        let other_addr = address(40001);
        let register = json!({
            "type": "register", "node_id": "alice", "seq": "1",
            "issued_at": "100", "expires_at": "700", "candidates": candidates("7810"),
        });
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
        let too_many = json!({
            "type": "register", "node_id": "alice", "seq": "1",
            "candidates": vec![candidates("1")[0].clone(); MAX_CANDIDATES + 1],
        });
        assert_eq!(
            handle(&mut state, &too_many, addr)[0].0["reason"],
            "invalid"
        );
        let bad_id = json!({
            "type": "register", "node_id": "Bad Id!", "seq": "1", "candidates": candidates("1"),
        });
        assert_eq!(handle(&mut state, &bad_id, addr)[0].0["reason"], "invalid");
        let zero_seq = json!({
            "type": "register", "node_id": "alice", "seq": "0", "candidates": candidates("1"),
        });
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
}
