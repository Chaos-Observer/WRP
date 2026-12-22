//! Rendezvous admission, records and signed revocation propagation.
mod commit;
mod leases;
mod relay;
mod store;
#[cfg(test)]
mod tests;
mod tunnels;
mod wire;
use crate::common::{
    candidate_ok, decimal, epoch_seconds, error, resolve_socket, valid_id, valid_window,
    MAX_ATTACHED, MAX_CANDIDATES, MAX_CONTROL_BYTES, PROFILE,
};
use commit::{apply_revocation, registration};
use relay::{allocate, data, turn_listen, turn_permit};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tunnels::{join_tunnel, open_tunnel};
use wrp_protocol::connectivity::{withdrawal::Withdrawal, Advertisement};

use leases::{Attachment, RateLimiter};

struct Session {
    a: String,
    b: String,
    bytes: u64,
    quota: u64,
    expires: Instant,
}

struct TunnelEntry {
    peer: String,
    peer_control: SocketAddr,
    client_port: u16,
    peer_port: u16,
    expires: Instant,
}

#[derive(Default)]
struct State {
    trust_keys: Vec<String>,
    records: BTreeMap<String, Value>,
    record_sources: BTreeMap<String, SocketAddr>,
    revocations: BTreeMap<String, u64>,
    attached: BTreeMap<String, Attachment>,
    turn_control: BTreeMap<String, (SocketAddr, Instant)>,
    sessions: BTreeMap<String, Session>,
    tunnels: BTreeMap<String, TunnelEntry>,
    revocation_store: Option<PathBuf>,
    record_store: Option<PathBuf>,
    propagate: Vec<SocketAddr>,
}

fn sequence(record: &Value) -> Option<u64> {
    decimal(record.get("seq")).filter(|seq| *seq > 0)
}

/// New signed controls are purpose-specific. Registered route bytes never
/// substitute for a withdrawal. The acknowledgement covers this directory.
fn withdraw(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
    forwarded: bool,
) -> Vec<(Value, SocketAddr)> {
    let deny = |reason: &str| {
        if forwarded {
            vec![]
        } else {
            vec![(error(None, reason), addr)]
        }
    };
    let Some(value) = msg.get("withdrawal").filter(|v| v.is_object()) else {
        return deny("invalid");
    };
    let Ok(body) = serde_json::from_value::<Withdrawal>(value.clone()) else {
        return deny("invalid");
    };
    let Ok(seq) = body.verify() else {
        return deny("forbidden");
    };
    let node = &body.node_id;
    // Unpinned demonstration directories require a prior signed registration.
    // Pinned ones can also install a known publisher's floor before the route.
    let known = if state.trust_keys.is_empty() {
        state.revocations.contains_key(node)
            || state
                .records
                .get(node)
                .is_some_and(|r| r["advertisement"]["signing_key"] == *node)
    } else {
        state.trust_keys.contains(node)
    };
    if !known {
        return deny("forbidden");
    }
    let changed = match apply_revocation(state, node, seq) {
        Ok(changed) => changed,
        Err(reason) => return deny(reason),
    };
    let mut replies = Vec::new();
    if !forwarded {
        replies.push((
            json!({"type":"revoked","node_id":node,"seq":body.through}),
            addr,
        ));
    }
    if changed {
        for peer in state.propagate.iter().filter(|peer| **peer != addr) {
            replies.push((json!({"type":"withdraw_sync","withdrawal":value}), *peer));
        }
    }
    replies
}

/// Process one control message and return the datagrams to send back.
fn handle(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    match msg.get("type").and_then(Value::as_str) {
        Some("register") => register(state, msg, addr),
        Some("lookup") => {
            let peer = msg.get("peer").and_then(Value::as_str);
            let expired = peer
                .and_then(|peer| state.records.get(peer))
                .is_some_and(|record| {
                    record
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .and_then(|text| text.parse::<u64>().ok())
                        .is_some_and(|expires| expires <= epoch_seconds())
                });
            if let Some(peer) = peer {
                if expired {
                    state.records.remove(peer);
                    state.record_sources.remove(peer);
                    // Expiry is checked again on every restart.
                }
            }
            let reply = peer
                .and_then(|peer| state.records.get(peer).cloned())
                .unwrap_or_else(|| json!({"type": "not_found"}));
            vec![(reply, addr)]
        }
        Some("revoke") => revoke(state, msg, addr),
        Some("withdraw") => withdraw(state, msg, addr, false),
        Some("withdraw_sync") => withdraw(state, msg, addr, true),
        Some("turn_listen") => turn_listen(state, msg, addr),
        Some("turn_permit") => turn_permit(state, msg, addr),
        Some("attach") => {
            let Some(node) = valid_id(msg.get("node_id")) else {
                return vec![];
            };
            if let Err(reason) = state.attach_at(node, addr, Instant::now()) {
                return vec![(error(None, reason), addr)];
            }
            vec![(json!({"type": "attached", "node_id": node}), addr)]
        }
        Some("tunnel_listen") => {
            let Some(node) = valid_id(msg.get("node_id")) else {
                return vec![(error(None, "invalid"), addr)];
            };
            if !state.listen(node, addr) {
                return vec![(error(None, "forbidden"), addr)];
            }
            vec![(json!({"type": "tunnel_listened", "node_id": node}), addr)]
        }
        Some("allocate") => allocate(state, msg, addr),
        Some("data") => data(state, msg, addr),
        _ => vec![],
    }
}

fn register(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    if let Some(ad_value) = msg.get("advertisement") {
        let Ok(ad) = serde_json::from_value::<Advertisement>(ad_value.clone()) else {
            return vec![(error(None, "invalid"), addr)];
        };
        if ad.node_id != ad.signing_key || ad.verify_signature().is_err() {
            return vec![(error(None, "invalid"), addr)];
        }
        if !state.trust_keys.is_empty() && !state.trust_keys.contains(&ad.signing_key) {
            return vec![(error(None, "forbidden"), addr)];
        }
        let issued_value = Value::String(ad.issued_at.clone());
        let expires_value = Value::String(ad.expires_at.clone());
        if let Err(reason) = valid_window(Some(&issued_value), Some(&expires_value)) {
            return vec![(error(None, reason), addr)];
        }
        let Ok(candidates) = serde_json::to_value(&ad.candidates) else {
            return vec![(error(None, "invalid"), addr)];
        };
        let record = json!({
            "type": "record",
            "node_id": ad.node_id.clone(),
            "seq": ad.seq.clone(),
            "issued_at": ad.issued_at.clone(),
            "expires_at": ad.expires_at.clone(),
            "advertisement": ad_value,
            "candidates": candidates,
        });
        return registration(state, &ad.node_id, record, addr);
    }
    if !state.trust_keys.is_empty() {
        return vec![(error(None, "forbidden"), addr)];
    }
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    if node.len() > 32 {
        return vec![(error(None, "forbidden"), addr)];
    }
    let Some(candidates) = msg.get("candidates").and_then(Value::as_array) else {
        return vec![(error(None, "invalid"), addr)];
    };
    if candidates.is_empty()
        || candidates.len() > MAX_CANDIDATES
        || !candidates.iter().all(candidate_ok)
    {
        return vec![(error(None, "invalid"), addr)];
    }
    let (issued_at, expires_at) = match valid_window(msg.get("issued_at"), msg.get("expires_at")) {
        Ok(window) => window,
        Err(reason) => return vec![(error(None, reason), addr)],
    };
    let Some(seq) = msg
        .get("seq")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|seq| *seq > 0)
    else {
        return vec![(error(None, "invalid"), addr)];
    };
    let record = json!({
        "type": "record",
        "node_id": node,
        "seq": seq.to_string(),
        "issued_at": issued_at.to_string(),
        "expires_at": expires_at.to_string(),
        "candidates": candidates,
    });
    registration(state, node, record, addr)
}

fn revoke(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    if msg.get("advertisement").is_some() || !state.trust_keys.is_empty() {
        return vec![(error(None, "forbidden"), addr)];
    }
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
    if record.get("advertisement").is_some()
        || current_seq != Some(seq)
        || state.record_sources.get(node) != Some(&addr)
    {
        return vec![(error(None, "forbidden"), addr)];
    }
    if let Err(reason) = apply_revocation(state, node, seq) {
        return vec![(error(None, reason), addr)];
    }
    vec![(
        json!({"type": "revoked", "node_id": node, "seq": seq.to_string()}),
        addr,
    )]
}

pub(super) fn run_serve(
    listen: &str,
    trust_keys: &[String],
    revocation_store: Option<&Path>,
    record_store: Option<&Path>,
    propagate: &[SocketAddr],
) {
    if trust_keys.iter().any(|key| {
        key.len() != 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        eprintln!("invalid --trust-key (expected 64 lowercase hex chars)");
        std::process::exit(2);
    }
    let bind = match resolve_socket(listen) {
        Ok(bind) => bind,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("bind failed: {error}");
            std::process::exit(1);
        }
    };
    let local = socket.local_addr().expect("bound socket has local address");
    let socket = std::sync::Arc::new(socket);
    let mut buffer = [0u8; MAX_CONTROL_BYTES + 1];
    let mut limiter = RateLimiter::default();
    let mut state = State {
        trust_keys: trust_keys.to_vec(),
        revocation_store: revocation_store.map(Path::to_path_buf),
        record_store: record_store.map(Path::to_path_buf),
        propagate: propagate.to_vec(),
        ..State::default()
    };
    if let Err(error) = store::restore(&mut state) {
        eprintln!("{error}");
        std::process::exit(2);
    }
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
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((size, addr)) => {
                if size == 0 || size > MAX_CONTROL_BYTES || !limiter.allow(addr.ip()) {
                    continue;
                }
                if wrp_node::stun::is_binding_request(&buffer[..size]) {
                    if let Some(reply) =
                        wrp_node::stun::handle_binding_request(&buffer[..size], addr)
                    {
                        let _ = socket.send_to(&reply, addr);
                    }
                    continue;
                }
                let Some(msg) = wire::decode_control(&buffer[..size]) else {
                    continue;
                };
                let replies = match msg.get("type").and_then(Value::as_str) {
                    Some("tunnel_open") => open_tunnel(&mut state, &msg, addr, &socket),
                    Some("tunnel_join") => join_tunnel(&mut state, &msg, addr),
                    _ => handle(&mut state, &msg, addr),
                };
                for (reply, target) in replies {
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
