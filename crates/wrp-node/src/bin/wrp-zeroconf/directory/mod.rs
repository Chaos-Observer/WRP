//! Rendezvous admission, records and signed revocation propagation.
mod relay;
mod store;
#[cfg(test)]
mod tests;
use crate::common::{
    candidate_ok, decimal, epoch_seconds, error, resolve_socket, valid_id, valid_window,
    DEFAULT_TTL_SECONDS, MAX_ATTACHED, MAX_CANDIDATES, MAX_CONTROL_BYTES, MAX_RECORDS, PROFILE,
};
use relay::{allocate, data, join_tunnel, open_tunnel, turn_listen, turn_permit};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use store::{load_records, load_revocations, persist_records, persist_revocations};
use wrp_protocol::connectivity::Advertisement;

const ATTACH_LEASE_SECONDS: u64 = 30;
const RATE_LIMIT_PER_SECOND: f64 = 100.0;
const RATE_LIMIT_BURST: f64 = 200.0;
const MAX_RATE_BUCKETS: usize = 1024;

struct RateLimiter {
    buckets: BTreeMap<std::net::IpAddr, (Instant, f64)>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
        }
    }
    fn allow(&mut self, ip: std::net::IpAddr) -> bool {
        let now = Instant::now();
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= MAX_RATE_BUCKETS {
            return false;
        }
        let bucket = self.buckets.entry(ip).or_insert((now, RATE_LIMIT_BURST));
        let elapsed = now.duration_since(bucket.0).as_secs_f64();
        bucket.1 = (bucket.1 + elapsed * RATE_LIMIT_PER_SECOND).min(RATE_LIMIT_BURST);
        bucket.0 = now;
        if bucket.1 < 1.0 {
            false
        } else {
            bucket.1 -= 1.0;
            true
        }
    }
}

struct Session {
    a: String,
    b: String,
    bytes: u64,
    quota: u64,
    expires: Instant,
}

struct TunnelEntry {
    peer: String,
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
    attached: BTreeMap<String, SocketAddr>,
    attached_seen: BTreeMap<String, Instant>,
    tunnel_listeners: BTreeMap<String, SocketAddr>,
    turn_control: BTreeMap<String, (SocketAddr, Instant)>,
    sessions: BTreeMap<String, Session>,
    tunnels: BTreeMap<String, TunnelEntry>,
    revocation_store: Option<PathBuf>,
    record_store: Option<PathBuf>,
    propagate: Vec<SocketAddr>,
}

fn apply_revocation(state: &mut State, node: &str, seq: u64) -> bool {
    let threshold = state.revocations.entry(node.to_owned()).or_insert(0);
    let changed = seq > *threshold;
    *threshold = (*threshold).max(seq);
    let removed = state.records.remove(node).is_some();
    state.record_sources.remove(node);
    if changed {
        persist_revocations(state);
    }
    if changed || removed {
        persist_records(state);
    }
    changed
}

/// Replicated signed revocation from a peer rendezvous. Only a valid signed
/// advertisement is accepted; trust anchors apply when configured.
fn revoke_sync(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(ad_value) = msg.get("advertisement") else {
        return vec![];
    };
    let Ok(ad) = serde_json::from_value::<Advertisement>(ad_value.clone()) else {
        return vec![];
    };
    if ad.validate().is_err() || ad.verify_signature().is_err() {
        return vec![];
    }
    if !state.trust_keys.is_empty() && !state.trust_keys.contains(&ad.signing_key) {
        return vec![];
    }
    let Some(seq) = ad.seq.parse::<u64>().ok().filter(|seq| *seq > 0) else {
        return vec![];
    };
    if !apply_revocation(state, &ad.node_id, seq) {
        return vec![];
    }
    // Forward once to other configured peers; monotonic thresholds stop loops.
    state
        .propagate
        .iter()
        .filter(|peer| **peer != addr)
        .map(|peer| {
            (
                json!({"type": "revoke_sync", "advertisement": ad_value.clone()}),
                *peer,
            )
        })
        .collect()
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
                    persist_records(state);
                }
            }
            let reply = peer
                .and_then(|peer| state.records.get(peer).cloned())
                .unwrap_or_else(|| json!({"type": "not_found"}));
            vec![(reply, addr)]
        }
        Some("revoke") => revoke(state, msg, addr),
        Some("revoke_sync") => revoke_sync(state, msg, addr),
        Some("turn_listen") => turn_listen(state, msg, addr),
        Some("turn_permit") => turn_permit(state, msg, addr),
        Some("attach") => {
            let Some(node) = valid_id(msg.get("node_id")) else {
                return vec![];
            };
            let stale = state
                .attached_seen
                .get(node)
                .is_none_or(|seen| seen.elapsed() >= Duration::from_secs(ATTACH_LEASE_SECONDS));
            if stale {
                state.attached.remove(node);
                state.attached_seen.remove(node);
            }
            if state
                .attached
                .get(node)
                .is_some_and(|existing| *existing != addr)
            {
                return vec![(error(None, "forbidden"), addr)];
            }
            let is_new = !state.attached.contains_key(node);
            if is_new && state.attached.len() >= MAX_ATTACHED {
                return vec![(error(None, "quota"), addr)];
            }
            state.attached.insert(node.to_owned(), addr);
            state.attached_seen.insert(node.to_owned(), Instant::now());
            vec![(json!({"type": "attached", "node_id": node}), addr)]
        }
        Some("tunnel_listen") => {
            let Some(node) = valid_id(msg.get("node_id")) else {
                return vec![(error(None, "invalid"), addr)];
            };
            if state.attached.get(node) != Some(&addr) {
                return vec![(error(None, "forbidden"), addr)];
            }
            if !state.tunnel_listeners.contains_key(node)
                && state.tunnel_listeners.len() >= MAX_ATTACHED
            {
                return vec![(error(None, "quota"), addr)];
            }
            state.tunnel_listeners.insert(node.to_owned(), addr);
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
        if ad.validate().is_err() || ad.verify_signature().is_err() {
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
        let Some(seq) = ad.seq.parse::<u64>().ok().filter(|seq| *seq > 0) else {
            return vec![(error(None, "invalid"), addr)];
        };
        if !state.records.contains_key(&ad.node_id) && state.records.len() >= MAX_RECORDS {
            return vec![(error(None, "quota"), addr)];
        }
        if state
            .revocations
            .get(&ad.node_id)
            .is_some_and(|revoked_seq| seq <= *revoked_seq)
        {
            return vec![(error(None, "revoked"), addr)];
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
        state.records.insert(ad.node_id.clone(), record);
        state.record_sources.insert(ad.node_id, addr);
        persist_records(state);
        return vec![(
            json!({
                "type": "registered",
                "ttl_seconds": DEFAULT_TTL_SECONDS,
                "observed": {"address": addr.ip().to_string(), "port": addr.port()},
            }),
            addr,
        )];
    }
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "invalid"), addr)];
    };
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
    if state
        .revocations
        .get(node)
        .is_some_and(|revoked_seq| seq <= *revoked_seq)
    {
        return vec![(error(None, "revoked"), addr)];
    }
    if !state.records.contains_key(node) && state.records.len() >= MAX_RECORDS {
        return vec![(error(None, "quota"), addr)];
    }
    let record = json!({
        "type": "record",
        "node_id": node,
        "seq": seq.to_string(),
        "issued_at": issued_at.to_string(),
        "expires_at": expires_at.to_string(),
        "candidates": candidates,
    });
    state.records.insert(node.to_owned(), record);
    state.record_sources.insert(node.to_owned(), addr);
    persist_records(state);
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
    if let Some(ad_value) = msg.get("advertisement") {
        let Ok(ad) = serde_json::from_value::<Advertisement>(ad_value.clone()) else {
            return vec![(error(None, "forbidden"), addr)];
        };
        if ad.validate().is_err() || ad.verify_signature().is_err() {
            return vec![(error(None, "forbidden"), addr)];
        }
        let Some(record) = state.records.get(&ad.node_id) else {
            return vec![(error(None, "forbidden"), addr)];
        };
        if record["advertisement"]["advertisement_id"] != json!(ad.advertisement_id)
            || record["advertisement"]["seq"] != json!(ad.seq)
        {
            return vec![(error(None, "forbidden"), addr)];
        }
        let Some(seq) = ad.seq.parse::<u64>().ok() else {
            return vec![(error(None, "forbidden"), addr)];
        };
        let node = ad.node_id.clone();
        apply_revocation(state, &node, seq);
        let mut replies = vec![(
            json!({"type": "revoked", "node_id": node, "seq": seq.to_string()}),
            addr,
        )];
        for peer in &state.propagate {
            replies.push((
                json!({"type": "revoke_sync", "advertisement": ad_value.clone()}),
                *peer,
            ));
        }
        return replies;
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
    if current_seq != Some(seq) || state.record_sources.get(node) != Some(&addr) {
        return vec![(error(None, "forbidden"), addr)];
    }
    apply_revocation(state, node, seq);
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
    let bind_ip = local.ip();
    let revocations = match revocation_store {
        Some(path) => match load_revocations(path) {
            Ok(map) => map,
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        },
        None => BTreeMap::new(),
    };
    let (records, record_sources) = match record_store {
        Some(path) => match load_records(path, &revocations, trust_keys) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        },
        None => (BTreeMap::new(), BTreeMap::new()),
    };
    let mut buffer = [0u8; MAX_CONTROL_BYTES + 1];
    let mut limiter = RateLimiter::new();
    let mut state = State {
        trust_keys: trust_keys.to_vec(),
        revocation_store: revocation_store.map(Path::to_path_buf),
        record_store: record_store.map(Path::to_path_buf),
        propagate: propagate.to_vec(),
        revocations,
        records,
        record_sources,
        ..State::default()
    };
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
                let Ok(msg) = serde_json::from_slice::<Value>(&buffer[..size]) else {
                    continue;
                };
                if !msg.is_object() {
                    continue;
                }
                let replies = match msg.get("type").and_then(Value::as_str) {
                    Some("tunnel_open") => open_tunnel(&mut state, &msg, addr, bind_ip),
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
