//! Rendezvous + relay service for `wrp-zero-config/1` §6.1 control messages.
//!
//! Prototype-grade Rust server wire-compatible with `tools/wrp_zeroconf.py`:
//! `register`/`lookup`/`revoke`/`attach`/`allocate`/`data`/`error` over one
//! bound UDP socket. It validates ids, candidate counts, payload sizes, session
//! quotas and attached source addresses. It does not verify signed
//! advertisements, provide TLS/QUIC, or implement TURN/MASQUE adapters; these
//! remain production work.
use ring::{
    digest::{digest, SHA256},
    hmac,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wrp_protocol::connectivity::{Advertisement, Candidate};

pub const PROFILE: &str = "wrp-zero-config/1";
pub const MAX_CONTROL_BYTES: usize = 4096;
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_PAYLOAD_BYTES: usize = 2048;
pub const DEFAULT_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_QUOTA: u64 = 1024 * 1024;
pub const MAX_RECORDS: usize = 1024;
pub const MAX_ATTACHED: usize = 1024;
pub const MAX_SESSIONS: usize = 1024;
const MAX_RECORD_TTL_SECONDS: u64 = 7 * 86_400;
const CLOCK_SKEW_SECONDS: u64 = 300;
const ATTACH_LEASE_SECONDS: u64 = 30;
const TURN_CONTROL_LEASE_SECONDS: u64 = 120;
const RATE_LIMIT_PER_SECOND: f64 = 100.0;
const RATE_LIMIT_BURST: f64 = 200.0;
const MAX_RATE_BUCKETS: usize = 1024;

fn valid_window(
    issued: Option<&Value>,
    expires: Option<&Value>,
) -> Result<(u64, u64), &'static str> {
    let issued = issued
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("invalid")?;
    let expires = expires
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or("invalid")?;
    if expires <= issued || expires - issued > MAX_RECORD_TTL_SECONDS {
        return Err("invalid");
    }
    let now = epoch_seconds();
    if issued > now + CLOCK_SKEW_SECONDS {
        return Err("invalid");
    }
    if expires <= now {
        return Err("expired");
    }
    Ok((issued, expires))
}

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

fn load_revocations(path: &Path) -> Result<BTreeMap<String, u64>, String> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = std::fs::read(path).map_err(|error| format!("revocation store: {error}"))?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("revocation store: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("revocation store must be a JSON object".into());
    };
    let mut map = BTreeMap::new();
    for (node, seq) in object {
        let Some(seq) = seq.as_u64().filter(|value| *value > 0) else {
            return Err("revocation store has an invalid threshold".into());
        };
        if node.is_empty() || node.len() > 64 {
            return Err("revocation store has an invalid node id".into());
        }
        map.insert(node.clone(), seq);
    }
    Ok(map)
}

fn save_revocations(path: &Path, revocations: &BTreeMap<String, u64>) {
    if let Ok(bytes) = serde_json::to_vec(revocations) {
        let _ = std::fs::write(path, bytes);
    }
}

fn persist_revocations(state: &State) {
    if let Some(path) = &state.revocation_store {
        save_revocations(path, &state.revocations);
    }
}

type LoadedRecords = (BTreeMap<String, Value>, BTreeMap<String, SocketAddr>);

fn load_records(
    path: &Path,
    revocations: &BTreeMap<String, u64>,
    trust_keys: &[String],
) -> Result<LoadedRecords, String> {
    let mut records = BTreeMap::new();
    let mut sources = BTreeMap::new();
    if !path.exists() {
        return Ok((records, sources));
    }
    let bytes = std::fs::read(path).map_err(|error| format!("record store: {error}"))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("record store is too large".into());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("record store: {error}"))?;
    let Some(entries) = value.get("records").and_then(Value::as_object) else {
        return Err("record store must contain a records object".into());
    };
    if entries.len() > MAX_RECORDS {
        return Err("record store exceeds MAX_RECORDS".into());
    }
    let now = epoch_seconds();
    for (node, entry) in entries {
        if valid_id(Some(&Value::String(node.clone()))).is_none() {
            return Err("record store has an invalid node id".into());
        }
        let Some(record) = entry.get("record") else {
            return Err("record store entry is missing record".into());
        };
        if record.get("type").and_then(Value::as_str) != Some("record")
            || record.get("node_id").and_then(Value::as_str) != Some(node.as_str())
        {
            return Err("record store entry has an invalid record".into());
        }
        let seq = record
            .get("seq")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<u64>().ok())
            .filter(|seq| *seq > 0)
            .ok_or("record store entry has an invalid seq")?;
        if revocations
            .get(node)
            .is_some_and(|threshold| seq <= *threshold)
        {
            continue;
        }
        let expires = record
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or("record store entry has an invalid expiry")?;
        if expires <= now {
            continue;
        }
        let Some(candidates) = record.get("candidates").and_then(Value::as_array) else {
            return Err("record store entry has no candidates".into());
        };
        if candidates.is_empty()
            || candidates.len() > MAX_CANDIDATES
            || !candidates.iter().all(candidate_ok)
        {
            return Err("record store entry has invalid candidates".into());
        }
        if let Some(ad_value) = record.get("advertisement") {
            let Ok(ad) = serde_json::from_value::<Advertisement>(ad_value.clone()) else {
                return Err("record store entry has an invalid advertisement".into());
            };
            if ad.node_id != *node || ad.validate().is_err() || ad.verify_signature().is_err() {
                return Err("record store entry advertisement failed validation".into());
            }
            if !trust_keys.is_empty() && !trust_keys.contains(&ad.signing_key) {
                continue;
            }
        }
        if let Some(source) = entry.get("source").and_then(Value::as_str) {
            if let Ok(address) = source.parse::<SocketAddr>() {
                sources.insert(node.clone(), address);
            }
        }
        records.insert(node.clone(), record.clone());
    }
    Ok((records, sources))
}

fn persist_records(state: &State) {
    let Some(path) = &state.record_store else {
        return;
    };
    let mut entries = serde_json::Map::new();
    for (node, record) in &state.records {
        let source = state
            .record_sources
            .get(node)
            .map(|address| Value::String(address.to_string()))
            .unwrap_or(Value::Null);
        entries.insert(node.clone(), json!({"record": record, "source": source}));
    }
    let Ok(bytes) = serde_json::to_vec(&json!({"records": entries})) else {
        return;
    };
    let temp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("records.json")
    ));
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    };
    if let Err(error) = write() {
        let _ = std::fs::remove_file(&temp);
        eprintln!(
            "{}",
            json!({"error": format!("record store write: {error}")})
        );
    }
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

fn valid_id(value: Option<&Value>) -> Option<&str> {
    let text = value?.as_str()?;
    let simple = !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let signed = text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (simple || signed).then_some(text)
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

fn turn_listen(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    let now = Instant::now();
    state.turn_control.retain(|_, (_, seen)| {
        now.duration_since(*seen) < Duration::from_secs(TURN_CONTROL_LEASE_SECONDS)
    });
    if !state.turn_control.contains_key(node) && state.turn_control.len() >= MAX_ATTACHED {
        return vec![(error(None, "quota"), addr)];
    }
    state.turn_control.insert(node.to_owned(), (addr, now));
    vec![(json!({"type": "turn_listened", "node_id": node}), addr)]
}

fn turn_permit(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(target) = valid_id(msg.get("target")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    let Some(peer) = msg
        .get("peer")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<SocketAddr>().ok())
    else {
        return vec![(error(None, "invalid"), addr)];
    };
    if peer.ip().is_unspecified() || peer.ip().is_multicast() || peer.port() == 0 {
        return vec![(error(None, "invalid"), addr)];
    }
    let now = Instant::now();
    state.turn_control.retain(|_, (_, seen)| {
        now.duration_since(*seen) < Duration::from_secs(TURN_CONTROL_LEASE_SECONDS)
    });
    let Some((control_addr, _)) = state.turn_control.get(target).copied() else {
        return vec![(error(None, "unattached"), addr)];
    };
    vec![
        (
            json!({"type": "turn_permit_forwarded", "target": target}),
            addr,
        ),
        (
            json!({"type": "turn_permit", "node_id": target, "peer": peer.to_string()}),
            control_addr,
        ),
    ]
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
    if state.sessions.contains_key(session) {
        return vec![(error(Some(session), "session"), addr)];
    }
    if state.sessions.len() >= MAX_SESSIONS {
        return vec![(error(Some(session), "quota"), addr)];
    }
    state.sessions.insert(
        session.to_owned(),
        Session {
            a: initiator.to_owned(),
            b: peer.to_owned(),
            bytes: 0,
            quota,
            expires: Instant::now() + Duration::from_secs(MAX_SESSION_TTL_SECONDS),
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
    if state
        .sessions
        .get(session_id)
        .is_some_and(|session| Instant::now() >= session.expires)
    {
        state.sessions.remove(session_id);
        return vec![(error(Some(session_id), "expired"), addr)];
    }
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

fn open_tunnel(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
    bind_ip: IpAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "unattached"), addr)];
    };
    let (Some(initiator), Some(peer)) = (valid_id(msg.get("initiator")), valid_id(msg.get("peer")))
    else {
        return vec![(error(Some(session), "unattached"), addr)];
    };
    if initiator == peer {
        return vec![(error(Some(session), "invalid"), addr)];
    }
    if state.attached.get(initiator) != Some(&addr) || !state.attached.contains_key(peer) {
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
    let now = Instant::now();
    state.tunnels.retain(|_, tunnel| now < tunnel.expires);
    if state.tunnels.contains_key(session) || state.sessions.contains_key(session) {
        return vec![(error(Some(session), "session"), addr)];
    }
    if state.tunnels.len() + state.sessions.len() >= MAX_SESSIONS {
        return vec![(error(Some(session), "quota"), addr)];
    }
    let client_socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)) {
        Ok(socket) => socket,
        Err(_) => return vec![(error(Some(session), "quota"), addr)],
    };
    let peer_socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)) {
        Ok(socket) => socket,
        Err(_) => return vec![(error(Some(session), "quota"), addr)],
    };
    if client_socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .is_err()
        || peer_socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .is_err()
    {
        return vec![(error(Some(session), "quota"), addr)];
    }
    let (Ok(client_addr), Ok(peer_addr)) = (client_socket.local_addr(), peer_socket.local_addr())
    else {
        return vec![(error(Some(session), "quota"), addr)];
    };
    let expires = now + Duration::from_secs(MAX_SESSION_TTL_SECONDS);
    state.tunnels.insert(
        session.to_owned(),
        TunnelEntry {
            peer: peer.to_owned(),
            client_port: client_addr.port(),
            peer_port: peer_addr.port(),
            expires,
        },
    );
    std::thread::spawn(move || run_tunnel(client_socket, peer_socket, quota, expires));
    let mut replies = vec![(
        json!({
            "type": "tunnel_opened",
            "session": session,
            "client_port": client_addr.port(),
            "peer_port": peer_addr.port(),
            "ttl_seconds": MAX_SESSION_TTL_SECONDS,
        }),
        addr,
    )];
    if let Some(listener) = state.tunnel_listeners.get(peer) {
        replies.push((
            json!({
                "type": "tunnel_offer",
                "session": session,
                "client_port": client_addr.port(),
                "peer_port": peer_addr.port(),
                "ttl_seconds": MAX_SESSION_TTL_SECONDS,
            }),
            *listener,
        ));
    }
    replies
}

fn join_tunnel(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "session"), addr)];
    };
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(Some(session), "forbidden"), addr)];
    };
    if state.attached.get(node) != Some(&addr) {
        return vec![(error(Some(session), "forbidden"), addr)];
    }
    if state
        .tunnels
        .get(session)
        .is_some_and(|tunnel| Instant::now() >= tunnel.expires)
    {
        state.tunnels.remove(session);
        return vec![(error(Some(session), "expired"), addr)];
    }
    let Some(tunnel) = state.tunnels.get(session) else {
        return vec![(error(Some(session), "session"), addr)];
    };
    if tunnel.peer != node {
        return vec![(error(Some(session), "forbidden"), addr)];
    }
    vec![(
        json!({
            "type": "tunnel_joined",
            "session": session,
            "client_port": tunnel.client_port,
            "peer_port": tunnel.peer_port,
            "ttl_seconds": MAX_SESSION_TTL_SECONDS,
        }),
        addr,
    )]
}

fn run_tunnel(client_socket: UdpSocket, peer_socket: UdpSocket, quota: u64, expires: Instant) {
    let mut client_addr: Option<SocketAddr> = None;
    let mut peer_addr: Option<SocketAddr> = None;
    let mut bytes: u64 = 0;
    let mut buffer = [0u8; 4096];
    while Instant::now() < expires && bytes < quota {
        if let Ok((size, from)) = client_socket.recv_from(&mut buffer) {
            if client_addr.is_none() {
                client_addr = Some(from);
            }
            if client_addr == Some(from) && size > 1 && size <= buffer.len() {
                if let Some(target) = peer_addr {
                    bytes = bytes.saturating_add(size as u64);
                    let _ = peer_socket.send_to(&buffer[..size], target);
                }
            }
        }
        if let Ok((size, from)) = peer_socket.recv_from(&mut buffer) {
            if peer_addr.is_none() {
                peer_addr = Some(from);
            }
            if peer_addr == Some(from) && size > 1 && size <= buffer.len() {
                if let Some(target) = client_addr {
                    bytes = bytes.saturating_add(size as u64);
                    let _ = client_socket.send_to(&buffer[..size], target);
                }
            }
        }
    }
}

const DEFAULT_SECRET: &str = "wrp-zeroconf-demo-secret";

struct NodeArgs {
    id: String,
    listen: String,
    rendezvous: Option<String>,
    relay: Option<String>,
    peer: Option<String>,
    text: String,
    advertise: Option<String>,
    peer_invite: Option<String>,
    secret: String,
    no_direct: bool,
    revoke: bool,
    revoke_seq: String,
    signing_key: Option<String>,
    refresh_seconds: u64,
}

struct TunnelHostArgs {
    id: String,
    relay: String,
    session: Option<String>,
    target: String,
    listen: String,
}

struct TurnServerArgs {
    listen: String,
    public_ip: IpAddr,
    relay_bind: String,
    realm: String,
    users: Vec<(String, String)>,
    audit_log: Option<PathBuf>,
    credential_ttl_seconds: u64,
    auth_rate: u64,
}

struct TurnHostArgs {
    server: String,
    username: String,
    password: String,
    realm: String,
    target: String,
    software: Option<String>,
    allow_peers: Vec<IpAddr>,
    rendezvous: Option<String>,
    id: String,
    max_peers: usize,
}

enum Command {
    Help,
    Serve {
        listen: String,
        trust_keys: Vec<String>,
        revocation_store: Option<PathBuf>,
        record_store: Option<PathBuf>,
        propagate: Vec<SocketAddr>,
    },
    Node(Box<NodeArgs>),
    TunnelHost(Box<TunnelHostArgs>),
    TurnServer(Box<TurnServerArgs>),
    TurnHost(Box<TurnHostArgs>),
    StunProbe {
        server: String,
        timeout_ms: u64,
    },
}

fn resolve_socket(text: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut iter = text
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {text}: {error}"))?;
    iter.next().ok_or_else(|| format!("cannot resolve {text}"))
}

fn resolve_list(text: &str) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if !part.is_empty() {
            out.push(resolve_socket(part)?);
        }
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn valid_id_str(text: &str) -> bool {
    let simple = !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let signed = text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    simple || signed
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    (b[0] & 0xe0) == 0x20
        && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
        && !(b[0] == 0x3f && b[1] == 0xff && (b[2] & 0xf0) == 0)
}

fn is_near_local_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
}

fn candidate_scope(address: &str) -> Option<&'static str> {
    let ip: IpAddr = address.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
                Some("near-local")
            } else if is_public_v4(v4) && !v4.is_multicast() {
                Some("ipv4")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || is_near_local_v6(v6) {
                Some("near-local")
            } else if is_global_v6(v6) {
                Some("global-v6")
            } else {
                None
            }
        }
    }
}

fn make_candidate(
    scope: &str,
    address: &str,
    port: u16,
    priority: u32,
    generation: u32,
) -> Option<Value> {
    let ip: IpAddr = address.parse().ok()?;
    let canonical = ip.to_string();
    if canonical != address || port == 0 || priority > 255 || generation == 0 {
        return None;
    }
    let allowed = match scope {
        "ipv4" => matches!(ip, IpAddr::V4(v) if is_public_v4(v) && !v.is_multicast()),
        "global-v6" => matches!(ip, IpAddr::V6(v) if is_global_v6(v)),
        "near-local" => match ip {
            IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
            IpAddr::V6(v) => v.is_loopback() || is_near_local_v6(v),
        },
        "relay" => match ip {
            IpAddr::V4(v) => {
                v.is_loopback() || v.is_private() || (is_public_v4(v) && !v.is_multicast())
            }
            IpAddr::V6(v) => v.is_loopback() || is_near_local_v6(v) || is_global_v6(v),
        },
        _ => false,
    };
    if !allowed {
        return None;
    }
    Some(json!({
        "scope": scope,
        "address": canonical,
        "port": port.to_string(),
        "priority": priority.to_string(),
        "generation": generation.to_string(),
    }))
}

fn candidate_ok(candidate: &Value) -> bool {
    let (Some(scope), Some(address)) = (candidate["scope"].as_str(), candidate["address"].as_str())
    else {
        return false;
    };
    let (Some(port), Some(priority), Some(generation)) = (
        candidate["port"]
            .as_str()
            .and_then(|s| s.parse::<u16>().ok()),
        candidate["priority"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok()),
        candidate["generation"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok()),
    ) else {
        return false;
    };
    make_candidate(scope, address, port, priority, generation).is_some()
}

fn sort_candidates(list: &mut [Value]) {
    fn key(c: &Value) -> (u8, Reverse<u32>, Reverse<u32>, String, u16) {
        let rank = match c["scope"].as_str().unwrap_or("") {
            "global-v6" => 0,
            "ipv4" => 1,
            "near-local" => 2,
            _ => 3,
        };
        (
            rank,
            Reverse(
                c["priority"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            ),
            Reverse(
                c["generation"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            ),
            c["address"].as_str().unwrap_or("").to_owned(),
            c["port"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    }
    list.sort_by_key(key);
}

fn proof_ok(secret: &[u8], authority: &str, op_id: &str, record: &Value) -> bool {
    if record["type"] != "op_result" || record["op_id"] != op_id || record["authority"] != authority
    {
        return false;
    }
    let (Some(value), Some(proof)) = (record["value"].as_str(), record["proof"].as_str()) else {
        return false;
    };
    let Some(signature) = hex_decode(proof) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(
        &key,
        format!("{authority}|{op_id}|{value}").as_bytes(),
        &signature,
    )
    .is_ok()
}

fn parse_advertise_entry(entry: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, port_text) = rest
            .split_once("]:")
            .ok_or_else(|| format!("bad advertise address {entry:?}"))?;
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("bad advertise port {entry:?}"))?;
        return Ok((host.to_string(), port));
    }
    if entry.matches(':').count() == 1 {
        if let Some((host, port_text)) = entry.split_once(':') {
            if let Ok(port) = port_text.parse::<u16>() {
                return Ok((host.to_string(), port));
            }
        }
    }
    Ok((entry.to_string(), default_port))
}

struct Signer {
    seed: [u8; 32],
    public_bytes: [u8; 32],
    public: String,
    advertisement_id: String,
}

fn load_signer(seed_hex: &str) -> Result<Signer, String> {
    let bytes = hex_decode(seed_hex.trim()).ok_or("signing key must be 64 hex characters")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 64 hex characters")?;
    let pair =
        Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "invalid Ed25519 signing key")?;
    let public_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "invalid Ed25519 public key")?;
    let public = hex_encode(&public_bytes);
    let hash = digest(
        &SHA256,
        format!("wrp-zero-config/1 advertisement-id|{public}").as_bytes(),
    );
    Ok(Signer {
        seed,
        public_bytes,
        public,
        advertisement_id: hex_encode(hash.as_ref()),
    })
}

fn signed_candidates(candidates: &[Value]) -> Result<Vec<Candidate>, String> {
    let mut list: Vec<Candidate> = Vec::new();
    for value in candidates {
        let Ok(candidate) = serde_json::from_value::<Candidate>(value.clone()) else {
            continue;
        };
        if candidate.validate().is_err() {
            continue;
        }
        if list.contains(&candidate) {
            continue;
        }
        list.push(candidate);
    }
    list.sort_by(|left, right| {
        (
            left.scope.rank(),
            left.address.as_str(),
            left.port_value(),
            left.priority_value(),
            left.generation_value(),
        )
            .cmp(&(
                right.scope.rank(),
                right.address.as_str(),
                right.port_value(),
                right.priority_value(),
                right.generation_value(),
            ))
    });
    if list.is_empty() {
        return Err(
            "signed registration needs at least one public or private non-loopback candidate"
                .into(),
        );
    }
    Ok(list)
}

fn build_advertisement(
    signer: &Signer,
    seq: u32,
    candidates: &[Value],
    now: u64,
) -> Result<Advertisement, String> {
    let mut advertisement = Advertisement {
        profile: PROFILE.into(),
        node_id: signer.public.clone(),
        service_profiles: vec!["wrp-world/1".into()],
        advertisement_id: signer.advertisement_id.clone(),
        seq: seq.to_string(),
        issued_at: now.to_string(),
        expires_at: (now + DEFAULT_TTL_SECONDS).to_string(),
        signing_key: "00".repeat(32),
        signature: "00".repeat(64),
        candidates: signed_candidates(candidates)?,
    };
    advertisement
        .sign(&signer.seed, &signer.public_bytes)
        .map_err(|error| format!("signing failed: {error}"))?;
    Ok(advertisement)
}

fn registration_message(
    signer: Option<&Signer>,
    node_id: &str,
    seq: u32,
    candidates: &[Value],
) -> Result<Value, String> {
    let now = epoch_seconds();
    if let Some(signer) = signer {
        let advertisement = build_advertisement(signer, seq, candidates, now)?;
        let value = serde_json::to_value(&advertisement).map_err(|error| error.to_string())?;
        return Ok(json!({"type": "register", "advertisement": value}));
    }
    Ok(json!({
        "type": "register",
        "node_id": node_id,
        "seq": seq.to_string(),
        "issued_at": now.to_string(),
        "expires_at": (now + DEFAULT_TTL_SECONDS).to_string(),
        "candidates": candidates,
    }))
}

struct NodeCli {
    id: String,
    secret: Vec<u8>,
    socket: UdpSocket,
    port: u16,
    results: BTreeMap<String, Value>,
}

impl NodeCli {
    fn send(&self, value: &Value, addr: SocketAddr) {
        if let Ok(bytes) = serde_json::to_vec(value) {
            let _ = self.socket.send_to(&bytes, addr);
        }
    }

    fn recv(&self, timeout: Duration) -> Option<(Value, SocketAddr)> {
        let _ = self
            .socket
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))));
        let mut buffer = [0u8; MAX_CONTROL_BYTES + 1];
        loop {
            match self.socket.recv_from(&mut buffer) {
                Ok((size, addr)) => {
                    if size == 0 || size > MAX_CONTROL_BYTES {
                        continue;
                    }
                    let Ok(value) = serde_json::from_slice::<Value>(&buffer[..size]) else {
                        continue;
                    };
                    if value.is_object() {
                        return Some((value, addr));
                    }
                }
                Err(_) => return None,
            }
        }
    }

    fn sign(&self, op_id: &str, value: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let tag = hmac::sign(&key, format!("{}|{}|{}", self.id, op_id, value).as_bytes());
        hex_encode(tag.as_ref())
    }

    fn apply(&mut self, op_id: &str, payload: Option<&Value>) -> Value {
        if let Some(existing) = self.results.get(op_id) {
            return existing.clone();
        }
        let cmd = payload
            .and_then(|p| p.get("cmd"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let value = format!("{}:{cmd}", self.id);
        let proof = self.sign(op_id, &value);
        let result = json!({
            "type": "op_result",
            "op_id": op_id,
            "authority": self.id,
            "value": value,
            "proof": proof,
        });
        self.results.insert(op_id.to_owned(), result.clone());
        result
    }

    fn handle_local(&mut self, msg: &Value, addr: SocketAddr) -> bool {
        match msg["type"].as_str() {
            Some("probe") => {
                self.send(
                    &json!({
                        "type": "probe_ack",
                        "nonce": msg["nonce"].clone(),
                        "node_id": self.id,
                    }),
                    addr,
                );
                true
            }
            Some("op") => {
                if let Some(op_id) = msg["op_id"].as_str() {
                    let reply = self.apply(op_id, msg.get("payload"));
                    self.send(&reply, addr);
                    true
                } else {
                    false
                }
            }
            Some("data") => {
                let payload = &msg["payload"];
                if payload["type"] == "op" {
                    if let Some(op_id) = payload["op_id"].as_str() {
                        let reply = self.apply(op_id, payload.get("payload"));
                        self.send(
                            &json!({
                                "type": "data",
                                "session": msg["session"].clone(),
                                "from": self.id,
                                "payload": reply,
                            }),
                            addr,
                        );
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn wait_for<F>(&mut self, predicate: F, timeout: Duration) -> Option<(Value, SocketAddr)>
    where
        F: Fn(&Value, SocketAddr) -> bool,
    {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = (deadline - Instant::now()).min(Duration::from_millis(50));
            let Some((msg, addr)) = self.recv(remaining) else {
                continue;
            };
            if self.handle_local(&msg, addr) {
                continue;
            }
            if predicate(&msg, addr) {
                return Some((msg, addr));
            }
        }
        None
    }

    fn serve_forever(&mut self) {
        loop {
            if let Some((msg, addr)) = self.recv(Duration::from_millis(200)) {
                self.handle_local(&msg, addr);
            }
        }
    }

    fn attach(&mut self, relay: SocketAddr) -> bool {
        let id = self.id.clone();
        self.send(&json!({"type": "attach", "node_id": id}), relay);
        self.wait_for(
            move |msg, _| msg["type"] == "attached" && msg["node_id"] == id.as_str(),
            Duration::from_secs(1),
        )
        .is_some()
    }

    fn send_registration(&mut self, server: SocketAddr, message: &Value) -> Option<Value> {
        self.send(message, server);
        self.wait_for(
            |reply, _| reply["type"] == "registered" || reply["type"] == "error",
            Duration::from_secs(1),
        )
        .map(|(msg, _)| msg)
        .filter(|reply| reply["type"] == "registered")
    }

    fn perform(&mut self, record: &Value, peer_id: &str, text: &str) -> Value {
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for candidate in record["candidates"].as_array().cloned().unwrap_or_default() {
            if candidate_ok(&candidate) {
                accepted.push(candidate);
            } else {
                rejected.push(candidate);
            }
        }
        sort_candidates(&mut accepted);
        let mut op_bytes = [0u8; 8];
        if getrandom::getrandom(&mut op_bytes).is_err() {
            return json!({"status": "error", "error": "random source failed"});
        }
        let op_id = hex_encode(&op_bytes);

        for candidate in accepted.iter().filter(|c| c["scope"] != "relay") {
            let Ok(address) = candidate["address"]
                .as_str()
                .unwrap_or("")
                .parse::<IpAddr>()
            else {
                continue;
            };
            let Some(port) = candidate["port"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let addr = SocketAddr::new(address, port);
            let mut nonce_bytes = [0u8; 8];
            if getrandom::getrandom(&mut nonce_bytes).is_err() {
                continue;
            }
            let nonce = hex_encode(&nonce_bytes);
            self.send(&json!({"type": "probe", "nonce": nonce}), addr);
            let nonce_check = nonce.clone();
            let got_ack = self
                .wait_for(
                    move |msg, from| {
                        msg["type"] == "probe_ack"
                            && msg["nonce"] == nonce_check.as_str()
                            && from == addr
                    },
                    Duration::from_millis(250),
                )
                .is_some();
            if !got_ack {
                continue;
            }
            self.send(
                &json!({"type": "op", "op_id": op_id, "payload": {"cmd": text}}),
                addr,
            );
            let op_check = op_id.clone();
            let reply = self
                .wait_for(
                    move |msg, from| {
                        from == addr
                            && msg["type"] == "op_result"
                            && msg["op_id"] == op_check.as_str()
                    },
                    Duration::from_millis(1200),
                )
                .map(|(msg, _)| msg);
            match reply {
                None => {
                    return json!({
                        "status": "unknown",
                        "path": "direct",
                        "scope": candidate["scope"],
                        "rejected": rejected,
                    })
                }
                Some(reply) => {
                    if proof_ok(&self.secret, peer_id, &op_id, &reply) {
                        return json!({
                            "status": "ok",
                            "path": "direct",
                            "scope": candidate["scope"],
                            "result": reply,
                            "rejected": rejected,
                        });
                    }
                    return json!({
                        "status": "rejected",
                        "path": "direct",
                        "scope": candidate["scope"],
                        "rejected": rejected,
                    });
                }
            }
        }

        for candidate in accepted.iter().filter(|c| c["scope"] == "relay") {
            let Ok(address) = candidate["address"]
                .as_str()
                .unwrap_or("")
                .parse::<IpAddr>()
            else {
                continue;
            };
            let Some(port) = candidate["port"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let relay_addr = SocketAddr::new(address, port);
            let session = format!("{}.{}.relay", self.id, op_id);
            self.send(
                &json!({
                    "type": "allocate",
                    "session": session,
                    "initiator": self.id,
                    "peer": peer_id,
                    "quota_bytes": 65536,
                }),
                relay_addr,
            );
            let session_check = session.clone();
            let allocated = self
                .wait_for(
                    move |msg, _| {
                        msg["session"] == session_check.as_str()
                            && (msg["type"] == "allocated" || msg["type"] == "error")
                    },
                    Duration::from_millis(500),
                )
                .map(|(msg, _)| msg);
            if !allocated.is_some_and(|msg| msg["type"] == "allocated") {
                continue;
            }
            self.send(
                &json!({
                    "type": "data",
                    "session": session,
                    "from": self.id,
                    "payload": {"type": "op", "op_id": op_id, "payload": {"cmd": text}},
                }),
                relay_addr,
            );
            let session_check = session.clone();
            let op_check = op_id.clone();
            let reply = self
                .wait_for(
                    move |msg, _| {
                        msg["type"] == "data"
                            && msg["session"] == session_check.as_str()
                            && msg["payload"]["type"] == "op_result"
                            && msg["payload"]["op_id"] == op_check.as_str()
                    },
                    Duration::from_millis(1200),
                )
                .map(|(msg, _)| msg);
            match reply {
                None => return json!({"status": "unknown", "path": "relay", "rejected": rejected}),
                Some(reply) => {
                    let inner = reply["payload"].clone();
                    if proof_ok(&self.secret, peer_id, &op_id, &inner) {
                        return json!({
                            "status": "ok",
                            "path": "relay",
                            "result": inner,
                            "rejected": rejected,
                        });
                    }
                    return json!({"status": "rejected", "path": "relay", "rejected": rejected});
                }
            }
        }
        json!({"status": "unreachable", "path": Value::Null, "rejected": rejected})
    }
}

fn parse_node_args(args: &[String]) -> Result<NodeArgs, String> {
    let mut parsed = NodeArgs {
        id: String::new(),
        listen: "0.0.0.0:0".into(),
        rendezvous: None,
        relay: None,
        peer: None,
        text: "hello".into(),
        advertise: None,
        peer_invite: None,
        secret: std::env::var("WRP_ZEROCONF_SECRET").unwrap_or_else(|_| DEFAULT_SECRET.to_string()),
        no_direct: false,
        revoke: false,
        revoke_seq: "1".into(),
        signing_key: std::env::var("WRP_ZEROCONF_SIGNING_KEY").ok(),
        refresh_seconds: 300,
    };
    let take = |index: &mut usize, name: &str| -> Result<String, String> {
        *index += 1;
        args.get(*index)
            .cloned()
            .ok_or_else(|| format!("{name} requires a value"))
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--id" => parsed.id = take(&mut index, "--id")?,
            "--listen" => parsed.listen = take(&mut index, "--listen")?,
            "--rendezvous" => parsed.rendezvous = Some(take(&mut index, "--rendezvous")?),
            "--relay" => parsed.relay = Some(take(&mut index, "--relay")?),
            "--peer" => parsed.peer = Some(take(&mut index, "--peer")?),
            "--text" => parsed.text = take(&mut index, "--text")?,
            "--advertise" => parsed.advertise = Some(take(&mut index, "--advertise")?),
            "--peer-invite" => parsed.peer_invite = Some(take(&mut index, "--peer-invite")?),
            "--secret" => parsed.secret = take(&mut index, "--secret")?,
            "--revoke-seq" => parsed.revoke_seq = take(&mut index, "--revoke-seq")?,
            "--signing-key" => parsed.signing_key = Some(take(&mut index, "--signing-key")?),
            "--refresh-seconds" => {
                let value = take(&mut index, "--refresh-seconds")?;
                parsed.refresh_seconds = value
                    .parse::<u64>()
                    .map_err(|_| "--refresh-seconds must be a non-negative integer".to_string())?;
            }
            "--no-direct" => parsed.no_direct = true,
            "--revoke" => parsed.revoke = true,
            other => return Err(format!("unexpected argument: {other}")),
        }
        index += 1;
    }
    if parsed.id.is_empty() && parsed.signing_key.is_none() {
        return Err("node requires --id (or --signing-key)".into());
    }
    Ok(parsed)
}

fn parse_command(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    match first.as_str() {
        "--help" | "-h" | "help" => Ok(Command::Help),
        "serve" => {
            let mut listen = "0.0.0.0:9000".to_string();
            let mut trust_keys = Vec::new();
            let mut revocation_store = None;
            let mut record_store = None;
            let mut propagate = Vec::new();
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--listen" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--listen requires a value".into());
                        };
                        listen = value.clone();
                        index += 1;
                    }
                    "--trust-key" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--trust-key requires a value".into());
                        };
                        trust_keys.push(value.clone());
                        index += 1;
                    }
                    "--revocation-store" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--revocation-store requires a value".into());
                        };
                        revocation_store = Some(PathBuf::from(value));
                        index += 1;
                    }
                    "--records-store" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--records-store requires a value".into());
                        };
                        record_store = Some(PathBuf::from(value));
                        index += 1;
                    }
                    "--propagate-to" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--propagate-to requires a value".into());
                        };
                        propagate.extend(resolve_list(value)?);
                        index += 1;
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            Ok(Command::Serve {
                listen,
                trust_keys,
                revocation_store,
                record_store,
                propagate,
            })
        }
        "node" => Ok(Command::Node(Box::new(parse_node_args(&args[1..])?))),
        "tunnel-host" => {
            let mut id = String::new();
            let mut relay = None;
            let mut session = None;
            let mut target = None;
            let mut listen = "127.0.0.1:0".to_string();
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--id" => id = value(&mut index, "--id")?,
                    "--relay" => relay = Some(value(&mut index, "--relay")?),
                    "--session" => session = Some(value(&mut index, "--session")?),
                    "--target" => target = Some(value(&mut index, "--target")?),
                    "--listen" => listen = value(&mut index, "--listen")?,
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            if id.is_empty() || relay.is_none() || target.is_none() {
                return Err("tunnel-host requires --id, --relay and --target".into());
            }
            Ok(Command::TunnelHost(Box::new(TunnelHostArgs {
                id,
                relay: relay.unwrap_or_default(),
                session,
                target: target.unwrap_or_default(),
                listen,
            })))
        }
        "turn-host" => {
            let mut server = String::new();
            let mut username = String::new();
            let mut password = String::new();
            let mut realm = String::new();
            let mut target = String::new();
            let mut software = None;
            let mut allow_peers = Vec::new();
            let mut rendezvous = None;
            let mut id = String::new();
            let mut max_peers = 64usize;
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--server" => server = value(&mut index, "--server")?,
                    "--username" => username = value(&mut index, "--username")?,
                    "--password" => password = value(&mut index, "--password")?,
                    "--realm" => realm = value(&mut index, "--realm")?,
                    "--target" => target = value(&mut index, "--target")?,
                    "--rendezvous" => rendezvous = Some(value(&mut index, "--rendezvous")?),
                    "--id" => id = value(&mut index, "--id")?,
                    "--max-peers" => {
                        let text = value(&mut index, "--max-peers")?;
                        max_peers = text
                            .parse::<usize>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--max-peers must be a positive integer")?
                            .min(256);
                    }
                    "--software" => software = Some(value(&mut index, "--software")?),
                    "--allow-peer" => {
                        let text = value(&mut index, "--allow-peer")?;
                        allow_peers.push(
                            text.parse::<IpAddr>()
                                .map_err(|_| "--allow-peer must be an IP address".to_string())?,
                        );
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            if server.is_empty()
                || username.is_empty()
                || password.is_empty()
                || realm.is_empty()
                || target.is_empty()
            {
                return Err(
                    "turn-host requires --server, --username, --password, --realm and --target"
                        .into(),
                );
            }
            if rendezvous.is_some() && id.is_empty() {
                return Err("turn-host --rendezvous requires --id NODE_ID".into());
            }
            Ok(Command::TurnHost(Box::new(TurnHostArgs {
                server,
                username,
                password,
                realm,
                target,
                software,
                allow_peers,
                rendezvous,
                id,
                max_peers,
            })))
        }
        "turn-server" => {
            let mut listen = "0.0.0.0:3478".to_string();
            let mut public_ip: Option<IpAddr> = None;
            let mut relay_bind = "0.0.0.0".to_string();
            let mut realm = "wrp-zero-config".to_string();
            let mut users = Vec::new();
            let mut audit_log = None;
            let mut credential_ttl_seconds = 0u64;
            let mut auth_rate = 0u64;
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--listen" => listen = value(&mut index, "--listen")?,
                    "--public-ip" => {
                        let text = value(&mut index, "--public-ip")?;
                        public_ip = Some(
                            text.parse::<IpAddr>()
                                .map_err(|_| "--public-ip must be an IP address".to_string())?,
                        );
                    }
                    "--relay-bind" => relay_bind = value(&mut index, "--relay-bind")?,
                    "--realm" => realm = value(&mut index, "--realm")?,
                    "--audit-log" => {
                        audit_log = Some(PathBuf::from(value(&mut index, "--audit-log")?))
                    }
                    "--credential-ttl" => {
                        let text = value(&mut index, "--credential-ttl")?;
                        credential_ttl_seconds = text.parse::<u64>().map_err(|_| {
                            "--credential-ttl must be a non-negative integer".to_string()
                        })?;
                    }
                    "--auth-rate" => {
                        let text = value(&mut index, "--auth-rate")?;
                        auth_rate = text
                            .parse::<u64>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--auth-rate must be a positive integer")?;
                    }
                    "--user" => {
                        let text = value(&mut index, "--user")?;
                        let (user, password) = text
                            .split_once('=')
                            .filter(|(user, password)| !user.is_empty() && !password.is_empty())
                            .ok_or_else(|| "--user must be NAME=PASSWORD".to_string())?;
                        users.push((user.to_string(), password.to_string()));
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            let Some(public_ip) = public_ip else {
                return Err("turn-server requires --public-ip".into());
            };
            if users.is_empty() {
                return Err("turn-server requires at least one --user NAME=PASSWORD".into());
            }
            Ok(Command::TurnServer(Box::new(TurnServerArgs {
                listen,
                public_ip,
                relay_bind,
                realm,
                users,
                audit_log,
                credential_ttl_seconds,
                auth_rate,
            })))
        }
        "stun-probe" => {
            let mut server = None;
            let mut timeout_ms = 1000u64;
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--server" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--server requires a value".into());
                        };
                        server = Some(value.clone());
                        index += 1;
                    }
                    "--timeout-ms" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--timeout-ms requires a value".into());
                        };
                        timeout_ms = value
                            .parse::<u64>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--timeout-ms must be a positive integer")?;
                        index += 1;
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            let Some(server) = server else {
                return Err("stun-probe requires --server HOST:PORT".into());
            };
            Ok(Command::StunProbe { server, timeout_ms })
        }
        other => Err(format!("unknown command: {other}")),
    }
}

struct TurnAudit {
    file: Option<std::sync::Mutex<std::fs::File>>,
}

impl TurnAudit {
    fn open(path: Option<&Path>) -> Result<Arc<Self>, String> {
        let file = match path {
            Some(path) => Some(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|error| format!("turn audit log: {error}"))?,
            ),
            None => None,
        };
        Ok(Arc::new(Self {
            file: file.map(std::sync::Mutex::new),
        }))
    }

    fn write(&self, value: Value) {
        if let Some(mutex) = &self.file {
            if let Ok(mut file) = mutex.lock() {
                let _ = writeln!(file, "{}", value);
                let _ = file.flush();
            }
        }
    }
}

struct TurnCredentials {
    keys: std::collections::HashMap<String, Vec<u8>>,
    started: Instant,
    ttl: Option<Duration>,
    auth_rate: u64,
    buckets: std::sync::Mutex<std::collections::HashMap<IpAddr, (Instant, f64)>>,
    audit: Arc<TurnAudit>,
}

impl TurnCredentials {
    fn allowed(&self, source: IpAddr) -> bool {
        if self.auth_rate == 0 {
            return true;
        }
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        let now = Instant::now();
        if !buckets.contains_key(&source) && buckets.len() >= 1024 {
            return false;
        }
        let burst = (self.auth_rate as f64 * 2.0).max(1.0);
        let bucket = buckets.entry(source).or_insert((now, burst));
        let elapsed = now.duration_since(bucket.0).as_secs_f64();
        bucket.1 = (bucket.1 + elapsed * self.auth_rate as f64).min(burst);
        bucket.0 = now;
        if bucket.1 < 1.0 {
            false
        } else {
            bucket.1 -= 1.0;
            true
        }
    }
}

impl turn::auth::AuthHandler for TurnCredentials {
    fn auth_handle(
        &self,
        username: &str,
        _realm: &str,
        src_addr: SocketAddr,
    ) -> std::result::Result<Vec<u8>, turn::Error> {
        let logged_username: String = username.chars().take(64).collect();
        let now = epoch_seconds();
        if !self.allowed(src_addr.ip()) {
            self.audit.write(json!({
                "event": "turn-auth",
                "profile": PROFILE,
                "ok": false,
                "reason": "rate",
                "username": logged_username,
                "source": src_addr.to_string(),
                "unix_seconds": now,
            }));
            return Err(turn::Error::ErrFakeErr);
        }
        if self.ttl.is_some_and(|ttl| self.started.elapsed() > ttl) {
            self.audit.write(json!({
                "event": "turn-auth",
                "profile": PROFILE,
                "ok": false,
                "reason": "credential-expired",
                "username": logged_username,
                "source": src_addr.to_string(),
                "unix_seconds": now,
            }));
            return Err(turn::Error::ErrFakeErr);
        }
        match self.keys.get(username) {
            Some(key) => {
                self.audit.write(json!({
                    "event": "turn-auth",
                    "profile": PROFILE,
                    "ok": true,
                    "username": logged_username,
                    "source": src_addr.to_string(),
                    "unix_seconds": now,
                }));
                Ok(key.clone())
            }
            None => {
                self.audit.write(json!({
                    "event": "turn-auth",
                    "profile": PROFILE,
                    "ok": false,
                    "reason": "unknown-user",
                    "username": logged_username,
                    "source": src_addr.to_string(),
                    "unix_seconds": now,
                }));
                Err(turn::Error::ErrFakeErr)
            }
        }
    }
}

fn run_turn_server(args: &TurnServerArgs) -> Result<(), String> {
    let bind = resolve_socket(&args.listen)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("turn runtime: {error}"))?;
    let mut keys = std::collections::HashMap::new();
    for (user, password) in &args.users {
        keys.insert(
            user.clone(),
            turn::auth::generate_auth_key(user, &args.realm, password),
        );
    }
    let audit = TurnAudit::open(args.audit_log.as_deref())?;
    let audit_for_close = audit.clone();
    let realm = args.realm.clone();
    let public_ip = args.public_ip;
    let relay_bind = args.relay_bind.clone();
    let ttl =
        (args.credential_ttl_seconds > 0).then(|| Duration::from_secs(args.credential_ttl_seconds));
    let credentials = TurnCredentials {
        keys,
        started: Instant::now(),
        ttl,
        auth_rate: args.auth_rate,
        buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
        audit,
    };
    runtime.block_on(async move {
        let listener = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|error| format!("turn bind: {error}"))?;
        let local = listener
            .local_addr()
            .map_err(|error| format!("turn local address: {error}"))?;
        let (close_tx, mut close_rx) =
            tokio::sync::mpsc::channel::<turn::allocation::AllocationInfo>(64);
        tokio::spawn(async move {
            while let Some(info) = close_rx.recv().await {
                audit_for_close.write(json!({
                    "event": "turn-allocation-closed",
                    "profile": PROFILE,
                    "username": info.username,
                    "relay": info.relay_addr.to_string(),
                    "source": info.five_tuple.src_addr.to_string(),
                    "server": info.five_tuple.dst_addr.to_string(),
                    "unix_seconds": epoch_seconds(),
                }));
            }
        });
        let server = turn::server::Server::new(turn::server::config::ServerConfig {
            conn_configs: vec![turn::server::config::ConnConfig {
                conn: Arc::new(listener),
                relay_addr_generator: Box::new(
                    turn::relay::relay_static::RelayAddressGeneratorStatic {
                        relay_address: public_ip,
                        address: relay_bind,
                        net: Arc::new(util::vnet::net::Net::new(None)),
                    },
                ),
            }],
            realm: realm.clone(),
            auth_handler: Arc::new(credentials),
            channel_bind_timeout: Duration::from_secs(0),
            alloc_close_notify: Some(close_tx),
        })
        .await
        .map_err(|error| format!("turn server: {error}"))?;
        println!(
            "{}",
            json!({
                "event": "turn-listening",
                "profile": PROFILE,
                "listen": local.to_string(),
                "realm": realm,
                "public_ip": public_ip.to_string(),
            })
        );
        let _ = std::io::stdout().flush();
        let _ = tokio::signal::ctrl_c().await;
        let _ = server.close().await;
        Ok::<(), String>(())
    })
}

fn run_turn_host(args: &TurnHostArgs) -> Result<(), String> {
    let host = wrp_node::turn_relay::start_host_forwarder(
        &args.server,
        &args.username,
        &args.password,
        &args.realm,
        args.software.as_deref().unwrap_or(""),
        &args.target,
        &args.allow_peers,
    )
    .map_err(|error| error.to_string())?;
    println!(
        "{}",
        json!({
            "event": "turn-host-ready",
            "profile": PROFILE,
            "relayed": host.relayed.map(|address| address.to_string()),
            "target": args.target,
            "server": args.server,
            "control": args.rendezvous,
        })
    );
    let _ = std::io::stdout().flush();
    if let Some(rendezvous) = args.rendezvous.as_deref() {
        return run_turn_host_control(&host, rendezvous, &args.id, args.max_peers);
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn run_turn_host_control(
    host: &wrp_node::turn_relay::TurnHost,
    rendezvous: &str,
    node_id: &str,
    max_peers: usize,
) -> Result<(), String> {
    if !valid_id_str(node_id) {
        return Err("turn-host --id is not a valid node id".into());
    }
    let address = resolve_socket(rendezvous)?;
    let bind = if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket =
        UdpSocket::bind(bind).map_err(|error| format!("turn-host control bind: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|error| format!("turn-host control timeout: {error}"))?;
    let hello = json!({"type": "turn_listen", "node_id": node_id});
    let mut last_hello = Instant::now() - Duration::from_secs(TURN_CONTROL_LEASE_SECONDS);
    let mut peers: BTreeMap<IpAddr, SocketAddr> = BTreeMap::new();
    let mut buffer = [0u8; MAX_CONTROL_BYTES];
    loop {
        if last_hello.elapsed() >= Duration::from_secs(30) {
            if let Ok(bytes) = serde_json::to_vec(&hello) {
                let _ = socket.send_to(&bytes, address);
            }
            last_hello = Instant::now();
        }
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                if from != address || size == 0 || size > MAX_CONTROL_BYTES {
                    continue;
                }
                let Ok(msg) = serde_json::from_slice::<Value>(&buffer[..size]) else {
                    continue;
                };
                if msg["type"] != "turn_permit" || msg["node_id"] != node_id {
                    continue;
                }
                let Some(peer) = msg["peer"]
                    .as_str()
                    .and_then(|text| text.parse::<SocketAddr>().ok())
                else {
                    continue;
                };
                if peer.ip().is_unspecified() || peer.ip().is_multicast() || peer.port() == 0 {
                    continue;
                }
                let peer_ip = peer.ip();
                if !peers.contains_key(&peer_ip) {
                    if peers.len() >= max_peers {
                        continue;
                    }
                    peers.insert(peer_ip, peer);
                }
                if host.add_peer(peer) {
                    // Best-effort progress line: a closed/blocked stdout must
                    // not terminate the long-running forwarder.
                    let mut out = std::io::stdout();
                    let _ = writeln!(
                        out,
                        "{}",
                        json!({
                            "event": "turn-permit",
                            "profile": PROFILE,
                            "node_id": node_id,
                            "peer": peer.to_string(),
                            "peers": peers.len(),
                        })
                    );
                    let _ = out.flush();
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => return Err(format!("turn-host control: {error}")),
        }
    }
}

fn run_serve(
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

fn run_node(args: &NodeArgs) -> Result<i32, String> {
    let signer = match &args.signing_key {
        Some(seed) => Some(load_signer(seed)?),
        None => None,
    };
    let node_id = match &signer {
        Some(signer) => {
            if !args.id.is_empty() && args.id != signer.public {
                return Err("--id must equal the signing key public key in signed mode".into());
            }
            signer.public.clone()
        }
        None => args.id.clone(),
    };
    if !valid_id_str(&node_id) {
        return Err("invalid --id".into());
    }
    let bind = resolve_socket(&args.listen)?;
    let socket = UdpSocket::bind(bind).map_err(|error| format!("bind failed: {error}"))?;
    let local = socket.local_addr().map_err(|error| error.to_string())?;
    let mut node = NodeCli {
        id: node_id.clone(),
        secret: args.secret.clone().into_bytes(),
        socket,
        port: local.port(),
        results: BTreeMap::new(),
    };

    if let Some(invite_arg) = &args.peer_invite {
        let text = if let Some(path) = invite_arg.strip_prefix('@') {
            std::fs::read_to_string(path).map_err(|error| format!("bad invite: {error}"))?
        } else {
            invite_arg.clone()
        };
        let invite: Value =
            serde_json::from_str(&text).map_err(|error| format!("bad invite: {error}"))?;
        if let Some(profile) = invite["profile"].as_str() {
            if profile != PROFILE {
                return Err("invite profile mismatch".into());
            }
        }
        let target = args
            .peer
            .clone()
            .or_else(|| invite["node_id"].as_str().map(str::to_owned))
            .ok_or("invite has no valid node_id")?;
        if !valid_id_str(&target) {
            return Err("invite has no valid node_id".into());
        }
        for candidate in invite["candidates"].as_array().cloned().unwrap_or_default() {
            if candidate["scope"] == "relay" {
                if let (Some(address), Some(port)) = (
                    candidate["address"].as_str(),
                    candidate["port"]
                        .as_str()
                        .and_then(|s| s.parse::<u16>().ok()),
                ) {
                    if let Ok(ip) = address.parse::<IpAddr>() {
                        let _ = node.attach(SocketAddr::new(ip, port));
                    }
                }
            }
        }
        let mut outcome = node.perform(&invite, &target, &args.text);
        if let Value::Object(map) = &mut outcome {
            map.insert("event".into(), json!("result"));
            map.insert("from".into(), json!(node_id));
            map.insert("to".into(), json!(target));
            map.insert("text".into(), json!(args.text));
            map.insert("mode".into(), json!("invite"));
        }
        println!("{outcome}");
        return Ok(if outcome["status"] == "ok" { 0 } else { 1 });
    }

    let servers_text = args
        .rendezvous
        .as_deref()
        .or(args.relay.as_deref())
        .ok_or("need --rendezvous, --relay or --peer-invite")?;
    let relays_text = args
        .relay
        .as_deref()
        .or(args.rendezvous.as_deref())
        .unwrap_or(servers_text);
    let servers = resolve_list(servers_text)?;
    let relays = resolve_list(relays_text)?;
    if servers.is_empty() {
        return Err("no server endpoint".into());
    }
    for relay in &relays {
        let _ = node.attach(*relay);
    }

    let mut candidates: Vec<Value> = Vec::new();
    if !args.no_direct {
        let addresses: Vec<String> = if local.ip().is_unspecified() {
            vec!["127.0.0.1".into()]
        } else {
            vec![local.ip().to_string()]
        };
        for address in addresses {
            if let Some(candidate) = make_candidate("near-local", &address, node.port, 250, 1) {
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
    }
    for entry in args
        .advertise
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (address, port) = parse_advertise_entry(entry, node.port)?;
        let scope = candidate_scope(&address)
            .ok_or_else(|| format!("cannot advertise address {entry:?}"))?;
        let candidate = make_candidate(scope, &address, port, 230, 1)
            .ok_or_else(|| format!("cannot advertise address {entry:?}"))?;
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    for (index, relay) in relays.iter().enumerate() {
        let priority = 50u32.saturating_sub(index as u32);
        if let Some(candidate) =
            make_candidate("relay", &relay.ip().to_string(), relay.port(), priority, 1)
        {
            candidates.push(candidate);
        }
    }

    let mut sequence: u32 = 1;
    let mut registered_once = false;
    let mut observed_reply: Option<Value> = None;
    for server in &servers {
        let message = registration_message(signer.as_ref(), &node_id, sequence, &candidates)?;
        if let Some(reply) = node.send_registration(*server, &message) {
            registered_once = true;
            if observed_reply.is_none() {
                observed_reply = reply.get("observed").cloned();
            }
        }
    }
    if !registered_once {
        return Err("rendezvous register failed".into());
    }

    if !args.no_direct {
        if let Some(observed) = &observed_reply {
            if let (Some(address), Some(port)) =
                (observed["address"].as_str(), observed["port"].as_u64())
            {
                if let Ok(ip) = address.parse::<IpAddr>() {
                    let text = ip.to_string();
                    let port = port as u16;
                    let port_text = port.to_string();
                    let exists = candidates.iter().any(|c| {
                        c["address"] == text && c["port"].as_str() == Some(port_text.as_str())
                    });
                    if !exists {
                        if let Some(scope) = candidate_scope(&text) {
                            if let Some(candidate) = make_candidate(scope, &text, port, 240, 1) {
                                candidates.push(candidate);
                                sequence = sequence.saturating_add(1);
                                if let Ok(message) = registration_message(
                                    signer.as_ref(),
                                    &node_id,
                                    sequence,
                                    &candidates,
                                ) {
                                    for server in &servers {
                                        let _ = node.send_registration(*server, &message);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let now = epoch_seconds();
    let invite = json!({
        "profile": PROFILE,
        "node_id": node_id,
        "issued_at": now.to_string(),
        "expires_at": (now + DEFAULT_TTL_SECONDS).to_string(),
        "candidates": candidates,
    });
    println!(
        "{}",
        json!({
            "event": "ready",
            "profile": PROFILE,
            "node_id": node_id,
            "signed": signer.is_some(),
            "listen_port": node.port,
            "candidates": candidates,
            "invite": invite,
            "mode": if args.peer.is_some() { "send" } else { "responder" },
        })
    );
    let _ = std::io::stdout().flush();

    if args.revoke {
        let message = if let Some(signer) = &signer {
            let seq: u32 = args
                .revoke_seq
                .parse()
                .map_err(|_| "invalid --revoke-seq".to_string())?;
            let advertisement = build_advertisement(signer, seq, &candidates, epoch_seconds())?;
            json!({
                "type": "revoke",
                "advertisement": serde_json::to_value(&advertisement)
                    .map_err(|error| error.to_string())?,
            })
        } else {
            json!({"type": "revoke", "node_id": node_id, "seq": args.revoke_seq})
        };
        node.send(&message, servers[0]);
        let reply = node
            .wait_for(
                |msg, _| msg["type"] == "revoked" || msg["type"] == "error",
                Duration::from_secs(1),
            )
            .map(|(msg, _)| msg)
            .unwrap_or(Value::Null);
        let ok = reply["type"] == "revoked";
        println!(
            "{}",
            json!({"event": "revoke", "node_id": node_id, "reply": reply})
        );
        return Ok(if ok { 0 } else { 1 });
    }
    if args.peer.is_none() {
        if args.refresh_seconds == 0 {
            node.serve_forever();
        } else {
            let refresh = Duration::from_secs(args.refresh_seconds);
            let mut last = Instant::now();
            loop {
                if let Some((msg, addr)) = node.recv(Duration::from_millis(200)) {
                    node.handle_local(&msg, addr);
                }
                if last.elapsed() >= refresh {
                    sequence = sequence.saturating_add(1);
                    if let Ok(message) =
                        registration_message(signer.as_ref(), &node_id, sequence, &candidates)
                    {
                        for server in &servers {
                            let _ = node.send_registration(*server, &message);
                        }
                    }
                    last = Instant::now();
                }
            }
        }
        return Ok(0);
    }
    let peer = args.peer.clone().unwrap_or_default();
    let mut record = None;
    for server in &servers {
        node.send(&json!({"type": "lookup", "peer": peer}), *server);
        if let Some((msg, _)) = node.wait_for(
            |msg, _| msg["type"] == "record" && msg["node_id"] == peer,
            Duration::from_secs(1),
        ) {
            record = Some(msg);
            break;
        }
    }
    let Some(record) = record else {
        println!(
            "{}",
            json!({"event": "error", "error": "peer not found", "peer": peer})
        );
        return Ok(1);
    };
    let mut outcome = node.perform(&record, &peer, &args.text);
    if let Value::Object(map) = &mut outcome {
        map.insert("event".into(), json!("result"));
        map.insert("from".into(), json!(node_id));
        map.insert("to".into(), json!(peer));
        map.insert("text".into(), json!(args.text));
    }
    println!("{outcome}");
    Ok(if outcome["status"] == "ok" { 0 } else { 1 })
}

fn run_tunnel_host(args: &TunnelHostArgs) -> Result<(), String> {
    let forwarder = wrp_node::tunnel::start_host_forwarder(
        &args.relay,
        &args.id,
        args.session.as_deref(),
        &args.target,
        &args.listen,
    )
    .map_err(|error| error.to_string())?;
    println!(
        "{}",
        json!({
            "event": "tunnel-host-ready",
            "profile": PROFILE,
            "node_id": args.id,
            "session": args.session,
            "target": args.target,
            "listen": forwarder.listen.map(|address| address.to_string()),
        })
    );
    let _ = std::io::stdout().flush();
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    match command {
        Command::Help => {
            println!("wrp-zeroconf serve --listen HOST:PORT [--trust-key HEX] [--revocation-store FILE] [--records-store FILE] [--propagate-to HOST:PORT[,..]] | stun-probe --server HOST:PORT [--timeout-ms N] | node --id ID [--listen HOST:PORT] --rendezvous HOST:PORT[,..] [--relay HOST:PORT[,..]] [--peer ID] [--text TEXT] [--advertise ADDR[:PORT],..] [--peer-invite JSON|@FILE] [--secret S] [--signing-key HEX64] [--refresh-seconds N] [--no-direct] [--revoke [--revoke-seq N]] | tunnel-host --id ID --relay HOST:PORT [--session ID] --target HOST:PORT [--listen HOST:PORT] | turn-server --listen HOST:PORT --public-ip IP --user NAME=PASSWORD [--realm R] [--relay-bind ADDR] [--audit-log FILE] [--credential-ttl SECONDS] [--auth-rate N] | turn-host --server HOST:PORT --username U --password P --realm R --target HOST:PORT [--allow-peer IP] [--rendezvous HOST:PORT --id NODE_ID [--max-peers N]]
Rendezvous + relay, node, QUIC tunnel forwarder and standard TURN server/host CLI for wrp-zero-config/1. TURN uses long-term credentials (RFC 8656 via the turn crate).");
        }
        Command::Serve {
            listen,
            trust_keys,
            revocation_store,
            record_store,
            propagate,
        } => run_serve(
            &listen,
            &trust_keys,
            revocation_store.as_deref(),
            record_store.as_deref(),
            &propagate,
        ),
        Command::Node(node_args) => match run_node(&node_args) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(error) => {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        },
        Command::TunnelHost(tunnel) => {
            if let Err(error) = run_tunnel_host(&tunnel) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::TurnServer(turn_server) => {
            if let Err(error) = run_turn_server(&turn_server) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::TurnHost(turn_host) => {
            if let Err(error) = run_turn_host(&turn_host) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::StunProbe { server, timeout_ms } => {
            let outcome = resolve_socket(&server).and_then(|address| {
                wrp_node::stun::query(address, Duration::from_millis(timeout_ms.clamp(100, 5_000)))
                    .map_err(|error| error.to_string())
                    .map(|mapped| (address, mapped))
            });
            match outcome {
                Ok((address, mapped)) => {
                    println!(
                        "{}",
                        json!({
                            "event": "stun-mapping",
                            "profile": PROFILE,
                            "server": address.to_string(),
                            "address": mapped.to_string(),
                            "ip": mapped.ip().to_string(),
                            "port": mapped.port(),
                        })
                    );
                }
                Err(error) => {
                    eprintln!("{}", json!({"event": "error", "error": error}));
                    std::process::exit(1);
                }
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
    fn proof_rejects_tampering_and_wrong_authority() {
        let mut node = NodeCli {
            id: "alice".into(),
            secret: b"secret".to_vec(),
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            port: 0,
            results: BTreeMap::new(),
        };
        let reply = node.apply("op1", Some(&json!({"cmd": "hi"})));
        assert!(proof_ok(b"secret", "alice", "op1", &reply));
        assert!(!proof_ok(b"other", "alice", "op1", &reply));
        let mut tampered = reply.clone();
        tampered["value"] = json!("alice:hacked");
        assert!(!proof_ok(b"secret", "alice", "op1", &tampered));
        assert!(!proof_ok(b"secret", "alice", "op2", &reply));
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
            node_id: "11".repeat(32),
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

        let revoke = json!({"type": "revoke", "advertisement": ad_value});
        // Signed revocation is authenticated by the key, so another endpoint
        // (for example after a restart or network change) may revoke it.
        let revoked = handle(&mut state, &revoke, other);
        assert_eq!(revoked[0].0["type"], "revoked");
        let replayed_revoke = handle(&mut state, &revoke, node_addr);
        assert_eq!(replayed_revoke[0].0["reason"], "forbidden");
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
        assert_eq!(state.attached.get("alice"), Some(&alice));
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

        let mut limiter = RateLimiter::new();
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
            load_signer("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let public = signer.public.clone();
        let candidate = json!([{
            "scope": "near-local",
            "address": "192.168.1.20",
            "port": "7810",
            "priority": "250",
            "generation": "1",
        }]);
        let advertisement =
            build_advertisement(&signer, 1, candidate.as_array().unwrap(), epoch_seconds())
                .unwrap();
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

        let revoke = json!({"type": "revoke", "advertisement": advertisement.clone()});
        let replies = handle(&mut state_a, &revoke, other_addr);
        assert_eq!(replies[0].0["type"], "revoked");
        assert_eq!(replies[0].1, other_addr);
        let sync = replies
            .iter()
            .find(|(value, target)| value["type"] == "revoke_sync" && *target == peer_server)
            .expect("revocation must be propagated to configured peers");
        assert_eq!(sync.0["advertisement"]["node_id"], public);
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
            "type": "revoke_sync",
            "advertisement": {
                "node_id": public,
                "seq": "2",
                "signature": "00".repeat(64),
            },
        });
        assert!(handle(&mut state_b, &tampered, other_addr).is_empty());
        assert!(!state_b.revocations.contains_key(&public));

        let sync_message = json!({"type": "revoke_sync", "advertisement": advertisement});
        let forwarded = handle(&mut state_b, &sync_message, other_addr);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0["type"], "revoke_sync");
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
    fn turn_credentials_enforce_ttl_and_auth_rate() {
        use turn::auth::AuthHandler;
        let mut keys = std::collections::HashMap::new();
        keys.insert("u".to_owned(), turn::auth::generate_auth_key("u", "r", "p"));
        let expired = TurnCredentials {
            keys: keys.clone(),
            started: Instant::now() - Duration::from_secs(5),
            ttl: Some(Duration::from_secs(1)),
            auth_rate: 0,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
            audit: TurnAudit::open(None).unwrap(),
        };
        assert!(expired.auth_handle("u", "r", address(41001)).is_err());
        let live = TurnCredentials {
            keys,
            started: Instant::now(),
            ttl: None,
            auth_rate: 1,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
            audit: TurnAudit::open(None).unwrap(),
        };
        assert!(live.auth_handle("u", "r", address(41001)).is_ok());
        assert!(live.auth_handle("u", "r", address(41001)).is_ok());
        assert!(live.auth_handle("u", "r", address(41001)).is_err());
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
        let (loaded, sources) = load_records(&store, &state.revocations, &[]).unwrap();
        assert!(loaded.contains_key("alice"));
        assert_eq!(sources.get("alice"), Some(&node_addr));
        let revoked = handle(
            &mut state,
            &json!({"type": "revoke", "node_id": "alice", "seq": "1"}),
            node_addr,
        );
        assert_eq!(revoked[0].0["type"], "revoked");
        let (loaded, _) = load_records(&store, &state.revocations, &[]).unwrap();
        assert!(loaded.is_empty());
        std::fs::write(&store, b"{\"records\":{\"bad\":{}}}").unwrap();
        assert!(load_records(&store, &BTreeMap::new(), &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
