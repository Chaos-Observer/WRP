//! Zero-configuration discovery client for existing QUIC clients (`wrp-zero-config/1` §6.1).
//!
//! Resolves candidate socket addresses from a rendezvous lookup or an offline
//! invite. It does not alter TLS pinning, enrollment, `server_name` or
//! application profile checks: callers still authenticate the peer with the
//! configured pinned certificate before sending the business request once.
//! Only explicitly configured TURN and tunnel adapters can supply relay paths.
//! One unavailable adapter must not suppress another independently pinned route.
mod tunnels;

use crate::{tunnel::TunnelClient, Result};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    path::Path,
    time::{Duration, Instant},
};
use wrp_protocol::connectivity::{Advertisement, Candidate, Scope};

pub const MAX_DISCOVERY_BYTES: u64 = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4_096;
pub const DEFAULT_LOOKUP_TIMEOUT_MS: u64 = 600;
pub const MAX_LOOKUP_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    /// Ordered rendezvous `HOST:PORT` list; the first valid record wins.
    #[serde(default)]
    pub rendezvous: Vec<String>,
    /// Peer node id to look up (required unless `invite_file` is set).
    #[serde(default)]
    pub peer: Option<String>,
    /// Path (relative to this config file) to an offline invite JSON record.
    #[serde(default)]
    pub invite_file: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional allowed signing keys (64 lowercase hex) for signed advertisements.
    #[serde(default)]
    pub trusted_keys: Vec<String>,
    /// Accept signed advertisements with no configured trusted_keys (default false).
    #[serde(default)]
    pub allow_self_signed: bool,
    /// Accept loopback near-local candidates (local harnesses only; default false).
    #[serde(default)]
    pub allow_loopback: bool,
    /// Optional relay tunnel fallback tried after direct candidates.
    #[serde(default)]
    pub tunnel: Option<TunnelConfig>,
    /// Second, independently configured control endpoint for the same pinned
    /// service. Both relays see connection metadata when this is enabled.
    #[serde(default)]
    pub standby_tunnel: Option<TunnelConfig>,
    /// Optional standard TURN (RFC 8656) relay adapter tried before the tunnel.
    #[serde(default)]
    pub turn: Option<TurnConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConfig {
    /// TURN server `HOST:PORT`.
    pub server: String,
    pub username: String,
    pub password: String,
    pub realm: String,
    /// Host-side node id whose `turn-host` should be asked (through the
    /// rendezvous control channel) to permit this client's relayed address.
    /// Needed when client and host use different TURN servers.
    #[serde(default)]
    pub host_id: Option<String>,
    /// Peer `HOST:PORT` reachable by the TURN server; defaults to the first
    /// direct candidate address.
    #[serde(default)]
    pub peer_address: Option<String>,
    /// Local application-facing UDP bind (default `127.0.0.1:0`).
    #[serde(default)]
    pub local_bind: Option<String>,
    #[serde(default)]
    pub software: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Relay control endpoint `HOST:PORT` (`wrp-zeroconf serve`).
    pub relay: String,
    /// Local node id attached to the relay for this tunnel client.
    pub node_id: String,
    /// Tunnel session id agreed with the host-side forwarder.
    pub session: String,
    /// Host-side node id; defaults to the discovery `peer` field.
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    /// Local UDP bind for the tunnel listener (default `127.0.0.1:0`).
    #[serde(default)]
    pub local_bind: Option<String>,
}

fn sort_candidates(mut list: Vec<Candidate>) -> Vec<Candidate> {
    list.sort_by(|a, b| {
        a.scope
            .rank()
            .cmp(&b.scope.rank())
            .then(
                b.priority_value()
                    .unwrap_or(0)
                    .cmp(&a.priority_value().unwrap_or(0)),
            )
            .then(
                b.generation_value()
                    .unwrap_or(0)
                    .cmp(&a.generation_value().unwrap_or(0)),
            )
            .then(a.address.cmp(&b.address))
            .then(a.port_value().cmp(&b.port_value()))
    });
    list
}

fn candidate_valid(candidate: &Candidate, allow_loopback: bool) -> bool {
    if candidate.validate().is_ok() {
        return true;
    }
    if !allow_loopback || candidate.scope != Scope::NearLocal {
        return false;
    }
    let Ok(ip) = candidate.address.parse::<IpAddr>() else {
        return false;
    };
    ip.is_loopback()
        && ip.to_string() == candidate.address
        && candidate.port_value().is_some()
        && candidate.priority_value().is_some()
        && candidate.generation_value().is_some()
}

/// Validate, filter and order raw candidate values from a record.
/// Invalid entries and relay candidates are dropped (relay is JSON-prototype only).
fn valid_candidates(raw: &[serde_json::Value], allow_loopback: bool) -> Vec<Candidate> {
    let mut list: Vec<Candidate> = Vec::new();
    for entry in raw {
        let Ok(candidate) = serde_json::from_value::<Candidate>(entry.clone()) else {
            continue;
        };
        if candidate.scope == Scope::Relay || !candidate_valid(&candidate, allow_loopback) {
            continue;
        }
        if list
            .iter()
            .any(|c| c.address == candidate.address && c.port == candidate.port)
        {
            continue;
        }
        list.push(candidate);
    }
    sort_candidates(list)
}

fn socket_addresses(candidates: &[Candidate], allow_empty: bool) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for candidate in candidates {
        let ip: IpAddr = candidate.address.parse()?;
        let port = candidate
            .port_value()
            .ok_or("candidate is missing a valid port")?;
        let address = SocketAddr::new(ip, port);
        if !out.contains(&address) {
            out.push(address);
        }
    }
    if out.is_empty() && !allow_empty {
        return Err("no usable direct candidate addresses".into());
    }
    Ok(out)
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verify the record and return its usable candidate list, including an empty
/// list when the record is valid but contains no direct route.
fn checked_candidates_from_record(
    record: &serde_json::Value,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> Option<Vec<Candidate>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let raw: Vec<serde_json::Value> = if record.get("advertisement").is_some() {
        let ad = Advertisement::verify_record(record, now, 300).ok()?;
        if trusted_keys.is_empty() {
            if !allow_self_signed {
                return None;
            }
        } else if !trusted_keys.contains(&ad.signing_key) {
            return None;
        }
        ad.candidates
            .iter()
            .filter_map(|candidate| serde_json::to_value(candidate).ok())
            .collect()
    } else {
        // A pinned deployment must never fall back to an unsigned projection.
        if !trusted_keys.is_empty()
            || (record.get("expires_at").is_some()
                && record_expiry(record).is_none_or(|t| t <= now))
        {
            return None;
        }
        record.get("candidates")?.as_array()?.clone()
    };
    Some(valid_candidates(&raw, allow_loopback))
}

fn candidates_from_record(
    record: &serde_json::Value,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> Option<Vec<Candidate>> {
    checked_candidates_from_record(record, trusted_keys, allow_self_signed, allow_loopback)
        .filter(|candidates| !candidates.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupFailureKind {
    /// No trustworthy response was obtained. A separately pinned, explicitly
    /// configured relay may still provide a route.
    Unavailable,
    /// A matching peer record failed its configured integrity/trust checks.
    /// Falling back here could hide a downgrade or a forged directory record.
    Rejected,
}

#[derive(Debug)]
struct LookupFailure {
    kind: LookupFailureKind,
    message: String,
}

impl LookupFailure {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: LookupFailureKind::Unavailable,
            message: message.into(),
        }
    }

    fn rejected(message: impl Into<String>) -> Self {
        Self {
            kind: LookupFailureKind::Rejected,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for LookupFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.message)
    }
}

impl std::error::Error for LookupFailure {}

fn lookup_one(
    server: &str,
    peer: &str,
    timeout: Duration,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> std::result::Result<Vec<Candidate>, LookupFailure> {
    let remote = server
        .to_socket_addrs()
        .map_err(|error| LookupFailure::unavailable(error.to_string()))?
        .next()
        .ok_or_else(|| LookupFailure::unavailable(format!("cannot resolve rendezvous {server}")))?;
    let bind = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket =
        UdpSocket::bind(bind).map_err(|error| LookupFailure::unavailable(error.to_string()))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| LookupFailure::unavailable(error.to_string()))?;
    socket
        .set_write_timeout(Some(Duration::from_millis(500)))
        .map_err(|error| LookupFailure::unavailable(error.to_string()))?;
    let request = serde_json::json!({"type": "lookup", "peer": peer}).to_string();
    socket
        .send_to(request.as_bytes(), remote)
        .map_err(|error| LookupFailure::unavailable(error.to_string()))?;
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; MAX_RESPONSE_BYTES + 1];
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                if from != remote || size > MAX_RESPONSE_BYTES {
                    continue;
                }
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(&buffer[..size]) else {
                    continue;
                };
                if value["type"] == "revoked" && value["node_id"] == peer {
                    return Err(LookupFailure::rejected(format!(
                        "rendezvous route revoked for {peer}"
                    )));
                }
                if value["type"] != "record" || value["node_id"] != peer {
                    continue;
                }
                return checked_candidates_from_record(
                    &value,
                    trusted_keys,
                    allow_self_signed,
                    allow_loopback,
                )
                .ok_or_else(|| {
                    LookupFailure::rejected("record failed signature or trust-anchor checks")
                });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue
            }
            Err(error) => return Err(LookupFailure::unavailable(error.to_string())),
        }
    }
    Err(LookupFailure::unavailable(format!(
        "rendezvous lookup timed out for {peer}"
    )))
}

fn lookup_checked(
    rendezvous: &[String],
    peer: &str,
    timeout: Duration,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> std::result::Result<Vec<Candidate>, LookupFailure> {
    let mut last = LookupFailure::unavailable("no rendezvous configured");
    for server in rendezvous {
        match lookup_one(
            server,
            peer,
            timeout,
            trusted_keys,
            allow_self_signed,
            allow_loopback,
        ) {
            Ok(candidates) if !candidates.is_empty() => return Ok(candidates),
            Ok(_) => {
                last = LookupFailure::unavailable(format!("{server}: no valid direct candidates"));
            }
            Err(error) if error.kind == LookupFailureKind::Rejected => {
                return Err(LookupFailure::rejected(format!("{server}: {error}")));
            }
            Err(error) => {
                last = LookupFailure::unavailable(format!("{server}: {error}"));
            }
        }
    }
    Err(last)
}

/// Query rendezvous endpoints in order until one returns usable candidates.
pub fn lookup(
    rendezvous: &[String],
    peer: &str,
    timeout: Duration,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> Result<Vec<Candidate>> {
    lookup_checked(
        rendezvous,
        peer,
        timeout,
        trusted_keys,
        allow_self_signed,
        allow_loopback,
    )
    .map_err(Into::into)
}

fn record_expiry(value: &serde_json::Value) -> Option<u64> {
    value
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            value
                .get("advertisement")
                .and_then(|ad| ad.get("expires_at"))
                .and_then(serde_json::Value::as_str)
        })
        .and_then(|text| text.parse::<u64>().ok())
}

fn invite_candidates(
    path: &Path,
    expected_peer: Option<&str>,
    trusted_keys: &[String],
    allow_self_signed: bool,
    allow_loopback: bool,
) -> Result<Vec<Candidate>> {
    let bytes = crate::config::read_bounded(path, MAX_DISCOVERY_BYTES)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    if let Some(profile) = value["profile"].as_str() {
        if profile != wrp_protocol::connectivity::PROFILE {
            return Err("unsupported invite profile".into());
        }
    }
    let node_id = value["node_id"]
        .as_str()
        .ok_or("invite is missing node_id")?;
    if let Some(peer) = expected_peer {
        if node_id != peer {
            return Err("invite node_id does not match discovery peer".into());
        }
    }
    if let Some(expiry) = record_expiry(&value) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if expiry <= now {
            return Err("invite has expired".into());
        }
    }
    candidates_from_record(&value, trusted_keys, allow_self_signed, allow_loopback)
        .ok_or("invite has no valid direct candidates".into())
}

fn notify_turn_permit(servers: &[String], target: &str, relayed: SocketAddr) {
    let Ok(bytes) = serde_json::to_vec(&serde_json::json!({
        "type": "turn_permit",
        "target": target,
        "peer": relayed.to_string(),
    })) else {
        return;
    };
    for server in servers {
        let Some(remote) = server
            .to_socket_addrs()
            .ok()
            .and_then(|mut iter| iter.next())
        else {
            continue;
        };
        let bind = if remote.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(socket) = UdpSocket::bind(bind) else {
            continue;
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(150)));
        let _ = socket.set_write_timeout(Some(Duration::from_millis(200)));
        for attempt in 0..3 {
            if socket.send_to(&bytes, remote).is_err() {
                break;
            }
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut buffer = [0u8; MAX_RESPONSE_BYTES];
            let mut forwarded = false;
            while Instant::now() < deadline {
                match socket.recv_from(&mut buffer) {
                    Ok((size, from)) => {
                        if from != remote {
                            continue;
                        }
                        let Ok(value) =
                            serde_json::from_slice::<serde_json::Value>(&buffer[..size])
                        else {
                            continue;
                        };
                        if value["type"] == "turn_permit_forwarded" && value["target"] == target {
                            forwarded = true;
                            break;
                        }
                        if value["type"] == "error" {
                            break;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            if forwarded {
                break;
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Resolved ordered connection targets. Keeps any tunnel listener alive for
/// the lifetime of this value.
pub struct Resolved {
    pub addresses: Vec<SocketAddr>,
    _turn: Option<crate::turn_relay::TurnForwarder>,
    tunnels: Vec<TunnelClient>,
}

/// A failed redundant relay path may be absent from a replica group. Never
/// turn a missing discovery target into the address it was meant to replace.
pub(crate) fn for_replica(path: &Path) -> Result<Option<Resolved>> {
    match resolve(path) {
        Ok(resolved) => Ok(Some(resolved)),
        Err(error) if error.is::<tunnels::PairUnavailable>() => Ok(None),
        Err(error) => Err(error),
    }
}

impl Resolved {
    /// Match only local forwarding sockets actually created by this resolver.
    pub(crate) fn adapter(&self, address: SocketAddr) -> Option<&'static str> {
        if self.tunnels.iter().any(|t| t.listen == address) {
            Some("tunnel")
        } else if self._turn.as_ref().is_some_and(|t| t.listen == address) {
            Some("turn")
        } else {
            None
        }
    }
}

/// Resolve a discovery config file to ordered QUIC candidate addresses and an
/// optional local relay forwarding sockets (appended last).
pub fn resolve(path: &Path) -> Result<Resolved> {
    let bytes = crate::config::read_bounded(path, MAX_DISCOVERY_BYTES)?;
    let config: DiscoveryConfig = serde_json::from_slice(&bytes)?;
    if config.trusted_keys.iter().any(|key| !is_hex64(key)) {
        return Err("trusted_keys entries must be 64 lowercase hex characters".into());
    }
    let plan = tunnels::plan(&config)?;
    let allow_tunnel = !plan.is_empty();
    let allow_relay_fallback = allow_tunnel || config.turn.is_some();
    let mut addresses = if let Some(invite_file) = &config.invite_file {
        let candidate_path = Path::new(invite_file);
        let invite_path = if candidate_path.is_absolute() {
            candidate_path.to_path_buf()
        } else {
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .join(candidate_path)
        };
        let candidates = invite_candidates(
            &invite_path,
            config.peer.as_deref(),
            &config.trusted_keys,
            config.allow_self_signed,
            config.allow_loopback,
        )?;
        socket_addresses(&candidates, allow_relay_fallback)?
    } else if !config.rendezvous.is_empty() {
        let peer = config
            .peer
            .as_deref()
            .ok_or("discovery config requires peer when no invite_file is set")?;
        let timeout = Duration::from_millis(
            config
                .timeout_ms
                .unwrap_or(DEFAULT_LOOKUP_TIMEOUT_MS)
                .clamp(1, MAX_LOOKUP_TIMEOUT_MS),
        );
        match lookup_checked(
            &config.rendezvous,
            peer,
            timeout,
            &config.trusted_keys,
            config.allow_self_signed,
            config.allow_loopback,
        ) {
            Ok(candidates) => socket_addresses(&candidates, allow_relay_fallback)?,
            // A configured TURN or relay tunnel is an independent fallback:
            // an unreachable or empty rendezvous must not prevent it from
            // being tried (auto mode, zero-config-connectivity-v1 §5 step 7).
            Err(error) if error.kind == LookupFailureKind::Unavailable && allow_relay_fallback => {
                Vec::new()
            }
            Err(error) => return Err(error.into()),
        }
    } else if allow_relay_fallback {
        Vec::new()
    } else {
        return Err("discovery config requires peer or invite_file".into());
    };
    let turn = match &config.turn {
        Some(turn) => {
            if turn.server.is_empty()
                || turn.username.is_empty()
                || turn.password.is_empty()
                || turn.realm.is_empty()
            {
                return Err("turn config requires server, username, password and realm".into());
            }
            let peer = turn
                .peer_address
                .clone()
                .filter(|peer| !peer.is_empty())
                .or_else(|| addresses.first().map(ToString::to_string));
            let attempt = peer
                .ok_or_else(|| {
                    crate::Error::from(
                        "turn config requires peer_address when no direct candidate is available",
                    )
                })
                .and_then(|peer| {
                    crate::turn_relay::start_forwarder(
                        &turn.server,
                        &turn.username,
                        &turn.password,
                        &turn.realm,
                        turn.software.as_deref().unwrap_or(""),
                        &peer,
                        turn.local_bind.as_deref().unwrap_or("127.0.0.1:0"),
                    )
                });
            match attempt {
                Ok(forwarder) => {
                    let host = turn.host_id.as_deref().filter(|id| !id.is_empty());
                    if let (Some(host_id), Some(relayed)) = (host, forwarder.relayed) {
                        notify_turn_permit(&config.rendezvous, host_id, relayed);
                    }
                    addresses.push(forwarder.listen);
                    Some(forwarder)
                }
                Err(_) if !addresses.is_empty() || allow_tunnel => None,
                Err(error) => return Err(error),
            }
        }
        None => None,
    };
    let tunnels = tunnels::establish(&plan, !addresses.is_empty())?;
    addresses.extend(tunnels.iter().map(|t| t.listen));
    if addresses.is_empty() {
        return Err("no usable direct or tunnel candidate addresses".into());
    }
    Ok(Resolved {
        addresses,
        _turn: turn,
        tunnels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, thread};

    fn entry(
        scope: &str,
        address: &str,
        port: &str,
        priority: &str,
        generation: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "scope": scope,
            "address": address,
            "port": port,
            "priority": priority,
            "generation": generation,
        })
    }

    #[test]
    fn candidates_are_validated_ordered_and_relay_filtered() {
        let raw = vec![
            entry("near-local", "192.168.1.20", "7810", "250", "1"),
            entry("ipv4", "10.0.0.5", "7810", "200", "1"),
            entry("relay", "127.0.0.1", "9000", "50", "1"),
            entry("ipv4", "8.8.8.8", "7810", "180", "1"),
            entry("global-v6", "2001:4860:4860::8888", "7810", "200", "1"),
        ];
        let list = valid_candidates(&raw, false);
        let summary: Vec<_> = list
            .iter()
            .map(|c| (c.scope.as_str(), c.address.as_str(), c.port.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("global-v6", "2001:4860:4860::8888", "7810"),
                ("ipv4", "8.8.8.8", "7810"),
                ("near-local", "192.168.1.20", "7810"),
            ]
        );
        let addresses = socket_addresses(&list, false).unwrap();
        assert_eq!(addresses[0].to_string(), "[2001:4860:4860::8888]:7810");
        assert_eq!(addresses[1].to_string(), "8.8.8.8:7810");
    }

    #[test]
    fn rendezvous_timeout_and_turn_failure_fall_back_to_tunnel_listener() {
        // A bound UDP endpoint that accepts the datagram but never answers is
        // representative of packet loss or an unavailable directory. Keep the
        // socket alive so this covers a true lookup timeout, not just an ICMP
        // port-unreachable response.
        let offline_directory = UdpSocket::bind("127.0.0.1:0").unwrap();
        let offline_directory_address = offline_directory.local_addr().unwrap().to_string();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let relay_address = relay.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            for _ in 0..2 {
                let (size, from) = relay.recv_from(&mut buffer).unwrap();
                let message: serde_json::Value = serde_json::from_slice(&buffer[..size]).unwrap();
                let reply = match message["type"].as_str() {
                    Some("attach") => serde_json::json!({
                        "type": "attached",
                        "node_id": message["node_id"],
                    }),
                    Some("tunnel_open") => serde_json::json!({
                        "type": "tunnel_opened",
                        "session": message["session"],
                        "client_port": 40001u16,
                        "peer_port": 40002u16,
                        "ttl_seconds": 600,
                    }),
                    _ => serde_json::json!({"type": "error", "reason": "unexpected"}),
                };
                let bytes = serde_json::to_vec(&reply).unwrap();
                relay.send_to(&bytes, from).unwrap();
            }
        });
        let dir =
            std::env::temp_dir().join(format!("wrp-discovery-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("discovery.json");
        let config = serde_json::json!({
            "rendezvous": [offline_directory_address],
            "peer": "alice",
            "timeout_ms": 60,
            // No discovered peer address: TURN cannot allocate a route.
            "turn": {"server":"127.0.0.1:1","username":"test","password":"test","realm":"test"},
            "tunnel": {
                "relay": relay_address.to_string(),
                "node_id": "bob",
                "session": "auto",
                "peer": "alice-tunnel",
            },
        });
        fs::write(&path, config.to_string()).unwrap();
        let resolved = resolve(&path).unwrap();
        assert_eq!(resolved.addresses.len(), 1);
        assert!(resolved.addresses[0].ip().is_loopback());
        assert!(resolved.addresses[0].port() > 0);
        drop(resolved);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_signed_record_does_not_fall_back_to_tunnel() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap().to_string();
        let mut advertisement = signed_advertisement();
        let peer = advertisement["node_id"].as_str().unwrap().to_string();
        let response_peer = peer.clone();
        let signing_key = advertisement["signing_key"].as_str().unwrap().to_string();
        advertisement["signature"] = serde_json::json!("00".repeat(64));
        let handle = thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buffer = [0u8; 1024];
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&buffer[..size]).unwrap();
            assert_eq!(request["type"], "lookup");
            let reply = serde_json::json!({
                "type": "record",
                "node_id": response_peer,
                "advertisement": advertisement,
            });
            server.send_to(reply.to_string().as_bytes(), from).unwrap();
        });

        let dir = std::env::temp_dir().join(format!(
            "wrp-discovery-reject-signature-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("discovery.json");
        fs::write(
            &path,
            serde_json::json!({
                "rendezvous": [server_addr],
                "peer": peer,
                "timeout_ms": 300,
                "trusted_keys": [signing_key],
                "tunnel": {
                    "relay": "127.0.0.1:1",
                    "node_id": "bob",
                    "session": "auto",
                    "peer": peer,
                },
            })
            .to_string(),
        )
        .unwrap();

        let error = match resolve(&path) {
            Ok(_) => panic!("a signed-record rejection was hidden by relay fallback"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("record failed signature or trust-anchor checks"),
            "unexpected result after signed-record rejection: {error}"
        );
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_revocation_does_not_fall_back_to_tunnel() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap().to_string();
        let handle = thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buffer = [0u8; 1024];
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&buffer[..size]).unwrap();
            let reply = serde_json::json!({
                "type": "revoked",
                "node_id": request["peer"],
                "seq": "4",
            });
            server.send_to(reply.to_string().as_bytes(), from).unwrap();
        });

        let dir = std::env::temp_dir().join(format!(
            "wrp-discovery-reject-revocation-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("discovery.json");
        fs::write(
            &path,
            serde_json::json!({
                "rendezvous": [server_addr],
                "peer": "alice",
                "timeout_ms": 300,
                "tunnel": {
                    "relay": "127.0.0.1:1",
                    "node_id": "bob",
                    "session": "auto",
                    "peer": "alice",
                },
            })
            .to_string(),
        )
        .unwrap();

        let error = match resolve(&path) {
            Ok(_) => panic!("an explicit route revocation was hidden by relay fallback"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("rendezvous route revoked for alice"));
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_invite_and_errors_work() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap().to_string();
        let handle = thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buffer = [0u8; 512];
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&buffer[..size]).unwrap();
            assert_eq!(request["type"], "lookup");
            assert_eq!(request["peer"], "alice");
            let reply = serde_json::json!({
                "type": "record",
                "node_id": "alice",
                "seq": "1",
                "candidates": [
                    entry("near-local", "192.168.1.20", "19300", "250", "1"),
                    entry("ipv4", "10.0.0.5", "19300", "200", "1"),
                ],
            });
            server.send_to(reply.to_string().as_bytes(), from).unwrap();
        });
        let candidates = lookup(
            std::slice::from_ref(&server_addr),
            "alice",
            Duration::from_millis(500),
            &[],
            false,
            false,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(candidates.len(), 1);
        let addresses = socket_addresses(&candidates, false).unwrap();
        assert_eq!(
            addresses,
            vec!["192.168.1.20:19300".parse::<SocketAddr>().unwrap()]
        );

        let dir = std::env::temp_dir().join(format!("wrp-discovery-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let rendezvous_path = dir.join("discovery.json");
        fs::write(
            &rendezvous_path,
            format!(r#"{{"rendezvous":["{server_addr}"],"peer":"alice","timeout_ms":300}}"#),
        )
        .unwrap();
        let invite_path = dir.join("invite.json");
        fs::write(
            &invite_path,
            serde_json::json!({
                "profile": wrp_protocol::connectivity::PROFILE,
                "node_id": "alice",
                "candidates": [entry("near-local", "192.168.1.21", "19301", "250", "1")],
            })
            .to_string(),
        )
        .unwrap();
        let invite_config = dir.join("invite-config.json");
        fs::write(
            &invite_config,
            r#"{"invite_file":"invite.json","peer":"alice"}"#,
        )
        .unwrap();
        // Rendezvous endpoint is no longer serving; invite path must still resolve.
        let resolved = resolve(&invite_config).unwrap();
        assert_eq!(
            resolved.addresses,
            vec!["192.168.1.21:19301".parse::<SocketAddr>().unwrap()]
        );
        // Failure to resolve either optional adapter must not discard the
        // validated direct route. Use invalid port numbers to avoid network I/O.
        let broken = serde_json::json!({
            "turn":{"server":"127.0.0.1:65536","username":"test","password":"test","realm":"test"},
            "tunnel":{"relay":"127.0.0.1:65536","node_id":"bob","session":"auto","peer":"alice"}
        });
        let mut mixed = broken.clone();
        mixed["invite_file"] = serde_json::json!("invite.json");
        fs::write(&invite_config, mixed.to_string()).unwrap();
        assert_eq!(
            resolve(&invite_config).unwrap().addresses,
            resolved.addresses
        );
        fs::write(&invite_config, broken.to_string()).unwrap();
        assert!(resolve(&invite_config).is_err());

        let mismatch_config = dir.join("mismatch.json");
        fs::write(
            &mismatch_config,
            r#"{"invite_file":"invite.json","peer":"bob"}"#,
        )
        .unwrap();
        assert!(resolve(&mismatch_config).is_err());
        let _ = fs::remove_dir_all(&dir);
        let _ = rendezvous_path;
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn signed_advertisement() -> serde_json::Value {
        let seed: [u8; 32] =
            decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let public: [u8; 32] =
            decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(120);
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
        serde_json::to_value(&ad).unwrap()
    }

    #[test]
    fn discovery_enforces_fresh_signed_projections_without_downgrade() {
        let ad = signed_advertisement();
        let key = ad["signing_key"].as_str().unwrap().to_string();
        let keys = std::slice::from_ref(&key);
        let mut record = serde_json::json!({
            "node_id":ad["node_id"], "advertisement":ad, "candidates":ad["candidates"]
        });
        let issued = ad["issued_at"].as_str().unwrap().parse::<u64>().unwrap();
        let expiry = ad["expires_at"].as_str().unwrap().parse::<u64>().unwrap();
        assert!(Advertisement::verify_record(&record, expiry - 1, 0).is_ok());
        assert!(Advertisement::verify_record(&record, expiry, 0).is_err());
        assert!(Advertisement::verify_record(&record, issued - 301, 300).is_err());
        for (field, replacement) in [
            ("seq", serde_json::json!("2")),
            ("issued_at", serde_json::json!("1")),
            ("expires_at", serde_json::json!("18446744073709551615")),
            ("candidates", serde_json::json!([])),
        ] {
            let mut changed = record.clone();
            changed[field] = replacement;
            assert!(candidates_from_record(&changed, keys, true, false).is_none());
        }
        record.as_object_mut().unwrap().remove("advertisement");
        assert!(candidates_from_record(&record, keys, true, false).is_none());
        assert!(candidates_from_record(&record, &[], false, false).is_some());
        record["expires_at"] = serde_json::json!("1");
        assert!(candidates_from_record(&record, &[], false, false).is_none());
    }

    #[test]
    fn signed_advertisements_require_valid_signature_and_trust_anchor() {
        let ad = signed_advertisement();
        let signing_key = ad["signing_key"].as_str().unwrap().to_string();
        let node_id = ad["node_id"].as_str().unwrap().to_string();
        let record = serde_json::json!({
            "type": "record",
            "node_id": node_id,
            "advertisement": ad,
            "candidates": ad["candidates"],
        });
        assert!(candidates_from_record(&record, &[], false, false).is_none());
        assert_eq!(
            candidates_from_record(&record, &[], true, false)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            candidates_from_record(&record, std::slice::from_ref(&signing_key), false, false)
                .unwrap()
                .len(),
            1
        );
        assert!(candidates_from_record(&record, &["ab".repeat(32)], false, false).is_none());

        let mut tampered = record.clone();
        tampered["advertisement"]["candidates"][0]["priority"] = serde_json::json!("251");
        assert!(candidates_from_record(
            &tampered,
            std::slice::from_ref(&signing_key),
            false,
            false
        )
        .is_none());

        let dir = std::env::temp_dir().join(format!("wrp-discovery-signed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let invite_path = dir.join("signed-invite.json");
        fs::write(
            &invite_path,
            serde_json::json!({
                "profile": wrp_protocol::connectivity::PROFILE,
                "node_id": record["node_id"],
                "advertisement": record["advertisement"],
            })
            .to_string(),
        )
        .unwrap();
        let good_config = dir.join("good.json");
        fs::write(
            &good_config,
            format!(
                r#"{{"invite_file":"signed-invite.json","peer":"{}","trusted_keys":["{}"]}}"#,
                record["node_id"].as_str().unwrap(),
                signing_key
            ),
        )
        .unwrap();
        assert_eq!(resolve(&good_config).unwrap().addresses.len(), 1);
        let bad_config = dir.join("bad.json");
        fs::write(
            &bad_config,
            format!(
                r#"{{"invite_file":"signed-invite.json","peer":"{}","trusted_keys":["{}"]}}"#,
                record["node_id"].as_str().unwrap(),
                "AB".repeat(32)
            ),
        )
        .unwrap();
        assert!(resolve(&bad_config).is_err());
        let no_anchor_config = dir.join("no-anchor.json");
        fs::write(
            &no_anchor_config,
            format!(
                r#"{{"invite_file":"signed-invite.json","peer":"{}"}}"#,
                record["node_id"].as_str().unwrap()
            ),
        )
        .unwrap();
        assert!(resolve(&no_anchor_config).is_err());

        let expired_path = dir.join("expired-invite.json");
        fs::write(
            &expired_path,
            serde_json::json!({
                "profile": wrp_protocol::connectivity::PROFILE,
                "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
                "expires_at": "1",
                "candidates": [entry("near-local", "192.168.1.20", "7810", "250", "1")],
            })
            .to_string(),
        )
        .unwrap();
        let expired_config = dir.join("expired.json");
        fs::write(
            &expired_config,
            r#"{"invite_file":"expired-invite.json","peer":"1111111111111111111111111111111111111111111111111111111111111111"}"#,
        )
        .unwrap();
        assert!(resolve(&expired_config).is_err());

        let mut mismatched = record.clone();
        mismatched["node_id"] =
            serde_json::json!("2222222222222222222222222222222222222222222222222222222222222222");
        assert!(candidates_from_record(&mismatched, &[signing_key], false, false).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_empty_record_can_use_explicit_relay_fallback() {
        let mut record = serde_json::json!({
            "type": "record",
            "node_id": "alice",
            "candidates": [],
        });

        assert_eq!(
            checked_candidates_from_record(&record, &[], false, false),
            Some(Vec::new())
        );
        assert!(candidates_from_record(&record, &[], false, false).is_none());

        // Candidate invalidity does not excuse invalid publisher identity.
        record["expires_at"] = serde_json::json!("1");
        assert!(checked_candidates_from_record(&record, &[], false, false).is_none());
    }

    #[test]
    fn untrusted_primary_directory_record_stops_before_secondary_directory() {
        let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
        let primary_addr = primary.local_addr().unwrap().to_string();
        let mut advertisement = signed_advertisement();
        let peer = advertisement["node_id"].as_str().unwrap().to_string();
        let lookup_peer = peer.clone();
        let signing_key = advertisement["signing_key"].as_str().unwrap().to_string();
        advertisement["signature"] = serde_json::json!("00".repeat(64));
        let primary_thread = thread::spawn(move || {
            primary
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buffer = [0u8; 1024];
            let (_, from) = primary.recv_from(&mut buffer).unwrap();
            let reply = serde_json::json!({
                "type": "record",
                "node_id": peer,
                "advertisement": advertisement,
            });
            primary.send_to(reply.to_string().as_bytes(), from).unwrap();
        });

        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        secondary
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let secondary_addr = secondary.local_addr().unwrap().to_string();
        let secondary_thread = thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            secondary.recv_from(&mut buffer).is_ok()
        });

        let result = lookup_checked(
            &[primary_addr, secondary_addr],
            &lookup_peer,
            Duration::from_millis(100),
            std::slice::from_ref(&signing_key),
            false,
            false,
        );
        assert_eq!(
            result.err().map(|error| error.kind),
            Some(LookupFailureKind::Rejected)
        );
        primary_thread.join().unwrap();
        assert!(!secondary_thread.join().unwrap());
    }
}
