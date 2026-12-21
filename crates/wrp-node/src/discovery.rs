//! Zero-configuration discovery client for existing QUIC clients (`wrp-zero-config/1` §6.1).
//!
//! Resolves candidate socket addresses from a rendezvous lookup or an offline
//! invite. It does not alter TLS pinning, enrollment, `server_name` or
//! application profile checks: callers still authenticate the peer with the
//! configured pinned certificate before sending the business request once.
//! Relay candidates are filtered out because QUIC datagram relay is not wired
//! into the Rust clients in this revision.
use crate::Result;
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    path::Path,
    time::{Duration, Instant},
};
use wrp_protocol::connectivity::{Candidate, Scope};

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

/// Validate, filter and order raw candidate values from a record.
/// Invalid entries and relay candidates are dropped (relay is JSON-prototype only).
fn valid_candidates(raw: &[serde_json::Value]) -> Vec<Candidate> {
    let mut list: Vec<Candidate> = Vec::new();
    for entry in raw {
        let Ok(candidate) = serde_json::from_value::<Candidate>(entry.clone()) else {
            continue;
        };
        if candidate.scope == Scope::Relay || candidate.validate().is_err() {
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

fn socket_addresses(candidates: &[Candidate]) -> Result<Vec<SocketAddr>> {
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
    if out.is_empty() {
        return Err(
            "no usable direct candidate addresses (relay is not wired to QUIC clients)".into(),
        );
    }
    Ok(out)
}

fn lookup_one(server: &str, peer: &str, timeout: Duration) -> Result<Vec<Candidate>> {
    let remote = server
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("cannot resolve rendezvous {server}"))?;
    let bind = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    socket.set_write_timeout(Some(Duration::from_millis(500)))?;
    let request = serde_json::json!({"type": "lookup", "peer": peer}).to_string();
    socket.send_to(request.as_bytes(), remote)?;
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; MAX_RESPONSE_BYTES];
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((size, _from)) => {
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(&buffer[..size]) else {
                    continue;
                };
                if value["type"] != "record" || value["node_id"] != peer {
                    continue;
                }
                let raw = value["candidates"].as_array().cloned().unwrap_or_default();
                return Ok(valid_candidates(&raw));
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
            Err(error) => return Err(error.into()),
        }
    }
    Err(format!("rendezvous lookup timed out for {peer}").into())
}

/// Query rendezvous endpoints in order until one returns usable candidates.
pub fn lookup(rendezvous: &[String], peer: &str, timeout: Duration) -> Result<Vec<Candidate>> {
    let mut last = String::from("no rendezvous configured");
    for server in rendezvous {
        match lookup_one(server, peer, timeout) {
            Ok(candidates) if !candidates.is_empty() => return Ok(candidates),
            Ok(_) => last = format!("{server}: no valid direct candidates"),
            Err(error) => last = format!("{server}: {error}"),
        }
    }
    Err(last.into())
}

fn invite_candidates(path: &Path, expected_peer: Option<&str>) -> Result<Vec<Candidate>> {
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
    let raw = value["candidates"]
        .as_array()
        .ok_or("invite is missing candidates")?;
    let candidates = valid_candidates(raw);
    if candidates.is_empty() {
        return Err("invite has no valid direct candidates".into());
    }
    Ok(candidates)
}

/// Resolve a discovery config file to ordered direct QUIC candidate addresses.
pub fn resolve(path: &Path) -> Result<Vec<SocketAddr>> {
    let bytes = crate::config::read_bounded(path, MAX_DISCOVERY_BYTES)?;
    let config: DiscoveryConfig = serde_json::from_slice(&bytes)?;
    if let Some(invite_file) = &config.invite_file {
        let candidate_path = Path::new(invite_file);
        let invite_path = if candidate_path.is_absolute() {
            candidate_path.to_path_buf()
        } else {
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .join(candidate_path)
        };
        let candidates = invite_candidates(&invite_path, config.peer.as_deref())?;
        return socket_addresses(&candidates);
    }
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
    let candidates = lookup(&config.rendezvous, peer, timeout)?;
    socket_addresses(&candidates)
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
        let list = valid_candidates(&raw);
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
        let addresses = socket_addresses(&list).unwrap();
        assert_eq!(addresses[0].to_string(), "[2001:4860:4860::8888]:7810");
        assert_eq!(addresses[1].to_string(), "8.8.8.8:7810");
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
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(candidates.len(), 1);
        let addresses = socket_addresses(&candidates).unwrap();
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
            resolved,
            vec!["192.168.1.21:19301".parse::<SocketAddr>().unwrap()]
        );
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
}
