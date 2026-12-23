//! Prepare at most two user-approved forwarding paths. No QUIC business
//! request or device credential is available to this module.
use super::{DiscoveryConfig, TunnelConfig};
use crate::{
    tunnel::{start_client, TunnelClient, DEFAULT_QUOTA_BYTES},
    Result,
};
use std::{net::SocketAddr, thread};

/// Only a runtime failure of both approved adapters can be skipped for a
/// separately enrolled replica. Invalid configuration is never converted.
#[derive(Debug)]
pub(super) struct PairUnavailable;

impl std::fmt::Display for PairUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("no configured tunnel could be established")
    }
}

impl std::error::Error for PairUnavailable {}

pub(super) struct Route<'a> {
    settings: &'a TunnelConfig,
    peer: &'a str,
}

impl Route<'_> {
    fn open(&self) -> Result<TunnelClient> {
        let t = self.settings;
        start_client(
            &t.relay,
            &t.node_id,
            &t.session,
            self.peer,
            t.quota_bytes.unwrap_or(DEFAULT_QUOTA_BYTES),
            t.local_bind.as_deref().unwrap_or("127.0.0.1:0"),
        )
    }
}

// Normalization avoids accidentally doubling a single configured allocation.
// Two distinct hostnames alone cannot establish operator independence.
fn endpoint(text: &str) -> Result<String> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        if addr.port() == 0 || addr.ip().is_multicast() || addr.ip().is_unspecified() {
            return Err("invalid relay address".into());
        }
        return Ok(format!("{}:{}", addr.ip().to_canonical(), addr.port()));
    }
    let (host, port) = text.rsplit_once(':').ok_or("missing relay port")?;
    let port = port.parse::<u16>()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if port == 0
        || host.len() > 253
        || !host.bytes().any(|b| b.is_ascii_alphabetic())
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("invalid relay hostname or port".into());
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

pub(super) fn plan(config: &DiscoveryConfig) -> Result<Vec<Route<'_>>> {
    let pair = config.standby_tunnel.is_some();
    if pair && config.tunnel.is_none() {
        return Err("standby_tunnel requires a primary tunnel".into());
    }
    let mut routes = Vec::new();
    let mut prev = None;
    for t in config.tunnel.iter().chain(&config.standby_tunnel) {
        if t.relay.is_empty() || t.node_id.is_empty() || t.session.is_empty() {
            return Err("tunnel config requires relay, node_id and session".into());
        }
        let peer = t
            .peer
            .as_deref()
            .or(config.peer.as_deref())
            .filter(|peer| !peer.is_empty())
            .ok_or("tunnel config requires peer (or discovery peer)")?;
        if pair {
            let id = endpoint(&t.relay)?;
            if prev.as_ref() == Some(&id) {
                return Err("paired tunnels require distinct relay endpoints".into());
            }
            prev = Some(id);
            let bind = t
                .local_bind
                .as_deref()
                .unwrap_or("127.0.0.1:0")
                .parse::<SocketAddr>()?;
            if t.session != "auto"
                || !bind.ip().is_loopback()
                || bind.port() != 0
                || !(1..=1_048_576).contains(&t.quota_bytes.unwrap_or(DEFAULT_QUOTA_BYTES))
            {
                return Err("paired tunnels require automatic sessions, loopback port zero and valid quotas".into());
            }
        }
        routes.push(Route { settings: t, peer });
    }
    Ok(routes)
}

pub(super) fn establish(routes: &[Route<'_>], other_path: bool) -> Result<Vec<TunnelClient>> {
    let attempts = match routes {
        [] => return Ok(Vec::new()),
        [one] => vec![one.open()],
        [primary, standby] => thread::scope(|scope| -> Result<_> {
            // One bounded control exchange per explicit endpoint. Keep the
            // order stable even if the standby finishes first.
            let task = thread::Builder::new().spawn_scoped(scope, || standby.open())?;
            let first = primary.open();
            let second = task.join().map_err(|_| "relay setup worker stopped")?;
            Ok(vec![first, second])
        })?,
        _ => return Err("unexpected tunnel count".into()),
    };
    let mut clients = Vec::new();
    let mut last_failure = None;
    for result in attempts {
        match result {
            Ok(client) => clients.push(client),
            Err(error) => last_failure = Some(error),
        }
    }
    if clients.is_empty() && !other_path {
        if routes.len() > 1 {
            // Avoid returning a relay's untrusted reason as a combined error.
            return Err(PairUnavailable.into());
        }
        if let Some(error) = last_failure {
            return Err(error);
        }
    }
    Ok(clients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn pair() -> Value {
        json!({
            "peer":"host",
            "tunnel":{"relay":"relay.example:8080","node_id":"a","session":"auto"},
            "standby_tunnel":{"relay":"[::1]:9900","node_id":"b","session":"auto","peer":"other"}
        })
    }

    fn accepted(raw: Value) -> bool {
        let config = serde_json::from_value(raw).unwrap();
        plan(&config).is_ok()
    }

    #[test]
    fn paired_paths_are_explicit_distinct_ephemeral_and_bounded() {
        assert!(accepted(pair()));
        let mut config = pair();
        config.as_object_mut().unwrap().remove("tunnel");
        assert!(!accepted(config));
        for (key, bad) in [
            ("relay", json!("ReLay.Example.:08080")),
            ("relay", json!("0.0.0.0:80")),
            ("relay", json!("example.test:0")),
            ("relay", json!("[ff02::1]:9090")),
            ("relay", json!("bad host:1234")),
            ("peer", json!("")),
            ("session", json!("shared")),
            ("local_bind", json!("0.0.0.0:0")),
            ("local_bind", json!("[::1]:8123")),
            ("quota_bytes", json!(0)),
            ("quota_bytes", json!(1048577)),
        ] {
            let mut config = pair();
            config["standby_tunnel"][key] = bad;
            assert!(!accepted(config), "{key}");
        }
        let mut config = pair();
        config["tunnel"]["relay"] = json!("127.0.0.1:9900");
        config["standby_tunnel"]["relay"] = json!("[::ffff:127.0.0.1]:9900");
        assert!(!accepted(config));
        let mut config = pair();
        config["tunnel"]["session"] = json!("fixed");
        assert!(!accepted(config.clone()));
        config.as_object_mut().unwrap().remove("standby_tunnel");
        assert!(accepted(config));
    }
}
