//! Persistent control socket. Only the data-plane sockets are per session.
use super::{
    attach, bind_like, resolve_one, send_json, wait_for, Result, CONTROL_TIMEOUT, RENEW_INTERVAL,
    SOCKET_POLL,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_WORKERS: usize = 64;
const POLL: Duration = Duration::from_millis(150);

/// Dropping the host shuts down the control loop and all local forwarders.
pub struct TunnelHost {
    pub listen: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for TunnelHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Forwarder {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Keep listening across relay restarts. Fixed sessions are re-joined by
/// name. Automatic sessions require a fresh offer from the configured relay.
pub fn start_host_forwarder(
    relay: &str,
    node_id: &str,
    session: Option<&str>,
    target: &str,
    listen: &str,
) -> Result<TunnelHost> {
    if node_id.is_empty() || session.is_some_and(str::is_empty) {
        return Err("tunnel host requires a node id and non-empty session".into());
    }
    let relay = resolve_one(relay)?;
    let target = resolve_one(target)?;
    let control = bind_like(relay)?;
    let local = if session.is_some() {
        let socket = UdpSocket::bind(resolve_one(listen)?)?;
        socket.set_read_timeout(Some(SOCKET_POLL))?;
        Some(socket)
    } else {
        None
    };
    let listen = local.as_ref().map(UdpSocket::local_addr).transpose()?;
    attach(&control, relay, node_id)?;
    let attach_message = json!({"type":"attach","node_id":node_id});
    let subscribe = if let Some(session) = session {
        json!({"type":"tunnel_join", "session":session, "node_id":node_id})
    } else {
        let msg = json!({"type":"tunnel_listen","node_id":node_id});
        send_json(&control, &msg, relay)?;
        let reply = wait_for(&control, relay, CONTROL_TIMEOUT, |value| {
            (value["type"] == "tunnel_listened" && value["node_id"] == node_id)
                || value["type"] == "error"
        })?;
        if reply["type"] != "tunnel_listened" {
            return Err(format!("tunnel_listen failed: {}", reply["reason"]).into());
        }
        msg
    };
    let session = session.map(str::to_owned);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::Builder::new().spawn(move || {
        let mut workers = BTreeMap::<String, Forwarder>::new();
        let mut renewal = Instant::now() + RENEW_INTERVAL;
        let mut next_join = Instant::now();
        while !flag.load(Ordering::Relaxed) {
            workers.retain(|_, w| w.thread.as_ref().is_some_and(|t| !t.is_finished()));
            let now = Instant::now();
            let renew = now >= renewal;
            if renew {
                let _ = send_json(&control, &attach_message, relay);
                renewal = now + RENEW_INTERVAL;
            }
            if renew || (session.is_some() && workers.is_empty() && now >= next_join) {
                let _ = send_json(&control, &subscribe, relay);
                next_join = now + Duration::from_millis(250);
            }
            let reply = wait_for(&control, relay, POLL, |msg| {
                if let Some(fixed) = &session {
                    msg["session"] == fixed.as_str()
                        && (msg["type"] == "tunnel_joined"
                            || (msg["type"] == "error"
                                && matches!(msg["reason"].as_str(), Some("session" | "expired"))))
                } else {
                    msg["type"] == "tunnel_offer"
                }
            });
            let Ok(reply) = reply else { continue };
            if reply["type"] == "error" {
                // A restarted relay no longer owns the previous data ports.
                // Return to the short initial join interval until it does.
                workers.clear();
                continue;
            }
            let Some((id, port, ttl)) = offer(&reply) else {
                continue;
            };
            if workers.get(id).is_some_and(|w| w.port == port) {
                continue;
            }
            // Only a named re-join may replace a running session's socket.
            if session.is_some() {
                workers.remove(id);
            } else if workers.contains_key(id) || workers.len() >= MAX_WORKERS {
                continue;
            }
            let socket = if let Some(socket) = &local {
                socket.try_clone()
            } else {
                UdpSocket::bind(if target.is_ipv6() {
                    "[::1]:0"
                } else {
                    "127.0.0.1:0"
                })
            };
            let Ok(socket) = socket else { continue };
            if socket.set_read_timeout(Some(SOCKET_POLL)).is_err() {
                continue;
            }
            let stop = Arc::new(AtomicBool::new(false));
            let alive = stop.clone();
            let endpoint = SocketAddr::new(relay.ip(), port);
            if let Ok(thread) = std::thread::Builder::new()
                .spawn(move || forward_loop(endpoint, target, socket, alive, ttl))
            {
                workers.insert(
                    id.into(),
                    Forwarder {
                        port,
                        stop,
                        thread: Some(thread),
                    },
                );
            }
        }
        for worker in workers.values() {
            worker.stop.store(true, Ordering::Relaxed);
        }
    })?;
    Ok(TunnelHost {
        listen,
        stop,
        thread: Some(thread),
    })
}

fn offer(reply: &Value) -> Option<(&str, u16, Duration)> {
    let id = reply["session"].as_str()?;
    if id.is_empty()
        || id.len() > 96
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    {
        return None;
    }
    let port = u16::try_from(reply["peer_port"].as_u64()?).ok()?;
    let ttl = reply["ttl_seconds"].as_u64()?.min(600);
    (port > 0 && ttl > 0).then_some((id, port, Duration::from_secs(ttl)))
}

fn forward_loop(
    relay: SocketAddr,
    target: SocketAddr,
    local: UdpSocket,
    flag: Arc<AtomicBool>,
    ttl: Duration,
) {
    let Ok(data) = bind_like(relay) else { return };
    let _ = data.send_to(b"\0", relay);
    let deadline = Instant::now() + ttl;
    let mut last_keepalive = Instant::now();
    let mut buffer = [0u8; 4097];
    while !flag.load(Ordering::Relaxed) && Instant::now() < deadline {
        if last_keepalive.elapsed() >= RENEW_INTERVAL {
            let _ = data.send_to(b"\0", relay);
            last_keepalive = Instant::now();
        }
        if let Ok((size, from)) = data.recv_from(&mut buffer) {
            if from == relay && size > 1 && size < buffer.len() {
                let _ = local.send_to(&buffer[..size], target);
            }
        }
        if let Ok((size, from)) = local.recv_from(&mut buffer) {
            if from == target && size > 1 && size < buffer.len() {
                let _ = data.send_to(&buffer[..size], relay);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_configured_endpoint_can_complete_a_wait() {
        let control = UdpSocket::bind("127.0.0.1:0").unwrap();
        control.set_read_timeout(Some(SOCKET_POLL)).unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let expected = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = control.local_addr().unwrap();
        send_json(&first, &json!({"type":"test","value":1}), address).unwrap();
        send_json(&expected, &json!({"type":"test","value":2}), address).unwrap();
        let result = wait_for(
            &control,
            expected.local_addr().unwrap(),
            Duration::from_secs(1),
            |msg| msg["type"] == "test",
        )
        .unwrap();
        assert_eq!(result["value"], 2);
    }

    #[test]
    fn offers_must_have_a_bounded_name_valid_port_and_positive_lifetime() {
        let mut value = json!({"session":"good", "peer_port":12,"ttl_seconds":5000});
        assert_eq!(offer(&value), Some(("good", 12, Duration::from_secs(600))));
        value["session"] = json!("a".repeat(97));
        assert_eq!(offer(&value), None);
        value["session"] = json!("good");
        value["ttl_seconds"] = json!(0);
        assert_eq!(offer(&value), None);
        value["ttl_seconds"] = json!(5);
        value["peer_port"] = json!(65536);
        assert_eq!(offer(&value), None);
    }
}
