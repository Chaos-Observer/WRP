//! Datagram tunnel client/host forwarders for relaying QUIC through a
//! `wrp-zeroconf serve` relay session (`wrp-zero-config/1` §6.1).
//!
//! The relay allocates two ephemeral UDP ports per session: the initiator
//! sends to `client_port`, the peer sends to `peer_port`, and the relay
//! cross-forwards raw datagrams between the two learned source addresses.
//! Forwarders are intentionally opaque: QUIC TLS, certificate pinning and
//! enrollment checks stay end-to-end between the WRP client and host.
//!
//! Prototype scope: plain UDP forwarding with a per-session byte quota and
//! TTL; no extra encryption layer, statistics, or NAT rebinding support.

use crate::Result;
use serde_json::{json, Value};
use std::{
    io::ErrorKind,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const DEFAULT_QUOTA_BYTES: u64 = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const SOCKET_POLL: Duration = Duration::from_millis(5);

fn resolve_one(text: &str) -> Result<SocketAddr> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Ok(address);
    }
    text.to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("cannot resolve {text}").into())
}

fn bind_like(address: SocketAddr) -> Result<UdpSocket> {
    let bind = if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(SOCKET_POLL))?;
    Ok(socket)
}

fn send_json(socket: &UdpSocket, value: &Value, address: SocketAddr) -> Result<()> {
    socket.send_to(&serde_json::to_vec(value)?, address)?;
    Ok(())
}

fn wait_for<F>(socket: &UdpSocket, timeout: Duration, mut predicate: F) -> Result<Value>
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; 4096];
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((size, _)) if size > 0 && size <= buffer.len() => {
                if let Ok(value) = serde_json::from_slice::<Value>(&buffer[..size]) {
                    if predicate(&value) {
                        return Ok(value);
                    }
                }
            }
            Ok(_) => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err("timed out waiting for zero-config tunnel control reply".into())
}

fn attach(control: &UdpSocket, relay: SocketAddr, node_id: &str) -> Result<()> {
    send_json(
        control,
        &json!({"type": "attach", "node_id": node_id}),
        relay,
    )?;
    let reply = wait_for(control, CONTROL_TIMEOUT, |value| {
        (value["type"] == "attached" && value["node_id"] == node_id) || value["type"] == "error"
    })?;
    if reply["type"] == "attached" {
        Ok(())
    } else {
        Err(format!("tunnel attach failed: {}", reply["reason"]).into())
    }
}

/// Initiator-side forwarder: binds a local UDP socket, opens a relay tunnel
/// session and forwards datagrams between the local application and the relay.
pub struct TunnelClient {
    pub listen: SocketAddr,
    pub session: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for TunnelClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start an initiator-side tunnel forwarder.
///
/// `node_id` is attached to the relay as this client's identity, `peer` is the
/// node id used by the remote host-side forwarder, and `local_bind` is the
/// local address the WRP client should connect to (usually `127.0.0.1:0`).
fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    if getrandom::getrandom(&mut raw).is_err() {
        // Fall back to time-based entropy if the OS source fails.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        for (index, byte) in raw.iter_mut().enumerate() {
            *byte = (nanos >> (index % 8)) as u8;
        }
    }
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ephemeral_node_id(node_id: &str) -> String {
    let base: String = node_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "_.-".contains(*c))
        .take(20)
        .collect();
    let suffix = random_hex(4);
    if base.is_empty() {
        format!("t-{suffix}")
    } else {
        format!("{base}-{suffix}")
    }
}

pub fn start_client(
    relay: &str,
    node_id: &str,
    session: &str,
    peer: &str,
    quota_bytes: u64,
    local_bind: &str,
) -> Result<TunnelClient> {
    if node_id.is_empty() || peer.is_empty() || session.is_empty() {
        return Err("tunnel client requires node_id, session and peer".into());
    }
    let session = if session == "auto" {
        format!("auto-{}", random_hex(8))
    } else {
        session.to_owned()
    };
    let attach_id = ephemeral_node_id(node_id);
    let relay_address = resolve_one(relay)?;
    let control = bind_like(relay_address)?;
    attach(&control, relay_address, &attach_id)?;
    send_json(
        &control,
        &json!({
            "type": "tunnel_open",
            "session": session,
            "initiator": attach_id,
            "peer": peer,
            "quota_bytes": quota_bytes,
        }),
        relay_address,
    )?;
    let reply = wait_for(&control, CONTROL_TIMEOUT, |value| {
        (value["type"] == "tunnel_opened" && value["session"] == session.as_str())
            || value["type"] == "error"
    })?;
    if reply["type"] != "tunnel_opened" {
        return Err(format!("tunnel_open failed: {}", reply["reason"]).into());
    }
    let client_port = reply["client_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or("tunnel_opened is missing client_port")?;
    let relay_data = SocketAddr::new(relay_address.ip(), client_port);

    let local_address = resolve_one(local_bind)?;
    let local_socket = UdpSocket::bind(local_address)?;
    local_socket.set_read_timeout(Some(SOCKET_POLL))?;
    let listen = local_socket.local_addr()?;
    let relay_socket = bind_like(relay_address)?;
    // One-byte keepalive teaches the relay our relay-facing source address.
    let _ = relay_socket.send_to(b"\0", relay_data);

    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let mut app: Option<SocketAddr> = None;
        let mut buffer = [0u8; 4096];
        while !flag.load(Ordering::Relaxed) {
            if let Ok((size, from)) = local_socket.recv_from(&mut buffer) {
                if size > 1 && size <= buffer.len() {
                    app = Some(from);
                    let _ = relay_socket.send_to(&buffer[..size], relay_data);
                }
            }
            if let Ok((size, from)) = relay_socket.recv_from(&mut buffer) {
                if from == relay_data && size > 1 && size <= buffer.len() {
                    if let Some(app_address) = app {
                        let _ = local_socket.send_to(&buffer[..size], app_address);
                    }
                }
            }
        }
    });
    Ok(TunnelClient {
        listen,
        session,
        stop,
        thread: Some(thread),
    })
}

/// Host-side forwarder: attaches to the relay, joins an existing tunnel session
/// as the peer and forwards datagrams to a real WRP QUIC host target.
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

pub fn start_host_forwarder(
    relay: &str,
    node_id: &str,
    session: Option<&str>,
    target: &str,
    listen: &str,
) -> Result<TunnelHost> {
    if node_id.is_empty() {
        return Err("tunnel host requires node_id".into());
    }
    let relay_address = resolve_one(relay)?;
    let target_address = resolve_one(target)?;
    let control = bind_like(relay_address)?;
    attach(&control, relay_address, node_id)?;

    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();

    if let Some(session) = session {
        let local_address = resolve_one(listen)?;
        let local_socket = UdpSocket::bind(local_address)?;
        local_socket.set_read_timeout(Some(SOCKET_POLL))?;
        let listen = local_socket.local_addr()?;
        let session = session.to_owned();
        let node_id = node_id.to_owned();
        let thread = std::thread::spawn(move || {
            // The initiator may open the tunnel session after this forwarder
            // starts; retry the join until the relay reports the session.
            let peer_port = loop {
                if flag.load(Ordering::Relaxed) {
                    return;
                }
                let _ = send_json(
                    &control,
                    &json!({"type": "tunnel_join", "session": session, "node_id": node_id}),
                    relay_address,
                );
                let reply = wait_for(&control, Duration::from_millis(180), |value| {
                    (value["type"] == "tunnel_joined" && value["session"] == session.as_str())
                        || (value["type"] == "error" && value["session"] == session.as_str())
                });
                if let Ok(reply) = reply {
                    if reply["type"] == "tunnel_joined" {
                        if let Some(port) = reply["peer_port"]
                            .as_u64()
                            .and_then(|port| u16::try_from(port).ok())
                            .filter(|port| *port != 0)
                        {
                            break port;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(120));
            };
            forward_loop(relay_address, peer_port, target_address, local_socket, flag);
        });
        return Ok(TunnelHost {
            listen: Some(listen),
            stop,
            thread: Some(thread),
        });
    }

    // Listener mode: accept any tunnel session offered by the relay for this
    // node id. Each offered session gets its own local and relay sockets.
    let node = node_id.to_owned();
    send_json(
        &control,
        &json!({"type": "tunnel_listen", "node_id": node}),
        relay_address,
    )?;
    let reply = wait_for(&control, CONTROL_TIMEOUT, |value| {
        (value["type"] == "tunnel_listened" && value["node_id"] == node.as_str())
            || value["type"] == "error"
    })?;
    if reply["type"] != "tunnel_listened" {
        return Err(format!("tunnel_listen failed: {}", reply["reason"]).into());
    }
    let thread = std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            if let Ok(offer) = wait_for(&control, Duration::from_millis(150), |value| {
                value["type"] == "tunnel_offer"
            }) {
                if let Some(port) = offer["peer_port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port != 0)
                {
                    let alive = flag.clone();
                    std::thread::spawn(move || {
                        let local_bind = if target_address.is_ipv6() {
                            "[::1]:0"
                        } else {
                            "127.0.0.1:0"
                        };
                        let local_socket = match UdpSocket::bind(local_bind) {
                            Ok(socket) => socket,
                            Err(_) => return,
                        };
                        if local_socket.set_read_timeout(Some(SOCKET_POLL)).is_err() {
                            return;
                        }
                        forward_loop(relay_address, port, target_address, local_socket, alive);
                    });
                }
            }
        }
    });
    Ok(TunnelHost {
        listen: None,
        stop,
        thread: Some(thread),
    })
}

fn forward_loop(
    relay_address: SocketAddr,
    peer_port: u16,
    target_address: SocketAddr,
    local_socket: UdpSocket,
    flag: Arc<AtomicBool>,
) {
    let relay_data = SocketAddr::new(relay_address.ip(), peer_port);
    let relay_socket = match bind_like(relay_address) {
        Ok(socket) => socket,
        Err(_) => return,
    };
    let _ = relay_socket.send_to(b"\0", relay_data);
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut buffer = [0u8; 4096];
    while !flag.load(Ordering::Relaxed) && Instant::now() < deadline {
        if let Ok((size, from)) = relay_socket.recv_from(&mut buffer) {
            if from == relay_data && size > 1 && size <= buffer.len() {
                let _ = local_socket.send_to(&buffer[..size], target_address);
            }
        }
        if let Ok((size, _)) = local_socket.recv_from(&mut buffer) {
            if size > 1 && size <= buffer.len() {
                let _ = relay_socket.send_to(&buffer[..size], relay_data);
            }
        }
    }
}
