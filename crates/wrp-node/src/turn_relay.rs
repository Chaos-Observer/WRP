//! Standard TURN (RFC 8656) relay adapter for the zero-config transport.
//!
//! A `TurnForwarder` binds a local UDP socket for the WRP QUIC client, uses
//! the `turn` crate to allocate a relayed transport address on a TURN server
//! with long-term credentials (MESSAGE-INTEGRITY), and forwards opaque
//! datagrams between the local application socket and the configured peer
//! through that allocation. TLS, certificate pinning and application frames
//! remain end-to-end between WRP peers.
//!
//! Scope: client-side allocation against a TURN server; the peer target must
//! be reachable by the TURN server (public/relayed address). Dual-allocation
//! TURN-to-TURN signaling is not part of this adapter yet. Credentials are
//! held only in memory and never logged.

use crate::Result;
use std::{
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::JoinHandle,
    time::Duration,
};
use util::Conn as _;

const DEFAULT_SOFTWARE: &str = "wrp-zero-config/1";
const SETUP_TIMEOUT: Duration = Duration::from_secs(8);

fn resolve_one(text: &str) -> Result<SocketAddr> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Ok(address);
    }
    text.to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("cannot resolve {text}").into())
}

/// Local forwarder backed by a TURN allocation. Dropping it stops the task and
/// closes the allocation.
pub struct TurnForwarder {
    pub listen: SocketAddr,
    pub relayed: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for TurnForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start a TURN client forwarder.
///
/// `server` is the TURN `HOST:PORT`, `peer` is the `HOST:PORT` the relayed
/// transport address sends datagrams to, and `local_bind` is the local
/// application-facing UDP socket address (for example `127.0.0.1:0`).
#[allow(clippy::too_many_arguments)]
pub fn start_forwarder(
    server: &str,
    username: &str,
    password: &str,
    realm: &str,
    software: &str,
    peer: &str,
    local_bind: &str,
) -> Result<TurnForwarder> {
    if server.is_empty()
        || username.is_empty()
        || password.is_empty()
        || realm.is_empty()
        || peer.is_empty()
    {
        return Err("turn adapter requires server, username, password, realm and peer".into());
    }
    let server_address = resolve_one(server)?;
    let server_text = server_address.to_string();
    let peer_address = resolve_one(peer)?;
    let local_address = resolve_one(local_bind)?;
    let local_socket = UdpSocket::bind(local_address)?;
    local_socket.set_nonblocking(true)?;
    let listen = local_socket.local_addr()?;
    let software = if software.is_empty() {
        DEFAULT_SOFTWARE.to_owned()
    } else {
        software.to_owned()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let (ready_tx, ready_rx) = mpsc::sync_channel::<std::result::Result<SocketAddr, String>>(1);
    let username_owned = username.to_owned();
    let password_owned = password.to_owned();
    let realm_owned = realm.to_owned();

    let thread = std::thread::Builder::new()
        .name("wrp-turn-forwarder".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready_tx.send(Err(format!("turn runtime: {error}")));
                    return;
                }
            };
            runtime.block_on(async move {
                let setup = async {
                    let local = tokio::net::UdpSocket::from_std(local_socket)
                        .map_err(|error| format!("turn local socket: {error}"))?;
                    let base_bind = if server_address.is_ipv6() {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let base = tokio::net::UdpSocket::bind(base_bind)
                        .await
                        .map_err(|error| format!("turn base socket: {error}"))?;
                    let config = turn::client::ClientConfig {
                        stun_serv_addr: server_text.clone(),
                        turn_serv_addr: server_text.clone(),
                        username: username_owned,
                        password: password_owned,
                        realm: realm_owned,
                        software,
                        rto_in_ms: 0,
                        conn: Arc::new(base),
                        vnet: None,
                    };
                    let client = turn::client::Client::new(config)
                        .await
                        .map_err(|error| format!("turn client: {error}"))?;
                    client
                        .listen()
                        .await
                        .map_err(|error| format!("turn listen: {error}"))?;
                    let relay = client
                        .allocate()
                        .await
                        .map_err(|error| format!("turn allocate: {error}"))?;
                    let relayed = relay
                        .local_addr()
                        .map_err(|error| format!("turn relayed address: {error}"))?;
                    Ok::<_, String>((client, relay, local, relayed))
                }
                .await;
                let (client, relay, local, relayed) = match setup {
                    Ok(setup) => setup,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(relayed));
                let mut local_buffer = [0u8; 4096];
                let mut relay_buffer = [0u8; 4096];
                let mut app: Option<SocketAddr> = None;
                while !flag.load(Ordering::Relaxed) {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        received = local.recv_from(&mut local_buffer) => {
                            match received {
                                Ok((size, from)) if size > 0 => {
                                    app = Some(from);
                                    let _ = relay.send_to(&local_buffer[..size], peer_address).await;
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                        received = relay.recv_from(&mut relay_buffer) => {
                            match received {
                                Ok((size, from)) => {
                                    if size > 0 && from == peer_address {
                                        if let Some(app_address) = app {
                                            let _ = local.send_to(&relay_buffer[..size], app_address).await;
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                let _ = client.close().await;
            });
        })
        .map_err(|error| format!("turn thread: {error}"))?;

    match ready_rx.recv_timeout(SETUP_TIMEOUT) {
        Ok(Ok(relayed)) => Ok(TurnForwarder {
            listen,
            relayed: Some(relayed),
            stop,
            thread: Some(thread),
        }),
        Ok(Err(error)) => {
            stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            Err(format!("turn forwarder: {error}").into())
        }
        Err(error) => {
            stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            Err(format!("turn forwarder setup timed out: {error}").into())
        }
    }
}
