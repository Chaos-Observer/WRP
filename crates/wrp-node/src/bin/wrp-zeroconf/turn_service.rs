//! TURN server and host forwarding lifecycle.
use crate::args::{TurnHostArgs, TurnServerArgs};
use crate::common::{
    epoch_seconds, resolve_socket, valid_id_str, MAX_CONTROL_BYTES, PROFILE,
    TURN_CONTROL_LEASE_SECONDS,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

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

pub(super) fn run_turn_server(args: &TurnServerArgs) -> Result<(), String> {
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

pub(super) fn run_turn_host(args: &TurnHostArgs) -> Result<(), String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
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
}
