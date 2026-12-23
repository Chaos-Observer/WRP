//! End-to-end zero-config connectivity checks with real WRP QUIC world
//! processes: discovery-direct and relay-tunnel paths, plus signed node
//! publication and refresh.
//!
//! Loopback is used for local sockets; `allow_loopback` is enabled only in the
//! direct-path discovery config. This is loopback/single-machine evidence, not
//! public multi-host acceptance.
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use wrp_node::discovery;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wrp-zero-config-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn read_json_line(child: &mut Child) -> Value {
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line);
        let _ = sender.send((result, line));
    });
    let (result, line) = receiver
        .recv_timeout(Duration::from_secs(15))
        .expect("process output deadline");
    result.unwrap();
    serde_json::from_str(&line).unwrap_or_else(|_| panic!("not JSON: {line:?}"))
}

fn spawn_reader(binary: &str, args: &[&str]) -> (Process, Value) {
    let mut child = Command::new(binary)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = read_json_line(&mut child);
    (Process(child), line)
}

fn credentials(base: &Path, name: &str) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(base.join(format!("{name}.cert.der")), cert.der()).unwrap();
    std::fs::write(
        base.join(format!("{name}.key.der")),
        key_pair.serialize_der(),
    )
    .unwrap();
}

fn start_host(base: &Path) -> (Process, String) {
    let config = json!({
        "bind": "127.0.0.1:0",
        "world": vec![5; 32],
        "database": "world.sqlite",
        "certificate": "host.cert.der",
        "private_key": "host.key.der",
        "peers": [{"certificate": "client.cert.der", "actor": vec![1; 32]}],
    });
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-world-host"))
        .arg(base.join("host.json"))
        .current_dir(std::env::temp_dir())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = read_json_line(&mut child);
    assert_eq!(ready["ready"], true, "{ready}");
    (
        Process(child),
        ready["address"].as_str().unwrap().to_string(),
    )
}

fn write_client_config(base: &Path, server_address: &str) {
    let config = json!({
        "actor": vec![1; 32],
        "bind": "127.0.0.1:0",
        "server_address": server_address,
        "server_name": "localhost",
        "world": vec![5; 32],
        "certificate": "client.cert.der",
        "private_key": "client.key.der",
        "server_certificate": "host.cert.der",
    });
    std::fs::write(base.join("client.json"), config.to_string()).unwrap();
}

fn run_world_client(base: &Path, discovery: Option<&str>) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-world-client"));
    command
        .arg(base.join("client.json"))
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = discovery {
        command.arg(path);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"operation":[9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9],"request":"Describe"}"#)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn raw_lookup(server: &str, peer: &str) -> Value {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let request = json!({"type": "lookup", "peer": peer}).to_string();
    socket.send_to(request.as_bytes(), server).unwrap();
    let mut buffer = [0u8; 8192];
    let (size, _) = socket.recv_from(&mut buffer).unwrap();
    serde_json::from_slice(&buffer[..size]).unwrap()
}

#[test]
fn world_client_discovers_direct_candidate_and_describes_host() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);
    let host_port = host_address.rsplit(':').next().unwrap();

    let server_port = free_port();
    let server_address = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &["serve", "--listen", &server_address],
    );
    assert_eq!(listen["event"], "listening");

    let advertise = format!("127.0.0.1:{host_port}");
    let (_alice, ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "node",
            "--id",
            "alice",
            "--listen",
            "127.0.0.1:0",
            "--rendezvous",
            &server_address,
            "--advertise",
            &advertise,
        ],
    );
    assert_eq!(ready["event"], "ready", "{ready}");

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-direct.json");
    std::fs::write(
        &discovery_path,
        json!({
            "rendezvous": [server_address],
            "peer": "alice",
            "timeout_ms": 800,
            "allow_loopback": true,
        })
        .to_string(),
    )
    .unwrap();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}

#[test]
fn world_client_reaches_host_through_relay_tunnel_when_direct_is_unreachable() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let server_port = free_port();
    let server_address = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &["serve", "--listen", &server_address],
    );
    assert_eq!(listen["event"], "listening");

    let session = "e2e-tunnel-session";
    let (_tunnel_host, tunnel_ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "tunnel-host",
            "--id",
            "alice",
            "--relay",
            &server_address,
            "--session",
            session,
            "--target",
            &host_address,
            "--listen",
            "127.0.0.1:0",
        ],
    );
    assert_eq!(tunnel_ready["event"], "tunnel-host-ready", "{tunnel_ready}");

    // An unreachable private candidate forces the tunnel fallback path.
    std::fs::write(
        base.join("invite.json"),
        json!({
            "profile": "wrp-zero-config/1",
            "node_id": "alice",
            "candidates": [{
                "scope": "near-local",
                "address": "192.168.254.254",
                "port": "7810",
                "priority": "250",
                "generation": "1",
            }],
        })
        .to_string(),
    )
    .unwrap();
    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-tunnel.json");
    std::fs::write(
        &discovery_path,
        json!({
            "invite_file": "invite.json",
            "peer": "alice",
            "tunnel": {
                "relay": server_address,
                "node_id": "bob",
                "session": session,
            },
        })
        .to_string(),
    )
    .unwrap();

    // The unreachable direct candidate must be tried first; the success below
    // can only come through the relay tunnel listener.
    let started = Instant::now();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
    assert!(
        started.elapsed() < Duration::from_secs(12),
        "tunnel fallback took {:?}",
        started.elapsed()
    );
}

#[test]
fn signed_node_publishes_trusted_record_and_refreshes_sequence() {
    let directory = Directory::new();
    let base = &directory.0;
    let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    let server_port = free_port();
    let server_address = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &["serve", "--listen", &server_address, "--trust-key", public],
    );
    assert_eq!(listen["event"], "listening");

    let (_node, ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "node",
            "--signing-key",
            seed,
            "--listen",
            "127.0.0.1:0",
            "--rendezvous",
            &server_address,
            "--advertise",
            "192.168.1.50:7810",
            "--refresh-seconds",
            "1",
        ],
    );
    assert_eq!(ready["event"], "ready", "{ready}");
    assert_eq!(ready["signed"], true);
    assert_eq!(ready["node_id"], public);

    let discovery_path = base.join("discovery-signed.json");
    std::fs::write(
        &discovery_path,
        json!({
            "rendezvous": [server_address],
            "peer": public,
            "trusted_keys": [public],
            "timeout_ms": 800,
        })
        .to_string(),
    )
    .unwrap();
    let resolved = discovery::resolve(&discovery_path).unwrap();
    assert_eq!(
        resolved.addresses,
        vec!["192.168.1.50:7810".parse::<std::net::SocketAddr>().unwrap()]
    );

    let wrong_key_path = base.join("discovery-wrong-key.json");
    std::fs::write(
        &wrong_key_path,
        json!({
            "rendezvous": [server_address],
            "peer": public,
            "trusted_keys": ["ab".repeat(32)],
            "timeout_ms": 800,
        })
        .to_string(),
    )
    .unwrap();
    assert!(discovery::resolve(&wrong_key_path).is_err());

    let first = raw_lookup(&server_address, public);
    assert_eq!(first["type"], "record", "{first}");
    assert_eq!(first["seq"], "1");
    std::thread::sleep(Duration::from_millis(1500));
    let refreshed = raw_lookup(&server_address, public);
    assert_eq!(refreshed["type"], "record", "{refreshed}");
    let seq = refreshed["seq"].as_str().unwrap().parse::<u64>().unwrap();
    assert!(seq >= 2, "record sequence was not refreshed: {refreshed}");
}

#[test]
fn world_client_uses_tunnel_listener_with_auto_session_without_rendezvous() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let server_port = free_port();
    let server_address = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &["serve", "--listen", &server_address],
    );
    assert_eq!(listen["event"], "listening");

    let (_listener, ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "tunnel-host",
            "--id",
            "alice-tunnel",
            "--relay",
            &server_address,
            "--target",
            &host_address,
        ],
    );
    assert_eq!(ready["event"], "tunnel-host-ready", "{ready}");
    assert!(ready["listen"].is_null());

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-listener.json");
    std::fs::write(
        &discovery_path,
        json!({
            "peer": "alice",
            "tunnel": {
                "relay": server_address,
                "node_id": "bob",
                "session": "auto",
                "peer": "alice-tunnel",
            },
        })
        .to_string(),
    )
    .unwrap();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}

#[test]
fn unchanged_discovery_survives_either_relay_loss_and_fails_closed_when_both_stop() {
    fn relay(host: &str, peer: &str) -> ((Process, Process), String) {
        let (server, ready) = spawn_reader(
            env!("CARGO_BIN_EXE_wrp-zeroconf"),
            &["serve", "--listen", "127.0.0.1:0"],
        );
        assert_eq!(ready["event"], "listening");
        let address = format!("127.0.0.1:{}", ready["port"].as_u64().unwrap());
        let (listener, ready) = spawn_reader(
            env!("CARGO_BIN_EXE_wrp-zeroconf"),
            &[
                "tunnel-host",
                "--id",
                peer,
                "--relay",
                &address,
                "--target",
                host,
            ],
        );
        assert_eq!(ready["event"], "tunnel-host-ready");
        ((server, listener), address)
    }

    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host) = start_host(base);
    write_client_config(base, &host);
    for stop_primary in [true, false] {
        let (a, first) = relay(&host, "coast-a");
        let (b, second) = relay(&host, "coast-b");
        let path = base.join("discovery-pair.json");
        let config = json!({
            "tunnel": { "relay": first, "node_id": "observer", "session": "auto", "peer": "coast-a" },
            "standby_tunnel": { "relay": second, "node_id": "observer", "session": "auto", "peer": "coast-b" }
        }).to_string();
        std::fs::write(&path, &config).unwrap();
        let resolved = discovery::resolve(&path).unwrap();
        assert_eq!(resolved.addresses.len(), 2);
        assert_ne!(resolved.addresses[0], resolved.addresses[1]);
        drop(resolved);
        let (lost, survivor) = if stop_primary { (a, b) } else { (b, a) };
        drop(lost);
        let reply = run_world_client(base, Some(path.to_str().unwrap()));
        assert!(reply.get("Description").is_some(), "{reply}");
        drop(survivor);
        let error = discovery::resolve(&path).err().expect("two absent relays");
        assert_eq!(
            error.to_string(),
            "no configured tunnel could be established"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), config);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn world_client_reaches_host_through_standard_turn_allocation() {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    struct TurnAuth {
        keys: HashMap<String, Vec<u8>>,
    }
    impl turn::auth::AuthHandler for TurnAuth {
        fn auth_handle(
            &self,
            username: &str,
            _realm: &str,
            _src_addr: SocketAddr,
        ) -> std::result::Result<Vec<u8>, turn::Error> {
            self.keys
                .get(username)
                .cloned()
                .ok_or(turn::Error::ErrFakeErr)
        }
    }

    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let realm = "wrp-test";
    let username = "turn-user";
    let password = "turn-pass";
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let turn_address = listener.local_addr().unwrap();
    let mut keys = HashMap::new();
    keys.insert(
        username.to_owned(),
        turn::auth::generate_auth_key(username, realm, password),
    );
    let _turn_server = turn::server::Server::new(turn::server::config::ServerConfig {
        conn_configs: vec![turn::server::config::ConnConfig {
            conn: Arc::new(listener),
            relay_addr_generator: Box::new(
                turn::relay::relay_static::RelayAddressGeneratorStatic {
                    relay_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    address: "127.0.0.1".to_owned(),
                    net: Arc::new(util::vnet::net::Net::new(None)),
                },
            ),
        }],
        realm: realm.to_owned(),
        auth_handler: Arc::new(TurnAuth { keys }),
        channel_bind_timeout: std::time::Duration::from_secs(0),
        alloc_close_notify: None,
    })
    .await
    .unwrap();

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-turn.json");
    std::fs::write(
        &discovery_path,
        json!({
            "peer": "alice",
            "turn": {
                "server": turn_address.to_string(),
                "username": username,
                "password": password,
                "realm": realm,
                "peer_address": host_address,
            },
        })
        .to_string(),
    )
    .unwrap();
    let resolved = discovery::resolve(&discovery_path).unwrap();
    assert_eq!(resolved.addresses.len(), 1);
    assert!(resolved.addresses[0].ip().is_loopback());
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}

#[test]
fn world_client_reaches_host_through_turn_server_cli() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let username = "turn-user";
    let password = "turn-pass";
    let realm = "wrp-test";
    let (_turn_server, listening) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "turn-server",
            "--listen",
            "127.0.0.1:0",
            "--public-ip",
            "127.0.0.1",
            "--realm",
            realm,
            "--user",
            &format!("{username}={password}"),
        ],
    );
    assert_eq!(listening["event"], "turn-listening", "{listening}");
    let turn_address = listening["listen"].as_str().unwrap().to_string();

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-turn-cli.json");
    std::fs::write(
        &discovery_path,
        json!({
            "peer": "alice",
            "turn": {
                "server": turn_address,
                "username": username,
                "password": password,
                "realm": realm,
                "peer_address": host_address,
            },
        })
        .to_string(),
    )
    .unwrap();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}

#[test]
fn world_client_reaches_nat_host_via_dual_turn_allocations() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let username = "turn-user";
    let password = "turn-pass";
    let realm = "wrp-test";
    let (_turn_server, listening) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "turn-server",
            "--listen",
            "127.0.0.1:0",
            "--public-ip",
            "127.0.0.1",
            "--realm",
            realm,
            "--user",
            &format!("{username}={password}"),
        ],
    );
    assert_eq!(listening["event"], "turn-listening", "{listening}");
    let turn_address = listening["listen"].as_str().unwrap().to_string();

    let (_turn_host, host_ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "turn-host",
            "--server",
            &turn_address,
            "--username",
            username,
            "--password",
            password,
            "--realm",
            realm,
            "--target",
            &host_address,
        ],
    );
    assert_eq!(host_ready["event"], "turn-host-ready", "{host_ready}");
    let relayed = host_ready["relayed"].as_str().unwrap().to_string();
    assert_ne!(relayed, host_address);

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-dual-turn.json");
    std::fs::write(
        &discovery_path,
        json!({
            "peer": "alice",
            "turn": {
                "server": turn_address,
                "username": username,
                "password": password,
                "realm": realm,
                "peer_address": relayed,
            },
        })
        .to_string(),
    )
    .unwrap();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}

#[test]
fn cross_turn_allocations_negotiate_permission_via_rendezvous() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let (_host, host_address) = start_host(base);

    let serve_port = free_port();
    let serve_address = format!("127.0.0.1:{serve_port}");
    let (_serve, listening) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &["serve", "--listen", &serve_address],
    );
    assert_eq!(listening["event"], "listening", "{listening}");

    let username = "turn-user";
    let password = "turn-pass";
    let realm = "wrp-test";
    let mut servers = Vec::new();
    for public_ip in ["127.0.0.2", "127.0.0.3"] {
        let (server, ready) = spawn_reader(
            env!("CARGO_BIN_EXE_wrp-zeroconf"),
            &[
                "turn-server",
                "--listen",
                &format!("{public_ip}:0"),
                "--public-ip",
                public_ip,
                "--relay-bind",
                public_ip,
                "--realm",
                realm,
                "--user",
                &format!("{username}={password}"),
            ],
        );
        assert_eq!(ready["event"], "turn-listening", "{ready}");
        servers.push((server, ready["listen"].as_str().unwrap().to_string()));
    }
    let turn_host_server = servers[0].1.clone();
    let turn_client_server = servers[1].1.clone();

    let (_turn_host, host_ready) = spawn_reader(
        env!("CARGO_BIN_EXE_wrp-zeroconf"),
        &[
            "turn-host",
            "--server",
            &turn_host_server,
            "--username",
            username,
            "--password",
            password,
            "--realm",
            realm,
            "--target",
            &host_address,
            "--rendezvous",
            &serve_address,
            "--id",
            "alice",
        ],
    );
    assert_eq!(host_ready["event"], "turn-host-ready", "{host_ready}");
    assert_eq!(host_ready["control"], serve_address);
    let relayed = host_ready["relayed"].as_str().unwrap().to_string();
    assert!(relayed.starts_with("127.0.0.2:"), "{relayed}");

    write_client_config(base, &host_address);
    let discovery_path = base.join("discovery-cross-turn.json");
    std::fs::write(
        &discovery_path,
        json!({
            "rendezvous": [serve_address],
            "peer": "alice",
            "timeout_ms": 150,
            "turn": {
                "server": turn_client_server,
                "username": username,
                "password": password,
                "realm": realm,
                "host_id": "alice",
                "peer_address": relayed,
            },
        })
        .to_string(),
    )
    .unwrap();
    let reply = run_world_client(base, Some(discovery_path.to_str().unwrap()));
    assert!(reply.get("Description").is_some(), "{reply}");
}
