//! Process-level checks for the Rust `wrp-zeroconf` server and node CLI.
//! Scope: loopback UDP prototype paths; not public-network or TLS/QUIC evidence.
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader},
    net::UdpSocket,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wrp-zeroconf")
}

fn free_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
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
        .recv_timeout(Duration::from_secs(10))
        .expect("process output deadline");
    result.unwrap();
    serde_json::from_str(&line).unwrap()
}

fn spawn_reader(args: &[&str]) -> (Process, Value) {
    let child = Command::new(bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut process = Process(child);
    let first = read_json_line(&mut process.0);
    (process, first)
}

fn run_sender(args: &[&str]) -> (bool, Value) {
    let output = Command::new(bin()).args(args).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().last().unwrap_or("{}");
    (output.status.success(), serde_json::from_str(line).unwrap())
}

#[test]
fn rust_server_and_nodes_cover_direct_relay_and_invite() {
    let server_port = free_port();
    let server_addr = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(&["serve", "--listen", &server_addr]);
    assert_eq!(listen["event"], "listening");
    assert_eq!(listen["port"], json!(server_port));

    let (alice, ready) = spawn_reader(&[
        "node",
        "--id",
        "alice",
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &server_addr,
    ]);
    assert_eq!(ready["event"], "ready");
    let invite = ready["invite"].clone();

    let (ok, direct) = run_sender(&[
        "node",
        "--id",
        "bob",
        "--rendezvous",
        &server_addr,
        "--peer",
        "alice",
        "--text",
        "hello",
    ]);
    assert!(ok, "{direct}");
    assert_eq!(direct["status"], "ok");
    assert_eq!(direct["path"], "direct");
    assert_eq!(direct["result"]["value"], "alice:hello");

    let invite_arg = invite.to_string();
    let (ok, invited) = run_sender(&[
        "node",
        "--id",
        "bob-invite",
        "--peer-invite",
        &invite_arg,
        "--text",
        "invite",
    ]);
    assert!(ok, "{invited}");
    assert_eq!(invited["status"], "ok");
    assert_eq!(invited["mode"], "invite");

    drop(alice);
    let relay_addr = format!("127.0.0.1:{}", free_port());
    let (_relay_only, relay_ready) = spawn_reader(&[
        "node",
        "--id",
        "relay-alice",
        "--listen",
        &relay_addr,
        "--rendezvous",
        &server_addr,
        "--no-direct",
    ]);
    assert_eq!(relay_ready["event"], "ready");
    let (ok, relayed) = run_sender(&[
        "node",
        "--id",
        "bob-relay",
        "--rendezvous",
        &server_addr,
        "--peer",
        "relay-alice",
        "--text",
        "relay",
    ]);
    assert!(ok, "{relayed}");
    assert_eq!(relayed["status"], "ok");
    assert_eq!(relayed["path"], "relay");
    assert_eq!(relayed["result"]["value"], "relay-alice:relay");
}

#[test]
fn rust_server_revocation_removes_lookup_record() {
    let server_port = free_port();
    let server_addr = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(&["serve", "--listen", &server_addr]);
    assert_eq!(listen["event"], "listening");

    let port = free_port();
    let listen_addr = format!("127.0.0.1:{port}");
    let output = Command::new(bin())
        .args([
            "node",
            "--id",
            "revokable",
            "--listen",
            &listen_addr,
            "--rendezvous",
            &server_addr,
            "--revoke",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["event"], "revoke");
    assert_eq!(lines.last().unwrap()["reply"]["type"], "revoked");
    let (ok, missing) = run_sender(&[
        "node",
        "--id",
        "bob",
        "--rendezvous",
        &server_addr,
        "--peer",
        "revokable",
        "--text",
        "x",
    ]);
    assert!(!ok);
    assert_eq!(missing["error"], "peer not found");
}

fn raw_lookup(server: &str, peer: &str) -> Value {
    directory_request(server, json!({"type": "lookup", "peer": peer}))
}

fn directory_request(server: &str, msg: Value) -> Value {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let request = msg.to_string();
    socket.send_to(request.as_bytes(), server).unwrap();
    let mut buffer = [0u8; 8192];
    let (size, _) = socket.recv_from(&mut buffer).unwrap();
    serde_json::from_slice(&buffer[..size]).unwrap()
}

#[test]
fn signed_revocation_propagates_to_peer_server_and_survives_restart() {
    let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let dir = std::env::temp_dir().join(format!(
        "wrp-zeroconf-propagation-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store_a = dir.join("a.json").to_string_lossy().to_string();
    let store_b = dir.join("b.json").to_string_lossy().to_string();

    let port_a = free_port();
    let port_b = free_port();
    let addr_a = format!("127.0.0.1:{port_a}");
    let addr_b = format!("127.0.0.1:{port_b}");
    let rendezvous = format!("{addr_a},{addr_b}");
    let (_server_a, listen_a) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_a,
        "--trust-key",
        public,
        "--revocation-store",
        &store_a,
        "--propagate-to",
        &addr_b,
    ]);
    assert_eq!(listen_a["event"], "listening");
    let (server_b, listen_b) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_b,
        "--trust-key",
        public,
        "--revocation-store",
        &store_b,
    ]);
    assert_eq!(listen_b["event"], "listening");

    let (_publisher, ready) = spawn_reader(&[
        "node",
        "--signing-key",
        seed,
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &rendezvous,
        "--advertise",
        "192.168.1.60:7810",
    ]);
    assert_eq!(ready["event"], "ready", "{ready}");
    assert_eq!(ready["node_id"], public);
    assert_eq!(raw_lookup(&addr_a, public)["type"], "record");
    assert_eq!(raw_lookup(&addr_b, public)["type"], "record");

    let (ok, revoked) = run_sender(&[
        "node",
        "--signing-key",
        seed,
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &addr_a,
        "--advertise",
        "192.168.1.60:7810",
        "--revoke",
        "--revoke-seq",
        "1",
    ]);
    assert!(ok, "{revoked}");
    assert_eq!(revoked["event"], "revoke");
    assert_eq!(revoked["reply"]["type"], "revoked");

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut propagated = false;
    while std::time::Instant::now() < deadline {
        let reply = raw_lookup(&addr_b, public);
        if reply["type"] == "not_found" {
            propagated = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(propagated, "revocation did not reach peer server");

    drop(server_b);
    let (_restarted_b, listen_b2) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_b,
        "--trust-key",
        public,
        "--revocation-store",
        &store_b,
    ]);
    assert_eq!(listen_b2["event"], "listening");
    assert_eq!(raw_lookup(&addr_b, public)["type"], "not_found");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn records_survive_restart_and_stun_probe_reports_mapping() {
    let dir = std::env::temp_dir().join(format!("wrp-zeroconf-records-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.json");
    let store_text = store.to_str().unwrap().to_owned();

    {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let (_server, listen) =
            spawn_reader(&["serve", "--listen", &addr, "--records-store", &store_text]);
        assert_eq!(listen["event"], "listening");
        let (node, ready) = spawn_reader(&[
            "node",
            "--id",
            "alice",
            "--listen",
            "127.0.0.1:0",
            "--rendezvous",
            &addr,
            "--no-direct",
            "--advertise",
            "192.168.1.50:7810",
        ]);
        assert_eq!(ready["event"], "ready");
        drop(node);
    }
    assert!(store.is_file(), "records store was not written");

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let (_server, listen) =
        spawn_reader(&["serve", "--listen", &addr, "--records-store", &store_text]);
    assert_eq!(listen["event"], "listening");
    let record = raw_lookup(&addr, "alice");
    assert_eq!(record["type"], "record");
    assert_eq!(record["node_id"], "alice");
    assert_eq!(record["candidates"][0]["address"], "192.168.1.50");

    let (ok, mapping) = run_sender(&["stun-probe", "--server", &addr, "--timeout-ms", "1000"]);
    assert!(ok, "{mapping}");
    assert_eq!(mapping["event"], "stun-mapping");
    assert_eq!(mapping["ip"], "127.0.0.1");
    assert!(mapping["port"].as_u64().unwrap() > 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn turn_server_writes_auth_audit_log() {
    let dir = std::env::temp_dir().join(format!("wrp-turn-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("turn-audit.jsonl");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let (_server, listening) = spawn_reader(&[
        "turn-server",
        "--listen",
        &addr,
        "--public-ip",
        "127.0.0.1",
        "--realm",
        "wrp-test",
        "--user",
        "turn-user=turn-pass",
        "--audit-log",
        audit.to_str().unwrap(),
    ]);
    assert_eq!(listening["event"], "turn-listening", "{listening}");
    let (_host, ready) = spawn_reader(&[
        "turn-host",
        "--server",
        &addr,
        "--username",
        "turn-user",
        "--password",
        "turn-pass",
        "--realm",
        "wrp-test",
        "--target",
        "127.0.0.1:9",
    ]);
    assert_eq!(ready["event"], "turn-host-ready", "{ready}");
    let mut content = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        content = std::fs::read_to_string(&audit).unwrap_or_default();
        if content.contains("\"event\":\"turn-auth\"") {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(content.contains("\"event\":\"turn-auth\""), "{content}");
    assert!(content.contains("\"ok\":true"), "{content}");
    assert!(content.contains("\"username\":\"turn-user\""), "{content}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_records_store_refuses_startup() {
    let dir = std::env::temp_dir().join(format!("wrp-corrupt-records-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.json");
    std::fs::write(&store, b"{\"records\":{\"bad\":{}}}").unwrap();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let output = Command::new(bin())
        .args([
            "serve",
            "--listen",
            &addr,
            "--records-store",
            store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("record store"),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).trim().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

// Public RFC 8032 example 1. Never use these fixtures for a live deployment.
const EXAMPLE_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const EXAMPLE_NODE: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn publish(addr: &str, sequence: &str, candidate: &str) -> Process {
    let (process, ready) = spawn_reader(&[
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--rendezvous",
        addr,
        "--advertise",
        candidate,
        "--no-direct",
        "--sequence",
        sequence,
        "--refresh-seconds",
        "0",
    ]);
    assert_eq!(ready["signed"], true);
    assert_eq!(ready["node_id"], EXAMPLE_NODE);
    process
}

fn withdraw_at(addr: &str, sequence: &str) -> (bool, Value) {
    run_sender(&[
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--rendezvous",
        addr,
        "--revoke",
        "--revoke-seq",
        sequence,
    ])
}

#[test]
fn signed_route_floor_survives_records_only_restart_and_network_change() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("directory.json");
    let start = || {
        spawn_reader(&[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--records-store",
            path.to_str().unwrap(),
            "--trust-key",
            EXAMPLE_NODE,
        ])
    };
    let (server, ready) = start();
    let addr = ready["listen"].as_str().unwrap();
    let publisher = publish(addr, "7", "192.168.1.60:7810");
    let old = raw_lookup(addr, EXAMPLE_NODE);
    assert_eq!(old["seq"], "7");
    let legacy = directory_request(
        addr,
        json!({"type":"revoke","advertisement":old["advertisement"]}),
    );
    assert_eq!(legacy["reason"], "forbidden");
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE), old);
    drop(publisher);
    let (ok, revoked) = withdraw_at(addr, "7");
    assert!(ok, "{revoked}");
    assert_eq!(revoked["complete"], true);
    drop(server);
    let (_server, ready) = start();
    let addr = ready["listen"].as_str().unwrap();
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["type"], "not_found");
    let replay = directory_request(
        addr,
        json!({"type":"register","advertisement":old["advertisement"]}),
    );
    assert_eq!(replay["reason"], "revoked");
    let _next = publish(addr, "8", "192.168.1.61:7820");
    let new_record = raw_lookup(addr, EXAMPLE_NODE);
    assert_eq!(new_record["seq"], "8");
    assert_eq!(new_record["candidates"][0]["port"], "7820");
    for seq in ["6", "7"] {
        assert!(withdraw_at(addr, seq).0);
        assert_eq!(raw_lookup(addr, EXAMPLE_NODE), new_record);
    }
}

#[test]
fn offline_directory_has_partial_ack_and_can_retry_the_same_withdrawal() {
    let (_server, ready) = spawn_reader(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trust-key",
        EXAMPLE_NODE,
    ]);
    let addr = ready["listen"].as_str().unwrap();
    let offline = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = offline.local_addr().unwrap().to_string();
    let both = format!("{addr},{addr},{second}");
    let (ok, partial) = withdraw_at(&both, "12");
    assert!(!ok);
    assert_eq!(partial["complete"], false);
    assert_eq!(partial["confirmed"], 1);
    assert_eq!(partial["directories"], 2);
    drop(offline);
    let (_second, _) = spawn_reader(&["serve", "--listen", &second, "--trust-key", EXAMPLE_NODE]);
    let (ok, retry) = withdraw_at(&both, "12");
    assert!(ok, "{retry}");
    assert_eq!(retry["complete"], true);
    assert_eq!(retry["confirmed"], 2);
}

#[test]
fn failed_snapshot_does_not_acknowledge_or_publish_a_change() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("absent").join("records.json");
    let (_server, ready) = spawn_reader(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--records-store",
        path.to_str().unwrap(),
        "--trust-key",
        EXAMPLE_NODE,
    ]);
    let addr = ready["listen"].as_str().unwrap();
    let (ok, failed) = withdraw_at(addr, "2");
    assert!(!ok);
    assert_eq!(failed["reply"]["reason"], "storage");
    assert_eq!(failed["confirmed"], 0);
    std::fs::create_dir(path.parent().unwrap()).unwrap();
    let _node = publish(addr, "1", "192.168.1.62:7810");
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["seq"], "1");
    assert!(withdraw_at(addr, "2").0);
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["type"], "not_found");
}

fn exchange_through_tunnel(relay: &str, peer: &str, session: &str, target: &UdpSocket) {
    use wrp_node::tunnel::{start_client, DEFAULT_QUOTA_BYTES};
    let deadline = std::time::Instant::now() + Duration::from_secs(17);
    let forwarder = loop {
        match start_client(
            relay,
            "sender",
            session,
            peer,
            DEFAULT_QUOTA_BYTES,
            "127.0.0.1:0",
        ) {
            Ok(client) => break client,
            Err(e) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{peer} did not reattach: {e}"
                );
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    };
    let app = UdpSocket::bind("127.0.0.1:0").unwrap();
    app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    target
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut buffer = [0; 512];
    // Retry an opaque test datagram while a fixed listener is joining.
    loop {
        app.send_to(b"ping", forwarder.listen).unwrap();
        if let Ok((size, source)) = target.recv_from(&mut buffer) {
            assert_eq!(&buffer[..size], b"ping");
            target.send_to(b"pong", source).unwrap();
            let (size, _) = app.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], b"pong");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{peer} forwarding deadline"
        );
    }
}

#[test]
fn live_hosts_and_a_responder_recover_after_relay_restart_without_republishing() {
    use wrp_node::tunnel::start_host_forwarder;
    let (relay, listening) = spawn_reader(&["serve", "--listen", "127.0.0.1:0"]);
    let addr = listening["listen"].as_str().unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let destination = target.local_addr().unwrap().to_string();
    let _auto = start_host_forwarder(addr, "auto-host", None, &destination, "127.0.0.1:0").unwrap();
    let _fixed = start_host_forwarder(
        addr,
        "fixed-host",
        Some("named"),
        &destination,
        "127.0.0.1:0",
    )
    .unwrap();
    let (_responder, ready) = spawn_reader(&[
        "node",
        "--id",
        "responder",
        "--rendezvous",
        addr,
        "--no-direct",
        "--refresh-seconds",
        "0",
    ]);
    exchange_through_tunnel(addr, "auto-host", "auto", &target);
    exchange_through_tunnel(addr, "fixed-host", "named", &target);
    drop(relay);
    let (_again, _) = spawn_reader(&["serve", "--listen", addr]);
    exchange_through_tunnel(addr, "auto-host", "auto", &target);
    exchange_through_tunnel(addr, "fixed-host", "named", &target);
    assert_eq!(raw_lookup(addr, "responder")["type"], "not_found");
    let (ok, result) = run_sender(&[
        "node",
        "--id",
        "returning",
        "--peer-invite",
        &ready["invite"].to_string(),
        "--text",
        "reconnected",
    ]);
    assert!(ok, "{result}");
    assert_eq!(result["path"], "relay");
    assert_eq!(result["result"]["value"], "responder:reconnected");
}
