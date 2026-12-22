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
    let mut child = Command::new(bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let first = read_json_line(&mut child);
    (Process(child), first)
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
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let request = json!({"type": "lookup", "peer": peer}).to_string();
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
        &rendezvous,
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
