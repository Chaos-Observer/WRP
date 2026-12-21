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
