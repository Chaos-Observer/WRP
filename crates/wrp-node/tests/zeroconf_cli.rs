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

// Public RFC 8032 example 1. Never use these fixtures for a live deployment.
const EXAMPLE_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const EXAMPLE_NODE: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[path = "zeroconf_cli/directory.rs"]
mod directory;
#[path = "zeroconf_cli/private_input.rs"]
mod private_input;
#[path = "zeroconf_cli/publisher.rs"]
mod publisher;
#[path = "zeroconf_cli/relay.rs"]
mod relay;
