use super::{ACTORS, CLIENT, NO_QUORUM, PROFILE, REPLICA, REPLICA_PROFILE};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub struct Directory(pub PathBuf);
impl Directory {
    pub fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "wrp-quorum-client-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub struct Host(Child);
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub fn credentials(base: &Path, name: &str) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(base.join(format!("{name}.cert.der")), cert.der()).unwrap();
    std::fs::write(
        base.join(format!("{name}.key.der")),
        key_pair.serialize_der(),
    )
    .unwrap();
}
pub fn start(base: &Path, id: u64, initialize: bool) -> (Host, String) {
    let mut command = Command::new(REPLICA);
    command.arg(base.join(format!("member-{id}.json")));
    if initialize {
        command.arg("--initialize");
    }
    let mut child = command
        .current_dir(std::env::temp_dir())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });
    let host = Host(child);
    let line = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("replica listener deadline");
    let ready: Value = serde_json::from_str(&line).expect("replica readiness JSON");
    assert_eq!(ready["readiness"], "listeners_bound");
    assert_eq!(ready["replica_profile"], REPLICA_PROFILE);
    assert_eq!(ready["enrollment_policy"].as_array().unwrap().len(), 32);
    std::fs::write(
        base.join(format!("policy-{id}.json")),
        ready["enrollment_policy"].to_string(),
    )
    .unwrap();
    (host, ready["client_address"].as_str().unwrap().into())
}
pub fn configure_clients(base: &Path, id: u64, address: &str) {
    for actor in 1..=ACTORS {
        let c = json!({"actor":vec![actor;32],"bind":"[::1]:0","server_address":address,"server_name":"localhost","world":vec![9;32],
            "certificate":format!("user-{actor}.cert.der"),"private_key":format!("user-{actor}.key.der"),"server_certificate":format!("voter-{id}.cert.der")});
        let mut c = c;
        c["replica_group"] = json!({"host_profile":PROFILE,"enrollment_policy":serde_json::from_slice::<Value>(&std::fs::read(base.join(format!("policy-{id}.json"))).unwrap()).unwrap(),"alternates":[]});
        std::fs::write(
            base.join(format!("client-{id}-{actor}.json")),
            c.to_string(),
        )
        .unwrap();
    }
}
pub fn client(base: &Path, id: u64, actor: u8, input: Value) -> Value {
    client_with(base, id, actor, input, None)
}

pub fn client_with(base: &Path, id: u64, actor: u8, input: Value, journal: Option<&Path>) -> Value {
    let mut command = Command::new(CLIENT);
    command.arg(base.join(format!("client-{id}-{actor}.json")));
    if let Some(path) = journal {
        command.arg("--journal").arg(path);
    }
    let mut child = command
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        if error["error"] == NO_QUORUM {
            return json!("Unavailable");
        }
    }
    assert!(
        output.status.success(),
        "client failed {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout).unwrap()
}
