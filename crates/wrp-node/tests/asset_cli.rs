//! Independent OS processes on one machine, real IPv6 UDP and TLS.
//! This test supplies no physical-host or public-network acceptance evidence.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "wrp-asset-replica-cli-{}-{}",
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
struct Host(Child);
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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
fn start(base: &Path, id: u64, initialize: bool) -> (Host, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-asset-replica"));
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
    assert_eq!(ready["replica_profile"], "wrp-assets-raft-quic-alpha/1");
    assert_eq!(ready["enrollment_policy"].as_array().unwrap().len(), 32);
    std::fs::write(
        base.join(format!("policy-{id}.json")),
        ready["enrollment_policy"].to_string(),
    )
    .unwrap();
    (host, ready["client_address"].as_str().unwrap().into())
}
fn configure_clients(base: &Path, id: u64, address: &str) {
    for actor in 1..=3 {
        let c = json!({"actor":vec![actor;32],"bind":"[::1]:0","server_address":address,"server_name":"localhost","world":vec![9;32],
            "certificate":format!("user-{actor}.cert.der"),"private_key":format!("user-{actor}.key.der"),"server_certificate":format!("voter-{id}.cert.der")});
        let mut c = c;
        c["replica_group"] = json!({"host_profile":"assets-raft-host/1","enrollment_policy":serde_json::from_slice::<Value>(&std::fs::read(base.join(format!("policy-{id}.json"))).unwrap()).unwrap(),"alternates":[]});
        std::fs::write(
            base.join(format!("client-{id}-{actor}.json")),
            c.to_string(),
        )
        .unwrap();
    }
}
fn client(base: &Path, id: u64, actor: u8, input: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-asset-client"))
        .arg(base.join(format!("client-{id}-{actor}.json")))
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
        if error["error"] == "no enrolled asset replica provided a matching quorum read" {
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

fn input(request: Value) -> Value {
    json!({"operation":vec![200;16],"request":request})
}
fn submit(operation: u8, revision: &str, action: Value) -> Value {
    json!({"operation":vec![operation;16],"request":{"Submit":{"operation":vec![operation;16],"expected_revision":revision,"action":action}}})
}
fn leader(base: &Path, hosts: &BTreeMap<u64, Host>) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        for id in hosts.keys() {
            if client(base, *id, 1, input(json!({"Balance":{"item":"alloy"}})))
                .get("Balance")
                .is_some()
            {
                return *id;
            }
        }
        assert!(Instant::now() < deadline, "asset quorum read deadline");
        std::thread::sleep(Duration::from_millis(100));
    }
}
#[test]
fn asset_processes_authenticate_ownership_preserve_supply_recover_keys_and_reject_policy_edits() {
    let directory = Directory::new();
    let base = &directory.0;
    for name in [
        "voter-1", "voter-2", "voter-3", "user-1", "user-2", "user-3",
    ] {
        credentials(base, name);
    }
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("[::1]:0").unwrap())
        .collect();
    let members: Vec<_>=sockets.iter().enumerate().map(|(i,s)|json!({"id":i+1,"address":s.local_addr().unwrap().to_string(),"certificate":format!("voter-{}.cert.der",i+1),"server_name":"localhost"})).collect();
    for id in 1..=3 {
        let config = json!({"host_profile":"assets-raft-host/1","asset_issuers":[vec![1;32]],"member":id,"world":vec![9;32],
            "replica_bind":members[id-1]["address"],"client_bind":"[::1]:0","database":format!("asset-{id}.db"),
            "certificate":format!("voter-{id}.cert.der"),"private_key":format!("voter-{id}.key.der"),"members":members,
            "clients":[{"certificate":"user-1.cert.der","actor":vec![1;32]},{"certificate":"user-2.cert.der","actor":vec![2;32]},{"certificate":"user-3.cert.der","actor":vec![3;32]}]});
        std::fs::write(base.join(format!("member-{id}.json")), config.to_string()).unwrap();
    }
    drop(sockets);
    let mut hosts = BTreeMap::new();
    for id in [2, 3, 1] {
        let (host, address) = start(base, id, id == 1);
        configure_clients(base, id, &address);
        hosts.insert(id, host);
    }
    let first = leader(base, &hosts);
    let original = submit(
        1,
        "0",
        json!({"Issue":{"item":"alloy","to":vec![2;32],"quantity":"10"}}),
    );
    assert_eq!(
        client(base, first, 2, original.clone()),
        json!({"Rejected":"Forbidden"})
    );
    assert_eq!(
        client(base, first, 1, original.clone())["Applied"]["revision"],
        "1"
    );
    assert_eq!(
        client(
            base,
            first,
            2,
            input(json!({"Lookup":{"operation":vec![1;16]}}))
        ),
        json!({"Found":null})
    );
    let transfer = |key, to| {
        submit(
            key,
            "1",
            json!({"Transfer":{"item":"alloy","to":vec![to;32],"quantity":"7"}}),
        )
    };
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| client(base, first, 2, transfer(2, 1)));
        let b = scope.spawn(|| client(base, first, 2, transfer(3, 3)));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(
        usize::from(a.get("Applied").is_some()) + usize::from(b.get("Applied").is_some()),
        1
    );
    assert!(a.get("Rejected").is_some() || b.get("Rejected").is_some());
    drop(hosts.remove(&first));
    let replacement = leader(base, &hosts);
    assert_eq!(
        client(base, replacement, 1, original.clone())["Applied"]["replayed"],
        true
    );
    assert_eq!(
        client(
            base,
            replacement,
            2,
            input(json!({"Balance":{"item":"alloy"}}))
        )["Balance"]["available"],
        "3"
    );
    let reserve = submit(4, "2", json!({"Reserve":{"item":"alloy","quantity":"2"}}));
    assert!(client(base, replacement, 2, reserve.clone())
        .get("Applied")
        .is_some());
    let balance = client(
        base,
        replacement,
        2,
        input(json!({"Balance":{"item":"alloy"}})),
    );
    assert_eq!(balance["Balance"]["available"], "1");
    assert_eq!(balance["Balance"]["reserved"], "2");
    let stopped = *hosts.keys().find(|id| **id != replacement).unwrap();
    drop(hosts.remove(&stopped));
    assert_eq!(
        client(
            base,
            replacement,
            2,
            input(json!({"Balance":{"item":"alloy"}}))
        ),
        json!("Unavailable")
    );
    assert_eq!(
        client(base, replacement, 2, reserve.clone()),
        json!("Unavailable")
    );
    hosts.clear();
    // A changed issuer set must fail before serving or changing retained state.
    let path = base.join("member-1.json");
    let original_config = std::fs::read(&path).unwrap();
    let mut changed: Value = serde_json::from_slice(&original_config).unwrap();
    changed["asset_issuers"] = json!([vec![2; 32]]);
    std::fs::write(&path, changed.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wrp-asset-replica"))
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    std::fs::write(&path, original_config).unwrap();
    for id in 1..=3 {
        let (host, address) = start(base, id, false);
        configure_clients(base, id, &address);
        hosts.insert(id, host);
    }
    let restored = leader(base, &hosts);
    assert_eq!(
        client(
            base,
            restored,
            2,
            input(json!({"Balance":{"item":"alloy"}}))
        ),
        balance
    );
    assert_eq!(
        client(base, restored, 2, reserve)["Applied"]["replayed"],
        true
    );
    assert_eq!(
        client(base, restored, 1, original)["Applied"]["replayed"],
        true
    );
}
