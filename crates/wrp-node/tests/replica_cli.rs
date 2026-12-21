//! Independent OS processes on one machine, real IPv6 UDP and TLS.
//! This test supplies no physical-host or public-network acceptance evidence.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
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
            "wrp-replica-cli-{}-{}",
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
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-world-replica"));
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
    assert_eq!(ready["replica_profile"], "wrp-raft-quic-alpha/2");
    assert_eq!(ready["enrollment_policy"].as_array().unwrap().len(), 32);
    (host, ready["client_address"].as_str().unwrap().into())
}
fn companion_session(base: &Path, id: u64) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-browser-companion"))
        .arg(base.join(format!("client-{id}-1.json")))
        .arg("http://127.0.0.1:4180")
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
    let _process = Host(child);
    let line = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("companion readiness deadline");
    let ready: Value = serde_json::from_str(&line).expect("companion readiness JSON");
    let address = ready["address"].as_str().unwrap();
    let capability = ready["capability"].as_str().unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(stream,"GET /session HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1:4180\r\nAuthorization: Bearer {capability}\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "companion should describe replica"
    );
    let (_, body) = response.split_once("\r\n\r\n").expect("HTTP body");
    let value: Value = serde_json::from_str(body).expect("session JSON");
    assert_eq!(value["host_profile"], "helios-raft-host/1");
    assert_eq!(value["world"], json!(vec![9; 32]));
    assert!(
        !body.contains(capability),
        "session capability must stay private"
    );
}
fn configure_clients(base: &Path, id: u64, address: &str) {
    for actor in 1..=3 {
        let c = json!({"actor":vec![actor;32],"bind":"[::1]:0","server_address":address,"server_name":"localhost","world":vec![9;32],
            "certificate":format!("user-{actor}.cert.der"),"private_key":format!("user-{actor}.key.der"),"server_certificate":format!("voter-{id}.cert.der")});
        std::fs::write(
            base.join(format!("client-{id}-{actor}.json")),
            c.to_string(),
        )
        .unwrap();
    }
}
fn client(base: &Path, id: u64, actor: u8, input: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-world-client"))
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
    assert!(
        output.status.success(),
        "client failed {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn configure_group(base: &Path, primary: u64, policy: Value) -> Value {
    let mut config: Value = serde_json::from_slice(
        &std::fs::read(base.join(format!("client-{primary}-1.json"))).unwrap(),
    )
    .unwrap();
    let alternates: Vec<_> = (1..=3).filter(|id| *id != primary).map(|id| {
        let c: Value = serde_json::from_slice(&std::fs::read(base.join(format!("client-{id}-1.json"))).unwrap()).unwrap();
        json!({"server_address":c["server_address"],"server_name":c["server_name"],"server_certificate":c["server_certificate"]})
    }).collect();
    config["replica_group"] = json!({"enrollment_policy":policy,"alternates":alternates});
    std::fs::write(base.join("client-90-1.json"), config.to_string()).unwrap();
    config
}
fn group_output(base: &Path, input: Value) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-world-client"))
        .arg(base.join("client-90-1.json"))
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
    child.wait_with_output().unwrap()
}
fn start_group_companion(base: &Path) -> (Host, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-browser-companion"))
        .arg(base.join("client-90-1.json"))
        .arg("http://127.0.0.1:4180")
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
        .recv_timeout(Duration::from_secs(10))
        .expect("group companion readiness deadline");
    let ready: Value = serde_json::from_str(&line).expect("group companion readiness");
    (
        host,
        ready["address"].as_str().unwrap().into(),
        ready["capability"].as_str().unwrap().into(),
    )
}
fn group_http(address: &str, capability: &str, input: Value) -> (u16, Value) {
    let body = input.to_string();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(stream,"POST /request HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1:4180\r\nAuthorization: Bearer {capability}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let (_, body) = response.split_once("\r\n\r\n").expect("group HTTP body");
    (
        status,
        serde_json::from_str(body).expect("group reply JSON"),
    )
}
fn snapshot(base: &Path, id: u64) -> Value {
    client(
        base,
        id,
        1,
        json!({"operation":vec![200;16],"request":"Snapshot"}),
    )
}
fn join(operation: u8) -> Value {
    json!({"operation":vec![operation;16],"request":{"Admit":{"operation":vec![operation;16],"command":"Join"}}})
}
fn leader(base: &Path, hosts: &BTreeMap<u64, Host>) -> (u64, Value) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for id in hosts.keys() {
            let view = snapshot(base, *id);
            if view.get("Snapshot").is_some() {
                return (*id, view);
            }
        }
        assert!(
            Instant::now() < deadline,
            "no quorum-readable leader before deadline"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
#[test]
fn three_processes_fence_minority_recover_keys_and_restart_without_portal() {
    let directory = Directory::new();
    let base = &directory.0;
    for id in 1..=3 {
        credentials(base, &format!("voter-{id}"));
        credentials(base, &format!("user-{id}"));
    }
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("[::1]:0").unwrap())
        .collect();
    let members:Vec<_>=sockets.iter().enumerate().map(|(i,s)|json!({"id":i+1,"certificate":format!("voter-{}.cert.der",i+1),"address":s.local_addr().unwrap().to_string(),"server_name":"localhost"})).collect();
    for id in 1..=3 {
        let c = json!({"member":id,"world":vec![9;32],"replica_bind":members[id-1]["address"],"client_bind":"[::1]:0",
            "database":format!("member-{id}.sqlite"),"certificate":format!("voter-{id}.cert.der"),"private_key":format!("voter-{id}.key.der"),"members":members,
            "clients":(1..=3).map(|a|json!({"certificate":format!("user-{a}.cert.der"),"actor":vec![a;32]})).collect::<Vec<_>>()});
        std::fs::write(base.join(format!("member-{id}.json")), c.to_string()).unwrap();
    }
    drop(sockets);
    let mut hosts = BTreeMap::new();
    for id in [2, 3, 1] {
        let (host, address) = start(base, id, id == 1);
        configure_clients(base, id, &address);
        hosts.insert(id, host);
    }
    let (initial, _) = leader(base, &hosts);
    for id in hosts.keys() {
        let description = client(
            base,
            *id,
            1,
            json!({"operation":vec![99;16],"request":"Describe"}),
        );
        assert_eq!(
            description["Description"]["host_profile"],
            "helios-raft-host/1"
        );
        let original_config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(base.join(format!("client-{id}-1.json"))).unwrap(),
        )
        .unwrap();
        let mut foreign = original_config;
        foreign["world"] = json!(vec![8; 32]);
        std::fs::write(
            base.join(format!("client-{id}-wrong-world.json")),
            foreign.to_string(),
        )
        .unwrap();
        let mut foreign_child = Command::new(env!("CARGO_BIN_EXE_wrp-world-client"))
            .arg(base.join(format!("client-{id}-wrong-world.json")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        foreign_child
            .stdin
            .take()
            .unwrap()
            .write_all(
                json!({"operation":vec![98;16],"request":"Snapshot"})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        let foreign_result = foreign_child.wait_with_output().unwrap();
        assert!(foreign_result.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&foreign_result.stdout).unwrap(),
            json!({"Rejected":"WrongWorld"})
        );
        let lookup = client(
            base,
            *id,
            1,
            json!({"operation":vec![97;16],"request":{"Lookup":{"operation":vec![1;16]}}}),
        );
        assert!(
            lookup == json!("Unavailable") || lookup.get("Found").is_some(),
            "{lookup}"
        );
        assert_eq!(description["Description"]["member"], id.to_string());
        assert_eq!(
            description["Description"]["read_policy"],
            "quorum-read-index"
        );
    }
    companion_session(base, initial);
    let description = client(
        base,
        initial,
        1,
        json!({"operation":vec![97;16],"request":"Describe"}),
    );
    let group = configure_group(
        base,
        initial,
        description["Description"]["enrollment_policy"].clone(),
    );
    assert_eq!(description["Description"]["actor"], json!(vec![1; 32]));
    for (field, value) in [
        ("policy", json!(vec![8; 32])),
        ("actor", json!(vec![8; 32])),
        ("world", json!(vec![8; 32])),
    ] {
        let mut wrong = group.clone();
        if field == "policy" {
            wrong["replica_group"]["enrollment_policy"] = value;
        } else {
            wrong[field] = value;
        }
        std::fs::write(base.join("client-90-1.json"), wrong.to_string()).unwrap();
        assert!(
            !group_output(base, join(240)).status.success(),
            "incoherent group must refuse before mutation"
        );
    }
    std::fs::write(base.join("client-90-1.json"), group.to_string()).unwrap();
    assert_eq!(snapshot(base, initial)["Snapshot"]["revision"], "0");
    let (group_companion, companion_address, capability) = start_group_companion(base);
    let (status, applied) = group_http(&companion_address, &capability, join(1));
    assert_eq!(status, 200);
    assert_eq!(applied["Applied"]["revision"], "1");
    // Deliberately discard this successful acknowledgement. Recover only by key.
    drop(applied);
    let mismatch = json!({"operation":vec![3;16],"request":{"Submit":{"intent":{"actor":vec![2;32],"operation":vec![3;16],"expected_revision":1,"command":"Join"}}}});
    assert_eq!(
        client(base, initial, 1, mismatch),
        json!({"Rejected":"ActorMismatch"})
    );
    let mismatch = json!({"operation":vec![3;16],"request":{"Admit":{"operation":vec![4;16],"command":"Join"}}});
    assert_eq!(
        client(base, initial, 1, mismatch),
        json!({"Rejected":"OperationMismatch"})
    );
    // Two writers race the same business revision. Only one can advance it.
    let results = std::thread::scope(|s| {
        let a=s.spawn(||client(base,initial,2,json!({"operation":vec![2;16],"request":{"Submit":{"intent":{"actor":vec![2;32],"operation":vec![2;16],"expected_revision":1,"command":"Join"}}}})));
        let b=s.spawn(||client(base,initial,3,json!({"operation":vec![2;16],"request":{"Submit":{"intent":{"actor":vec![3;32],"operation":vec![2;16],"expected_revision":1,"command":"Join"}}}})));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| r.get("Applied").is_some())
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == json!({"Rejected":"Stale"}))
            .count(),
        1
    );
    let loser = if results[0].get("Applied").is_none() {
        2
    } else {
        3
    };
    let follower = *hosts.keys().find(|id| **id != initial).unwrap();
    assert_eq!(snapshot(base, follower), json!("Unavailable"));
    drop(hosts.remove(&initial)); // Force-terminate an actual leader process.
    let (replacement, _) = leader(base, &hosts);
    let lookup = json!({"operation":vec![100;16],"request":{"Lookup":{"operation":vec![1;16]}}});
    let (status, recovered) = group_http(&companion_address, &capability, lookup.clone());
    assert_eq!(status, 200);
    assert_eq!(recovered["Found"]["revision"], "1");
    assert_eq!(client(base, 90, 1, join(1))["Applied"]["replayed"], true);
    assert_eq!(client(base, 90, 1, lookup)["Found"]["revision"], "1");
    let replay = client(base, replacement, 1, join(1));
    assert_eq!(replay["Applied"]["revision"], "1");
    assert_eq!(replay["Applied"]["replayed"], true);
    assert_eq!(
        client(base, replacement, loser, join(5))["Applied"]["revision"],
        "3"
    );
    let other = *hosts.keys().find(|id| **id != replacement).unwrap();
    drop(hosts.remove(&other));
    assert_eq!(snapshot(base, replacement), json!("Unavailable"));
    // Even an accepted-key retry needs a quorum, and cannot claim confirmation.
    assert_eq!(client(base, replacement, 1, join(1)), json!("Unavailable"));

    let lookup = json!({"operation":vec![101;16],"request":{"Lookup":{"operation":vec![1;16]}}});
    assert!(
        !group_output(base, lookup.clone()).status.success(),
        "minority must not be selected"
    );
    assert_eq!(group_http(&companion_address, &capability, lookup).0, 502);
    drop(group_companion);
    // Full restart uses retained per-member WAL databases and no initialize flag.
    drop(hosts);
    // Editing startup enrollment must not reinterpret the retained authority.
    let config_path = base.join("member-1.json");
    let original_bytes = std::fs::read(&config_path).unwrap();
    let original: Value = serde_json::from_slice(&original_bytes).unwrap();
    credentials(base, "replacement-voter");
    let mut variants = Vec::new();
    let mut changed = original.clone();
    changed["clients"][0]["actor"] = json!(vec![8; 32]);
    variants.push(changed);
    let mut changed = original.clone();
    changed["clients"].as_array_mut().unwrap().pop();
    variants.push(changed);
    let mut changed = original;
    changed["members"][1]["certificate"] = json!("replacement-voter.cert.der");
    variants.push(changed);
    for config in variants {
        std::fs::write(&config_path, config.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_wrp-world-replica"))
            .arg(&config_path)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "implicit authorization changes must fail startup"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("authorization policy changed"));
    }
    std::fs::write(&config_path, original_bytes).unwrap();

    let mut hosts = BTreeMap::new();
    for id in [1, 2, 3] {
        let (host, address) = start(base, id, false);
        configure_clients(base, id, &address);
        hosts.insert(id, host);
    }
    let (restored, view) = leader(base, &hosts);
    assert_eq!(view["Snapshot"]["revision"], "3");
    assert_eq!(view["Snapshot"]["players"].as_array().unwrap().len(), 3);
    let found = client(
        base,
        restored,
        1,
        json!({"operation":vec![10;16],"request":{"Lookup":{"operation":vec![1;16]}}}),
    );
    assert_eq!(found["Found"]["revision"], "1");
    assert_eq!(
        client(base, restored, 1, join(1))["Applied"]["replayed"],
        true
    );
    // All hosts are killed and waited before the test directory is removed.
    drop(hosts);
}
#[test]
fn invalid_replica_enrollment_never_creates_a_database() {
    let directory = Directory::new();
    let base = &directory.0;
    let c = json!({"member":1,"world":vec![9;32],"replica_bind":"[::1]:0","client_bind":"[::1]:0","database":"never.sqlite",
        "certificate":"missing.der","private_key":"missing-key.der","members":[],"clients":[]});
    std::fs::write(base.join("bad.json"), c.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wrp-world-replica"))
        .arg(base.join("bad.json"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!base.join("never.sqlite").exists());
}
