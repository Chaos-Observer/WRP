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
            "wrp-social-replica-cli-{}-{}",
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
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-social-replica"));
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
    assert_eq!(ready["replica_profile"], "wrp-social-raft-quic-alpha/1");
    assert_eq!(ready["enrollment_policy"].as_array().unwrap().len(), 32);
    (host, ready["client_address"].as_str().unwrap().into())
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-social-client"))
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
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["reply"].clone()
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
    config["replica_group"] =
        json!({"host_profile":PROFILE,"enrollment_policy":policy,"alternates":alternates});
    std::fs::write(base.join("client-90-1.json"), config.to_string()).unwrap();
    config
}
fn group_output(base: &Path, input: Value) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-social-client"))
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-social-companion"))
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

const PROFILE: &str = "social-raft-host/1";
fn query(kind: &str, mut fields: Value) -> Value {
    fields["profile"] = json!(PROFILE);
    json!({"operation":vec![200;16],"request":{(kind):fields}})
}
fn submit(key: u8, command: Value) -> Value {
    let mut input = query(
        "Submit",
        json!({"operation":vec![key;16],"command":command}),
    );
    input["operation"] = json!(vec![key; 16]);
    input
}
fn leader(base: &Path, hosts: &BTreeMap<u64, Host>) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for id in hosts.keys() {
            if client(
                base,
                *id,
                1,
                query("Lookup", json!({"operation":vec![1;16]})),
            )
            .get("Found")
            .is_some()
            {
                return *id;
            }
        }
        assert!(Instant::now() < deadline, "no quorum read");
        std::thread::sleep(Duration::from_millis(150));
    }
}
#[test]
fn three_social_processes_route_consent_revoke_fence_and_restart() {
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
        let c = json!({"member":id,"domain":vec![9;32],"replica_bind":members[id-1]["address"],"client_bind":"[::1]:0",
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

    let initial = leader(base, &hosts);
    let describe = query("Describe", json!({}));
    let d = client(base, initial, 1, describe.clone());
    let d = &d["ReplicaDescription"];
    assert_eq!(d["actor"], json!(vec![1; 32]));
    assert_eq!(d["replicated"], true);
    assert_eq!(d["host_profile"], PROFILE);
    assert_eq!(d["end_to_end_encryption"], false);
    assert_eq!(d["maximum_encoded_state_bytes"], 520192);
    let group = configure_group(base, initial, d["enrollment_policy"].clone());
    let send = submit(
        1,
        json!({"Direct":{"to":vec![2;32],"envelope_base64":"V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}}),
    );
    credentials(base, "unregistered");
    for field in ["actor", "world", "policy", "unregistered"] {
        let mut bad = group.clone();
        match field {
            "policy" => bad["replica_group"]["enrollment_policy"] = json!(vec![3; 32]),
            "unregistered" => {
                bad["certificate"] = json!("unregistered.cert.der");
                bad["private_key"] = json!("unregistered.key.der");
            }
            _ => bad[field] = json!(vec![7; 32]),
        }
        std::fs::write(base.join("client-90-1.json"), bad.to_string()).unwrap();
        assert!(
            !group_output(base, submit(40, json!({"Follow":vec![2;32]})))
                .status
                .success()
        );
    }
    std::fs::write(base.join("client-90-1.json"), group.to_string()).unwrap();
    assert_eq!(
        client(
            base,
            90,
            1,
            query("Lookup", json!({"operation":vec![40;16]}))
        ),
        json!({"Found":false})
    );
    let mut wrong = send.clone();
    wrong["operation"] = json!(vec![3; 16]);
    assert_eq!(
        client(base, initial, 1, wrong),
        json!({"Rejected":"InvalidRequest"})
    );
    wrong = send.clone();
    wrong["request"]["Submit"]["profile"] = json!("social-single-host/1");
    assert!(!group_output(base, wrong).status.success());
    assert_eq!(
        client(base, 90, 1, send.clone()),
        json!({"Rejected":"Forbidden"})
    );
    let accepted = json!({"Accepted":{"replayed":false}});
    assert_eq!(
        client(base, initial, 2, submit(1, json!({"Follow":vec![1;32]}))),
        accepted
    );
    let room = vec![7; 16];
    let room_page = query("ReadMailbox", json!({"scope":{"Room":room},"cursor":null}));
    let direct = query("ReadMailbox", json!({"scope":"Direct","cursor":null}));
    for (key, cmd) in [
        (2, json!({"CreateRoom":room})),
        (
            3,
            json!({"Post":{"room":room,"envelope_base64":"V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}}),
        ),
        (4, json!({"Invite":{"room":room,"member":vec![2;32]}})),
    ] {
        assert_eq!(client(base, 90, 1, submit(key, cmd)), accepted);
    }
    assert_eq!(
        client(base, initial, 2, submit(2, json!({"AcceptInvite":room}))),
        accepted
    );
    assert_eq!(
        client(base, initial, 2, room_page.clone())["Page"]["messages"],
        json!([])
    );
    let (bridge, address, token) = start_group_companion(base);
    assert_eq!(
        group_http(&address, &token, describe.clone()).1["ReplicaDescription"]["host_profile"],
        PROFILE
    );
    assert_eq!(
        group_http(&address, &token, send.clone()),
        (200, accepted.clone())
    );
    drop(hosts.remove(&initial));
    let replacement = leader(base, &hosts);
    let lookup = query("Lookup", json!({"operation":vec![1;16]}));
    assert_eq!(
        group_http(&address, &token, lookup.clone()),
        (200, json!({"Found":true}))
    );
    drop(bridge);
    assert_eq!(
        client(base, 90, 1, send.clone()),
        json!({"Accepted":{"replayed":true}})
    );
    let inbox = client(base, replacement, 2, direct.clone());
    assert_eq!(inbox["Page"]["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        inbox["Page"]["messages"][0]["envelope_base64"],
        "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"
    );
    assert_eq!(
        client(
            base,
            90,
            1,
            submit(
                5,
                json!({"Post":{"room":room,"envelope_base64":"V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}})
            )
        ),
        accepted
    );
    let visible = client(base, replacement, 2, room_page.clone());
    assert_eq!(
        visible["Page"]["messages"][0]["envelope_base64"],
        "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"
    );
    assert_eq!(
        client(
            base,
            90,
            1,
            submit(6, json!({"RemoveMember":{"room":room,"member":vec![2;32]}}))
        ),
        accepted
    );
    assert_eq!(
        client(base, replacement, 2, room_page.clone()),
        json!({"Rejected":"Forbidden"})
    );
    let other = *hosts.keys().find(|id| **id != replacement).unwrap();
    drop(hosts.remove(&other));
    for input in [
        lookup.clone(),
        direct.clone(),
        query("RoomRole", json!({"room":room})),
        query("Relationship", json!({"target":vec![2;32]})),
        send.clone(),
    ] {
        assert_eq!(client(base, replacement, 1, input), json!("Unavailable"));
    }
    assert!(!group_output(base, send.clone()).status.success());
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
        let output = Command::new(env!("CARGO_BIN_EXE_wrp-social-replica"))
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

    let restored = leader(base, &hosts);
    assert_eq!(client(base, restored, 1, lookup), json!({"Found":true}));
    assert_eq!(client(base, restored, 2, direct), inbox);
    assert_eq!(
        client(base, restored, 2, room_page),
        json!({"Rejected":"Forbidden"})
    );
    assert_eq!(
        client(base, restored, 1, send),
        json!({"Accepted":{"replayed":true}})
    );
}
