use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wrp-world-node-cli-{}-{}",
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
fn start(base: &Path) -> (Host, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-world-host"))
        .arg(base.join("host.json"))
        .current_dir(std::env::temp_dir())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line);
        let _ = sender.send((result, line));
    });
    let host = Host(child);
    let (result, line) = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("host readiness deadline");
    result.unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(ready["ready"], true);
    (host, ready["address"].as_str().unwrap().into())
}
fn run_client(base: &Path, input: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-world-client"))
        .arg(base.join("client.json"))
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
        .write_all(serde_json::to_string(&input).unwrap().as_bytes())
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
fn client_config(base: &Path, address: &str) {
    let config = json!({"actor":vec![1;32],"bind":"[::1]:0","server_address":address,"server_name":"localhost","world":vec![5;32],
        "certificate":"client.cert.der","private_key":"client.key.der","server_certificate":"host.cert.der"});
    std::fs::write(base.join("client.json"), config.to_string()).unwrap();
}
#[test]
fn independent_host_and_client_processes_recover_original_key_after_forced_exit() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"world.sqlite",
        "certificate":"host.cert.der","private_key":"host.key.der","peers":[{"certificate":"client.cert.der","actor":vec![1;32]}]});
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let (host, address) = start(base);
    client_config(base, &address);
    let join = json!({"operation":vec![1;16],"request":{"Submit":{"intent":{"actor":vec![1;32],"operation":vec![1;16],"expected_revision":0,"command":"Join"}}}});
    let first = run_client(base, join.clone());
    assert_eq!(first["Applied"]["revision"], "1");
    let before = run_client(base, json!({"operation":vec![2;16],"request":"Snapshot"}));
    let tick = before["Snapshot"]["tick"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    drop(host);
    let (_host, address) = start(base);
    client_config(base, &address);
    let found = run_client(
        base,
        json!({"operation":vec![3;16],"request":{"Lookup":{"operation":vec![1;16]}}}),
    );
    assert_eq!(found["Found"]["revision"], "1");
    let retry = run_client(base, join);
    assert_eq!(retry["Applied"]["replayed"], true);
    let after = run_client(base, json!({"operation":vec![4;16],"request":"Snapshot"}));
    assert_eq!(after["Snapshot"]["revision"], "1");
    assert_eq!(after["Snapshot"]["players"].as_array().unwrap().len(), 1);
    assert!(
        after["Snapshot"]["tick"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= tick
    );
}

#[test]
fn invalid_host_configuration_never_creates_the_database() {
    let directory = Directory::new();
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"never.sqlite",
        "certificate":"missing.der","private_key":"missing-key.der","peers":[]});
    let path = directory.0.join("host.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wrp-world-host"))
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!directory.0.join("never.sqlite").exists());
}

fn start_companion(base: &Path) -> (Host, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-browser-companion"))
        .args([
            base.join("client.json").as_os_str(),
            std::ffi::OsStr::new("http://127.0.0.1:4180"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = sender.send(line);
    });
    let process = Host(child);
    let line = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("companion readiness deadline");
    let ready: Value = serde_json::from_str(&line).unwrap();
    // Never include readiness JSON or the capability in assertion output.
    let address = ready["address"].as_str().expect("companion address").into();
    let capability = ready["capability"]
        .as_str()
        .expect("private session capability")
        .into();
    (process, address, capability)
}
fn http(
    address: &str,
    host: &str,
    origin: Option<&str>,
    capability: Option<&str>,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut headers = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n",body.len());
    if let Some(origin) = origin {
        headers.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(capability) = capability {
        headers.push_str(&format!("Authorization: Bearer {capability}\r\n"));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status = raw.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, raw)
}
#[test]
fn actual_companion_checks_origin_host_capability_and_body_before_forwarding() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"world.sqlite",
        "certificate":"host.cert.der","private_key":"host.key.der","peers":[{"certificate":"client.cert.der","actor":vec![1;32]}]});
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let (_host, address) = start(base);
    client_config(base, &address);
    let (_companion, address, capability) = start_companion(base);
    let origin = Some("http://127.0.0.1:4180");
    assert_eq!(
        http(
            &address,
            &address,
            None,
            Some(&capability),
            "GET",
            "/session",
            ""
        )
        .0,
        403
    );
    assert_eq!(
        http(&address, &address, origin, None, "GET", "/session", "").0,
        403
    );
    assert_eq!(
        http(
            &address,
            &address,
            Some("https://malicious.example"),
            Some(&capability),
            "GET",
            "/session",
            ""
        )
        .0,
        403
    );
    assert_eq!(
        http(
            &address,
            "malicious.example",
            origin,
            Some(&capability),
            "GET",
            "/session",
            ""
        )
        .0,
        403
    );
    let (status, raw) = http(
        &address,
        &address,
        origin,
        Some(&capability),
        "GET",
        "/session",
        "",
    );
    assert_eq!(status, 200);
    assert!(raw.contains("wrp-browser-companion/1"));
    assert!(!raw.contains(&capability));
    let (status, raw) = http(&address, &address, origin, None, "OPTIONS", "/request", "");
    assert_eq!(status, 204);
    assert!(raw
        .to_lowercase()
        .contains("access-control-allow-origin: http://127.0.0.1:4180"));
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&capability),
            "POST",
            "/request",
            &" ".repeat(8193)
        )
        .0,
        413
    );
    let join = json!({"operation":vec![1;16],"request":{"Submit":{"intent":{"actor":vec![1;32],"operation":vec![1;16],"expected_revision":0,"command":"Join"}}}}).to_string();
    let (status, raw) = http(
        &address,
        &address,
        origin,
        Some(&capability),
        "POST",
        "/request",
        &join,
    );
    assert_eq!(status, 200);
    assert!(raw.contains("Applied"));
    let snapshot = run_client(base, json!({"operation":vec![2;16],"request":"Snapshot"}));
    assert_eq!(snapshot["Snapshot"]["revision"], "1");
    assert_eq!(snapshot["Snapshot"]["players"].as_array().unwrap().len(), 1);
    for body in [
        json!({"operation":vec![3;16],"request":{"Admit":{"operation":vec![4;16],"command":"Join"}}}),
        json!({"operation":vec![3;16],"request":{"Submit":{"intent":{"actor":vec![2;32],"operation":vec![3;16],"expected_revision":1,"command":"Join"}}}}),
        json!({"operation":vec![3;16],"request":{"Submit":{"intent":{"actor":vec![1;32],"operation":vec![4;16],"expected_revision":1,"command":"BuildBeacon"}}}}),
    ] {
        assert_eq!(
            http(
                &address,
                &address,
                origin,
                Some(&capability),
                "POST",
                "/request",
                &body.to_string()
            )
            .0,
            400
        );
    }
    // Missing authorization is rejected without waiting for the declared body.
    let mut unauthorized = std::net::TcpStream::connect(&address).unwrap();
    unauthorized
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(unauthorized, "POST /request HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1:4180\r\nContent-Length: 100\r\nConnection: close\r\n\r\n").unwrap();
    let mut first = [0; 128];
    let count = unauthorized.read(&mut first).unwrap();
    assert!(String::from_utf8_lossy(&first[..count]).starts_with("HTTP/1.1 403"));
    // An authenticated body that never completes is bounded by middleware.
    let mut slow = std::net::TcpStream::connect(&address).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(slow, "POST /request HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1:4180\r\nAuthorization: Bearer {capability}\r\nContent-Length: 100\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{{").unwrap();
    let count = slow.read(&mut first).unwrap();
    assert!(String::from_utf8_lossy(&first[..count]).starts_with("HTTP/1.1 504"));
    let unchanged = run_client(base, json!({"operation":vec![5;16],"request":"Snapshot"}));
    assert_eq!(unchanged["Snapshot"]["revision"], "1");
}

#[test]
fn checked_world_bridge_rejects_wrong_actor_before_any_business_request() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "client");
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"world.sqlite",
        "certificate":"host.cert.der","private_key":"host.key.der","peers":[{"certificate":"client.cert.der","actor":vec![1;32]}]});
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let (_host, server) = start(base);
    client_config(base, &server);
    let original: Value =
        serde_json::from_slice(&std::fs::read(base.join("client.json")).unwrap()).unwrap();
    let mut wrong_actor = original.clone();
    wrong_actor["actor"] = json!(vec![2; 32]);
    std::fs::write(base.join("client.json"), wrong_actor.to_string()).unwrap();
    let (companion, address, capability) = start_companion(base);
    let origin = Some("http://127.0.0.1:4180");
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&capability),
            "GET",
            "/session",
            ""
        )
        .0,
        502
    );
    // Skip session discovery deliberately. Every operation must still verify actor.
    for request in [
        json!({"Admit":{"operation":vec![1;16],"command":"Join"}}),
        json!("Snapshot"),
        json!({"Lookup":{"operation":vec![1;16]}}),
    ] {
        let input = json!({"operation":vec![1;16],"request":request});
        assert_eq!(
            http(
                &address,
                &address,
                origin,
                Some(&capability),
                "POST",
                "/request",
                &input.to_string()
            )
            .0,
            502
        );
    }
    drop(companion);
    let snapshot = run_client(base, json!({"operation":vec![2;16],"request":"Snapshot"}));
    assert_eq!(snapshot["Snapshot"]["revision"], "0");
    assert!(snapshot["Snapshot"]["players"]
        .as_array()
        .unwrap()
        .is_empty());

    let mut group = original.clone();
    group["replica_group"] = json!({"enrollment_policy":vec![7;32],"alternates":[]});
    std::fs::write(base.join("client.json"), group.to_string()).unwrap();
    let (companion, address, capability) = start_companion(base);
    // Explicit replica mode must never fall back to a matching single host.
    let input = json!({"operation":vec![1;16],"request":{"Admit":{"operation":vec![1;16],"command":"Join"}}});
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&capability),
            "POST",
            "/request",
            &input.to_string()
        )
        .0,
        502
    );
    drop(companion);
    std::fs::write(base.join("client.json"), original.to_string()).unwrap();
    let snapshot = run_client(base, json!({"operation":vec![3;16],"request":"Snapshot"}));
    assert_eq!(snapshot["Snapshot"]["revision"], "0");
    let (_companion, address, capability) = start_companion(base);
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&capability),
            "POST",
            "/request",
            &input.to_string()
        )
        .0,
        200
    );
    let snapshot = run_client(base, json!({"operation":vec![4;16],"request":"Snapshot"}));
    assert_eq!(snapshot["Snapshot"]["revision"], "1");
}

#[tokio::test]
async fn replica_client_configuration_is_bounded_and_social_cannot_reuse_it() {
    let directory = Directory::new();
    let base = &directory.0;
    credentials(base, "host");
    credentials(base, "other");
    credentials(base, "client");
    client_config(base, "[::1]:49001");
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(base.join("client.json")).unwrap()).unwrap();
    config["replica_group"] = json!({"enrollment_policy":vec![7;32],"alternates":[{"server_address":"[::1]:49002","server_name":"localhost","server_certificate":"other.cert.der"}]});
    let path = base.join("group.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let loaded = wrp_node::config::open_client(&path).unwrap();
    assert_eq!(loaded.replicas.as_ref().unwrap().targets.len(), 2);
    loaded.close().await;
    // Multiple pinned addresses may belong to one voter. A route never counts
    // toward quorum, which is determined only by the enrolled Raft member IDs.
    let mut same_voter = config.clone();
    same_voter["replica_group"]["alternates"][0]["server_certificate"] = json!("host.cert.der");
    std::fs::write(&path, same_voter.to_string()).unwrap();
    wrp_node::config::open_client(&path).unwrap().close().await;
    let mut variants = Vec::new();
    let mut wrong = config.clone();
    wrong.as_object_mut().unwrap().remove("actor");
    variants.push(wrong);
    let mut wrong = config.clone();
    wrong["replica_group"]["alternates"][0]["server_address"] = json!("[::1]:49001");
    variants.push(wrong);
    for address in [
        "[::]:49002",
        "[ff02::1]:49002",
        "[::1]:0",
        "127.0.0.1:49002",
    ] {
        let mut wrong = config.clone();
        wrong["replica_group"]["alternates"][0]["server_address"] = json!(address);
        variants.push(wrong);
    }
    let mut wrong = config.clone();
    wrong["replica_group"]["alternates"][0]["server_name"] = json!("");
    variants.push(wrong);
    let mut wrong = config.clone();
    wrong["replica_group"]["alternates"] =
        json!(vec![config["replica_group"]["alternates"][0].clone(); 8]);
    variants.push(wrong);
    let mut wrong = config.clone();
    wrong["replica_group"]["redirect"] = json!(true);
    variants.push(wrong);
    for wrong in variants {
        std::fs::write(&path, wrong.to_string()).unwrap();
        assert!(
            wrp_node::config::open_client(&path).is_err(),
            "invalid replica enrollment must be rejected"
        );
    }
    std::fs::write(&path, config.to_string()).unwrap();
    assert!(wrp_node::companion::bind_social(
        &path,
        "http://127.0.0.1:4180",
        "127.0.0.1:0".parse().unwrap()
    )
    .await
    .is_err());
    let mut social = Command::new(env!("CARGO_BIN_EXE_wrp-social-client"))
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    social.stdin.take().unwrap().write_all(json!({"operation":vec![1;16],"request":{"Describe":{"profile":"social-single-host/1"}}}).to_string().as_bytes()).unwrap();
    let output = social.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("social replication is not supported"));

    let mut social_config = config.clone();
    social_config["replica_group"]["host_profile"] = json!("social-raft-host/1");
    std::fs::write(&path, social_config.to_string()).unwrap();
    assert!(wrp_node::config::open_client(&path).is_err());
    let social = wrp_node::config::open_social_client(&path).unwrap();
    social.endpoint.close(0_u32.into(), b"test ended");
    social_config["replica_group"]["host_profile"] = json!("unknown");
    std::fs::write(&path, social_config.to_string()).unwrap();
    assert!(wrp_node::config::open_client(&path).is_err());
    assert!(wrp_node::config::open_social_client(&path).is_err());
}

#[tokio::test]
async fn dual_family_configuration_requires_explicit_distinct_binds_for_each_service() {
    let directory = Directory::new();
    let base = &directory.0;
    for name in ["host", "other", "client"] {
        credentials(base, name);
    }
    client_config(base, "[::1]:49001");
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(base.join("client.json")).unwrap()).unwrap();
    config["alternate_bind"] = json!("127.0.0.1:0");
    config["replica_group"] = json!({"enrollment_policy":vec![7;32],"alternates":[{
        "server_address":"127.0.0.1:49002","server_name":"localhost","server_certificate":"other.cert.der"
    }]});
    let path = base.join("dual.json");
    for profile in [
        "helios-raft-host/1",
        "social-raft-host/1",
        "alpine-raft-host/1",
    ] {
        config["replica_group"]["host_profile"] = json!(profile);
        std::fs::write(&path, config.to_string()).unwrap();
        let loaded = match profile {
            "helios-raft-host/1" => wrp_node::config::open_client(&path),
            "social-raft-host/1" => wrp_node::config::open_social_client(&path),
            _ => wrp_node::alpine::open_client(&path),
        }
        .unwrap();
        assert!(loaded
            .endpoint_for("[::1]:49001".parse().unwrap())
            .unwrap()
            .local_addr()
            .unwrap()
            .is_ipv6());
        assert!(loaded
            .endpoint_for("127.0.0.1:49002".parse().unwrap())
            .unwrap()
            .local_addr()
            .unwrap()
            .is_ipv4());
        loaded.close().await;
    }
    config["replica_group"]["host_profile"] = json!("helios-raft-host/1");
    for alternate in [json!(null), json!("[::1]:0")] {
        let mut wrong = config.clone();
        wrong["alternate_bind"] = alternate;
        std::fs::write(&path, wrong.to_string()).unwrap();
        assert!(wrp_node::config::open_client(&path).is_err());
    }
    let mut wrong = config.clone();
    wrong["bind"] = json!("127.0.0.1:0");
    std::fs::write(&path, wrong.to_string()).unwrap();
    assert!(wrp_node::config::open_client(&path).is_err());
}
