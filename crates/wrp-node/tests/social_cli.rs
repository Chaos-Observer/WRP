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
            "wrp-social-cli-{}-{}",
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-social-host"))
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
fn run_client(base: &Path, name: &str, input: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrp-social-client"))
        .arg(base.join(name))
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

fn client_config(base: &Path, name: &str, certificate: &str, address: &str) {
    let config = json!({"bind":"[::1]:0","server_address":address,"server_name":"localhost","world":vec![5;32],"certificate":format!("{certificate}.cert.der"),"private_key":format!("{certificate}.key.der"),"server_certificate":"host.cert.der"});
    std::fs::write(base.join(name), config.to_string()).unwrap();
}
fn submit(key: u8, command: Value) -> Value {
    json!({"operation":vec![key;16],"request":{"Submit":{"profile":"social-single-host/1","operation":vec![key;16],"command":command}}})
}
#[test]
fn portal_independent_social_processes_recover_keys_and_mailbox_after_forced_exit() {
    let directory = Directory::new();
    let base = &directory.0;
    for name in ["host", "one", "two"] {
        credentials(base, name)
    }
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"social.sqlite","certificate":"host.cert.der","private_key":"host.key.der","peers":[{"certificate":"one.cert.der","actor":vec![1;32]},{"certificate":"two.cert.der","actor":vec![2;32]}]});
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let (host, address) = start(base);
    for (name, cert) in [("one.json", "one"), ("two.json", "two")] {
        client_config(base, name, cert, &address)
    }
    assert_eq!(
        run_client(base, "two.json", submit(1, json!({"Follow":vec![1;32]})))["reply"]["Accepted"]
            ["replayed"],
        false
    );
    let send = submit(
        1,
        json!({"Direct":{"to":vec![2;32],"envelope_base64":"V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}}),
    );
    let _discarded_confirmation = run_client(base, "one.json", send.clone());
    drop(host);
    let (_host, address) = start(base);
    for (name, cert) in [("one.json", "one"), ("two.json", "two")] {
        client_config(base, name, cert, &address)
    }
    let lookup = json!({"operation":vec![9;16],"request":{"Lookup":{"profile":"social-single-host/1","operation":vec![1;16]}}});
    assert_eq!(run_client(base, "one.json", lookup)["reply"]["Found"], true);
    assert_eq!(
        run_client(base, "one.json", send)["reply"]["Accepted"]["replayed"],
        true
    );
    let read = json!({"operation":vec![9;16],"request":{"ReadMailbox":{"profile":"social-single-host/1","scope":"Direct","cursor":null}}});
    let page = run_client(base, "two.json", read);
    assert_eq!(
        page["reply"]["Page"]["messages"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        page["reply"]["Page"]["messages"][0]["envelope_base64"],
        "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"
    );
    assert_eq!(page["reply"]["Page"]["cursor"]["position"], "1");
}
#[test]
fn invalid_social_host_configuration_does_not_create_a_database() {
    let directory = Directory::new();
    let base = &directory.0;
    std::fs::write(base.join("host.json"),json!({"bind":"[::1]:0","world":vec![5;32],"database":"never.sqlite","certificate":"missing.der","private_key":"missing-key.der","peers":[]}).to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wrp-social-host"))
        .arg(base.join("host.json"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!base.join("never.sqlite").exists());
}

#[allow(clippy::too_many_arguments)]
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

fn start_companion(base: &Path, config: &str, social: bool) -> (Host, String, String) {
    let mut child = Command::new(if social {
        env!("CARGO_BIN_EXE_wrp-social-companion")
    } else {
        env!("CARGO_BIN_EXE_wrp-browser-companion")
    })
    .arg(base.join(config))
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
        .expect("social companion readiness deadline");
    let ready: Value = serde_json::from_str(&line).unwrap();
    (
        host,
        ready["address"].as_str().unwrap().into(),
        ready["capability"].as_str().unwrap().into(),
    )
}
#[test]
fn social_http_companion_is_bounded_private_and_checks_actor_before_every_write() {
    let directory = Directory::new();
    let base = &directory.0;
    for name in ["host", "one", "two"] {
        credentials(base, name)
    }
    let config = json!({"bind":"[::1]:0","world":vec![5;32],"database":"social.sqlite","certificate":"host.cert.der","private_key":"host.key.der","peers":[{"certificate":"one.cert.der","actor":vec![1;32]},{"certificate":"two.cert.der","actor":vec![2;32]}]});
    std::fs::write(base.join("host.json"), config.to_string()).unwrap();
    let (_host, host_address) = start(base);
    client_config(base, "one.json", "one", &host_address);
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(base.join("one.json")).unwrap()).unwrap();
    config["actor"] = json!(vec![1; 32]);
    std::fs::write(base.join("one.json"), config.to_string()).unwrap();
    config["actor"] = json!(vec![2; 32]);
    std::fs::write(base.join("wrong.json"), config.to_string()).unwrap();
    let (_companion, address, token) = start_companion(base, "one.json", true);
    let origin = Some("http://127.0.0.1:4180");
    for (host, origin, bearer) in [
        (address.as_str(), None, Some(token.as_str())),
        (address.as_str(), origin, None),
        ("unexpected.example", origin, Some(token.as_str())),
        (
            address.as_str(),
            Some("https://unexpected.example"),
            Some(token.as_str()),
        ),
    ] {
        assert_eq!(
            http(&address, host, origin, bearer, "GET", "/session", "").0,
            403
        );
    }
    let (status, raw) = http(
        &address,
        &address,
        origin,
        Some(&token),
        "GET",
        "/session",
        "",
    );
    assert_eq!(status, 200);
    assert!(raw.contains("wrp-social-companion/1"));
    assert!(raw.contains("\"end_to_end_encryption\":false"));
    assert!(!raw.contains(&token));
    assert_eq!(
        http(&address, &address, origin, None, "OPTIONS", "/request", "").0,
        204
    );
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&token),
            "POST",
            "/request",
            &" ".repeat(96 * 1024 + 1)
        )
        .0,
        413
    );
    let mut wrong_key = submit(1, json!({"Follow":vec![2;32]}));
    wrong_key["operation"] = json!(vec![2; 16]);
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&token),
            "POST",
            "/request",
            &wrong_key.to_string()
        )
        .0,
        400
    );
    assert_eq!(
        http(
            &address,
            &address,
            origin,
            Some(&token),
            "POST",
            "/request",
            &json!({"operation":vec![2;16],"request":"Snapshot"}).to_string()
        )
        .0,
        400
    );
    let (_wrong, wrong_address, wrong_token) = start_companion(base, "wrong.json", true);
    assert_eq!(
        http(
            &wrong_address,
            &wrong_address,
            origin,
            Some(&wrong_token),
            "GET",
            "/session",
            ""
        )
        .0,
        502
    );
    // Even bypassing /session cannot mutate as the unexpectedly enrolled actor.
    assert_eq!(
        http(
            &wrong_address,
            &wrong_address,
            origin,
            Some(&wrong_token),
            "POST",
            "/request",
            &submit(8, json!({"Follow":vec![2;32]})).to_string()
        )
        .0,
        502
    );
    let lookup = json!({"operation":vec![99;16],"request":{"Lookup":{"profile":"social-single-host/1","operation":vec![8;16]}}});
    assert_eq!(
        run_client(base, "one.json", lookup)["reply"]["Found"],
        false
    );
    let (status, raw) = http(
        &address,
        &address,
        origin,
        Some(&token),
        "POST",
        "/request",
        &submit(1, json!({"Follow":vec![2;32]})).to_string(),
    );
    assert_eq!(status, 200);
    assert!(raw.contains("Accepted"));
    let relation = json!({"operation":vec![99;16],"request":{"Relationship":{"profile":"social-single-host/1","target":vec![2;32]}}});
    assert_eq!(
        run_client(base, "one.json", relation)["reply"]["Relationship"]["following"],
        true
    );
    // A world companion cannot manufacture a social session.
    let (_world, world_address, world_token) = start_companion(base, "one.json", false);
    assert_eq!(
        http(
            &world_address,
            &world_address,
            origin,
            Some(&world_token),
            "GET",
            "/session",
            ""
        )
        .0,
        502
    );
}
