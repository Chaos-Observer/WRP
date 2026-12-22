//! Persistent publisher tests with real processes and short-lived, local UDP directories.
use super::*;
use std::time::Instant;

const FIRST: &str = "192.168.1.60:7810";
const SECOND: &str = "192.168.1.61:7820";

fn directory(at: &str) -> (Process, String) {
    let (server, ready) = spawn_reader(&["serve", "--listen", at, "--trust-key", EXAMPLE_NODE]);
    (server, ready["listen"].as_str().unwrap().to_owned())
}

fn persistent(servers: &str, path: &str, route: &str, refresh: &str) -> (Process, Value) {
    spawn_reader(&[
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--publisher-store",
        path,
        "--rendezvous",
        servers,
        "--no-direct",
        "--advertise",
        route,
        "--refresh-seconds",
        refresh,
    ])
}

fn control(servers: &str, path: &str, command: &[&str]) -> (bool, Value) {
    let mut args = vec![
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--publisher-store",
        path,
        "--rendezvous",
        servers,
    ];
    args.extend_from_slice(command);
    let mut child = Process(
        Command::new(bin())
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let status = wait_for_exit(&mut child);
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (
        status.success(),
        serde_json::from_str(&line).unwrap_or(Value::Null),
    )
}

fn wait_for_exit(process: &mut Process) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "publisher failed to yield");
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn higher_route_and_withdrawal_fence_old_processes_even_without_periodic_refresh() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let (_server, addr) = directory("127.0.0.1:0");
    let (mut first, start) = persistent(&addr, path, FIRST, "0");
    assert_eq!(start["sequence"], "1");
    assert!(
        !control(
            &addr,
            path,
            &["--no-direct", "--advertise", SECOND, "--sequence", "1"]
        )
        .0
    );
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["seq"], "1");
    let (mut second, next) = persistent(&addr, path, SECOND, "0");
    assert_eq!(next["sequence"], "2");
    assert!(!wait_for_exit(&mut first).success());
    let route = raw_lookup(&addr, EXAMPLE_NODE);
    assert_eq!(route["seq"], "2");
    assert_eq!(route["candidates"][0]["port"], "7820");
    let (ok, reply) = control(&addr, path, &["--revoke"]);
    assert!(ok, "{reply}");
    assert_eq!(reply["through"], "2");
    assert!(!wait_for_exit(&mut second).success());
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["type"], "not_found");
    let (_third, latest) = persistent(&addr, path, FIRST, "0");
    assert_eq!(latest["sequence"], "3");
    let (ok, retry) = control(&addr, path, &["--retry-withdrawal"]);
    assert!(ok);
    assert_eq!(retry["through"], "2");
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["seq"], "3");
}

#[test]
fn refresh_and_failed_registration_consume_numbers_before_reopening() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let offline = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = offline.local_addr().unwrap().to_string();
    assert!(
        !control(
            &address,
            path,
            &["--no-direct", "--advertise", FIRST, "--sequence", "17"]
        )
        .0
    );
    drop(offline);
    let (_server, address) = directory(&address);
    let (responder, ready) = persistent(&address, path, SECOND, "1");
    assert_eq!(ready["sequence"], "18");
    let deadline = Instant::now() + Duration::from_secs(5);
    let high = loop {
        let seq = raw_lookup(&address, EXAMPLE_NODE)["seq"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        if seq > 18 {
            break seq;
        }
        assert!(Instant::now() < deadline, "no refreshed route");
        std::thread::sleep(Duration::from_millis(120));
    };
    drop(responder);
    let (_restarted, ready) = persistent(&address, path, FIRST, "0");
    assert!(ready["sequence"].as_str().unwrap().parse::<u64>().unwrap() > high);
}

#[test]
fn offline_directory_receives_saved_floor_after_exit_without_publishing_another_route() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let (_primary, first) = directory("127.0.0.1:0");
    let (publisher, _) = persistent(&first, path, FIRST, "0");
    let original = raw_lookup(&first, EXAMPLE_NODE);
    drop(publisher);
    let offline = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = offline.local_addr().unwrap().to_string();
    let both = format!("{second},{first},{first}");
    let (ok, partial) = control(&both, path, &["--revoke"]);
    assert!(!ok);
    assert_eq!(partial["confirmed"], 1);
    assert_eq!(partial["directories"], 2);
    assert_eq!(partial["through"], "1");
    drop(offline);
    let (_secondary, _) = directory(&second);
    let (ok, retry) = control(&both, path, &["--retry-withdrawal"]);
    assert!(ok, "{retry}");
    assert_eq!(retry["confirmed"], 2);
    assert_eq!(retry["retry"], true);
    assert_eq!(retry["through"], "1");
    for addr in [&first, &second] {
        assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["type"], "not_found");
        let delayed = directory_request(
            addr,
            json!({"type":"register","advertisement":original["advertisement"]}),
        );
        assert_eq!(delayed["reason"], "revoked");
    }
    let (_new, ready) = persistent(&first, path, SECOND, "0");
    assert_eq!(ready["sequence"], "2");
}

#[test]
fn live_reconciliation_retires_an_old_record_on_a_late_directory() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let (_primary, first) = directory("127.0.0.1:0");
    let (old, _) = persistent(&first, path, FIRST, "0");
    let old = {
        let record = raw_lookup(&first, EXAMPLE_NODE);
        drop(old);
        json!({"type":"register","advertisement":record["advertisement"]})
    };
    assert!(control(&first, path, &["--revoke"]).0);
    let offline = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = offline.local_addr().unwrap().to_string();
    let (_new, ready) = persistent(&format!("{first},{second}"), path, SECOND, "0");
    assert_eq!(ready["sequence"], "2");
    drop(offline);
    let (_late, _) = directory(&second);
    assert_eq!(
        directory_request(&second, old.clone())["type"],
        "registered"
    );
    let deadline = Instant::now() + Duration::from_secs(19);
    while raw_lookup(&second, EXAMPLE_NODE)["type"] != "not_found" {
        assert!(
            Instant::now() < deadline,
            "missing automatic withdrawal retry"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    assert_eq!(directory_request(&second, old)["reason"], "revoked");
    assert_eq!(raw_lookup(&first, EXAMPLE_NODE)["seq"], "2");
}

#[test]
fn withdrawal_retry_never_initializes_a_fresh_database_or_advances_a_route() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let (_server, addr) = directory("127.0.0.1:0");
    for command in [
        &["--retry-withdrawal"][..],
        &["--revoke"],
        &["--retry-withdrawal", "--revoke"],
        &["--retry-withdrawal", "--sequence", "2"],
    ] {
        assert!(!control(&addr, path, command).0);
        assert!(!store.exists());
    }
    let (_process, _) = persistent(&addr, path, FIRST, "0");
    assert!(!control(&addr, path, &["--retry-withdrawal"]).0);
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["seq"], "1");
    let other = Command::new(bin())
        .args([
            "node",
            "--signing-key",
            &"17".repeat(32),
            "--publisher-store",
            path,
            "--rendezvous",
            &addr,
            "--revoke",
        ])
        .output()
        .unwrap();
    assert!(!other.status.success());
    assert!(String::from_utf8_lossy(&other.stderr).contains("publisher key mismatch"));
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["seq"], "1");
}

#[test]
fn withdrawal_outlives_a_local_bind_failure_and_never_reuses_a_number() {
    let files = tempfile::tempdir().unwrap();
    let store = files.path().join("publisher.sqlite");
    let path = store.to_str().unwrap();
    let (_server, addr) = directory("127.0.0.1:0");
    let (old, ready) = persistent(&addr, path, FIRST, "0");
    assert_eq!(ready["sequence"], "1");
    drop(old);
    let held = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = held.local_addr().unwrap().to_string();
    assert!(!control(&addr, path, &["--revoke", "--listen", &blocked]).0);
    // No packet could have reached the service. Local retirement survives.
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["seq"], "1");
    let (ok, retry) = control(&addr, path, &["--retry-withdrawal"]);
    assert!(ok, "{retry}");
    assert_eq!(retry["through"], "1");
    assert_eq!(raw_lookup(&addr, EXAMPLE_NODE)["type"], "not_found");
    let (_restarted, ready) = persistent(&addr, path, SECOND, "0");
    assert_eq!(ready["sequence"], "2");
}
