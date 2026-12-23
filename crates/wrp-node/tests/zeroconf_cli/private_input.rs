use super::*;
use std::io::Write;

fn private(args: &[&str], data: Value) -> (Process, Value) {
    let mut child = Process(
        Command::new(bin())
            .args(args)
            .env_remove("WRP_ZEROCONF_SIGNING_KEY")
            .env_remove("WRP_ZEROCONF_SECRET")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(data.to_string().as_bytes())
        .unwrap();
    let message = read_json_line(&mut child.0);
    (child, message)
}

#[test]
fn signed_publication_uses_a_pipe_without_echoing_secrets() {
    let (_directory, listening) = spawn_reader(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trust-key",
        EXAMPLE_NODE,
    ]);
    let address = listening["listen"].as_str().unwrap();
    let (_publisher, ready) = private(
        &[
            "node",
            "--private-stdin",
            "--rendezvous",
            address,
            "--no-direct",
            "--advertise",
            "192.168.1.40:7011",
            "--refresh-seconds",
            "0",
        ],
        json!({"signing_key":EXAMPLE_SEED, "secret":"test-control-only"}),
    );
    assert_eq!(ready["signed"], true);
    assert_eq!(ready["node_id"], EXAMPLE_NODE);
    assert!(!ready.to_string().contains(EXAMPLE_SEED));
    assert!(!ready.to_string().contains("test-control-only"));
    assert_eq!(raw_lookup(address, EXAMPLE_NODE)["node_id"], EXAMPLE_NODE);
}

#[test]
fn private_turn_server_and_host_obtain_an_allocation() {
    let address = format!("127.0.0.1:{}", free_port());
    let password = "test-only-allocation";
    let (_server, listening) = private(
        &[
            "turn-server",
            "--private-stdin",
            "--listen",
            &address,
            "--public-ip",
            "127.0.0.1",
            "--realm",
            "local-test",
        ],
        json!({"users":[{"username":"pilot","password":password}]}),
    );
    assert_eq!(listening["event"], "turn-listening");
    let (_host, ready) = private(
        &[
            "turn-host",
            "--private-stdin",
            "--server",
            &address,
            "--username",
            "pilot",
            "--realm",
            "local-test",
            "--target",
            "127.0.0.1:9",
        ],
        json!({"password":password}),
    );
    assert_eq!(ready["event"], "turn-host-ready");
    assert!(!listening.to_string().contains(password));
    assert!(!ready.to_string().contains(password));
}

#[test]
fn startup_errors_reject_conflicting_sources_and_never_echo_private_input() {
    for flags in [
        vec!["node", "--private-stdin", "--signing-key", "example-only"],
        vec!["turn-host", "--private-stdin", "--password", "example-only"],
        vec![
            "turn-server",
            "--private-stdin",
            "--user",
            "pilot=example-only",
        ],
        vec!["node", "--private-stdin", "--private-stdin"],
        vec!["serve", "--private-stdin"],
    ] {
        let out = Command::new(bin()).args(flags).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).trim(),
            "unsupported or conflicting private input source"
        );
    }
    let mut child = Command::new(bin())
        .args(["turn-host", "--private-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"unexpected-private-field":"example-only"}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "invalid private startup input"
    );
}
