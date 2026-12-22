use super::*;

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

#[test]
fn signed_revocation_propagates_to_peer_server_and_survives_restart() {
    let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let dir = std::env::temp_dir().join(format!(
        "wrp-zeroconf-propagation-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store_a = dir.join("a.json").to_string_lossy().to_string();
    let store_b = dir.join("b.json").to_string_lossy().to_string();

    let port_a = free_port();
    let port_b = free_port();
    let addr_a = format!("127.0.0.1:{port_a}");
    let addr_b = format!("127.0.0.1:{port_b}");
    let rendezvous = format!("{addr_a},{addr_b}");
    let (_server_a, listen_a) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_a,
        "--trust-key",
        public,
        "--revocation-store",
        &store_a,
        "--propagate-to",
        &addr_b,
    ]);
    assert_eq!(listen_a["event"], "listening");
    let (server_b, listen_b) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_b,
        "--trust-key",
        public,
        "--revocation-store",
        &store_b,
    ]);
    assert_eq!(listen_b["event"], "listening");

    let (_publisher, ready) = spawn_reader(&[
        "node",
        "--signing-key",
        seed,
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &rendezvous,
        "--advertise",
        "192.168.1.60:7810",
    ]);
    assert_eq!(ready["event"], "ready", "{ready}");
    assert_eq!(ready["node_id"], public);
    assert_eq!(raw_lookup(&addr_a, public)["type"], "record");
    assert_eq!(raw_lookup(&addr_b, public)["type"], "record");

    let (ok, revoked) = run_sender(&[
        "node",
        "--signing-key",
        seed,
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &addr_a,
        "--advertise",
        "192.168.1.60:7810",
        "--revoke",
        "--revoke-seq",
        "1",
    ]);
    assert!(ok, "{revoked}");
    assert_eq!(revoked["event"], "revoke");
    assert_eq!(revoked["reply"]["type"], "revoked");

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut propagated = false;
    while std::time::Instant::now() < deadline {
        let reply = raw_lookup(&addr_b, public);
        if reply["type"] == "not_found" {
            propagated = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(propagated, "revocation did not reach peer server");

    drop(server_b);
    let (_restarted_b, listen_b2) = spawn_reader(&[
        "serve",
        "--listen",
        &addr_b,
        "--trust-key",
        public,
        "--revocation-store",
        &store_b,
    ]);
    assert_eq!(listen_b2["event"], "listening");
    assert_eq!(raw_lookup(&addr_b, public)["type"], "not_found");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_records_store_refuses_startup() {
    let dir = std::env::temp_dir().join(format!("wrp-corrupt-records-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.json");
    std::fs::write(&store, b"{\"records\":{\"bad\":{}}}").unwrap();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let output = Command::new(bin())
        .args([
            "serve",
            "--listen",
            &addr,
            "--records-store",
            store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("record store"),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).trim().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

fn publish(addr: &str, sequence: &str, candidate: &str) -> Process {
    let (process, ready) = spawn_reader(&[
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--rendezvous",
        addr,
        "--advertise",
        candidate,
        "--no-direct",
        "--sequence",
        sequence,
        "--refresh-seconds",
        "0",
    ]);
    assert_eq!(ready["signed"], true);
    assert_eq!(ready["node_id"], EXAMPLE_NODE);
    process
}

fn withdraw_at(addr: &str, sequence: &str) -> (bool, Value) {
    run_sender(&[
        "node",
        "--signing-key",
        EXAMPLE_SEED,
        "--rendezvous",
        addr,
        "--revoke",
        "--revoke-seq",
        sequence,
    ])
}

#[test]
fn signed_route_floor_survives_records_only_restart_and_network_change() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("directory.json");
    let start = || {
        spawn_reader(&[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--records-store",
            path.to_str().unwrap(),
            "--trust-key",
            EXAMPLE_NODE,
        ])
    };
    let (server, ready) = start();
    let addr = ready["listen"].as_str().unwrap();
    let publisher = publish(addr, "7", "192.168.1.60:7810");
    let old = raw_lookup(addr, EXAMPLE_NODE);
    assert_eq!(old["seq"], "7");
    let legacy = directory_request(
        addr,
        json!({"type":"revoke","advertisement":old["advertisement"]}),
    );
    assert_eq!(legacy["reason"], "forbidden");
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE), old);
    drop(publisher);
    let (ok, revoked) = withdraw_at(addr, "7");
    assert!(ok, "{revoked}");
    assert_eq!(revoked["complete"], true);
    drop(server);
    let (_server, ready) = start();
    let addr = ready["listen"].as_str().unwrap();
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["type"], "not_found");
    let replay = directory_request(
        addr,
        json!({"type":"register","advertisement":old["advertisement"]}),
    );
    assert_eq!(replay["reason"], "revoked");
    let _next = publish(addr, "8", "192.168.1.61:7820");
    let new_record = raw_lookup(addr, EXAMPLE_NODE);
    assert_eq!(new_record["seq"], "8");
    assert_eq!(new_record["candidates"][0]["port"], "7820");
    for seq in ["6", "7"] {
        assert!(withdraw_at(addr, seq).0);
        assert_eq!(raw_lookup(addr, EXAMPLE_NODE), new_record);
    }
}

#[test]
fn offline_directory_has_partial_ack_and_can_retry_the_same_withdrawal() {
    let (_server, ready) = spawn_reader(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trust-key",
        EXAMPLE_NODE,
    ]);
    let addr = ready["listen"].as_str().unwrap();
    let offline = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = offline.local_addr().unwrap().to_string();
    let both = format!("{addr},{addr},{second}");
    let (ok, partial) = withdraw_at(&both, "12");
    assert!(!ok);
    assert_eq!(partial["complete"], false);
    assert_eq!(partial["confirmed"], 1);
    assert_eq!(partial["directories"], 2);
    drop(offline);
    let (_second, _) = spawn_reader(&["serve", "--listen", &second, "--trust-key", EXAMPLE_NODE]);
    let (ok, retry) = withdraw_at(&both, "12");
    assert!(ok, "{retry}");
    assert_eq!(retry["complete"], true);
    assert_eq!(retry["confirmed"], 2);
}

#[test]
fn failed_snapshot_does_not_acknowledge_or_publish_a_change() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("absent").join("records.json");
    let (_server, ready) = spawn_reader(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--records-store",
        path.to_str().unwrap(),
        "--trust-key",
        EXAMPLE_NODE,
    ]);
    let addr = ready["listen"].as_str().unwrap();
    let (ok, failed) = withdraw_at(addr, "2");
    assert!(!ok);
    assert_eq!(failed["reply"]["reason"], "storage");
    assert_eq!(failed["confirmed"], 0);
    std::fs::create_dir(path.parent().unwrap()).unwrap();
    let _node = publish(addr, "1", "192.168.1.62:7810");
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["seq"], "1");
    assert!(withdraw_at(addr, "2").0);
    assert_eq!(raw_lookup(addr, EXAMPLE_NODE)["type"], "not_found");
}
