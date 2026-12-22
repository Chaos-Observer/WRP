use super::*;

#[test]
fn rust_server_and_nodes_cover_direct_relay_and_invite() {
    let server_port = free_port();
    let server_addr = format!("127.0.0.1:{server_port}");
    let (_server, listen) = spawn_reader(&["serve", "--listen", &server_addr]);
    assert_eq!(listen["event"], "listening");
    assert_eq!(listen["port"], json!(server_port));

    let (alice, ready) = spawn_reader(&[
        "node",
        "--id",
        "alice",
        "--listen",
        "127.0.0.1:0",
        "--rendezvous",
        &server_addr,
    ]);
    assert_eq!(ready["event"], "ready");
    let invite = ready["invite"].clone();

    let (ok, direct) = run_sender(&[
        "node",
        "--id",
        "bob",
        "--rendezvous",
        &server_addr,
        "--peer",
        "alice",
        "--text",
        "hello",
    ]);
    assert!(ok, "{direct}");
    assert_eq!(direct["status"], "ok");
    assert_eq!(direct["path"], "direct");
    assert_eq!(direct["result"]["value"], "alice:hello");

    let invite_arg = invite.to_string();
    let (ok, invited) = run_sender(&[
        "node",
        "--id",
        "bob-invite",
        "--peer-invite",
        &invite_arg,
        "--text",
        "invite",
    ]);
    assert!(ok, "{invited}");
    assert_eq!(invited["status"], "ok");
    assert_eq!(invited["mode"], "invite");

    drop(alice);
    let relay_addr = format!("127.0.0.1:{}", free_port());
    let (_relay_only, relay_ready) = spawn_reader(&[
        "node",
        "--id",
        "relay-alice",
        "--listen",
        &relay_addr,
        "--rendezvous",
        &server_addr,
        "--no-direct",
    ]);
    assert_eq!(relay_ready["event"], "ready");
    let (ok, relayed) = run_sender(&[
        "node",
        "--id",
        "bob-relay",
        "--rendezvous",
        &server_addr,
        "--peer",
        "relay-alice",
        "--text",
        "relay",
    ]);
    assert!(ok, "{relayed}");
    assert_eq!(relayed["status"], "ok");
    assert_eq!(relayed["path"], "relay");
    assert_eq!(relayed["result"]["value"], "relay-alice:relay");
}

#[test]
fn records_survive_restart_and_stun_probe_reports_mapping() {
    let dir = std::env::temp_dir().join(format!("wrp-zeroconf-records-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.json");
    let store_text = store.to_str().unwrap().to_owned();

    {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let (_server, listen) =
            spawn_reader(&["serve", "--listen", &addr, "--records-store", &store_text]);
        assert_eq!(listen["event"], "listening");
        let (node, ready) = spawn_reader(&[
            "node",
            "--id",
            "alice",
            "--listen",
            "127.0.0.1:0",
            "--rendezvous",
            &addr,
            "--no-direct",
            "--advertise",
            "192.168.1.50:7810",
        ]);
        assert_eq!(ready["event"], "ready");
        drop(node);
    }
    assert!(store.is_file(), "records store was not written");

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let (_server, listen) =
        spawn_reader(&["serve", "--listen", &addr, "--records-store", &store_text]);
    assert_eq!(listen["event"], "listening");
    let record = raw_lookup(&addr, "alice");
    assert_eq!(record["type"], "record");
    assert_eq!(record["node_id"], "alice");
    assert_eq!(record["candidates"][0]["address"], "192.168.1.50");

    let (ok, mapping) = run_sender(&["stun-probe", "--server", &addr, "--timeout-ms", "1000"]);
    assert!(ok, "{mapping}");
    assert_eq!(mapping["event"], "stun-mapping");
    assert_eq!(mapping["ip"], "127.0.0.1");
    assert!(mapping["port"].as_u64().unwrap() > 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn turn_server_writes_auth_audit_log() {
    let dir = std::env::temp_dir().join(format!("wrp-turn-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("turn-audit.jsonl");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let (_server, listening) = spawn_reader(&[
        "turn-server",
        "--listen",
        &addr,
        "--public-ip",
        "127.0.0.1",
        "--realm",
        "wrp-test",
        "--user",
        "turn-user=turn-pass",
        "--audit-log",
        audit.to_str().unwrap(),
    ]);
    assert_eq!(listening["event"], "turn-listening", "{listening}");
    let (_host, ready) = spawn_reader(&[
        "turn-host",
        "--server",
        &addr,
        "--username",
        "turn-user",
        "--password",
        "turn-pass",
        "--realm",
        "wrp-test",
        "--target",
        "127.0.0.1:9",
    ]);
    assert_eq!(ready["event"], "turn-host-ready", "{ready}");
    let mut content = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        content = std::fs::read_to_string(&audit).unwrap_or_default();
        if content.contains("\"event\":\"turn-auth\"") {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(content.contains("\"event\":\"turn-auth\""), "{content}");
    assert!(content.contains("\"ok\":true"), "{content}");
    assert!(content.contains("\"username\":\"turn-user\""), "{content}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn exchange_through_tunnel(relay: &str, peer: &str, session: &str, target: &UdpSocket) {
    use wrp_node::tunnel::{start_client, DEFAULT_QUOTA_BYTES};
    let deadline = std::time::Instant::now() + Duration::from_secs(17);
    let forwarder = loop {
        match start_client(
            relay,
            "sender",
            session,
            peer,
            DEFAULT_QUOTA_BYTES,
            "127.0.0.1:0",
        ) {
            Ok(client) => break client,
            Err(e) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{peer} did not reattach: {e}"
                );
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    };
    let app = UdpSocket::bind("127.0.0.1:0").unwrap();
    app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    target
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut buffer = [0; 512];
    // Retry an opaque test datagram while a fixed listener is joining.
    loop {
        app.send_to(b"ping", forwarder.listen).unwrap();
        if let Ok((size, source)) = target.recv_from(&mut buffer) {
            assert_eq!(&buffer[..size], b"ping");
            target.send_to(b"pong", source).unwrap();
            let (size, _) = app.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], b"pong");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{peer} forwarding deadline"
        );
    }
}

#[test]
fn live_hosts_and_a_responder_recover_after_relay_restart_without_republishing() {
    use wrp_node::tunnel::start_host_forwarder;
    let (relay, listening) = spawn_reader(&["serve", "--listen", "127.0.0.1:0"]);
    let addr = listening["listen"].as_str().unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let destination = target.local_addr().unwrap().to_string();
    let _auto = start_host_forwarder(addr, "auto-host", None, &destination, "127.0.0.1:0").unwrap();
    let _fixed = start_host_forwarder(
        addr,
        "fixed-host",
        Some("named"),
        &destination,
        "127.0.0.1:0",
    )
    .unwrap();
    let (_responder, ready) = spawn_reader(&[
        "node",
        "--id",
        "responder",
        "--rendezvous",
        addr,
        "--no-direct",
        "--refresh-seconds",
        "0",
    ]);
    exchange_through_tunnel(addr, "auto-host", "auto", &target);
    exchange_through_tunnel(addr, "fixed-host", "named", &target);
    drop(relay);
    let (_again, _) = spawn_reader(&["serve", "--listen", addr]);
    exchange_through_tunnel(addr, "auto-host", "auto", &target);
    exchange_through_tunnel(addr, "fixed-host", "named", &target);
    assert_eq!(raw_lookup(addr, "responder")["type"], "not_found");
    let (ok, result) = run_sender(&[
        "node",
        "--id",
        "returning",
        "--peer-invite",
        &ready["invite"].to_string(),
        "--text",
        "reconnected",
    ]);
    assert!(ok, "{result}");
    assert_eq!(result["path"], "relay");
    assert_eq!(result["result"]["value"], "responder:reconnected");
}

#[test]
fn lost_initial_tunnel_offer_is_retried_without_a_second_allocation_or_payload_replay() {
    use std::net::SocketAddr;
    let (_relay, listening) = spawn_reader(&["serve", "--listen", "127.0.0.1:0"]);
    let relay: SocketAddr = listening["listen"].as_str().unwrap().parse().unwrap();
    fn receive(sock: &UdpSocket) -> Value {
        let mut bytes = [0; 4097];
        let n = sock.recv(&mut bytes).unwrap();
        serde_json::from_slice(&bytes[..n]).unwrap()
    }
    fn exchange(sock: &UdpSocket, msg: Value) -> Value {
        sock.send(&serde_json::to_vec(&msg).unwrap()).unwrap();
        receive(sock)
    }
    let attach = |id: &str| {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect(relay).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            exchange(&s, json!({"type":"attach","node_id":id}))["type"],
            "attached"
        );
        s
    };
    let peer = attach("automatic");
    let initiator = attach("sender");
    assert_eq!(
        exchange(&peer, json!({"type":"tunnel_listen","node_id":"automatic"}))["type"],
        "tunnel_listened"
    );
    let request = json!({"type":"tunnel_open","session":"same-allocation","initiator":"sender",
        "peer":"automatic","require_listener":true,"quota_bytes":16});
    let opened = exchange(&initiator, request.clone());
    assert_eq!(opened["type"], "tunnel_opened");
    let ignored = receive(&peer); // Deliberately drop the first notification.
    let retry = receive(&peer);
    assert_eq!(retry["type"], "tunnel_offer");
    for key in ["session", "peer_port", "client_port"] {
        assert_eq!(retry[key], ignored[key]);
        assert_eq!(retry[key], opened[key]);
    }
    assert!(retry["ttl_seconds"].as_u64().unwrap() <= ignored["ttl_seconds"].as_u64().unwrap());
    let bind_data = |key: &str| {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .connect(SocketAddr::new(
                relay.ip(),
                retry[key].as_u64().unwrap().try_into().unwrap(),
            ))
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket.send(b"\0").unwrap();
        socket
    };
    let data = bind_data("peer_port");
    let sender = bind_data("client_port");
    // The first peer data packet suppresses all remaining offers.
    let mut buffer = [0; 1024];
    peer.set_read_timeout(Some(Duration::from_millis(850)))
        .unwrap();
    assert!(peer.recv(&mut buffer).is_err());
    assert_eq!(exchange(&initiator, request)["reason"], "session");
    sender.send(b"once").unwrap();
    let n = data.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..n], b"once");
    data.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    assert!(data.recv(&mut buffer).is_err());
}
