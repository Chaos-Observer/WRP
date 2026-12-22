//! Independent OS processes on one machine, real IPv6 UDP and TLS.
//! This test supplies no physical-host or public-network acceptance evidence.
#[path = "support/replica_process.rs"]
mod replica_process;
use replica_process::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::UdpSocket,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const ACTORS: u8 = 3;
const PROFILE: &str = "assets-raft-host/1";
const REPLICA_PROFILE: &str = "wrp-assets-raft-quic-alpha/1";
const REPLICA: &str = env!("CARGO_BIN_EXE_wrp-asset-replica");
const CLIENT: &str = env!("CARGO_BIN_EXE_wrp-asset-client");
const NO_QUORUM: &str = "no enrolled asset replica provided a matching quorum read";

fn input(request: Value) -> Value {
    json!({"operation":vec![200;16],"request":request})
}
fn submit(operation: u8, revision: &str, action: Value) -> Value {
    json!({"operation":vec![operation;16],"request":{"Submit":{"operation":vec![operation;16],"expected_revision":revision,"action":action}}})
}
fn recorded(base: &Path, id: u64, actor: u8, request: Value) -> Value {
    let path = base.join(format!("private-asset-{actor}.sqlite"));
    client_with(base, id, actor, request, Some(&path))
}

fn local_failure(base: &Path, id: u64, actor: u8, journal: u8, request: Value, reason: &str) {
    let output = journal_process(base, id, actor, journal, request, false);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(error["error"].as_str().unwrap().contains(reason), "{error}");
}

fn journal_process(
    base: &Path,
    id: u64,
    actor: u8,
    journal: u8,
    request: Value,
    recovery: bool,
) -> std::process::Output {
    use std::{io::Write, process::Stdio};
    let mut command = Command::new(CLIENT);
    command
        .arg(base.join(format!("client-{id}-{actor}.json")))
        .arg("--journal")
        .arg(base.join(format!("private-asset-{journal}.sqlite")));
    if recovery {
        command.arg("--recover-file");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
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
    // Save the first request before dialing, then exit the client. A second
    // process may only obtain a fresh read, never another business submission.
    let issue = original["request"].clone();
    assert_eq!(
        recorded(base, first, 1, issue.clone())["Applied"]["revision"],
        "1"
    );
    assert_eq!(
        recorded(base, first, 1, issue.clone())["Found"]["replayed"],
        true
    );
    let recover_issue = json!({"Recover":{"operation":vec![1;16]}});
    let mut altered = issue.clone();
    altered["Submit"]["action"]["Issue"]["to"] = json!(vec![3; 32]);
    local_failure(base, first, 1, 1, altered.clone(), "already bound");
    local_failure(base, first, 2, 1, recover_issue.clone(), "scope mismatch");
    let lookup = |value: &Value| input(json!({"LookupIntent":value["Submit"]}));
    assert_eq!(
        client(base, first, 1, lookup(&altered)),
        json!({"Rejected":"KeyConflict"})
    );
    assert_eq!(
        client(base, first, 2, lookup(&altered)),
        json!({"Found":null})
    );
    assert_eq!(
        client(base, first, 1, lookup(&issue))["Found"]["revision"],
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
        recorded(base, replacement, 1, recover_issue.clone())["Found"]["revision"],
        "1"
    );
    assert_eq!(
        recorded(
            base,
            replacement,
            1,
            json!({"Resend":{"operation":vec![1;16]}})
        )["Found"]["revision"],
        "1"
    );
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
    // Lose quorum before a new client's first business send. A later query
    // must not submit the release even though the original revision is valid.
    let release =
        submit(5, "3", json!({"Release":{"item":"alloy","quantity":"1"}}))["request"].clone();
    assert_eq!(
        recorded(base, replacement, 2, release.clone()),
        json!("Unavailable")
    );
    assert_eq!(
        recorded(base, replacement, 1, recover_issue.clone()),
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
    assert_eq!(
        recorded(base, restored, 1, recover_issue)["Found"]["revision"],
        "1"
    );
    let recover = json!({"Recover":{"operation":vec![5;16]}});
    let resend = json!({"Resend":{"operation":vec![5;16]}});
    assert_eq!(
        recorded(base, restored, 2, recover.clone()),
        json!({"Found":null})
    );
    assert_eq!(recorded(base, restored, 2, release), json!({"Found":null}));
    assert_eq!(
        recorded(base, restored, 2, resend.clone())["Applied"]["revision"],
        "4"
    );
    assert_eq!(
        recorded(base, restored, 2, recover)["Found"]["outcome"],
        "Released"
    );
    assert_eq!(
        recorded(base, restored, 2, resend)["Found"]["revision"],
        "4"
    );
    // A file is never interpreted as a requested write. Only new, confirmed
    // exact matches may enter the journal. A modified recipient or a future
    // key in the file must not change balances or introduce a saved request.
    let policy: Value = serde_json::from_slice(
        &std::fs::read(base.join(format!("policy-{restored}.json"))).unwrap(),
    )
    .unwrap();
    let file = |request: Value| {
        json!({
            "profile":"wrp-asset-recovery/1","actor":vec![2;32],"world":vec![9;32],"enrollment_policy":policy,"request":request
        })
    };
    let read_file = |file: Value| journal_process(base, restored, 2, 2, file, true);
    let import = |file: Value| {
        let out = read_file(file);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let unknown = submit(6, "4", json!({"Reserve":{"item":"alloy","quantity":"2"}}));
    assert_eq!(
        import(file(unknown["request"].clone())),
        json!({"Found":null})
    );
    local_failure(
        base,
        restored,
        2,
        2,
        json!({"Resend":{"operation":vec![6;16]}}),
        "no saved",
    );
    let changed = submit(4, "2", json!({"Reserve":{"item":"alloy","quantity":"1"}}));
    assert_eq!(
        import(file(changed["request"].clone())),
        json!({"Rejected":"KeyConflict"})
    );
    local_failure(
        base,
        restored,
        2,
        2,
        json!({"Recover":{"operation":vec![4;16]}}),
        "no saved",
    );
    let matched =
        file(submit(4, "2", json!({"Reserve":{"item":"alloy","quantity":"2"}}))["request"].clone());
    for field in ["actor", "world", "enrollment_policy", "unexpected"] {
        let mut bad = matched.clone();
        bad[field] = json!(vec![55; 32]);
        assert!(!read_file(bad).status.success());
    }
    assert!(!read_file(unknown["request"].clone()).status.success());
    assert!(!read_file(file(json!({"Describe":{}}))).status.success());
    assert_eq!(import(matched.clone())["Found"]["revision"], "3");
    assert_eq!(import(matched)["Found"]["replayed"], true);
    assert_eq!(
        recorded(
            base,
            restored,
            2,
            json!({"Resend":{"operation":vec![4;16]}})
        )["Found"]["revision"],
        "3"
    );
    let final_balance = client(
        base,
        restored,
        2,
        input(json!({"Balance":{"item":"alloy"}})),
    );
    assert_eq!(final_balance["Balance"]["available"], "2");
    assert_eq!(final_balance["Balance"]["reserved"], "1");
    assert_eq!(final_balance["Balance"]["revision"], "4");
}
