//! Three native voters and independent authenticated clients on IPv6 loopback.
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
use wrp_node::workshop::PROFILE;

const ACTORS: u8 = 5;
const REPLICA_PROFILE: &str = "wrp-workshop-raft-quic-alpha/1";
const REPLICA: &str = env!("CARGO_BIN_EXE_wrp-workshop-replica");
const CLIENT: &str = env!("CARGO_BIN_EXE_wrp-workshop-client");
const NO_QUORUM: &str = "no enrolled workshop replica provided a matching quorum read";

fn leader(base: &Path, hosts: &BTreeMap<u64, Host>) -> u64 {
    let end = Instant::now() + Duration::from_secs(40);
    loop {
        for &id in hosts.keys() {
            if client(base, id, 1, json!("Probe"))["Leader"]["actor"] == json!(vec![1; 32]) {
                return id;
            }
        }
        assert!(Instant::now() < end, "workshop quorum read deadline");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn submit(n: u8, action: Value) -> Value {
    json!({"Submit":{"domain":vec![9;32],"account":vec![40;32],"operation":vec![n;16],"action":action}})
}
fn events(after: u64) -> Value {
    json!({"Events":{"account":vec![40;32],"after":after}})
}
fn enroll(n: u8) -> Value {
    submit(
        n,
        json!({"Enroll":{"device":vec![6;32],"epoch":0,"key":vec![2;32],"expires":4000000000u64}}),
    )
}
fn delegate(n: u8, enrollment: u8) -> Value {
    submit(
        n,
        json!({"Delegate":{"device":vec![6;32],"epoch":0,"enrollment":vec![enrollment;16],
        "agents":[vec![3;32],vec![4;32]],"uses":1,"expires":3999999999u64}}),
    )
}
fn craft(n: u8, grant: u8, material: u8) -> Value {
    submit(
        n,
        json!({"Craft":{"grant":vec![grant;16],"material":vec![material;32]}}),
    )
}

#[test]
fn separate_processes_fence_agents_and_reconcile_effects_after_election_and_restart() {
    let directory = Directory::new();
    let base = &directory.0;
    for i in 1..=ACTORS {
        credentials(base, &format!("user-{i}"));
    }
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("[::1]:0").unwrap())
        .collect();
    let members:Vec<_>=sockets.iter().enumerate().map(|(i,s)|
        json!({"id":i+1,"address":s.local_addr().unwrap(),"certificate":format!("voter-{}.cert.der",i+1),"server_name":"localhost"})).collect();
    let clients: Vec<_> = (1..=ACTORS)
        .map(|a| json!({"certificate":format!("user-{a}.cert.der"),"actor":vec![a;32]}))
        .collect();
    for id in 1..=3 {
        credentials(base, &format!("voter-{id}"));
        let config = json!({
            "host_profile":PROFILE, "member":id,"world":vec![9;32],
            "replica_bind":members[id-1]["address"],"client_bind":"[::1]:0","database":format!("workshop-{id}.db"),
            "certificate":format!("voter-{id}.cert.der"),"private_key":format!("voter-{id}.key.der"),
            "members":members,"clients":clients,
            "workshop_genesis":{"domain":vec![9;32],"recipe_digest":vec![11;32],
                "accounts":[{"account":vec![40;32],"controller":vec![1;32],"recovery":vec![10;32]}],
                "materials":[vec![7;32],vec![8;32]]}
        });
        std::fs::write(base.join(format!("member-{id}.json")), config.to_string()).unwrap();
    }
    drop(sockets);
    let mut hosts = BTreeMap::new();
    let boot = |hosts: &mut BTreeMap<u64, Host>, initialize| {
        for id in [2, 3, 1] {
            let (host, address) = start(base, id, initialize && id == 1);
            configure_clients(base, id, &address);
            hosts.insert(id, host);
        }
        leader(base, hosts)
    };
    let recorded = |id, actor, body| {
        client_with(
            base,
            id,
            actor,
            body,
            Some(&base.join(format!("client-{actor}.sqlite"))),
        )
    };
    let sync = || json!({"Sync":{"account":vec![40;32]}});
    let recover = |n: u8| json!({"Recover":{"account":vec![40;32],"operation":vec![n;16]}});
    let resend = |n: u8| json!({"Resend":{"account":vec![40;32],"operation":vec![n;16]}});
    let first = boot(&mut hosts, true);
    let denied = json!({"Refused":"Unauthorized"});
    assert_eq!(client(base, first, 5, enroll(1)), denied);
    assert_eq!(
        client(base, first, 1, enroll(1))["Decision"]["outcome"],
        "Enrolled"
    );
    assert_eq!(
        client(base, first, 2, delegate(2, 1))["Decision"]["outcome"],
        "Delegated"
    );
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| recorded(first, 3, craft(3, 2, 7))["Online"].clone());
        let b = scope.spawn(|| recorded(first, 4, craft(4, 2, 8))["Online"].clone());
        (a.join().unwrap(), b.join().unwrap())
    });
    let (win, lose, actor, item) = if a["Decision"]["outcome"] == "Exhausted" {
        (b, a, 4, 8)
    } else {
        (a, b, 3, 7)
    };
    assert_eq!(lose["Decision"]["outcome"], "Exhausted");
    assert_eq!(
        win["Decision"]["outcome"],
        json!({"Crafted":{"item":vec![item;32],"event":1}})
    );
    let lookup =
        json!({"Lookup":{"original_actor":vec![actor;32],"intent":win["Decision"]["intent"]}});
    let replay = json!({"Submit":win["Decision"]["intent"]});
    let mut recovered = win;
    recovered["Decision"]["replayed"] = json!(true);
    assert_eq!(recorded(first, 1, sync())["Synced"]["added"], 1);
    drop(hosts.remove(&first));
    let next = leader(base, &hosts);
    assert_eq!(recorded(next, actor, recover(actor))["Online"], recovered);
    assert_eq!(recorded(next, actor, replay.clone())["Online"], recovered);
    assert_eq!(recorded(next, 1, sync())["Synced"]["added"], 0);
    assert_eq!(recorded(next, actor, sync())["Online"], denied);
    assert_eq!(client(base, next, actor, lookup.clone()), recovered);
    assert_eq!(client(base, next, actor, replay.clone()), recovered);
    assert_eq!(client(base, next, 5, lookup.clone()), denied);
    assert_eq!(client(base, next, actor, events(0)), denied);
    assert_eq!(
        client(base, next, 1, events(0))["Events"]["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let revoke = submit(5, json!({"RevokeDevice":{"device":vec![6;32],"epoch":0}}));
    assert_eq!(
        client(base, next, 1, revoke)["Decision"]["outcome"],
        "DeviceRevoked"
    );
    assert_eq!(client(base, next, actor, lookup.clone()), denied);
    // A cached receipt must not override a live permission check.
    assert_eq!(recorded(next, actor, recover(actor))["Online"], denied);
    assert_eq!(client(base, next, actor, replay.clone()), denied);
    assert_eq!(client(base, next, 1, lookup.clone()), recovered);
    let other = *hosts.keys().find(|id| **id != next).unwrap();
    drop(hosts.remove(&other));
    assert_eq!(client(base, next, 1, events(0)), "Unavailable");
    assert_eq!(recorded(next, 1, enroll(6)), "Unavailable");
    hosts.clear();

    let path = base.join("member-1.json");
    let saved = std::fs::read(&path).unwrap();
    let mut changed: Value = serde_json::from_slice(&saved).unwrap();
    changed["workshop_genesis"]["materials"] = json!([vec![17; 32]]);
    std::fs::write(&path, changed.to_string()).unwrap();
    let output = Command::new(REPLICA).arg(&path).output().unwrap();
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("policy changed"));
    std::fs::write(path, saved).unwrap();

    let restored = boot(&mut hosts, false);
    assert_eq!(client(base, restored, 1, lookup), recovered);
    assert_eq!(recorded(restored, 1, enroll(6))["Online"], "Unconfirmed");
    assert_eq!(recorded(restored, 1, recover(6))["Online"], "Unconfirmed");
    assert_eq!(
        recorded(restored, 1, resend(6))["Online"]["Decision"]["replayed"],
        false
    );
    assert_eq!(client(base, restored, actor, replay), denied);
    assert_eq!(
        client(base, restored, 2, delegate(7, 6))["Decision"]["outcome"],
        "Delegated"
    );
    assert_eq!(
        client(base, restored, 3, craft(8, 7, item))["Decision"]["outcome"],
        "NoMaterial"
    );
    assert_eq!(
        client(base, restored, 4, craft(9, 7, 15 - item))["Decision"]["outcome"]["Crafted"]
            ["event"],
        2
    );
    let synced = recorded(restored, 1, sync());
    assert_eq!(synced["Synced"]["added"], 1);
    assert_eq!(synced["Synced"]["after"], 1);
    assert_eq!(synced["Synced"]["through"], 2);
    assert_eq!(synced["Synced"]["observed"].as_array().unwrap().len(), 2);
    assert_eq!(recorded(restored, 1, sync())["Synced"]["added"], 0);
    let page = client(base, restored, 1, events(1));
    let delta = page["Events"]["events"].as_array().unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0]["sequence"], 2);
    assert_eq!(delta[0]["item"], json!(vec![15 - item; 32]));
    assert_eq!(
        client(base, restored, 1, events(2))["Events"]["events"],
        json!([])
    );
}
