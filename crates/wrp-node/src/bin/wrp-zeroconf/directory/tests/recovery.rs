use super::*;
use crate::common::MAX_RECORDS;
use std::fs;
use tempfile::tempdir;

fn state_with(path: &Path) -> State {
    State {
        record_store: Some(path.into()),
        ..State::default()
    }
}

fn issue(node: &str, seq: &str) -> Value {
    register_message(node, seq, candidates("7810"))
}

#[test]
fn failed_snapshot_does_not_confirm_or_change_a_route_or_floor() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("routes.json");
    let mut state = state_with(&file);
    assert_eq!(
        handle(&mut state, &issue("a", "1"), address(1))[0].0["type"],
        "registered"
    );
    let old = fs::read(&file).unwrap();
    // Renaming a file over the existing directory must fail on all targets.
    state.record_store = Some(dir.path().into());
    for req in [issue("a", "2"), issue("b", "1")] {
        assert_eq!(
            handle(&mut state, &req, address(2))[0].0["reason"],
            "storage"
        );
    }
    let revoke = json!({"type":"revoke","node_id":"a","seq":"1"});
    assert_eq!(
        handle(&mut state, &revoke, address(1))[0].0["reason"],
        "storage"
    );
    assert_eq!(state.records.len(), 1);
    assert_eq!(state.records["a"]["seq"], "1");
    assert_eq!(state.record_sources["a"], address(1));
    assert!(state.revocations.is_empty());
    assert_eq!(fs::read(&file).unwrap(), old);
    state.record_store = Some(file.clone());
    state.revocation_store = Some(dir.path().into());
    assert_eq!(
        handle(&mut state, &revoke, address(1))[0].0["reason"],
        "storage"
    );
    assert_eq!(fs::read(&file).unwrap(), old);
    assert!(state.revocations.is_empty());
    state.revocation_store = None;
    assert_eq!(
        handle(&mut state, &revoke, address(1))[0].0["type"],
        "revoked"
    );
    let mut restart = state_with(&file);
    store::restore(&mut restart).unwrap();
    assert!(restart.records.is_empty());
    assert_eq!(
        handle(&mut restart, &issue("a", "1"), address(1))[0].0["reason"],
        "revoked"
    );
    assert_eq!(
        handle(&mut restart, &issue("a", "2"), address(1))[0].0["type"],
        "registered"
    );
}

#[test]
fn external_floor_fences_old_snapshot_during_cleanup_and_requires_the_file() {
    let dir = tempdir().unwrap();
    let routes = dir.path().join("routes");
    let floors = dir.path().join("floors");
    let dual = || State {
        record_store: Some(routes.clone()),
        revocation_store: Some(floors.clone()),
        ..State::default()
    };
    let mut state = dual();
    store::restore(&mut state).unwrap();
    assert_eq!(
        handle(&mut state, &issue("a", "4"), address(1))[0].0["type"],
        "registered"
    );
    let old = fs::read(&routes).unwrap();
    state.record_store = Some(dir.path().into());
    assert_eq!(apply_revocation(&mut state, "a", 4), Ok(true));
    assert_eq!(fs::read(&routes).unwrap(), old);
    let mut restored = dual();
    store::restore(&mut restored).unwrap();
    assert_eq!(restored.revocations["a"], 4);
    assert!(restored.records.is_empty());
    assert!(store::restore(&mut state_with(&routes)).is_err());
    fs::remove_file(&floors).unwrap();
    assert!(store::restore(&mut dual()).is_err());
    let mut alias = state_with(&floors);
    alias.revocation_store = Some(dir.path().join("./floors"));
    assert!(store::restore(&mut alias).is_err());
    assert!(!floors.exists());
}

#[test]
fn legacy_snapshot_import_and_migration_keep_inclusive_thresholds() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("records.json");
    let mut old = state_with(&file);
    handle(&mut old, &issue("a", "3"), address(1));
    let legacy =
        json!({"records":{"a":{"source":address(1).to_string(),"record":old.records["a"]}}});
    fs::write(&file, legacy.to_string()).unwrap();
    let mut before = state_with(&file);
    store::restore(&mut before).unwrap();
    assert_eq!(before.records["a"]["seq"], "3");
    assert_eq!(apply_revocation(&mut before, "a", 2), Ok(true));
    let floor = dir.path().join("external.json");
    fs::write(&floor, br#"{"a":1,"b":7}"#).unwrap();
    let mut after = state_with(&file);
    after.revocation_store = Some(floor.clone());
    store::restore(&mut after).unwrap();
    assert_eq!(after.revocations["a"], 2);
    assert_eq!(after.revocations["b"], 7);
    assert_eq!(after.revocations, store::load_revocations(&floor).unwrap());
    assert_eq!(after.records["a"]["seq"], "3");
}

#[test]
fn delayed_controls_do_not_delete_new_routes_or_resurrect_old_ones() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("signed.json");
    let signer = load_signer(&"42".repeat(32)).unwrap();
    let id = signer.public.as_str();
    let trusted = || State {
        trust_keys: vec![id.to_string()],
        ..state_with(&file)
    };
    let signed = |seq, port| {
        let ad = build_advertisement(
            &signer,
            seq,
            candidates(port).as_array().unwrap(),
            epoch_seconds(),
        )
        .unwrap();
        json!({"type":"register","advertisement":ad})
    };
    let mut state = trusted();
    let newer = signed(3, "7812");
    assert_eq!(
        handle(&mut state, &newer, address(1))[0].0["type"],
        "registered"
    );
    assert_eq!(
        handle(&mut state, &newer, address(1))[0].0["type"],
        "registered"
    );
    assert_eq!(
        handle(&mut state, &signed(2, "7811"), address(2))[0].0["reason"],
        "stale"
    );
    assert_eq!(
        handle(&mut state, &signed(3, "7813"), address(3))[0].0["reason"],
        "conflict"
    );
    let sync = json!({"type":"withdraw_sync","withdrawal":signer.withdrawal(2).unwrap()});
    state.propagate.push(address(5));
    assert_eq!(handle(&mut state, &sync, address(3)).len(), 1);
    assert!(handle(&mut state, &sync, address(3)).is_empty());
    assert_eq!(state.records[id]["seq"], "3");
    assert_eq!(state.record_sources[id], address(1));
    assert_eq!(
        handle(&mut state, &issue("demo", "1"), address(3))[0].0["reason"],
        "forbidden"
    );
    let other = Withdrawal::issue(&[0x43; 32], 99).unwrap();
    let withdraw = json!({"type":"withdraw","withdrawal":other});
    assert_eq!(
        handle(&mut state, &withdraw, address(3))[0].0["reason"],
        "forbidden"
    );
    let mut restart = trusted();
    store::restore(&mut restart).unwrap();
    assert_eq!(restart.revocations[id], 2);
    assert_eq!(restart.records[id]["seq"], "3");
    let mut changed: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    changed["records"][id]["record"]["candidates"][0]["port"] = json!("7900");
    fs::write(&file, changed.to_string()).unwrap();
    assert!(store::restore(&mut trusted()).is_err());
}

#[test]
fn capacity_reclaims_expired_routes_but_preserves_all_floors() {
    let mut state = State::default();
    for n in 0..MAX_RECORDS {
        let id = format!("user{n}");
        state.records.insert(id.clone(), json!({"expires_at":"1"}));
        state.record_sources.insert(id, address(1));
    }
    assert_eq!(
        handle(&mut state, &issue("new", "1"), address(1))[0].0["type"],
        "registered"
    );
    assert_eq!(state.records.len(), 1);
    assert_eq!(state.record_sources.len(), 1);
    for n in 0..store::MAX_REVOCATIONS {
        assert_eq!(
            apply_revocation(&mut state, &format!("old{n}"), 1),
            Ok(true)
        );
    }
    assert_eq!(apply_revocation(&mut state, "new", 1), Err("quota"));
    assert_eq!(apply_revocation(&mut state, "old0", 2), Ok(true));
    assert_eq!(state.revocations.len(), store::MAX_REVOCATIONS);
    assert!(state.records.contains_key("new"));
}
