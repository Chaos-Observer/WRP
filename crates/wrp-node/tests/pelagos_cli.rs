use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};
const BIN: &str = env!("CARGO_BIN_EXE_wrp-pelagos");
#[test]
fn standalone_client_reproduces_published_regions() {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("../../../specs/content/pelagos-v1.json")).unwrap();
    assert_eq!(rows.len(), 5);
    for row in rows {
        let output = Command::new(BIN)
            .args(["generate", &row["seed"].to_string()])
            .output()
            .unwrap();
        assert!(output.status.success());
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        let manifest = wrp_protocol::content::Manifest::decode_json(
            &serde_json::to_vec(&body["manifest"]).unwrap(),
        )
        .unwrap();
        manifest
            .verify_package(&[(
                "scene.json",
                body["scene_json"].as_str().unwrap().as_bytes(),
            )])
            .unwrap();
        assert_eq!(body["digest"], row["digest"]);
        assert_eq!(manifest.files[0].sha256, row["scene_sha256"]);
    }
}
#[test]
fn standalone_replay_rejects_wrong_region_and_duplicate_deltas() {
    let sample = json!({"actor":vec![1;32],"operation":vec![1;16],"expected_revision":0,"site":0,"action":"Sample","seed":42});
    for (seed, events, ok) in [
        ("42", json!([sample]), true),
        ("43", json!([sample]), false),
        ("42", json!([sample, sample]), false),
    ] {
        let mut child = Command::new(BIN)
            .args(["replay", seed])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&events).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.success(), ok);
        if ok {
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap()["history"],
                events
            );
        }
    }
}

#[test]
fn help_is_a_successful_non_mutating_smoke_check() {
    for flag in ["--help", "-h"] {
        let reply = Command::new(BIN).arg(flag).output().unwrap();
        assert!(reply.status.success());
        assert!(reply.stderr.is_empty());
        assert!(String::from_utf8(reply.stdout)
            .unwrap()
            .contains("replay SEED"));
    }
    assert!(!Command::new(BIN).output().unwrap().status.success());
}
