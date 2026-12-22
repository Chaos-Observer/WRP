use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn run(args: &[&str], input: Option<&str>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-world-local"));
    command
        .args(args)
        .current_dir(std::env::temp_dir())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn operator_cli_persists_ticks_and_joined_world_state() {
    let database = std::env::temp_dir().join(format!(
        "wrp-world-cli-{}.sqlite",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path = database.to_str().unwrap();
    assert!(run(&[path, "tick"], None).status.success());
    let join = r#"{"actor":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"operation":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"expected_revision":0,"command":"Join"}"#;
    let joined = run(&[path, "apply"], Some(join));
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr)
    );
    let status = run(&[path, "status"], None);
    assert!(status.status.success());
    let value: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(value["profile"], "helios-local/2");
    assert_eq!(value["tick"], 1);
    assert_eq!(value["revision"], 1);
    let _ = std::fs::remove_file(database);
}

#[test]
fn operator_cli_explicit_schema_2_upgrade_preserves_existing_history() {
    let database = std::env::temp_dir().join(format!(
        "wrp-world-migrate-cli-{}-{}.sqlite",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path = database.to_str().unwrap();
    assert!(!run(&[path, "migrate-schema-2"], None).status.success());
    assert!(!database.exists());
    let mut journal = wrp_world_store::WorldJournal::open(&database).unwrap();
    let intent = wrp_world::Intent {
        actor: wrp_core::IdentityId([1; 32]),
        operation: wrp_core::OperationId([1; 16]),
        expected_revision: 0,
        command: wrp_world::Command::Join,
    };
    journal.apply(intent.clone()).unwrap();
    drop(journal);
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch("UPDATE world_state SET schema_version=2; PRAGMA user_version=2;")
        .unwrap();
    let before: Vec<u8> = connection
        .query_row("SELECT state FROM world_state", [], |r| r.get(0))
        .unwrap();
    drop(connection);
    assert!(!run(&[path, "status"], None).status.success());
    let migrated = run(&[path, "migrate-schema-2"], None);
    assert!(
        migrated.status.success(),
        "{}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(value, serde_json::json!({"migrated":true,"schema":3}));
    let mut journal = wrp_world_store::WorldJournal::open(&database).unwrap();
    assert!(journal.apply(intent).unwrap().replayed);
    drop(journal);
    let connection = rusqlite::Connection::open(&database).unwrap();
    let after: Vec<u8> = connection
        .query_row("SELECT state FROM world_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(before, after);
    drop(connection);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
}
