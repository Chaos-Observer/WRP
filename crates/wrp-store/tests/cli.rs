use std::fs;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use wrp_core::{Command as DomainCommand, IdentityId, Intent, ItemName, OperationId};

fn database_path() -> std::path::PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("wrp-local-cli-{suffix}.db"))
}

fn run(args: &[&str], input: Option<String>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wrp-local"));
    command.args(args).current_dir(std::env::temp_dir());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        use std::io::Write;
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
fn cli_applies_json_and_reads_position_from_an_external_process() {
    let database = database_path();
    let path = database.to_str().unwrap();
    let revision = run(&[path, "revision"], None);
    assert!(revision.status.success());
    assert_eq!(
        String::from_utf8_lossy(&revision.stdout).trim(),
        r#"{"revision":0}"#
    );

    let identity = IdentityId([0xabu8; 32]);
    let intent = Intent {
        operation: OperationId([1; 16]),
        expected_revision: 0,
        command: DomainCommand::Issue {
            item: ItemName::new("ore").unwrap(),
            to: identity,
            quantity: 7,
        },
    };
    let applied = run(
        &[path, "apply"],
        Some(serde_json::to_string(&intent).unwrap()),
    );
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let decision: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(decision["revision"], 1);
    assert_eq!(decision["replayed"], false);

    let position = run(&[path, "position", "ore", &"ab".repeat(32)], None);
    assert!(
        position.status.success(),
        "{}",
        String::from_utf8_lossy(&position.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&position.stdout).unwrap();
    assert_eq!(value["revision"], 1);
    assert_eq!(value["position"]["available"], 7);
    assert_eq!(value["position"]["reserved"], 0);

    drop(fs::remove_file(database));
}

#[test]
fn cli_rejects_unknown_command_without_creating_a_database() {
    let database = database_path();
    let output = run(&[database.to_str().unwrap(), "listen"], None);
    assert!(!output.status.success());
    assert!(!database.exists());
}
