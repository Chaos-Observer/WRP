//! Exercise the installed command surface, including a disposable three-voter group.
use serde_json::Value;
use std::process::Command;

fn trial() -> Command {
    Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
}

#[test]
fn rejects_ambiguous_or_destructive_arguments_before_launch() {
    let folder = tempfile::tempdir().unwrap();
    let original = folder.path().join("keep.json");
    std::fs::write(&original, "preserve me").unwrap();
    for args in [
        &["check", "--report", "keep.json"][..],
        &["check", "--report", "x.txt"],
        &["check", "--ipv6", "--ipv4"],
        &["check", "--ipv4", "--ipv4"],
        &["check", "--report", "a.json", "--report", "b.json"],
        &["check", "--report"],
        &["play", "one", "two"],
        &["play", "missing"],
        &["other"],
    ] {
        let result = trial()
            .args(args)
            .current_dir(folder.path())
            .output()
            .unwrap();
        assert!(!result.status.success(), "{args:?}");
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("preserve me"));
    }
    assert_eq!(std::fs::read_to_string(&original).unwrap(), "preserve me");
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[test]
fn check_runs_without_a_portal_and_reports_only_the_declared_fields() {
    let folder = tempfile::tempdir().unwrap();
    let report = folder.path().join("feedback.json");
    let result = trial()
        .current_dir(folder.path())
        .args(["check", "--ipv4", "--report"])
        .arg(&report)
        .env("TEMP", folder.path())
        .env("TMP", folder.path())
        .env("TMPDIR", folder.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let raw = std::fs::read_to_string(&report).unwrap();
    let summary: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        summary,
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    );
    let schema: Value = serde_json::from_str(include_str!(
        "../../../specs/validation/trial-report-v1.json"
    ))
    .unwrap();
    let fields = schema["required"].as_array().unwrap();
    assert_eq!(fields.len(), summary.as_object().unwrap().len());
    for key in fields {
        assert!(summary.get(key.as_str().unwrap()).is_some());
    }
    for (key, definition) in schema["properties"].as_object().unwrap() {
        if let Some(value) = definition.get("const") {
            assert_eq!(&summary[key], value);
        }
    }
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["family"], "IPv4");
    assert_eq!(summary["cleaned"], true);
    assert!(summary["stopped_at"].is_null());
    let steps = schema["properties"]["checks"]["prefixItems"]
        .as_array()
        .unwrap();
    let expected: Vec<_> = steps.iter().map(|item| item["const"].clone()).collect();
    assert_eq!(summary["checks"], Value::Array(expected));
    for fragment in [
        "127.0.0.1",
        "::1",
        ".der",
        ".sqlite",
        "certificate",
        "password",
        "capability",
        "private_key",
    ] {
        assert!(!raw.contains(fragment));
    }
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
}
