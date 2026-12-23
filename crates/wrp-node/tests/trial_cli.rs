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
        &["suite", "one", "two"],
        &["suite", "missing"],
        &["__local_workspace", "keep.json"],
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

/// The external owner must outlive a crashed launcher and remove only its own
/// synthetic data. Its stdin is disjoint from all voter pipes.
#[test]
fn suite_supervises_five_domains_and_cleans_up_after_launcher_exit() {
    use ring::digest::{digest, SHA256};
    use std::{
        fs,
        io::{BufRead, BufReader},
        process::Stdio,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    let web = tempfile::tempdir().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let body = b"<!doctype html><title>Trial fixture</title>";
    let hash: String = digest(&SHA256, body)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut files = Vec::new();
    for name in [
        "index.html",
        "404.html",
        "world/helios/index.html",
        "world/alpine/index.html",
        "world/pelagos/index.html",
        "assets/index.html",
        "inbox/index.html",
    ] {
        let path = web.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
        files.push(serde_json::json!({"path":name,"bytes":body.len(),"sha256":hash}));
    }
    let manifest = serde_json::json!({
        "schema":"wrp-static-web-release/1",
        "trialProfiles":["wrp-local-trial/1","wrp-local-suite/2"],
        "sources":{"WRP":option_env!("WRP_SOURCE_REVISION")},
        "files":files
    });
    let mut incompatible = manifest.clone();
    incompatible["trialProfiles"][1] = serde_json::json!("wrp-local-suite/1");
    let mut partial = manifest.clone();
    partial["files"].as_array_mut().unwrap().pop();
    for (fixture, reason) in [
        (incompatible, "unsupported_suite_website"),
        (partial, "missing_suite_route"),
    ] {
        fs::write(
            web.path().join("release-manifest.json"),
            fixture.to_string(),
        )
        .unwrap();
        let mut invalid = trial()
            .arg("suite")
            .arg(web.path())
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Keep the parent alive until the manifest is checked. EOF would race
        // the graceful-shutdown branch and hide a protocol mismatch.
        let input = invalid.stdin.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while invalid.try_wait().unwrap().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        drop(input);
        let refused = invalid.wait_with_output().unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains(reason));
    }
    fs::write(
        web.path().join("release-manifest.json"),
        manifest.to_string(),
    )
    .unwrap();
    let mut launcher = trial()
        .arg("suite")
        .arg(web.path())
        .env("TEMP", temp.path())
        .env("TMP", temp.path())
        .env("TMPDIR", temp.path())
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = launcher.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = tx.send(line);
    });
    let url = rx.recv_timeout(Duration::from_secs(100));
    let directories: Vec<_> = fs::read_dir(temp.path()).unwrap().flatten().collect();
    let initialized = directories.len() == 1
        && ["helios", "alpine", "pelagos", "assets", "social"]
            .iter()
            .all(|name| {
                let domain = directories[0].path().join(name);
                (1..=3).all(|id| domain.join(format!("member-{id}.sqlite")).is_file())
                    && (1..=2).all(|id| domain.join(format!("companion-{id}.json")).is_file())
            });
    let _ = launcher.kill();
    let _ = launcher.wait();
    reader.join().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while fs::read_dir(temp.path()).unwrap().next().is_some() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    let url = url.unwrap();
    assert!(url.starts_with("http://127.0.0.1:") && url.trim().ends_with("/?suite=1"));
    assert!(
        initialized,
        "all five services must have separate credentials and databases"
    );
    assert_eq!(fs::read(web.path().join("index.html")).unwrap(), body);
}
