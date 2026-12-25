use super::{
    account, decision,
    fixture::{op, Fixture, ACCOUNT},
    update,
};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command as Process, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use wrp_core::account_directory::DirectoryOutcome;
use wrp_node::services::{
    account_directory as api,
    directory::{Command, Response, PROFILE},
};

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(fixture: &Fixture, fresh: bool) -> (Vec<Running>, PathBuf) {
    let mut voters = Vec::new();
    let mut addresses = vec![];
    let mut policy = Value::Null;
    for index in 0..3 {
        let mut command = Process::new(env!("CARGO_BIN_EXE_wrp-directory-replica"));
        command.arg(fixture.config(index));
        if index == 0 && fresh {
            command.arg("--initialize");
        }
        let mut child = Running(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).unwrap();
            let _ = sender.send(line);
        });
        let line = receiver.recv_timeout(Duration::from_secs(15)).unwrap();
        let ready: Value = serde_json::from_str(&line).expect("directory replica failed to start");
        assert_eq!(ready["readiness"], "listeners_bound");
        assert_eq!(ready["profile"], PROFILE);
        if index == 0 {
            policy = ready["enrollment_policy"].clone();
        }
        assert_eq!(policy, ready["enrollment_policy"]);
        addresses.push(ready["client_address"].as_str().unwrap().to_owned());
        voters.push(child);
    }
    let path = fixture.client_config(&addresses, policy);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Response::Leader(_)) = run(&path, Command::Probe) {
            break;
        }
        assert!(Instant::now() < deadline, "no quorum read after startup");
        thread::sleep(Duration::from_millis(100));
    }
    (voters, path)
}

fn run(path: &Path, body: Command) -> Result<Response, String> {
    let mut child = Process::new(env!("CARGO_BIN_EXE_wrp-directory-client"))
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&body).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&output.stdout).unwrap())
}

#[test]
fn portal_free_client_recovers_account_and_original_decision_after_three_process_restart() {
    let fixture = Fixture::new(None);
    let (mut hosts, path) = start(&fixture, true);
    decision(
        run(&path, update(1, 2, 0, "Aster")).unwrap(),
        DirectoryOutcome::Updated,
        false,
    );
    let signed = || account(api::Request::GetSigned { account: ACCOUNT });
    let Response::Account(document) = run(&path, signed()).unwrap() else {
        panic!("no document")
    };
    let api::Response::SignedAccount { document } = *document else {
        panic!("no signature")
    };
    assert_eq!(document.record.display_name, "Aster");
    assert!(fixture.keys.contains(&document.public_key));
    // Stop one process. It may be the leader. Retry only probes, never the update.
    drop(hosts.remove(0));
    let deadline = Instant::now() + Duration::from_secs(25);
    while run(&path, Command::Probe).is_err() {
        assert!(Instant::now() < deadline, "no majority after voter loss");
        thread::sleep(Duration::from_millis(100));
    }
    decision(
        run(&path, update(2, 3, 0, "Polaris")).unwrap(),
        DirectoryOutcome::Updated,
        false,
    );
    drop(hosts.pop());
    let error = run(&path, signed()).unwrap_err();
    assert!(
        error.contains("matching quorum read"),
        "unexpected minority error: {error}"
    );
    drop(hosts);
    let (_hosts, path) = start(&fixture, false);
    decision(
        run(&path, Command::Lookup { operation: op(2) }).unwrap(),
        DirectoryOutcome::Updated,
        false,
    );
    decision(
        run(&path, update(2, 3, 0, "Polaris")).unwrap(),
        DirectoryOutcome::Updated,
        true,
    );
    let Response::Account(after) = run(&path, signed()).unwrap() else {
        panic!("no restored document")
    };
    let api::Response::SignedAccount { document: restored } = *after else {
        panic!("no restored signature")
    };
    assert_eq!(restored.record.display_name, "Polaris");
    assert_eq!(restored.record.updated_revision, 4);
    assert_ne!(restored.checkpoint, document.checkpoint);
}
