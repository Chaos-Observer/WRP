use serde_json::Value;
use std::process::Command;

#[test]
fn two_authorities_transfer_one_avatar_only_after_fresh_source_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    for family in ["none", "ipv4", "ipv6"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrp-trial"));
        cmd.current_dir(dir.path()).arg("cross");
        if family != "none" {
            cmd.arg(format!("--quorum-{family}"));
        }
        let result = cmd.output().unwrap();
        assert!(
            result.status.success(),
            "{family} {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let body: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(body["physical_hosts"], 1);
        assert_eq!(body["active_regions"], 1);
        assert_eq!(body["generation"], 2);
        assert_eq!(body["public_reachability_tested"], false);
        if family == "none" {
            assert!(body["replication"].is_null());
        } else {
            let topology = &body["replication"];
            assert_eq!(topology["family"], family);
            assert_eq!(topology["domains"], 2);
            assert_eq!(topology["voters"], 6);
            assert_eq!(topology["source_leader_replaced"], true);
            assert_eq!(topology["stores_reopened"], 6);
        }
        for check in [
            "domain_scopes_checked",
            "cancelled_and_released",
            "late_export_rejected",
            "missing_finality_fenced",
            "completed_after_expiry",
            "activation_replay_checked",
            "old_generation_rejected",
        ] {
            assert_eq!(body[check], true);
        }
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
#[test]
fn no_unapproved_network_or_file_options() {
    for options in [
        ["--remote", "host"],
        ["--quorum-ipv4", "--quorum-ipv6"],
        ["--report", "x.json"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
            .arg("cross")
            .args(options)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}
