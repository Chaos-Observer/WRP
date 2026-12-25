//! The offline command must never run a voter or open an operator's live store.
use serde_json::{json, Value};
use std::{ffi::OsStr, path::Path, process::Command};

fn run(args: &[&str], dir: &Path) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let response: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(response["scope"], "static_plan_only");
    assert_eq!(response["services_started"], false);
    response
}

#[test]
fn offline_plans_and_module_interfaces_remain_separate() {
    let folder = tempfile::tempdir().unwrap();
    let names = run(&["plan", "--list"], folder.path());
    let report = run(&["plan", "--all"], folder.path());
    let all = report["plans"].as_array().unwrap();
    assert_eq!(names["profiles"].as_array().unwrap().len(), all.len());
    let check = run(&["plan", "world-and-community"], folder.path());
    let plan = &check["plans"][0];
    assert_eq!(
        plan["domains"],
        json!({"primary":"replica","community":"replica"})
    );
    assert!(all.contains(plan));
    let module = run(&["plan", "--module", "IM"], folder.path());
    assert_eq!(module["module"]["kind"], "domain_service");
    assert!(module["module"]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["name"] == "deliverEnvelope"
            && op["handler_roles"] == json!(["mailbox_service"])));
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
}

#[test]
fn local_profile_input_cannot_redefine_the_catalog_or_expose_secret_text() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("private.json");
    let mut template = json!({
        "id":"artist","extends":"participant","purpose":"private note",
        "local_modules":["Agent"],"module_roles":[{"module":"Agent","role":"planner"}],
        "optional_modules":[],"local_domains":[],"remote_domains":[],
        "role_constraints":["no authority"],"acceptance":["read original task"]
    });
    std::fs::write(&path, template.to_string()).unwrap();
    let report = run(&["plan", "--file", "private.json"], folder.path());
    assert_eq!(report["plans"][0]["profile"], "artist");
    assert!(!report.to_string().contains("private note"));
    template["modules"] = json!(["private note"]);
    std::fs::write(&path, template.to_string()).unwrap();
    for args in [
        &["plan", "--file", "private.json"][..],
        &["plan", "--list", "extra"],
        &["plan", "--file"],
        &["plan", "--module", "Framework"],
        &["plan", "--module", "Node"],
        &["plan", "unknown"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
            .current_dir(folder.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(!diagnostic.contains("private note") && !diagnostic.contains("private.json"));
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        template.to_string()
    );
    assert_eq!(
        std::fs::read_dir(folder.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name(),
        OsStr::new("private.json")
    );
}

#[test]
fn native_profile_inventory_is_separate_from_candidate_templates() {
    let dir = tempfile::tempdir().unwrap();
    let report = run(&["plan", "--services"], dir.path());
    assert_eq!(
        report["service_scope"],
        "fixed_membership_profile_inventory"
    );
    assert!(report.get("plans").is_none());
    let services = report["services"].as_array().unwrap();
    assert_eq!(services.len(), 8);
    for program in [
        "world",
        "alpine",
        "account",
        "account-assets",
        "directory",
        "asset",
        "workshop",
        "social",
    ] {
        let row = services.iter().find(|r| r["program"] == program).unwrap();
        assert!(row["database_id"].as_i64().unwrap() > 0);
        assert!(row["host_profile"]
            .as_str()
            .unwrap()
            .contains("-raft-host/"));
        assert!(!row["related_roles"].as_array().unwrap().is_empty());
        if program == "social" {
            assert!(row["scope"].as_str().unwrap().contains("synthetic"));
        }
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn module_inventory_and_operation_traces_distinguish_a_client_from_its_authority() {
    let dir = tempfile::tempdir().unwrap();
    let items = run(&["plan", "--modules"], dir.path());
    let rows = items["modules"].as_array().unwrap();
    assert_eq!(rows.len(), 27);
    assert!(rows
        .iter()
        .all(|r| r["evidence"]["scope"] == "per_scenario_only"
            && r["candidate_operations"].as_u64().unwrap() > 0));
    assert!(!rows
        .iter()
        .any(|r| r["id"] == "Framework" || r["id"] == "Node"));
    let account = run(&["plan", "--module", "IM"], dir.path());
    let roles = account["module"]["role_contracts"].as_array().unwrap();
    assert!(roles
        .iter()
        .any(|r| r["id"] == "client_session" && r["scope"] == "client"));
    assert!(roles
        .iter()
        .any(|r| r["id"] == "mailbox_service" && r["scope"] == "domain"));
    let participant = run(&["plan", "participant"], dir.path());
    let bindings = participant["plans"][0]["bindings"].as_array().unwrap();
    let identity = bindings
        .iter()
        .find(|b| {
            b["consumer"]["module"] == "IM"
                && b["consumer"]["role"] == "client_session"
                && b["dependency"] == "identity_authority"
        })
        .unwrap();
    assert_eq!(
        identity["calls"]["required"],
        json!(["fetchMailbox", "sendEnvelope"])
    );
    assert_eq!(
        identity["calls"]["conditional"],
        json!(["advanceEncryptedGroup"])
    );
    let send = run(
        &[
            "plan",
            "--call",
            "participant",
            "node/IM/client_session",
            "sendEnvelope",
        ],
        dir.path(),
    );
    let send = &send["call"];
    assert_eq!(send["authorization_checked"], false);
    assert_eq!(send["availability_checked"], false);
    assert_eq!(send["scope"], "client");
    assert_eq!(send["evidence"]["role"], "client_session");
    assert_eq!(send["evidence"]["level"], "scenario");
    assert!(send["evidence"]["test"]["path"]
        .as_str()
        .unwrap()
        .ends_with(".rs"));
    assert!(send["service_conditions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["mode"] == "required"
            && g["dependency"] == "identity_authority"
            && g["target"]["kind"] == "remote_domain"));
    let group = run(
        &[
            "plan",
            "--call",
            "participant",
            "node/IM/client_session",
            "advanceEncryptedGroup",
        ],
        dir.path(),
    );
    assert!(group["call"]["service_conditions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["mode"] == "conditional"
            && g["activation"]
                .as_str()
                .is_some_and(|note| !note.is_empty())));
    let mailbox = run(
        &[
            "plan",
            "--call",
            "world-and-community",
            "community/IM/mailbox_service",
            "deliverEnvelope",
        ],
        dir.path(),
    );
    assert_eq!(mailbox["call"]["scope"], "domain");
    assert!(mailbox["call"]["role_dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |b| b["placement"] == "same_domain" && b["target"]["provider"]["domain"] == "community"
        ));
    for args in [
        &["participant", "node/IM/client_session", "deliverEnvelope"][..],
        &["participant", "node/IM/client_session"],
        &[
            "participant",
            "node/IM/client_session",
            "sendEnvelope",
            "ignore_policy",
        ],
        &[
            "world-and-community",
            "primary/IM/mailbox_service",
            "deliverEnvelope",
        ],
        &[
            "world-and-community",
            "community/IM/mailbox_service",
            "sendEnvelope",
        ],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
            .current_dir(dir.path())
            .args(["plan", "--call"])
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn concepts_and_delivery_gates_are_never_counted_as_installed_modules() {
    let dir = tempfile::tempdir().unwrap();
    let report = run(&["plan", "--architecture"], dir.path());
    let a = &report["architecture"];
    assert_eq!(a["status"], "candidate");
    let entities = a["entities"].as_array().unwrap();
    for id in ["Specifications", "Framework", "Node", "Platform"] {
        assert!(entities
            .iter()
            .any(|e| e["id"] == id && e["catalog_module"].is_null()));
    }
    assert!(entities.iter().any(|e| e["id"] == "Runtime"
        && e["kind"] == "runtime_subsystem"
        && e["catalog_module"] == "Runtime"));
    assert!(a["model"]["relations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["from"] == "NodeInstance"
            && r["to"] == "RuntimeInstance"
            && r["cardinality"] == "one_to_one"));
    assert_eq!(a["delivery_stages"].as_array().unwrap().len(), 6);
    let status = run(&["plan", "--gaps"], dir.path());
    let review = &status["review"];
    assert_eq!(review["release_evaluated"], false);
    assert_eq!(review["tests_executed"], false);
    assert_eq!(review["acceptance_gates"].as_array().unwrap().len(), 27);
    assert_eq!(review["scope"], "scenario_links_only");
    assert!(review["acceptance_gates"]
        .as_array()
        .unwrap()
        .iter()
        .all(|gate| ["current", "status", "next"]
            .iter()
            .all(|key| gate[key].as_str().is_some_and(|v| !v.is_empty()))));
    let counts = review["role_operation_counts"].as_object().unwrap();
    for level in ["scenario", "building_block", "unmapped"] {
        assert!(counts[level].is_u64());
    }
    let total: u64 = counts.values().map(|n| n.as_u64().unwrap()).sum();
    // The review is keyed by (module, role, operation), not by the number
    // of distinct operation names. Some logical operations are exposed by
    // more than one role, so the complete trace currently contains 167 pairs.
    assert_eq!(total, 167);
    let remaining = review["without_named_scenario"].as_array().unwrap();
    assert_eq!(
        remaining.len() as u64 + counts["scenario"].as_u64().unwrap(),
        total
    );
    assert!(remaining.iter().all(|item| item["level"] != "scenario"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn embedded_applications_do_not_masquerade_as_standalone_services() {
    let dir = tempfile::tempdir().unwrap();
    let programs = run(&["plan", "--services"], dir.path());
    let report = run(&["plan", "--applications"], dir.path());
    assert_eq!(
        report["application_scope"],
        "replicated_state_machines_only"
    );
    let apps = report["applications"].as_array().unwrap();
    let services = programs["services"].as_array().unwrap();
    assert_eq!(apps.len(), 22);
    let migration = apps
        .iter()
        .find(|app| app["application_profile"] == "wrp-control-migration-application/1")
        .expect("missing bilateral account-control migration application");
    assert_eq!(
        migration["related_roles"],
        json!([["Identity", "authority_service"]])
    );
    assert!(migration["program"].is_null() && migration["host_profile"].is_null());
    assert_eq!(
        apps.iter().filter(|a| !a["program"].is_null()).count(),
        services.len()
    );
    for s in services {
        let item = apps.iter().find(|a| a["program"] == s["program"]).unwrap();
        for key in [
            "application_profile",
            "replication_profile",
            "host_profile",
            "database_id",
            "related_roles",
            "scope",
        ] {
            assert_eq!(item[key], s[key]);
        }
        assert!(item["trial"].is_null());
    }
    assert_eq!(
        apps.iter()
            .filter(|a| a["offline_migration_reader"] == true)
            .count(),
        7
    );
    for (trial, count) in [("create", 3), ("cross", 1)] {
        let selected: Vec<_> = apps.iter().filter(|a| a["trial"] == trial).collect();
        assert_eq!(selected.len(), count);
        assert!(selected.iter().all(|a| a["program"].is_null()
            && a["host_profile"].is_null()
            && a["offline_migration_reader"] == true));
    }
    let mailbox = apps
        .iter()
        .find(|a| a["application_profile"] == "wrp-im-mls-application/1")
        .unwrap();
    assert!(mailbox["program"].is_null());
    assert_eq!(mailbox["related_roles"], json!([["IM", "mailbox_service"]]));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn workflow_reports_resolve_each_call_without_starting_a_node_or_running_tests() {
    let dir = tempfile::tempdir().unwrap();
    let list = run(&["plan", "--workflows"], dir.path());
    let entries = list["workflows"].as_array().unwrap();
    assert_eq!(entries.len(), 9);
    let mut calls = 0u64;
    for item in entries {
        let id = item["id"].as_str().unwrap();
        let response = run(&["plan", "--workflow", id], dir.path());
        let flow = &response["workflow"];
        assert_eq!(flow["end_to_end_tested"], false);
        assert_eq!(flow["domain_scopes_checked"], false);
        assert_eq!(flow["domain_slots"], item["domain_slots"]);
        assert_eq!(
            flow["acceptance_gates"].as_array().unwrap().len(),
            item["modules"].as_array().unwrap().len()
        );
        let mut count = 0u64;
        for step in flow["steps"].as_array().unwrap() {
            for call in step["calls"].as_array().unwrap() {
                count += 1;
                assert_eq!(call["consumer"]["role"], call["evidence"]["role"]);
                assert!(call["evidence"]["operations"]
                    .as_array()
                    .unwrap()
                    .contains(&call["operation"]));
                assert!(call["service_conditions"].is_array());
                if call["profile"].is_null() {
                    assert_eq!(call["consumer"]["module"], "Examples");
                }
            }
        }
        assert_eq!(item["calls"], count);
        calls += count;
    }
    assert_eq!(calls, 108);
    for args in [
        &["--workflow", "unknown"][..],
        &["--workflow"],
        &["--workflows", "unrelated"],
    ] {
        let res = Command::new(env!("CARGO_BIN_EXE_wrp-trial"))
            .current_dir(dir.path())
            .arg("plan")
            .args(args)
            .output()
            .unwrap();
        assert!(!res.status.success() && res.stdout.is_empty());
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
