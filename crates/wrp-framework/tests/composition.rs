//! No network, Python interpreter or node executable is required for these tests.
use serde_json::{json, Value};
use std::collections::BTreeSet;
use wrp_framework::{
    Catalog, Error, GateMode, Mode, Placement, Requirement, Role, Target, MAX_PROFILE_BYTES,
};

const DATA: &[u8] =
    include_bytes!("../../../specs/architecture/module-contracts-v2-candidate.json");

fn model() -> Catalog {
    Catalog::from_json(DATA).unwrap()
}

fn child(parent: &str) -> Value {
    json!({
        "id":"private-template", "extends":parent, "purpose":"Offline test",
        "local_modules":[], "optional_modules":[], "module_roles":[],
        "local_domains":[], "remote_domains":[],
        "role_constraints":["Require local review"], "acceptance":["Check each dependency"]
    })
}

fn custom(catalog: &Catalog, value: &Value) -> Result<wrp_framework::AssemblyPlan, Error> {
    catalog.plan_custom(&serde_json::to_vec(value).unwrap())
}

fn profile<'a>(data: &'a mut Value, name: &str) -> &'a mut Value {
    data["deployment_profiles"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|p| p["id"] == name)
        .unwrap()
}

fn module<'a>(data: &'a mut Value, name: &str) -> &'a mut Value {
    data["modules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|m| m["id"] == name)
        .unwrap()
}

fn parse(data: &Value) -> Result<Catalog, Error> {
    Catalog::from_json(&serde_json::to_vec(data).unwrap())
}

#[test]
fn every_bundled_profile_has_a_complete_and_reversible_plan() {
    let catalog = model();
    assert_eq!(catalog.modules().count(), 27);
    assert_eq!(catalog.profile_names().count(), 20);
    for name in catalog.profile_names() {
        let plan = catalog.plan(name).unwrap();
        assert_eq!(plan.stages()[0].len(), 1);
        assert_eq!(plan.stages()[0][0].label(), "node/Runtime/node_host");
        let mut initialized = BTreeSet::new();
        for stage in plan.stages() {
            for consumer in stage {
                for dep in plan
                    .bindings()
                    .iter()
                    .filter(|binding| &binding.consumer == consumer)
                {
                    match &dep.target {
                        Target::Local { provider } if dep.requirement == Requirement::Required => {
                            assert!(initialized.contains(provider));
                        }
                        Target::SameDomain { provider } => {
                            assert!(provider.domain.is_some());
                            assert_eq!(consumer.domain, provider.domain);
                        }
                        Target::Unavailable => assert_eq!(dep.requirement, Requirement::Optional),
                        Target::SelectedDomain => {
                            assert_eq!(dep.placement, Placement::SelectedDomain)
                        }
                        _ => {}
                    }
                }
            }
            for item in stage {
                assert!(initialized.insert(item.clone()));
            }
        }
        assert_eq!(plan.shutdown_order().last().unwrap(), &plan.stages()[0]);
        for item in plan.shutdown_order().flatten() {
            assert!(initialized.remove(item));
        }
        assert!(initialized.is_empty());
    }
}

#[test]
fn separate_domain_instances_never_share_state_or_storage() {
    let catalog = model();
    let plan = catalog.plan("world-and-community").unwrap();
    for module in ["State", "Store", "Replication", "Authorization", "Event"] {
        let domains: BTreeSet<_> = plan
            .stages()
            .iter()
            .flatten()
            .filter(|r| r.role.module == module)
            .filter_map(|r| r.domain.as_deref())
            .collect();
        assert_eq!(domains, BTreeSet::from(["primary", "community"]));
    }
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    profile(&mut data, "world-and-community")["local_domains"][0]["module_roles"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["module"] != "Event");
    assert_eq!(parse(&data).unwrap_err(), Error::UnsatisfiedDomain);
}

#[test]
fn role_interfaces_do_not_turn_clients_into_authorities() {
    let catalog = model();
    let im = catalog.modules().find(|m| m.id == "IM").unwrap();
    let operations = |role| {
        im.operations_for(role)
            .map(|op| op.name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        operations("client_session"),
        ["advanceEncryptedGroup", "sendEnvelope", "fetchMailbox"]
    );
    assert!(operations("mailbox_service").contains(&"deliverEnvelope"));
    assert!(!operations("mailbox_service").contains(&"advanceEncryptedGroup"));
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    module(&mut data, "IM")["operations"][0]["handler_roles"] = json!(["client_session"]);
    assert_eq!(parse(&data).unwrap_err(), Error::InvalidCatalog);
    assert!(im.operations.iter().any(|op| op.mode == Mode::Command));
}

#[test]
fn operation_gates_distinguish_always_checked_optional_and_conditional_targets() {
    let catalog = model();
    let participant = catalog.plan("participant").unwrap();
    let sdk = participant
        .stages()
        .iter()
        .flatten()
        .find(|item| item.role == Role::new("SDK", "client_library"))
        .unwrap();
    // Optional identity lookup stays off for public requests. The trusted caller
    // can activate it when the selected target requires an identity check.
    assert!(catalog
        .operation_gates(&participant, sdk, "lookupOrResume", &BTreeSet::new())
        .unwrap()
        .is_empty());
    let identity = catalog
        .operation_gates(
            &participant,
            sdk,
            "lookupOrResume",
            &BTreeSet::from(["selected_identity".to_owned()]),
        )
        .unwrap();
    assert_eq!(identity.len(), 1);
    assert_eq!(identity[0].mode, GateMode::Conditional);
    assert!(identity[0]
        .activation
        .as_ref()
        .is_some_and(|text| text.contains("主体")));
    assert_eq!(identity[0].target, Target::SelectedDomain);
    assert_eq!(
        catalog.operation_gates(&participant, sdk, "invented", &BTreeSet::new()),
        Err(Error::UnknownOperation)
    );
    assert_eq!(
        catalog.operation_gates(
            &participant,
            sdk,
            "lookupOrResume",
            &BTreeSet::from(["community_authority".to_owned()])
        ),
        Err(Error::UnconfiguredCapability)
    );
    // Static planning returns an obligation to check the selected target.
    // The per-request target is neither a failed binding nor permission to send.
    let stream = catalog
        .operation_gates(&participant, sdk, "subscribe", &BTreeSet::new())
        .unwrap();
    assert_eq!(stream.len(), 1);
    assert_eq!(stream[0].dependency, "selected_events");
    assert_eq!(stream[0].mode, GateMode::Required);
    assert_eq!(stream[0].target, Target::SelectedDomain);

    let distinct_catalog = model();
    assert_eq!(
        distinct_catalog.operation_gates(&participant, sdk, "lookupOrResume", &BTreeSet::new()),
        Err(Error::CatalogMismatch)
    );

    let creator = catalog.plan("creator").unwrap();
    let planner = creator
        .stages()
        .iter()
        .flatten()
        .find(|item| item.role == Role::new("Agent", "planner"))
        .unwrap();
    let local = catalog
        .operation_gates(&creator, planner, "draftPlan", &BTreeSet::new())
        .unwrap();
    assert!(local.is_empty());
    let remote = catalog
        .operation_gates(
            &creator,
            planner,
            "draftPlan",
            &BTreeSet::from(["selected_compute".to_owned()]),
        )
        .unwrap();
    assert_eq!(remote.len(), 1);
    assert_eq!(remote[0].mode, GateMode::Conditional);
    assert!(remote[0]
        .activation
        .as_ref()
        .is_some_and(|text| text.contains("外部模型")));
    assert_eq!(remote[0].target, Target::SelectedDomain);
}

#[test]
fn call_gate_metadata_is_strict_and_never_applies_to_local_dependencies() {
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    let selected = module(&mut data, "SDK")["dependencies"]
        .as_array_mut()
        .unwrap();
    let identity = selected
        .iter_mut()
        .find(|row| row["id"] == "selected_identity")
        .unwrap();
    identity["calls"]["activation"] = json!("");
    assert_eq!(parse(&data).unwrap_err(), Error::InvalidCatalog);

    data = serde_json::from_slice(DATA).unwrap();
    let local = module(&mut data, "SDK")["dependencies"]
        .as_array_mut()
        .unwrap();
    let dependency = local
        .iter_mut()
        .find(|row| row["id"] == "protocol")
        .unwrap();
    dependency["calls"] = json!({"required":["submit"],"conditional":[]});
    assert_eq!(parse(&data).unwrap_err(), Error::InvalidCatalog);
}

#[test]
fn identity_bootstraps_without_another_identity_authority() {
    let plan = model().plan("identity-authority").unwrap();
    assert!(plan
        .stages()
        .iter()
        .flatten()
        .any(|item| item.role == Role::new("Identity", "authority_service")));
    assert!(plan
        .bindings()
        .iter()
        .all(|b| b.placement != Placement::RemoteDomain));
}

#[test]
fn learner_cannot_inherit_voter_status_or_be_both_in_one_domain() {
    let catalog = model();
    let mut template = child("history-learner");
    template["module_roles"] = json!([{"module":"Replication","role":"voter"}]);
    template["local_domains"] =
        json!([{"id":"primary","role":"learner","module_roles": template["module_roles"]}]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::ReplicationSeat
    );
    template["local_domains"][0]["role"] = json!("replica");
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::InheritedIdentity
    );
}

#[test]
fn missing_local_role_unbound_domain_role_and_reference_are_rejected() {
    let catalog = model();
    let mut template = child("participant");
    template["local_modules"] = json!(["Agent"]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::RoleSelection
    );
    template["module_roles"] = json!([{"module":"Agent","role":"domain_service"}]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::DomainBinding
    );
    template["module_roles"] = json!([{"module":"Agent","role":"executor"}]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::UnsatisfiedLocal
    );
    template["module_roles"] = json!([{"module":"Agent","role":"planner"}]);
    let plan = custom(&catalog, &template).unwrap();
    assert!(!plan.optional_modules().contains("Agent"));
    assert!(plan.domains().is_empty());
    template["optional_modules"] = json!(["Examples"]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::RoleSelection
    );
}

#[test]
fn scoped_override_is_exact_and_never_falls_back_to_another_authority() {
    let catalog = model();
    let mut template = child("world-and-community");
    template["remote_domains"] = json!([{
        "id":"social-identity","binding_role":"identity_authority","for_domain":"community",
        "module_roles":[{"module":"Identity","role":"authority_service"}]
    }]);
    let plan = custom(&catalog, &template).unwrap();
    let mut matched = BTreeSet::new();
    for binding in plan.bindings() {
        if binding.purpose.as_deref() == Some("identity_authority") {
            let Target::RemoteDomain { alias, .. } = &binding.target else {
                panic!()
            };
            matched.insert((binding.consumer.domain.clone().unwrap(), alias.clone()));
        }
    }
    assert_eq!(
        matched,
        BTreeSet::from([
            ("community".into(), "social-identity".into()),
            ("primary".into(), "identity".into())
        ])
    );
    template["remote_domains"][0]["module_roles"] =
        json!([{"module":"Event","role":"domain_instance"}]);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::UnsatisfiedRemote
    );
    template["remote_domains"][0]["for_domain"] = Value::Null;
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::AmbiguousRemote
    );
}

#[test]
fn optional_remote_may_be_omitted_but_wrong_or_internal_api_fails() {
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    profile(&mut data, "content-node")["remote_domains"] = json!([]);
    let plan = parse(&data).unwrap().plan("content-node").unwrap();
    assert!(plan
        .bindings()
        .iter()
        .any(|b| b.dependency == "private_content_policy" && b.target == Target::Unavailable));
    profile(&mut data, "content-node")["remote_domains"] = json!([{
        "id":"auth","binding_role":"content_authority","for_domain":null,
        "module_roles":[{"module":"Event","role":"domain_instance"}]
    }]);
    assert_eq!(parse(&data).unwrap_err(), Error::UnsatisfiedRemote);
    for (module, role) in [
        ("Replication", "voter"),
        ("IM", "client_session"),
        ("Store", "domain_instance"),
    ] {
        profile(&mut data, "content-node")["remote_domains"][0]["module_roles"][0] =
            json!({"module":module,"role":role});
        assert_eq!(parse(&data).unwrap_err(), Error::RemoteBinding);
    }
}

#[test]
fn cycles_and_ambiguous_or_malformed_templates_fail_closed() {
    let catalog = model();
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    profile(&mut data, "participant")["extends"] = json!("creator");
    assert_eq!(parse(&data).unwrap_err(), Error::InheritanceCycle);
    let mut template = child("participant");
    template["unknown"] = json!(true);
    assert_eq!(
        custom(&catalog, &template).unwrap_err(),
        Error::InvalidTemplate
    );
    let duplicate = child("participant")
        .to_string()
        .replacen('{', r#"{"id":"another","#, 1);
    assert_eq!(
        catalog.plan_custom(duplicate.as_bytes()).unwrap_err(),
        Error::InvalidTemplate
    );
    assert_eq!(
        catalog
            .plan_custom(&vec![b' '; MAX_PROFILE_BYTES + 1])
            .unwrap_err(),
        Error::Limit
    );
    for id in ["", "x/y", "world.", "a\n", "participant"] {
        let mut template = child("participant");
        template["id"] = json!(id);
        assert!(custom(&catalog, &template).is_err());
    }
}

#[test]
fn omitted_binding_scope_is_not_an_implicit_default() {
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    profile(&mut data, "domain-replica")["remote_domains"][0]
        .as_object_mut()
        .unwrap()
        .remove("for_domain");
    assert_eq!(parse(&data).unwrap_err(), Error::InvalidCatalog);
}

#[test]
fn required_local_cycles_block_startup_but_an_optional_observer_does_not() {
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    module(&mut data, "Protocol")["dependencies"] = json!([{
        "id":"observer", "module":"Security", "consumer_roles":["codec"],
        "provider_roles":["policy_provider"], "placement":"local", "requirement":"required",
        "reason":"test"
    }]);
    assert_eq!(parse(&data).unwrap_err(), Error::LocalCycle);
    module(&mut data, "Protocol")["dependencies"][0]["requirement"] = json!("optional");
    parse(&data).unwrap();
}

#[test]
fn declaration_order_cannot_change_a_plan() {
    let original = model();
    let mut data: Value = serde_json::from_slice(DATA).unwrap();
    for profile in data["deployment_profiles"].as_array_mut().unwrap() {
        for field in [
            "module_roles",
            "local_domains",
            "local_modules",
            "remote_domains",
        ] {
            profile[field].as_array_mut().unwrap().reverse();
        }
    }
    for module in data["modules"].as_array_mut().unwrap() {
        module["dependencies"].as_array_mut().unwrap().reverse();
    }
    data["modules"].as_array_mut().unwrap().reverse();
    data["deployment_profiles"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let reordered = parse(&data).unwrap();
    for name in original.profile_names() {
        assert_eq!(original.plan(name), reordered.plan(name));
    }
}

#[test]
fn each_example_keeps_a_stable_participant_role_domain_and_operation() {
    let catalog = model();
    assert_eq!(catalog.workflows().count(), 9);
    assert_eq!(
        catalog
            .workflows()
            .flat_map(|w| &w.steps)
            .map(|step| step.calls.len())
            .sum::<usize>(),
        108
    );
    for case in 0..9 {
        let mut data: Value = serde_json::from_slice(DATA).unwrap();
        let flow = &mut data["workflows"][0];
        let first = &mut flow["steps"][0]["examples"][0];
        match case {
            0 => first["participant"] = json!("world-region"),
            1 => first["operation"] = json!("enterOrLeave"),
            2 => first["domain"] = json!("primary"),
            3 => first["profile"] = Value::Null,
            4 => {
                first.as_object_mut().unwrap().remove("domain");
            }
            5 => {
                flow["domain_slots"].as_array_mut().unwrap().pop();
            }
            6 => {
                flow["modules"].as_array_mut().unwrap().pop();
            }
            7 => {
                flow["domain_slots"][0]["participant"] = json!("absent");
            }
            _ => {
                let mut copied = flow["domain_slots"][0].clone();
                copied["authority"] = json!("unrelated");
                flow["domain_slots"].as_array_mut().unwrap().push(copied);
            }
        }
        assert!(parse(&data).is_err(), "case {case}");
    }
}

#[test]
fn separate_participants_sharing_a_profile_may_need_either_distinct_or_identical_history() {
    use wrp_framework::{lifecycle::DomainScope, DomainAssignment};
    let c = model();
    let flow = |id: &str| c.workflows().find(|w| w.id == id).unwrap();
    let crossing = flow("region-handoff");
    let assignment = |participant, n| DomainAssignment {
        participant,
        domain: "primary",
        scope: DomainScope {
            domain: [n; 32],
            configuration_epoch: 1,
            rules_version: 1,
            storage_version: 1,
        },
    };
    let a = assignment("source", 1);
    let b = assignment("destination", 2);
    assert!(crossing.verify_domains(&[b, a]).is_ok());
    for inputs in [
        vec![],
        vec![a],
        vec![a, a],
        vec![a, b, b],
        vec![a, assignment("destination", 1)],
        vec![a, assignment("unknown", 2)],
        vec![a, assignment("destination", 0)],
    ] {
        assert_eq!(crossing.verify_domains(&inputs), Err(Error::DomainBinding));
    }
    let upgrade = flow("upgrade-and-recover");
    let owner = assignment("governance", 3);
    let learner = assignment("history-learner", 3);
    assert!(upgrade.verify_domains(&[owner, learner]).is_ok());
    for i in 0..4 {
        let mut wrong = learner;
        match i {
            0 => wrong.scope.domain = [4; 32],
            1 => wrong.scope.configuration_epoch += 1,
            2 => wrong.scope.storage_version += 1,
            _ => wrong.scope.rules_version += 1,
        }
        assert!(upgrade.verify_domains(&[owner, wrong]).is_err());
    }
    assert!(flow("global-connectivity-and-feedback")
        .verify_domains(&[])
        .is_ok());
}
