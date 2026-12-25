//! Cooperative lifecycle tests, including the real local IO journal in the
//! effects suite. No physical device, production identity or remote network.
#[path = "host_lifecycle/activity.rs"]
mod activity;
#[path = "host_lifecycle/effects.rs"]
mod effects;
#[path = "host_lifecycle/input.rs"]
mod input;
#[path = "host_lifecycle/migration.rs"]
mod migration;
use std::sync::{Arc, Mutex};
use wrp_framework::{
    lifecycle::{
        AdapterFailure, AdapterResult, Budget, DomainBinding, DomainScope, Installation,
        ModuleLifecycle, Position, RecoveryReport, HOST_INTERFACE,
    },
    Binding, Instance, OperationGate, Role, Target,
};
use wrp_node::runtime::{
    assembly,
    host::{
        Adapter, CallCheck, CallPath, CallPolicy, CallRefusal, DependencyCheck, HostError,
        ModuleHealth, NodeRuntime, Phase, Recovery, Signals,
    },
};

const DUAL: &str = "world-and-community";
const LIMIT: Budget = Budget {
    memory_bytes: 1024,
    queued_items: 1024,
    tasks: 128,
};
const UNIT: Budget = Budget {
    memory_bytes: 8,
    queued_items: 2,
    tasks: 1,
};

#[derive(Default)]
struct Faults {
    validation: Option<String>,
    start: Option<String>,
    recovery: Option<(&'static str, &'static str)>,
    health: Option<String>,
    drain: Option<String>,
    started: Vec<String>,
    stopped: Vec<String>,
}

type Control = Arc<Mutex<Faults>>;

struct TestAdapter {
    installation: Installation,
    control: Control,
}

impl TestAdapter {
    fn id(&self) -> String {
        self.installation.instance.label()
    }
}

impl ModuleLifecycle for TestAdapter {
    fn installation(&self) -> Installation {
        self.installation.clone()
    }

    fn validate(&self, domain: Option<&DomainBinding>) -> AdapterResult<()> {
        assert_eq!(
            domain.map(|d| &d.alias),
            self.installation.instance.domain.as_ref()
        );
        if self.control.lock().unwrap().validation == Some(self.id()) {
            return Err(AdapterFailure);
        }
        Ok(())
    }

    fn start(&mut self) -> AdapterResult<()> {
        let mut f = self.control.lock().unwrap();
        f.started.push(self.id());
        if f.start == Some(self.id()) {
            return Err(AdapterFailure);
        }
        Ok(())
    }

    fn restore(&mut self, domain: &DomainBinding) -> AdapterResult<RecoveryReport> {
        let mut report = RecoveryReport {
            scope: domain.scope,
            position: domain.floor,
            deduplication_retained: true,
            pending_work_retained: true,
            policy_retained: true,
        };
        if let Some((role, change)) = self.control.lock().unwrap().recovery {
            if self.id() == role {
                match change {
                    "fail" => return Err(AdapterFailure),
                    "epoch" => report.scope.configuration_epoch += 1,
                    "domain" => report.scope.domain = [1; 32],
                    "rules" => report.scope.rules_version += 1,
                    "storage" => report.scope.storage_version += 1,
                    "fork" => report.position.head = [99; 32],
                    "old" => report.position.index -= 1,
                    "gap" => report.position.index += 1,
                    "unknown" => report.pending_work_retained = false,
                    "policy" => report.policy_retained = false,
                    "dedup" => report.deduplication_retained = false,
                    _ => unreachable!(),
                }
            }
        }
        Ok(report)
    }

    fn healthy(&self) -> bool {
        self.control.lock().unwrap().health != Some(self.id())
    }

    fn drain(&mut self) -> AdapterResult<()> {
        if self.control.lock().unwrap().drain == Some(self.id()) {
            return Err(AdapterFailure);
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.control.lock().unwrap().stopped.push(self.id());
    }
}

fn domain(alias: &str, byte: u8) -> DomainBinding {
    DomainBinding {
        alias: alias.into(),
        namespace: format!("store_{alias}"),
        scope: DomainScope {
            domain: [byte; 32],
            configuration_epoch: 4,
            rules_version: 2,
            storage_version: 3,
        },
        floor: Position {
            index: 80,
            head: [byte; 32],
        },
    }
}

fn signals(scope: DomainScope) -> Signals {
    Signals {
        scope,
        read_authorized: true,
        fresh_read_barrier: true,
        write_authorized: true,
        storage_writable: true,
        required_services_available: true,
        active_voter: true,
        decision_conditions_met: true,
        durable_pending_capacity: false,
    }
}

fn installation(instance: Instance, controller: &Control) -> TestAdapter {
    TestAdapter {
        installation: Installation {
            instance,
            host_interface: HOST_INTERFACE,
            requested: UNIT,
        },
        control: controller.clone(),
    }
}

fn adapters(name: &str, controller: &Control) -> Vec<Adapter> {
    let plan = assembly::catalog().unwrap().plan(name).unwrap();
    plan.stages()
        .iter()
        .skip(1)
        .flatten()
        .cloned()
        .map(|instance| Box::new(installation(instance, controller)) as Adapter)
        .collect()
}

fn dual(control: &Control) -> NodeRuntime {
    NodeRuntime::prepare(
        DUAL,
        vec![domain("primary", 1), domain("community", 2)],
        adapters(DUAL, control),
        LIMIT,
    )
    .unwrap()
}

#[test]
fn preflight_rejects_aliasing_configuration_without_starting_anything() {
    let control = Control::default();
    let primary = domain("primary", 1);
    let mut community = domain("community", 1);
    let prepare = |other| {
        NodeRuntime::prepare(
            DUAL,
            vec![primary.clone(), other],
            adapters(DUAL, &control),
            LIMIT,
        )
        .err()
    };
    assert_eq!(prepare(community.clone()), Some(HostError::InvalidDomain));
    community.scope.domain = [2; 32];
    for name in [
        "",
        "store_primary",
        "Store_Primary",
        "../store",
        "store/a",
        "store.",
    ] {
        community.namespace = name.into();
        assert_eq!(prepare(community.clone()), Some(HostError::StorageConflict));
    }
    assert!(control.lock().unwrap().started.is_empty());
}

#[test]
fn version_budget_overflow_and_duplicate_implementations_fail_before_start() {
    let control = Control::default();
    let profile = "directory-relay";
    let prepare = |items, budget| NodeRuntime::prepare(profile, vec![], items, budget).err();
    let mut roles = adapters(profile, &control);
    let mut extra = installation(roles[0].installation().instance, &control);
    extra.installation.host_interface += 1;
    roles[0] = Box::new(extra);
    assert_eq!(prepare(roles, LIMIT), Some(HostError::InterfaceVersion));
    let mut roles = adapters(profile, &control);
    let mut extra = installation(roles[0].installation().instance, &control);
    extra.installation.requested.memory_bytes = u64::MAX;
    roles[0] = Box::new(extra);
    assert_eq!(
        prepare(
            roles,
            Budget {
                memory_bytes: u64::MAX,
                ..LIMIT
            }
        ),
        Some(HostError::Budget)
    );
    assert_eq!(
        prepare(adapters(profile, &control), UNIT),
        Some(HostError::Budget)
    );
    let mut roles = adapters(profile, &control);
    roles.push(Box::new(installation(
        roles[0].installation().instance,
        &control,
    )));
    assert_eq!(prepare(roles, LIMIT), Some(HostError::Installation));
    let mut roles = adapters(profile, &control);
    roles.pop();
    assert_eq!(prepare(roles, LIMIT), Some(HostError::Installation));
    control.lock().unwrap().validation = Some("node/Connection/relay_provider".into());
    assert_eq!(
        prepare(adapters(profile, &control), LIMIT),
        Some(HostError::Preflight)
    );
    assert!(control.lock().unwrap().started.is_empty());
}

#[test]
fn failed_construction_rolls_back_in_reverse_including_the_partial_adapter() {
    let control = Control::default();
    control.lock().unwrap().start = Some("node/Connection/node_service".into());
    let mut host = dual(&control);
    assert_eq!(host.start(), Err(HostError::Start));
    assert_eq!(host.phase(), Phase::Stopped);
    assert!(host.available_roles().is_empty());
    assert_eq!(host.start(), Err(HostError::Stage));
    let f = control.lock().unwrap();
    assert_eq!(f.stopped.first(), f.start.as_ref());
    assert!(f.stopped.iter().eq(f.started.iter().rev()));
}

#[test]
fn inconsistent_history_is_quarantined_per_domain() {
    for change in [
        "fail", "epoch", "domain", "rules", "storage", "fork", "old", "gap", "unknown", "policy",
        "dedup",
    ] {
        let control = Control::default();
        control.lock().unwrap().recovery = Some(("community/Store/domain_instance", change));
        let mut host = dual(&control);
        assert_eq!(host.recovery("primary"), Some(Recovery::Waiting));
        host.start().unwrap();
        assert_eq!(
            host.recovery("community"),
            Some(Recovery::Quarantined),
            "{change}"
        );
        assert_eq!(
            host.health("community", signals(domain("community", 2).scope)),
            ModuleHealth::default()
        );
        assert!(
            host.health("primary", signals(domain("primary", 1).scope))
                .decision_path_ready
        );
        host.drain_and_stop().unwrap();
    }
}

#[test]
fn health_is_per_operation_and_does_not_promote_queueing_to_decision() {
    let control = Control::default();
    let mut host = dual(&control);
    let mut now = signals(domain("primary", 1).scope);
    assert_eq!(host.health("primary", now), ModuleHealth::default());
    host.start().unwrap();
    assert_eq!(host.start(), Err(HostError::Stage));
    assert_eq!(host.health("community", now), ModuleHealth::default());
    assert!(host.health("primary", now).decision_path_ready);
    now.decision_conditions_met = false;
    now.fresh_read_barrier = false;
    let isolated = host.health("primary", now);
    assert!(isolated.retained_read && !isolated.fresh_read && !isolated.can_accept);
    now.durable_pending_capacity = true;
    let queue = host.health("primary", now);
    assert!(queue.can_accept && !queue.decision_path_ready);
    now.storage_writable = false;
    assert!(!host.health("primary", now).can_accept);
    now.storage_writable = true;
    now.write_authorized = false;
    now.read_authorized = false;
    let revoked = host.health("primary", now);
    assert!(!revoked.retained_read && !revoked.can_accept);
    now.scope.configuration_epoch += 1;
    assert_eq!(host.health("primary", now), ModuleHealth::default());
    host.drain_and_stop().unwrap();
}

#[test]
fn configured_learner_cannot_become_a_voter_by_health_input() {
    let control = Control::default();
    let primary = domain("primary", 1);
    let mut state = signals(primary.scope);
    state.durable_pending_capacity = true;
    let mut host = NodeRuntime::prepare(
        "history-learner",
        vec![primary],
        adapters("history-learner", &control),
        LIMIT,
    )
    .unwrap();
    host.start().unwrap();
    let health = host.health("primary", state);
    assert!(health.retained_read && !health.can_accept && !health.decision_path_ready);
    host.drain_and_stop().unwrap();
}

#[test]
fn failures_follow_only_required_local_providers_and_shared_domains() {
    let control = Control::default();
    let mut host = dual(&control);
    host.start().unwrap();
    let world = signals(domain("primary", 1).scope);
    let community = signals(domain("community", 2).scope);
    for (failed, first, second) in [
        ("node/Ops/operator_tools", true, true),
        ("community/IM/mailbox_service", true, false),
        ("primary/World/region_service", false, true),
        ("node/IO/resource_provider", false, false),
        ("node/Protocol/codec", false, false),
    ] {
        control.lock().unwrap().health = Some(failed.into());
        assert_eq!(
            host.health("primary", world).decision_path_ready,
            first,
            "{failed}"
        );
        assert_eq!(
            host.health("community", community).decision_path_ready,
            second,
            "{failed}"
        );
    }
    host.drain_and_stop().unwrap();
}

#[test]
fn interrupted_drain_keeps_handles_and_rejects_new_work_until_retry() {
    let control = Control::default();
    let mut host = dual(&control);
    host.start().unwrap();
    control.lock().unwrap().drain = Some("primary/Store/domain_instance".into());
    assert_eq!(host.drain_and_stop(), Err(HostError::Drain));
    assert_eq!(host.phase(), Phase::Draining);
    assert_eq!(
        host.health("primary", signals(domain("primary", 1).scope)),
        ModuleHealth::default()
    );
    assert!(control.lock().unwrap().stopped.is_empty());
    control.lock().unwrap().drain = None;
    host.drain_and_stop().unwrap();
    host.drain_and_stop().unwrap();
    assert_eq!(host.phase(), Phase::Stopped);
    let f = control.lock().unwrap();
    assert!(f.stopped.iter().eq(f.started.iter().rev()));
}

struct Policy {
    permit: bool,
    conditional: Option<bool>,
    check: DependencyCheck,
    seen: Mutex<Vec<OperationGate>>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            permit: true,
            conditional: Some(false),
            check: DependencyCheck::Verified,
            seen: Mutex::default(),
        }
    }
}

impl CallPolicy for Policy {
    fn permitted(&self, _: &CallCheck<'_>) -> bool {
        self.permit
    }
    fn applies(&self, _: &CallCheck<'_>, _: &Binding) -> Option<bool> {
        self.conditional
    }
    fn verify(&self, _: &CallCheck<'_>, gate: &OperationGate) -> DependencyCheck {
        self.seen.lock().unwrap().push(gate.clone());
        self.check
    }
}

fn instance(module: &str, role: &str, domain: Option<&str>) -> Instance {
    Instance {
        role: Role::new(module, role),
        domain: domain.map(str::to_owned),
    }
}

#[test]
fn private_content_cannot_fall_back_to_public_access() {
    let control = Control::default();
    let mut host = NodeRuntime::prepare(
        "content-node",
        vec![],
        adapters("content-node", &control),
        LIMIT,
    )
    .unwrap();
    let provider = instance("Content", "storage_provider", None);
    let read = CallCheck {
        consumer: &provider,
        operation: "get",
        signals: None,
        allow_retained_read: false,
    };
    let mut policy = Policy {
        check: DependencyCheck::Unavailable,
        ..Default::default()
    };
    assert_eq!(host.check_call(&read, &policy), Err(CallRefusal::Inactive));
    host.start().unwrap();
    assert_eq!(host.check_call(&read, &policy), Ok(CallPath::Local));
    assert!(policy.seen.lock().unwrap().is_empty());
    policy.conditional = None;
    assert_eq!(host.check_call(&read, &policy), Err(CallRefusal::Policy));
    policy.conditional = Some(true);
    assert_eq!(
        host.check_call(&read, &policy),
        Err(CallRefusal::Unavailable)
    );
    let first = policy.seen.lock().unwrap()[0].clone();
    assert_eq!(first.provider_module, "Authorization");
    assert!(matches!(&first.target, Target::RemoteDomain {alias, ..} if alias=="authorization"));
    policy.check = DependencyCheck::Unverified;
    assert_eq!(
        host.check_call(&read, &policy),
        Err(CallRefusal::UnverifiedTarget)
    );
    policy.check = DependencyCheck::Verified;
    assert_eq!(host.check_call(&read, &policy), Ok(CallPath::Local));
    policy.permit = false;
    assert_eq!(host.check_call(&read, &policy), Err(CallRefusal::Policy));
    host.drain_and_stop().unwrap();
    assert_eq!(host.check_call(&read, &policy), Err(CallRefusal::Inactive));
}

#[test]
fn per_operation_remote_checks_do_not_turn_a_planner_into_an_executor() {
    let control = Control::default();
    let mut host =
        NodeRuntime::prepare("creator", vec![], adapters("creator", &control), LIMIT).unwrap();
    host.start().unwrap();
    let planner = instance("Agent", "planner", None);
    let mut call = CallCheck {
        consumer: &planner,
        operation: "draftPlan",
        signals: None,
        allow_retained_read: false,
    };
    let mut policy = Policy {
        check: DependencyCheck::Unverified,
        ..Default::default()
    };
    assert_eq!(host.check_call(&call, &policy), Ok(CallPath::Local));
    policy.conditional = Some(true);
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::UnverifiedTarget)
    );
    call.operation = "submitPlan";
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::UnverifiedTarget)
    );
    call.operation = "executeAuthorizedTool";
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::UnknownOperation)
    );
    let gates = policy.seen.lock().unwrap();
    assert_eq!(gates.len(), 2);
    assert_eq!(gates[0].provider_module, "Compute");
    assert_eq!(gates[1].provider_module, "Agent");
    assert!(gates
        .iter()
        .all(|gate| gate.target == Target::SelectedDomain));
    drop(gates);
    host.drain_and_stop().unwrap();
}

#[test]
fn admission_compares_scope_and_fences_decisions_separately_from_reads() {
    let control = Control::default();
    let mut host = dual(&control);
    host.start().unwrap();
    let consumer = instance("Interaction", "domain_service", Some("primary"));
    let policy = Policy::default();
    let mut now = signals(domain("primary", 1).scope);
    let mut call = CallCheck {
        consumer: &consumer,
        operation: "submitIntent",
        signals: None,
        allow_retained_read: true,
    };
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::ScopeMismatch)
    );
    call.signals = Some(signals(domain("community", 2).scope));
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::ScopeMismatch)
    );
    call.signals = Some(now);
    assert_eq!(host.check_call(&call, &policy), Ok(CallPath::DecisionPath));
    now.decision_conditions_met = false;
    call.signals = Some(now);
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::WriteFenced)
    );
    now.durable_pending_capacity = true;
    call.signals = Some(now);
    assert_eq!(host.check_call(&call, &policy), Ok(CallPath::DurableQueue));
    call.operation = "lookupAction";
    assert_eq!(host.check_call(&call, &policy), Ok(CallPath::FreshRead));
    now.required_services_available = false;
    call.signals = Some(now);
    assert_eq!(host.check_call(&call, &policy), Ok(CallPath::RetainedRead));
    call.allow_retained_read = false;
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::ReadBarrier)
    );
    now.read_authorized = false;
    call.signals = Some(now);
    call.allow_retained_read = true;
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::ReadBarrier)
    );
    host.drain_and_stop().unwrap();
}

#[test]
fn learner_and_wrong_role_remain_fenced_for_real_operation_names() {
    let control = Control::default();
    let binding = domain("primary", 1);
    let current = signals(binding.scope);
    let mut host = NodeRuntime::prepare(
        "history-learner",
        vec![binding],
        adapters("history-learner", &control),
        LIMIT,
    )
    .unwrap();
    host.start().unwrap();
    let consumer = instance("Replication", "learner", Some("primary"));
    let mut call = CallCheck {
        consumer: &consumer,
        operation: "propose",
        signals: Some(current),
        allow_retained_read: false,
    };
    let policy = Policy::default();
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::UnknownOperation)
    );
    let authority = instance("Authorization", "domain_instance", Some("primary"));
    call.consumer = &authority;
    call.operation = "grant";
    assert_eq!(
        host.check_call(&call, &policy),
        Err(CallRefusal::WriteFenced)
    );
    assert!(policy.seen.lock().unwrap().is_empty());
    host.drain_and_stop().unwrap();
}

#[test]
fn host_rejects_unbound_governance_format_and_history_before_constructing_adapters() {
    let control = Control::default();
    for n in 0..5 {
        let mut primary = domain("primary", 1);
        match n {
            0 => primary.scope.domain = [0; 32],
            1 => primary.scope.configuration_epoch = 0,
            2 => primary.scope.rules_version = 0,
            3 => primary.scope.storage_version = 0,
            _ => primary.floor.head = [0; 32],
        }
        assert_eq!(
            NodeRuntime::prepare(
                DUAL,
                vec![primary, domain("community", 2)],
                adapters(DUAL, &control),
                LIMIT
            )
            .err(),
            Some(HostError::InvalidDomain)
        );
    }
    assert!(control.lock().unwrap().started.is_empty());
    let d = domain("primary", 1);
    let report = RecoveryReport {
        scope: d.scope,
        position: Position {
            index: 81,
            head: [0; 32],
        },
        deduplication_retained: true,
        pending_work_retained: true,
        policy_retained: true,
    };
    assert!(!report.matches(&d));
}
