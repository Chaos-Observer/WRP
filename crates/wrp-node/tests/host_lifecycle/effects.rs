//! A real SQLite journal with a synthetic instrument and locally replayed
//! SharedAgents task authority. All other lifecycle adapters are test fixtures.
use super::{
    adapters, Adapter, Binding, CallCheck, CallPolicy, CallRefusal, Control, DependencyCheck,
    HostError, NodeRuntime, OperationGate, LIMIT, UNIT,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use wrp_core::{
    account::AccountId,
    agent::{
        shared::{Call, Command, Entry, Grant, Intent, Outcome, Reply, Scope, SharedTasks},
        AgentId, TaskId, ToolCapability,
    },
    asset_instance::DomainId,
    operation::{Effect, EffectOutcome, EffectReceipt},
    IdentityId, OperationId,
};
use wrp_node::runtime::effects::{
    Access, EffectAdapter, EffectPolicy, Executor, Failure, Step, Ticket, ToolEffect,
};
use wrp_replication::{agent::shared::SharedAgents, application::Application};
use wrp_store::effects::{EffectJournal, Observation, Owner, Progress};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn agent() -> AgentId {
    AgentId(id(3).0)
}
fn owner() -> Owner {
    Owner {
        executor: id(2),
        journal: [28; 32],
    }
}
fn scope() -> Scope {
    Scope {
        domain: DomainId([2; 32]),
        account: AccountId([4; 32]),
        epoch: 4,
        root: op(7),
    }
}
fn intent(k: u8, command: Command) -> Intent {
    Intent {
        scope: scope(),
        operation: op(k),
        command,
    }
}
fn submit(tasks: &mut SharedTasks, who: u8, intent: Intent) -> Reply {
    SharedAgents::apply(
        tasks,
        Entry::Submit {
            actor: id(who),
            at: 12,
            intent,
        },
    )
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

pub(super) fn setup() -> (SharedTasks, ToolEffect) {
    let mut tasks = SharedTasks::default();
    let grant = Grant {
        scope: scope(),
        controller: id(1),
        executor: id(2),
        agents: vec![agent()],
        capability: ToolCapability("instrument.take/1".into()),
        not_before: 10,
        expires: 60,
        max_calls: 2,
        max_budget: 10,
        per_call: 8,
        require_approval: true,
    };
    assert_eq!(
        SharedAgents::apply(&mut tasks, Entry::Open(grant)),
        Reply::Opened
    );
    let task = TaskId([1; 32]);
    let call = Call {
        task,
        sequence: 0,
        operation: op(4),
        action_digest: [13; 32],
        cost: 6,
    };
    for (actor, i) in [
        (
            1,
            intent(
                1,
                Command::Create {
                    task,
                    agent: agent(),
                    input_digest: [1; 32],
                },
            ),
        ),
        (3, intent(2, Command::Start { task })),
        (1, intent(3, Command::Approve(call))),
    ] {
        assert!(matches!(
            submit(&mut tasks, actor, i.clone()),
            Reply::Decided { .. }
        ));
        assert!(ToolEffect::from_authorization(&tasks, agent(), &i).is_none());
    }
    let auth = intent(
        4,
        Command::Authorize {
            call,
            approval: Some(op(3)),
        },
    );
    assert!(ToolEffect::from_authorization(&tasks, agent(), &auth).is_none());
    assert!(matches!(
        submit(&mut tasks, 3, auth.clone()),
        Reply::Decided {
            outcome: Outcome::Authorized {
                budget_left: 4,
                calls_left: 1
            },
            ..
        }
    ));
    let tool = ToolEffect::from_authorization(&tasks, agent(), &auth).unwrap();
    assert!(tool.pending(&tasks, 12));
    assert!(!tool.pending(&tasks, 11));
    assert!(!tool.pending(&tasks, 60));
    let mut changed = auth.clone();
    changed.scope.epoch += 1;
    assert!(ToolEffect::from_authorization(&tasks, agent(), &changed).is_none());
    let snapshot = SharedAgents::encode_checkpoint(&tasks).unwrap();
    let restored = SharedAgents::decode_checkpoint(&snapshot).unwrap();
    assert_eq!(
        ToolEffect::from_authorization(&restored, agent(), &auth).unwrap(),
        tool
    );
    (restored, tool)
}

fn prepare(path: &Path, owner: Owner) -> Result<NodeRuntime, HostError> {
    let mut roles = adapters("agent-executor", &Control::default());
    roles.retain(|r| r.installation().instance.role.role != "effect_executor");
    roles.push(Box::new(EffectAdapter::new(
        path.into(),
        owner,
        Progress::default(),
        UNIT,
    )) as Adapter);
    NodeRuntime::prepare("agent-executor", vec![], roles, LIMIT)
}
fn resume(path: &Path) -> NodeRuntime {
    let mut h = prepare(path, owner()).unwrap();
    h.start().unwrap();
    h
}
fn enrolled() -> (tempfile::TempDir, NodeRuntime) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("effects.db");
    EffectJournal::initialize(&path, owner()).unwrap();
    (dir, resume(&path))
}

struct Policy<'a> {
    tasks: &'a SharedTasks,
    tool: &'a ToolEffect,
    remote: DependencyCheck,
    read: bool,
}
fn policy<'a>(tasks: &'a SharedTasks, tool: &'a ToolEffect) -> Policy<'a> {
    Policy {
        tasks,
        tool,
        remote: DependencyCheck::Verified,
        read: true,
    }
}
impl CallPolicy for Policy<'_> {
    fn permitted(&self, _: &CallCheck<'_>) -> bool {
        true
    }
    fn applies(&self, _: &CallCheck<'_>, _: &Binding) -> Option<bool> {
        Some(false)
    }
    fn verify(&self, _: &CallCheck<'_>, _: &OperationGate) -> DependencyCheck {
        self.remote
    }
}
impl EffectPolicy for Policy<'_> {
    fn permits_effect(&self, effect: &Effect, action: Access) -> bool {
        self.tool.effect() == effect
            && match action {
                Access::Lookup => self.read,
                Access::Execute => {
                    self.remote == DependencyCheck::Verified && self.tool.pending(self.tasks, 12)
                }
            }
    }
}

#[derive(Default)]
struct Device {
    writes: u32,
    reads: u32,
    lost: bool,
    other: bool,
    response: Option<(Effect, EffectReceipt)>,
}
fn final_receipt() -> EffectReceipt {
    EffectReceipt {
        outcome: EffectOutcome::Succeeded,
        result_ref: [23; 32],
    }
}
impl Executor for Device {
    fn identity(&self) -> IdentityId {
        if self.other {
            id(8)
        } else {
            id(2)
        }
    }
    fn execute(&mut self, effect: &Effect, _: Instant) -> Option<(Effect, EffectReceipt)> {
        self.writes += 1;
        self.response = Some((effect.clone(), final_receipt()));
        if self.lost {
            None
        } else {
            self.response.clone()
        }
    }
    fn lookup(&mut self, _: &Effect, _: Instant) -> Option<(Effect, EffectReceipt)> {
        self.reads += 1;
        self.response.clone()
    }
}

fn execute(h: &mut NodeRuntime, p: &Policy<'_>) -> Box<Ticket> {
    let Step::Work(t) = h.prepare_tool(p.tool, p.tasks, 12, deadline(), p).unwrap() else {
        panic!("expected new effect")
    };
    t
}
fn query(h: &mut NodeRuntime, p: &Policy<'_>) -> Box<Ticket> {
    let Step::Work(t) = h
        .prepare_effect(p.tool.effect(), Access::Lookup, deadline(), p)
        .unwrap()
    else {
        panic!("expected lookup")
    };
    t
}

#[test]
fn lost_reply_restart_revoke_and_settle_once_without_second_action() {
    let (dir, mut h) = enrolled();
    let (mut tasks, tool) = setup();
    let mut device = Device {
        lost: true,
        ..Device::default()
    };
    let p = policy(&tasks, &tool);
    let ticket = execute(&mut h, &p);
    assert!(ticket.run(&p, &mut device).unwrap().is_none());
    assert!(matches!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p),
        Ok(Step::Observed(Observation::Unknown))
    ));
    assert!(h.tool_settlement(&tool, op(6), &p).unwrap().is_none());
    h.drain_and_stop().unwrap();
    let mut h = resume(&dir.path().join("effects.db"));
    assert!(matches!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p),
        Ok(Step::Observed(Observation::Unknown))
    ));
    assert!(matches!(
        submit(&mut tasks, 1, intent(5, Command::Revoke)),
        Reply::Decided {
            outcome: Outcome::Revoked,
            ..
        }
    ));
    let mut p = policy(&tasks, &tool);
    assert_eq!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p).err(),
        Some(Failure::Unauthorized)
    );
    let result = query(&mut h, &p).run(&p, &mut device).unwrap().unwrap();
    assert!(h.record_effect(&result).unwrap());
    assert!(!h.record_effect(&result).unwrap());
    assert_eq!((device.writes, device.reads), (1, 1));
    p.read = false;
    assert_eq!(
        h.tool_settlement(&tool, op(6), &p),
        Err(Failure::Unauthorized)
    );
    p.read = true;
    let settle = h.tool_settlement(&tool, op(6), &p).unwrap().unwrap();
    assert!(matches!(
        submit(&mut tasks, 3, settle.clone()),
        Reply::Refused(_)
    ));
    for replayed in [false, true] {
        let reply = submit(&mut tasks, 2, settle.clone());
        assert!(
            matches!(reply,Reply::Decided{outcome:Outcome::SettledAfterStop,replayed:r,..} if r==replayed)
        );
    }
    assert_eq!(tasks.remaining(), Some((4, 1)));
    assert_eq!(
        tasks.tool_record(agent(), op(4)).unwrap().result_digest,
        Some([23; 32])
    );
    assert!(tasks.revoked());
    h.drain_and_stop().unwrap();
}

#[test]
fn deadline_missing_authority_and_revocation_before_dispatch_do_not_execute() {
    let (_dir, mut h) = enrolled();
    let (mut tasks, tool) = setup();
    let mut p = policy(&tasks, &tool);
    let mut device = Device::default();
    p.remote = DependencyCheck::Unavailable;
    assert_eq!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p).err(),
        Some(Failure::Call(CallRefusal::Unavailable))
    );
    p.remote = DependencyCheck::Verified;
    assert_eq!(
        h.prepare_tool(&tool, &tasks, 12, Instant::now(), &p).err(),
        Some(Failure::Deadline)
    );
    assert!(matches!(
        h.prepare_effect(tool.effect(), Access::Lookup, deadline(), &p),
        Ok(Step::Observed(Observation::Missing))
    ));
    let ticket = execute(&mut h, &p);
    assert!(matches!(
        submit(&mut tasks, 1, intent(5, Command::Revoke)),
        Reply::Decided { .. }
    ));
    let p = policy(&tasks, &tool);
    assert_eq!(
        ticket.run(&p, &mut device).err(),
        Some(Failure::Unauthorized)
    );
    assert!(query(&mut h, &p).run(&p, &mut device).unwrap().is_none());
    assert!(h.tool_settlement(&tool, op(6), &p).unwrap().is_none());
    assert_eq!((device.writes, device.reads), (0, 1));
}

#[test]
fn exact_executor_and_receipt_required_and_the_live_ticket_is_fenced_by_shutdown() {
    let (dir, mut h) = enrolled();
    let (tasks, tool) = setup();
    let p = policy(&tasks, &tool);
    let mut device = Device::default();
    let work = execute(&mut h, &p);
    assert_eq!(
        h.prepare_effect(tool.effect(), Access::Lookup, deadline(), &p)
            .err(),
        Some(Failure::Backpressure)
    );
    h.drain_and_stop().unwrap();
    assert_eq!(work.run(&p, &mut device).err(), Some(Failure::Inactive));
    let mut h = resume(&dir.path().join("effects.db"));
    assert!(matches!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p),
        Ok(Step::Observed(Observation::Unknown))
    ));
    device.other = true;
    assert_eq!(
        query(&mut h, &p).run(&p, &mut device).err(),
        Some(Failure::Unauthorized)
    );
    device.other = false;
    let different = Effect {
        ordinal: 7,
        ..tool.effect().clone()
    };
    device.response = Some((different, final_receipt()));
    assert_eq!(
        query(&mut h, &p).run(&p, &mut device).err(),
        Some(Failure::Unverified)
    );
    assert!(h.tool_settlement(&tool, op(6), &p).unwrap().is_none());
    assert_eq!((device.writes, device.reads), (0, 1));
}

#[test]
fn late_receipt_only_installs_on_original_store_even_after_restart() {
    let (dir, mut h) = enrolled();
    let (tasks, tool) = setup();
    let mut p = policy(&tasks, &tool);
    let mut device = Device::default();
    let completed = execute(&mut h, &p).run(&p, &mut device).unwrap().unwrap();
    h.drain_and_stop().unwrap();
    assert_eq!(h.record_effect(&completed), Err(Failure::Inactive));
    let other = dir.path().join("other.db");
    let another = Owner {
        journal: [17; 32],
        ..owner()
    };
    EffectJournal::initialize(&other, another).unwrap();
    let mut foreign = prepare(&other, another).unwrap();
    foreign.start().unwrap();
    assert_eq!(foreign.record_effect(&completed), Err(Failure::Unverified));
    assert_eq!(
        prepare(&other, owner()).unwrap().start(),
        Err(HostError::Start)
    );
    let missing = dir.path().join("missing.db");
    assert_eq!(prepare(&missing, owner()).err(), Some(HostError::Preflight));
    assert!(!missing.exists());
    let mut h = resume(&dir.path().join("effects.db"));
    assert!(h.record_effect(&completed).unwrap());
    p.read = false;
    assert_eq!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p).err(),
        Some(Failure::Unauthorized)
    );
    p.read = true;
    assert!(
        matches!(h.prepare_tool(&tool,&tasks,12,deadline(),&p),Ok(Step::Observed(Observation::Resolved(r))) if r==final_receipt())
    );
    assert_eq!(device.writes, 1);
}

#[test]
fn abrupt_exit_after_synthetic_device_acceptance_does_not_repeat_the_action() {
    const ENV: &str = "WRP_TEST_SYNTHETIC_EFFECT_DIR";
    let (tasks, tool) = setup();
    let p = policy(&tasks, &tool);
    if let Some(temp) = std::env::var_os(ENV) {
        let root = Path::new(&temp);
        let mut h = resume(&root.join("effects.db"));
        let mut device = Device::default();
        let _unrecorded = execute(&mut h, &p).run(&p, &mut device).unwrap().unwrap();
        assert_eq!(device.writes, 1);
        std::fs::File::create_new(root.join("synthetic-device-accepted"))
            .unwrap()
            .sync_all()
            .unwrap();
        std::process::exit(73);
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("effects.db");
    EffectJournal::initialize(&db, owner()).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "effects::abrupt_exit_after_synthetic_device_acceptance_does_not_repeat_the_action",
        ])
        .env(ENV, dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    assert!(dir.path().join("synthetic-device-accepted").is_file());
    let mut h = resume(&db);
    assert!(matches!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p),
        Ok(Step::Observed(Observation::Unknown))
    ));
    let mut device = Device {
        response: Some((tool.effect().clone(), final_receipt())),
        ..Device::default()
    };
    let reply = query(&mut h, &p).run(&p, &mut device).unwrap().unwrap();
    assert!(h.record_effect(&reply).unwrap());
    assert_eq!((device.reads, device.writes), (1, 0));
    assert!(matches!(
        h.prepare_tool(&tool, &tasks, 12, deadline(), &p),
        Ok(Step::Observed(Observation::Resolved(_)))
    ));
}
