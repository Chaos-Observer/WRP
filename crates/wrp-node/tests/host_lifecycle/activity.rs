use super::{
    adapters, Adapter, Binding, Budget, CallCheck, CallPolicy, Control, DependencyCheck, HostError,
    NodeRuntime, OperationGate, Policy,
};
use std::cell::Cell;
use wrp_core::{
    account::{AccountId, DeviceId},
    agent::AgentId,
    asset_instance::{components as things, AssetAction, AssetInstanceId, AssetLocation, DomainId},
    IdentityId, OperationId,
};
use wrp_framework::lifecycle::DomainScope;
use wrp_node::{runtime::activity::*, services::activity::*};
use wrp_store::client::ClientJournal;
use wrp_world::workshop;

const A: IdentityId = IdentityId([1; 32]);
const B: IdentityId = IdentityId([2; 32]);
const OBJ: AssetInstanceId = AssetInstanceId([4; 32]);
const BUDGET: Budget = Budget {
    memory_bytes: 1024 * 1024,
    queued_items: 256,
    tasks: 8,
};
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn stream(topic: Topic) -> Stream {
    Stream {
        topic,
        authority: DomainScope {
            domain: [match topic {
                Topic::Objects => 10,
                Topic::Workshop => 20,
            }; 32],
            configuration_epoch: 3,
            rules_version: 1,
            storage_version: 1,
        },
        reader: A,
        account: AccountId(A.0),
    }
}
fn prepare(namespaces: Vec<Namespace>) -> Result<NodeRuntime, HostError> {
    let mut roles = adapters("creator", &Control::default());
    let store = Box::new(JournalAdapter::new(namespaces, BUDGET)) as Adapter;
    roles.retain(|a| a.installation().instance != store.installation().instance);
    roles.push(store);
    NodeRuntime::prepare(
        "creator",
        vec![],
        roles,
        Budget {
            memory_bytes: 2 * BUDGET.memory_bytes,
            queued_items: 1024,
            tasks: 128,
        },
    )
}
fn host(namespaces: Vec<Namespace>) -> NodeRuntime {
    let mut h = prepare(namespaces).unwrap();
    h.start().unwrap();
    h
}
#[derive(Default)]
struct Gate {
    policy: Policy,
    denied: Cell<bool>,
    revoke_after_check: Cell<bool>,
}
impl CallPolicy for Gate {
    fn permitted(&self, c: &CallCheck<'_>) -> bool {
        self.policy.permitted(c)
    }
    fn applies(&self, c: &CallCheck<'_>, b: &Binding) -> Option<bool> {
        self.policy.applies(c, b)
    }
    fn verify(&self, c: &CallCheck<'_>, g: &OperationGate) -> DependencyCheck {
        self.policy.verify(c, g)
    }
}
impl ActivityPolicy for Gate {
    fn authorized(&self, s: &Stream, _: Access<'_>, source: Option<&Snapshot<'_>>) -> bool {
        if self.denied.get()
            || *s != stream(s.topic)
            || source.is_some_and(|snapshot| snapshot.at != 50)
        {
            return false;
        }
        if self.revoke_after_check.get() {
            self.denied.set(true);
        }
        true
    }
}

fn object(n: u8, action: AssetAction) -> things::Intent {
    things::Intent {
        operation: op(n),
        domain: DomainId(stream(Topic::Objects).authority.domain),
        expected: (n - 1).into(),
        action: things::Action::Object(action),
    }
}
fn mint() -> things::Intent {
    object(
        1,
        AssetAction::Mint {
            instance: OBJ,
            class: "marker".into(),
            location: AssetLocation::Owned { owner: A },
            metadata_digest: [1; 32],
        },
    )
}
fn objects(n: u8) -> things::Objects {
    let mut s = things::Objects::default();
    assert_eq!(
        s.apply(things::Entry::Open(things::Genesis {
            domain: mint().domain,
            issuer: A
        })),
        things::Reply::Recorded {
            revision: 0,
            replayed: false
        }
    );
    for (who, intent) in [
        (A, mint()),
        (
            A,
            object(
                2,
                AssetAction::Transfer {
                    instance: OBJ,
                    to: AssetLocation::Owned { owner: B },
                },
            ),
        ),
        (
            B,
            object(
                3,
                AssetAction::Transfer {
                    instance: OBJ,
                    to: AssetLocation::Owned { owner: A },
                },
            ),
        ),
        (A, object(4, AssetAction::Burn { instance: OBJ })),
    ]
    .into_iter()
    .take(n as usize)
    {
        assert!(matches!(
            s.apply(things::Entry::Submit { actor: who, intent }),
            things::Reply::Recorded {
                replayed: false,
                ..
            }
        ));
    }
    s
}
fn view(s: &things::Objects) -> Snapshot<'_> {
    Snapshot {
        stream: stream(Topic::Objects),
        at: 50,
        state: State::Objects(s),
    }
}
fn workshop_fixture() -> (workshop::Workshop, workshop::Intent) {
    use workshop::{Action, Entry, Founder, Genesis, Intent, Reply, Workshop};
    let s = stream(Topic::Workshop);
    let domain = DomainId(s.authority.domain);
    let device = DeviceId([26; 32]);
    let mut w = Workshop::default();
    assert_eq!(
        w.apply(Entry::Open(Genesis {
            domain,
            recipe_digest: [22; 32],
            accounts: vec![Founder {
                account: s.account,
                controller: A,
                recovery: B
            }],
            materials: vec![OBJ]
        })),
        Reply::Ready
    );
    let request = Intent {
        account: s.account,
        domain,
        operation: op(1),
        action: Action::Enroll {
            device,
            epoch: 0,
            key: [11; 32],
            expires: 100,
        },
    };
    for (peer, intent) in [
        (A, request.clone()),
        (
            IdentityId([11; 32]),
            Intent {
                operation: op(2),
                action: Action::Delegate {
                    device,
                    epoch: 0,
                    enrollment: op(1),
                    agents: vec![AgentId([21; 32])],
                    uses: 1,
                    expires: 90,
                },
                ..request.clone()
            },
        ),
        (
            IdentityId([21; 32]),
            Intent {
                operation: op(3),
                action: Action::Craft {
                    grant: op(2),
                    material: OBJ,
                },
                ..request.clone()
            },
        ),
    ] {
        assert!(matches!(
            w.apply(Entry::Submit {
                peer,
                at: 10,
                intent
            }),
            Reply::Decided {
                replayed: false,
                ..
            }
        ));
    }
    (w, request)
}

#[test]
fn prepared_intents_survive_restart_and_only_the_original_service_can_confirm_them() {
    let dir = tempfile::tempdir().unwrap();
    let ns = Namespace::enroll(stream(Topic::Objects), &dir.path().join("objects")).unwrap();
    let ws = Namespace::enroll(stream(Topic::Workshop), &dir.path().join("workshop")).unwrap();
    let gate = Gate::default();
    let mut h = host(vec![ns.clone(), ws.clone()]);
    let (w, req) = workshop_fixture();
    let configured = Snapshot {
        stream: ws.stream,
        at: 50,
        state: State::Workshop(&w),
    };
    let oi = Intent::Objects(mint());
    let wi = Intent::Workshop(req);
    let first = h.prepare_intent(&ns.stream, &oi, &gate).unwrap();
    let other = h.prepare_intent(&ws.stream, &wi, &gate).unwrap();
    assert!(first.first_record && other.first_record && first.reference.bounded());
    assert_ne!(first.reference.address(), other.reference.address());
    assert_eq!(first.prediction, Prediction::ObjectBase(0));
    assert_eq!(
        h.prepare_intent(&ns.stream, &wi, &gate),
        Err(Refusal::Scope)
    );
    assert_eq!(
        h.lookup_activity(&view(&objects(0)), op(1), &gate),
        Ok(None)
    );
    h.drain_and_stop().unwrap();
    assert!(h.prepare_intent(&ns.stream, &oi, &gate).is_err());
    let mut h = host(vec![ns.clone(), ws.clone()]);
    let retry = h.prepare_intent(&ns.stream, &oi, &gate).unwrap();
    assert!(!retry.first_record);
    assert_eq!(first.reference, retry.reference);
    let changed = Intent::Objects(object(1, AssetAction::Burn { instance: OBJ }));
    assert_eq!(
        h.prepare_intent(&ns.stream, &changed, &gate),
        Err(Refusal::Conflict)
    );
    assert_eq!(
        h.lookup_activity(&view(&objects(4)), op(1), &gate),
        Ok(Some(Outcome::Object { revision: 1 }))
    );
    assert_eq!(
        h.lookup_activity(&configured, op(1), &gate),
        Ok(Some(Outcome::Workshop {
            position: 2,
            outcome: workshop::Outcome::Enrolled
        }))
    );
    assert_eq!(
        h.lookup_activity(&view(&objects(0)), op(1), &gate),
        Err(Refusal::History)
    );
    h.drain_and_stop().unwrap();
}

#[test]
fn authorized_windows_resume_per_source_skip_other_actors_and_refuse_lost_history() {
    let dir = tempfile::tempdir().unwrap();
    let ns = Namespace::enroll(stream(Topic::Objects), &dir.path().join("objects")).unwrap();
    let ws = Namespace::enroll(stream(Topic::Workshop), &dir.path().join("workshop")).unwrap();
    let mut h = host(vec![ns.clone(), ws.clone()]);
    let s = objects(4);
    let read = view(&s);
    let gate = Gate::default();
    let (w, _) = workshop_fixture();
    let second = Snapshot {
        stream: ws.stream,
        at: 50,
        state: State::Workshop(&w),
    };
    assert_eq!(read.subscribe(3, 1), Err(Refusal::History));
    assert_eq!(read.subscribe(0, MAX_WINDOW + 1), Err(Refusal::Window));
    assert_eq!(h.subscribe_activity(&read, 0, &gate), Err(Refusal::Window));
    let first = h.subscribe_activity(&read, 2, &gate).unwrap();
    assert_eq!((first.after, first.through, first.events.len()), (0, 2, 2));
    let workshop = h.subscribe_activity(&second, 8, &gate).unwrap();
    assert_eq!(workshop.after, 0);
    assert_eq!(workshop.through, 1);
    assert_eq!(workshop.events[0].kind, Change::Crafted);
    let checks = gate.policy.seen.lock().unwrap();
    assert!(checks.iter().any(|g| g.dependency == "selected_identity"));
    assert!(checks.iter().any(|g| g.dependency == "selected_events"));
    drop(checks);
    h.drain_and_stop().unwrap();
    let mut h = host(vec![ns, ws]);
    assert_eq!(
        h.subscribe_activity(&view(&objects(1)), 4, &gate),
        Err(Refusal::History)
    );
    let next = h.subscribe_activity(&read, 4, &gate).unwrap();
    assert_eq!((next.after, next.through, next.events.len()), (2, 4, 1));
    assert_eq!(next.events[0].operation, op(4));
    assert!(h
        .subscribe_activity(&second, 8, &gate)
        .unwrap()
        .events
        .is_empty());
    assert!(h
        .subscribe_activity(&read, 1, &gate)
        .unwrap()
        .events
        .is_empty());
    h.drain_and_stop().unwrap();
}

#[test]
fn post_read_revocation_mismatched_scopes_and_stale_journal_seals_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut ns = Namespace::enroll(stream(Topic::Objects), &dir.path().join("objects")).unwrap();
    assert!(Namespace::enroll(ns.stream, &ns.path).is_err());
    let seal = || {
        ClientJournal::resume(&ns.path, ns.stream.binding())
            .unwrap()
            .maintenance_anchor()
            .unwrap()
    };
    let empty = seal();
    let mut h = host(vec![ns.clone()]);
    let s = objects(4);
    let mut read = view(&s);
    let mut gate = Gate::default();
    gate.policy.check = DependencyCheck::Unavailable;
    assert_eq!(h.subscribe_activity(&read, 4, &gate), Err(Refusal::Policy));
    gate.policy.check = DependencyCheck::Verified;
    gate.revoke_after_check.set(true);
    assert_eq!(h.subscribe_activity(&read, 4, &gate), Err(Refusal::Policy));
    assert_eq!(empty, seal());
    gate.revoke_after_check.set(false);
    gate.denied.set(false);
    read.at = 49;
    assert_eq!(h.subscribe_activity(&read, 4, &gate), Err(Refusal::Policy));
    read.at = 50;
    read.stream.reader = B;
    assert_eq!(h.subscribe_activity(&read, 4, &gate), Err(Refusal::Scope));
    read.stream = ns.stream;
    let fresh = h.subscribe_activity(&read, 3, &gate).unwrap();
    assert_eq!(fresh.after, 0);
    assert_eq!(fresh.through, 4);
    h.drain_and_stop().unwrap();
    let actual = seal();
    assert_ne!(empty, actual);
    ns.expected = Some(empty);
    assert_eq!(
        prepare(vec![ns.clone()]).unwrap().start(),
        Err(HostError::Start)
    );
    ns.expected = Some(actual);
    host(vec![ns.clone()]).drain_and_stop().unwrap();
    let mut foreign = ns.clone();
    foreign.stream.authority.configuration_epoch += 1;
    assert_eq!(
        prepare(vec![foreign]).unwrap().start(),
        Err(HostError::Start)
    );
    let missing = dir.path().join("absent");
    ns.path = missing.clone();
    assert_eq!(prepare(vec![ns]).err(), Some(HostError::Preflight));
    assert!(!missing.exists());
}

#[test]
fn a_changed_intent_or_workshop_entry_cannot_hide_behind_the_same_redacted_event() {
    let dir = tempfile::tempdir().unwrap();
    let ns = Namespace::enroll(stream(Topic::Objects), &dir.path().join("o")).unwrap();
    let ws = Namespace::enroll(stream(Topic::Workshop), &dir.path().join("w")).unwrap();
    let gate = Gate::default();
    let mut h = host(vec![ns.clone(), ws.clone()]);
    let first = objects(1);
    let mut alternate = objects(0);
    let mut different = mint();
    let things::Action::Object(AssetAction::Mint {
        metadata_digest, ..
    }) = &mut different.action
    else {
        panic!()
    };
    *metadata_digest = [9; 32];
    assert!(matches!(
        alternate.apply(things::Entry::Submit {
            actor: A,
            intent: different
        }),
        things::Reply::Recorded {
            replayed: false,
            ..
        }
    ));
    assert_eq!(
        view(&first).subscribe(0, 1),
        view(&alternate).subscribe(0, 1)
    );
    let (workshop, _) = workshop_fixture();
    let mut replaced = workshop::Workshop::default();
    for mut item in workshop.history().iter().cloned() {
        if let workshop::Entry::Submit { at, intent, .. } = &mut item {
            if intent.operation == op(3) {
                *at += 1;
            }
        }
        assert!(matches!(
            replaced.apply(item),
            workshop::Reply::Ready | workshop::Reply::Decided { .. }
        ));
    }
    let old = Snapshot {
        stream: ws.stream,
        at: 50,
        state: State::Workshop(&workshop),
    };
    let fork = Snapshot {
        stream: ws.stream,
        at: 50,
        state: State::Workshop(&replaced),
    };
    assert_eq!(old.subscribe(0, 1), fork.subscribe(0, 1));
    h.subscribe_activity(&view(&first), 1, &gate).unwrap();
    h.subscribe_activity(&old, 1, &gate).unwrap();
    h.drain_and_stop().unwrap();
    let mut h = host(vec![ns, ws]);
    assert_eq!(
        h.subscribe_activity(&view(&alternate), 1, &gate),
        Err(Refusal::History)
    );
    assert_eq!(h.subscribe_activity(&fork, 1, &gate), Err(Refusal::History));
    assert!(h
        .subscribe_activity(&view(&first), 1, &gate)
        .unwrap()
        .events
        .is_empty());
    assert!(h
        .subscribe_activity(&old, 1, &gate)
        .unwrap()
        .events
        .is_empty());
    h.drain_and_stop().unwrap();
}
