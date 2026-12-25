//! Real deterministic readers and files. The test verifier and external
//! (membership, IO, outbox) inputs are synthetic, not quorum certificates.
use super::effects::setup;
use std::fs;
use wrp_core::{
    agent::{
        shared::{Command, Entry, Intent, Reply, SharedTasks},
        AgentId,
    },
    IdentityId, OperationId,
};
use wrp_framework::{
    evolution::{
        Action, Approval, Capability, Change, Image, Rejection, Release, Safeguards, Staged,
        Support, Verifier,
    },
    lifecycle::{DomainScope, Position, HOST_INTERFACE},
    Role,
};
use wrp_node::runtime::migration::{business, export, Error, Readers, Rehearsal};
use wrp_replication::{
    agent::shared::SharedAgents as App, application::Application, arbitration::Arbitration,
};

struct Gate(Approval);
impl Verifier for Gate {
    fn approved(&self, a: &Approval, _: u64) -> bool {
        self.0 == *a
    }
    fn artifact_verified(&self, c: &Change, r: &Release) -> bool {
        self.0.change == *c && (r == &c.from || r == &c.to)
    }
}

fn revoke(s: &mut SharedTasks) {
    let Entry::Open(g) = &s.history()[0] else {
        panic!()
    };
    let request = Entry::Submit {
        actor: g.controller,
        at: 15,
        intent: Intent {
            scope: g.scope,
            operation: OperationId([20; 16]),
            command: Command::Revoke,
        },
    };
    assert!(matches!(App::apply(s, request), Reply::Decided { .. }));
}

fn images(s: &SharedTasks) -> (Gate, Support, Image, Image) {
    let Entry::Open(g) = &s.history()[0] else {
        panic!()
    };
    let req = Capability {
        id: "shared_budget".into(),
        version: 1,
    };
    let from = Release {
        scope: DomainScope {
            domain: g.scope.domain.0,
            configuration_epoch: 1,
            rules_version: 1,
            storage_version: 1,
        },
        artifact: [5; 32],
        generation: 2,
        host_interface: HOST_INTERFACE,
        module_interface: 1,
        wire: 1,
        required: [req].into(),
    };
    let to = Release {
        scope: DomainScope {
            storage_version: 2,
            ..from.scope
        },
        generation: 3,
        artifact: [7; 32],
        ..from.clone()
    };
    let support = Support {
        module_interfaces: [1].into(),
        wire: [1].into(),
        peer_wire: [1].into(),
        rules: [1].into(),
        storage: [1, 2].into(),
        local: from.required.clone(),
        peers: from.required.clone(),
    };
    let role = Role::new("Agent", "domain_service");
    let namespace = "agent_root".to_string();
    let position = Position {
        index: s.history().len() as u64,
        head: [13; 32],
    };
    let change = Change {
        proposal: [4; 32],
        role: role.clone(),
        namespace: namespace.clone(),
        from: from.clone(),
        to: to.clone(),
        boundary: position,
    };
    let gate = Gate(Approval {
        change,
        decision: [16; 32],
        valid_from: 10,
        expires: 19,
    });
    // Full replay reconstructs receipts, revocations, budget and outstanding
    // calls from this same application history. External commitments are separate.
    let history = business::<App>(s).unwrap();
    let before = Image {
        role,
        namespace,
        position,
        release: from,
        retained: Safeguards {
            business: history,
            deduplication: history,
            revocations: history,
            budgets: history,
            pending: history,
            effects: [20; 32],
            outbox: [21; 32],
            membership: [22; 32],
        },
    };
    let after = Image {
        release: to,
        ..before.clone()
    };
    (gate, support, before, after)
}

#[test]
fn format_conversion_replays_revocation_retries_budget_and_pending_calls_without_io() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("original");
    let dest = dir.path().join("trial");
    let (mut tasks, tool) = setup();
    let pending = tasks.clone();
    revoke(&mut tasks);
    let source = App::encode(&tasks).unwrap();
    fs::write(&raw, &source).unwrap();
    assert_eq!(export::<App>(&raw, &raw), Err(Error::Conflict));
    export::<App>(&raw, &dest).unwrap();
    assert_eq!(export::<App>(&raw, &dest), Err(Error::Conflict));
    assert_ne!(source, fs::read(&dest).unwrap());
    let (gate, m, b, c) = images(&tasks);
    let stage = Staged::stage(gate.0.clone(), &b.release, &m, 12, &gate).unwrap();
    let readers = Readers {
        original: &raw,
        candidate: &dest,
        before: &b,
        after: &c,
    };
    let restored = readers.inspect::<App>().unwrap();
    assert!(restored.revoked());
    assert_eq!(restored.remaining(), Some((4, 1)));
    assert!(restored
        .tool_record(AgentId([3; 32]), OperationId([4; 16]))
        .unwrap()
        .result_digest
        .is_none());
    let Entry::Submit { actor, intent, .. } = &tasks.history()[4] else {
        panic!()
    };
    assert_eq!(actor, &IdentityId([3; 32]));
    assert!(restored.lookup(*actor, intent).is_some());
    assert_eq!(
        restored.lookup(*actor, intent),
        tasks.lookup(*actor, intent)
    );
    assert!(tool.pending(&pending, 12));
    assert!(!tool.pending(&restored, 16));
    let rehearsed = Rehearsal::<App>::open(stage, &readers).unwrap();
    let Action::Switch(record) = rehearsed.check(&readers, None, &m, 16, &gate).unwrap() else {
        panic!()
    };
    assert_eq!(
        rehearsed.check(&readers, Some(&record), &m, 25, &gate),
        Ok(Action::AlreadyActive)
    );
    assert_eq!(
        rehearsed.check(&readers, None, &m, 25, &gate),
        Err(Error::Policy(Rejection::Window))
    );
    let mut lost = c.clone();
    lost.retained.effects = [0; 32];
    let wrong = Readers {
        after: &lost,
        ..readers
    };
    assert_eq!(
        rehearsed.check(&wrong, None, &m, 16, &gate),
        Err(Error::Policy(Rejection::LostState))
    );
    fs::write(&dest, App::encode_checkpoint(&pending).unwrap()).unwrap();
    assert_eq!(
        rehearsed.check(&readers, None, &m, 16, &gate),
        Err(Error::DifferentState)
    );
    assert_eq!(fs::read(raw).unwrap(), source);
}

#[test]
fn damaged_or_unrelated_checkpoint_never_replaces_the_original() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("original");
    let dest = dir.path().join("trial");
    let (tasks, _) = setup();
    let source = App::encode(&tasks).unwrap();
    fs::write(&raw, &source).unwrap();
    assert_eq!(export::<Arbitration>(&raw, &dest), Err(Error::Source));
    assert!(!dest.exists());
    export::<App>(&raw, &dest).unwrap();
    let (_, _, mut before, mut after) = images(&tasks);
    before.release.scope.domain = [8; 32];
    after.release.scope = before.release.scope;
    let readers = Readers {
        original: &raw,
        candidate: &dest,
        before: &before,
        after: &after,
    };
    assert_eq!(readers.inspect::<App>(), Err(Error::InvalidImage));
    let bytes = fs::read(&dest).unwrap();
    for invalid in [
        &bytes[..bytes.len() - 1],
        &[&bytes[..], b" "].concat()[..],
        b"{}",
    ] {
        fs::write(&dest, invalid).unwrap();
        assert_eq!(readers.inspect::<App>(), Err(Error::Checkpoint));
    }
    assert_eq!(export::<App>(&raw, &dest), Err(Error::Conflict));
    assert_eq!(fs::read(&dest).unwrap(), b"{}");
    assert_eq!(fs::read(&raw).unwrap(), source);
}

use wrp_node::runtime::migration::BoundApplication;
fn check<A: BoundApplication>(state: &A::State, role: Role) {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("old");
    let dest = dir.path().join("new");
    fs::write(&raw, A::encode(state).unwrap()).unwrap();
    export::<A>(&raw, &dest).unwrap();
    let (_, _, mut old, mut new) = images(&setup().0);
    for image in [&mut old, &mut new] {
        image.role = role.clone();
        image.release.scope.domain = [9; 32];
        image.retained.business = business::<A>(state).unwrap();
    }
    let accepts = |image: &Image| {
        Readers {
            original: &raw,
            candidate: &dest,
            before: &old,
            after: image,
        }
        .inspect::<A>()
        .is_ok()
    };
    assert!(accepts(&new));
    let mut wrong = new.clone();
    wrong.role = Role::new("Agent", "domain_service");
    assert!(!accepts(&wrong));
    wrong = new.clone();
    wrong.release.scope.domain = [8; 32];
    assert!(!accepts(&wrong));
    wrong = new.clone();
    wrong.release.scope.configuration_epoch = 0;
    assert!(!accepts(&wrong));
}

#[test]
fn computation_and_publication_checkpoint_readers_bind_role_and_domain() {
    use wrp_core::{asset_instance::DomainId, compute};
    use wrp_replication::{compute::PelagosJobs, publication::Publications};
    use wrp_world::publication;

    let domain = DomainId([9; 32]);
    let account = IdentityId([2; 32]);
    let mut region = publication::RegionHistory::default();
    assert!(matches!(
        Publications::apply(
            &mut region,
            publication::Entry::Open(publication::Region {
                world: domain,
                publisher: account,
                seed: 42,
                rules: [3; 32]
            })
        ),
        publication::Reply::Recorded { .. }
    ));
    check::<Publications>(&region, Role::new("World", "region_service"));
    let mut job = compute::Job::default();
    let op = OperationId([8; 16]);
    let offer = compute::Offer {
        owner: IdentityId([1; 32]),
        coordinator: account,
        workers: [IdentityId([3; 32]), IdentityId([4; 32])],
        seed: 42,
        budget: 6,
        per_attempt: 3,
        lease_secs: 20,
        deadline: 111,
    };
    let entry = compute::Entry {
        key: compute::JobKey {
            domain,
            job: op,
            decision: [9; 32],
        },
        actor: account,
        at: 1,
        operation: op,
        command: compute::Command::Submit(offer),
    };
    assert!(matches!(
        PelagosJobs::apply(&mut job, entry),
        compute::Reply::Recorded { .. }
    ));
    check::<PelagosJobs>(&job, Role::new("Compute", "coordinator"));
}

#[test]
fn item_community_case_and_border_readers_reopen_only_for_the_original_local_authority() {
    use wrp_core::{
        arbitration as case,
        asset_instance::{components as thing, DomainId},
    };
    use wrp_replication::{community::Boards, seam::Regions, things::Things};
    use wrp_social::{community as forum, RoomId};
    use wrp_world::seam;
    let domain = DomainId([9; 32]);
    let person = |n| IdentityId([n; 32]);
    let mut items = thing::Objects::default();
    Things::apply(
        &mut items,
        thing::Entry::Open(thing::Genesis {
            domain,
            issuer: person(1),
        }),
    );
    check::<Things>(&items, Role::new("Things", "domain_service"));

    let mut community = forum::Community::default();
    Boards::apply(
        &mut community,
        forum::Entry::Open {
            board: forum::Board {
                domain,
                room: RoomId([9; 16]),
                owner: person(1),
                policy: [7; 32],
            },
            operation: OperationId([1; 16]),
        },
    );
    check::<Boards>(&community, Role::new("Social", "domain_service"));

    let mut dispute = case::CaseFile::default();
    Arbitration::apply(
        &mut dispute,
        case::Entry::Register(case::Mandate {
            scope: case::Scope {
                case: OperationId([1; 16]),
                review_domain: domain,
                target_domain: DomainId([8; 32]),
                procedure: [4; 32],
                original_decision: [5; 32],
            },
            parties: [person(1), person(2)],
            first_panel: [person(3), person(4), person(5)],
            appeal_panel: [person(6), person(7), person(8)],
            max_units: 10,
        }),
    );
    check::<Arbitration>(&dispute, Role::new("Arbitration", "case_service"));

    let cell = |n: u8| seam::Region {
        domain: DomainId([n; 32]),
        configuration: [n + 10; 32],
        scene: [n + 20; 32],
        capacity: 2,
    };
    for side in [seam::Side::East, seam::Side::West] {
        let mut zone = seam::Zone::default();
        let (west, east) = if side == seam::Side::West {
            (cell(9), cell(8))
        } else {
            (cell(8), cell(9))
        };
        Regions::apply(
            &mut zone,
            seam::Entry::Open {
                layout: Box::new(seam::Map {
                    world: DomainId([3; 32]),
                    rules: [4; 32],
                    west,
                    east,
                }),
                side,
            },
        );
        check::<Regions>(&zone, Role::new("World", "region_service"));
    }
}
