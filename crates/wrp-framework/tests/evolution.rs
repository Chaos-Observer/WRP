use wrp_framework::{
    evolution::*,
    lifecycle::{DomainScope, Position, HOST_INTERFACE},
    Role,
};

struct Policy(Approval);
impl Verifier for Policy {
    fn approved(&self, approval: &Approval, _: u64) -> bool {
        self.0 == *approval
    }
    fn artifact_verified(&self, c: &Change, r: &Release) -> bool {
        c.role == self.0.change.role && matches!(r.artifact[0], 11 | 12)
    }
}

fn fixture() -> (Approval, Support, Image, Image) {
    let shared = Capability {
        id: "effects".into(),
        version: 1,
    };
    let required = Capability {
        id: "receipts".into(),
        version: 2,
    };
    let from = Release {
        scope: DomainScope {
            domain: [1; 32],
            configuration_epoch: 4,
            rules_version: 2,
            storage_version: 1,
        },
        artifact: [11; 32],
        generation: 7,
        host_interface: HOST_INTERFACE,
        module_interface: 1,
        wire: 3,
        required: [shared.clone()].into(),
    };
    let to = Release {
        scope: DomainScope {
            rules_version: 3,
            storage_version: 2,
            ..from.scope
        },
        artifact: [12; 32],
        generation: 8,
        module_interface: 2,
        wire: 4,
        required: [shared, required].into(),
        ..from.clone()
    };
    let change = Change {
        proposal: [5; 32],
        role: Role::new("Agent", "domain_service"),
        namespace: "root_alpha".into(),
        from,
        to,
        boundary: Position {
            index: 27,
            head: [2; 32],
        },
    };
    let matrix = Support {
        module_interfaces: [1, 2].into(),
        wire: [3, 4].into(),
        peer_wire: [3, 4].into(),
        rules: [2, 3].into(),
        storage: [1, 2].into(),
        local: change.to.required.clone(),
        peers: change.to.required.clone(),
    };
    let retained = Safeguards {
        business: [1; 32],
        deduplication: [2; 32],
        revocations: [3; 32],
        budgets: [4; 32],
        pending: [5; 32],
        effects: [6; 32],
        outbox: [7; 32],
        membership: [8; 32],
    };
    let before = Image {
        role: change.role.clone(),
        namespace: change.namespace.clone(),
        release: change.from.clone(),
        position: change.boundary,
        retained,
    };
    let after = Image {
        release: change.to.clone(),
        ..before.clone()
    };
    (
        Approval {
            change,
            decision: [9; 32],
            valid_from: 10,
            expires: 20,
        },
        matrix,
        before,
        after,
    )
}

fn rehearse(a: &Approval, m: &Support, b: &Image, c: &Image) -> Result<Rehearsed, Rejection> {
    Staged::stage(a.clone(), &b.release, m, 12, &Policy(a.clone()))?.rehearse(b, c)
}

#[test]
fn independently_versioned_host_module_wire_storage_rules_and_features() {
    use Rejection::*;
    let (a, m, _, _) = fixture();
    assert_eq!(assess(&a.change, &m), Ok(()));
    for (i, expected) in [
        Interface,
        Interface,
        Wire,
        Wire,
        Rules,
        Storage,
        Capability,
        Capability,
        Capability,
        WrongDomain,
        WrongDomain,
        Rollback,
        Rollback,
        Rollback,
        Rollback,
        Malformed,
        Malformed,
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = m.clone();
        let mut c = a.change.clone();
        match i {
            0 => c.to.host_interface += 1,
            1 => c.to.module_interface += 1,
            2 => c.to.wire += 1,
            3 => {
                s.peer_wire.remove(&4);
            }
            4 => c.to.scope.rules_version += 1,
            5 => {
                s.storage.remove(&1);
            }
            6 => {
                s.local.pop_last();
            }
            7 => {
                s.peers.pop_last();
            }
            8 => c.to.required.clear(),
            9 => c.to.scope.domain = [4; 32],
            10 => c.to.scope.configuration_epoch += 1,
            11 => c.to.scope.rules_version = 1,
            12 => c.to.scope.storage_version = 0,
            13 => c.to.generation -= 1,
            14 => c.from.generation = u64::MAX,
            15 => c.namespace = "../another".into(),
            _ => c.proposal = [0; 32],
        }
        assert_eq!(assess(&c, &s), Err(expected), "dimension {i}");
    }
}

fn alter(facts: &mut Safeguards, field: usize, value: Reference) {
    let field = match field {
        0 => &mut facts.business,
        1 => &mut facts.deduplication,
        2 => &mut facts.revocations,
        3 => &mut facts.budgets,
        4 => &mut facts.pending,
        5 => &mut facts.effects,
        6 => &mut facts.outbox,
        7 => &mut facts.membership,
        _ => unreachable!(),
    };
    *field = value;
}

#[test]
fn omission_divergence_and_a_replaced_pair_of_readers_all_fail() {
    let (a, m, b, c) = fixture();
    let rehearsed = rehearse(&a, &m, &b, &c).unwrap();
    for i in 0..8 {
        let (mut left, mut right) = (b.clone(), c.clone());
        alter(&mut right.retained, i, [19; 32]);
        assert_eq!(
            rehearse(&a, &m, &left, &right).err(),
            Some(Rejection::LostState)
        );
        assert_eq!(
            rehearsed.activation(&left, &right, None, &m, 14, &Policy(a.clone())),
            Err(Rejection::LostState)
        );
        left.retained = right.retained;
        assert_eq!(
            rehearsed.activation(&left, &right, None, &m, 14, &Policy(a.clone())),
            Err(Rejection::ChangedRehearsal)
        );
        alter(&mut right.retained, i, [0; 32]);
        left.retained = right.retained;
        assert_eq!(
            rehearse(&a, &m, &left, &right).err(),
            Some(Rejection::LostState)
        );
    }
}

#[test]
fn cross_namespace_epoch_and_history_forks_cannot_activate() {
    let (a, m, b, c) = fixture();
    let prepared = rehearse(&a, &m, &b, &c).unwrap();
    for i in 0..7 {
        let mut bad = c.clone();
        match i {
            0 => bad.position.head = [9; 32],
            1 => bad.position.index -= 1,
            2 => bad.position.index += 1,
            3 => bad.release.scope.configuration_epoch += 1,
            4 => bad.namespace = "other".into(),
            5 => bad.role.role = "planner".into(),
            _ => bad.release.artifact = [15; 32],
        }
        let expected = if i < 3 {
            Rejection::Boundary
        } else {
            Rejection::WrongDomain
        };
        assert_eq!(rehearse(&a, &m, &b, &bad).err(), Some(expected));
        assert_eq!(
            prepared.activation(&b, &bad, None, &m, 14, &Policy(a.clone())),
            Err(expected)
        );
    }
}

#[test]
fn governance_window_and_peer_requirements_are_rechecked_immediately_before_switch() {
    let (a, m, b, c) = fixture();
    let trusted = Policy(a.clone());
    let mut fake = a.clone();
    fake.decision = [33; 32];
    assert_eq!(
        Staged::stage(fake.clone(), &b.release, &m, 15, &trusted).err(),
        Some(Rejection::Governance)
    );
    fake.change.to.artifact = [70; 32];
    assert_eq!(
        Staged::stage(fake.clone(), &b.release, &m, 15, &Policy(fake.clone())).err(),
        Some(Rejection::UntrustedArtifact)
    );
    let prepared = rehearse(&a, &m, &b, &c).unwrap();
    for t in [9, 11, 20, 30] {
        assert_eq!(
            prepared.activation(&b, &c, None, &m, t, &trusted),
            Err(Rejection::Window)
        );
    }
    assert_eq!(
        prepared.activation(&b, &c, None, &m, 13, &Policy(fake)),
        Err(Rejection::Governance)
    );
    let mut degraded = m.clone();
    degraded.peers.clear();
    assert_eq!(
        prepared.activation(&b, &c, None, &degraded, 13, &trusted),
        Err(Rejection::Capability)
    );
}

#[test]
fn exact_saved_activation_is_lookup_only_and_reusing_old_artifact_needs_a_new_generation() {
    let (a, m, b, c) = fixture();
    let trusted = Policy(a.clone());
    let prepared = rehearse(&a, &m, &b, &c).unwrap();
    let Action::Switch(record) = prepared.activation(&b, &c, None, &m, 15, &trusted).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        prepared.activation(&b, &c, Some(&record), &m, 35, &trusted),
        Ok(Action::AlreadyActive)
    );
    let mut other = record.clone();
    other.approval.decision = [19; 32];
    assert_eq!(
        prepared.activation(&b, &c, Some(&other), &m, 15, &trusted),
        Err(Rejection::AlreadyActivated)
    );
    assert_eq!(
        Staged::stage(a.clone(), &c.release, &m, 15, &trusted).err(),
        Some(Rejection::WrongDomain)
    );
    let mut next = a.change.clone();
    next.proposal = [13; 32];
    next.from = c.release.clone();
    next.to.artifact = b.release.artifact;
    assert_eq!(assess(&next, &m), Err(Rejection::Rollback));
    next.to.generation += 1;
    assert_eq!(assess(&next, &m), Ok(()));
    next.to.scope = b.release.scope;
    assert_eq!(assess(&next, &m), Err(Rejection::Rollback));
}

#[test]
fn unspecified_governance_cannot_be_carried_through_a_rehearsal() {
    let (mut a, m, _, _) = fixture();
    a.change.from.scope.configuration_epoch = 0;
    a.change.to.scope.configuration_epoch = 0;
    assert_eq!(assess(&a.change, &m), Err(Rejection::Malformed));
}
