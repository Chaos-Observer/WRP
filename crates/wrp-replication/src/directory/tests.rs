use super::*;
use wrp_core::{
    account_directory::{
        lifecycle::{Action, Duties, Export, Intent, Outcome, Refusal},
        DirectoryCommand,
    },
    IdentityId,
};

fn op(n: u16) -> OperationId {
    let mut bytes = [0; 16];
    bytes[..2].copy_from_slice(&n.to_le_bytes());
    OperationId(bytes)
}

fn genesis() -> Genesis {
    Genesis {
        domain: [8; 32],
        kind: Kind::Accounts {
            document_keys: [[2; 32]].into(),
        },
        policies: vec![AccountPolicy {
            account: AccountId([5; 32]),
            controller: IdentityId([4; 32]),
            recovery: wrp_core::account::RecoveryPolicy {
                threshold: 1,
                members: [IdentityId([6; 32])].into(),
            },
            minimum_grace_seconds: 60,
            duty_service: IdentityId([7; 32]),
            retention_policy: [8; 32],
        }],
        seats: vec![
            Seat {
                peer: NodeId([3; 32]),
                enrollment: op(7),
                principal: Principal::account(IdentityId([4; 32])),
                account: Some(AccountId([5; 32])),
            },
            Seat {
                peer: NodeId([9; 32]),
                enrollment: op(8),
                principal: Principal::account(IdentityId([6; 32])),
                account: Some(AccountId([5; 32])),
            },
            Seat {
                peer: NodeId([10; 32]),
                enrollment: op(9),
                principal: Principal::service(IdentityId([7; 32])),
                account: Some(AccountId([5; 32])),
            },
        ],
    }
}

fn action(ticket: Ticket, revision: u16) -> Entry {
    let account = AccountId([5; 32]);
    let display_name = format!("Account {revision}");
    Entry::Account {
        ticket,
        intent: DirectoryIntent {
            operation: op(revision + 10),
            expected_revision: 1 + u64::from(revision),
            command: DirectoryCommand::Update {
                account,
                expected_control_epoch: 0,
                display_name,
            },
        },
    }
}

fn opened() -> (State, Ticket) {
    let mut state = State::default();
    assert_eq!(
        Directories::apply(&mut state, Entry::Open(Box::new(genesis()))),
        Reply::Ready
    );
    let ticket = state.ticket(NodeId([3; 32])).unwrap();
    (state, ticket)
}

#[test]
fn revoked_tickets_and_reused_enrollments_never_gain_new_access() {
    let (mut state, ticket) = opened();
    let first = action(ticket, 0);
    assert!(matches!(
        Directories::apply(&mut state, first.clone()),
        Reply::Account(_)
    ));
    let before = state.clone();
    assert!(matches!(
        Directories::apply(&mut state, first),
        Reply::Account(DirectoryDecision { replayed: true, .. })
    ));
    assert_eq!(state, before);
    let peer = ticket.peer;
    assert_eq!(
        Directories::apply(
            &mut state,
            Entry::Revoke {
                peer,
                enrollment: ticket.enrollment
            }
        ),
        Reply::EnrollmentChanged
    );
    assert!(state.ticket(peer).is_none());
    assert_eq!(
        Directories::apply(&mut state, action(ticket, 1)),
        Reply::WrongSession
    );
    let reinstate = |enrollment| Entry::Reinstate {
        peer,
        previous: ticket.enrollment,
        enrollment,
    };
    assert_eq!(
        Directories::apply(&mut state, reinstate(ticket.enrollment)),
        Reply::WrongSession
    );
    assert_eq!(
        Directories::apply(&mut state, reinstate(op(99))),
        Reply::EnrollmentChanged
    );
    assert_eq!(
        Directories::apply(&mut state, action(ticket, 1)),
        Reply::WrongSession
    );
    let current = state.ticket(peer).unwrap();
    assert_ne!(ticket, current);
    assert!(matches!(
        Directories::apply(&mut state, action(current, 1)),
        Reply::Account(_)
    ));
    let bytes = Directories::encode(&state).unwrap();
    let restored = Directories::decode_validate(&bytes).unwrap();
    assert_eq!(restored, state);
    assert!(Directories::extends_history(&restored, &before));
    assert!(!Directories::extends_history(&before, &restored));
    assert!(restored.resolve(ticket).is_none());
}

#[test]
fn invalid_genesis_trailing_data_and_duplicate_journal_entries_are_refused() {
    let (state, _) = opened();
    let mut bytes = Directories::encode(&state).unwrap();
    bytes.push(0);
    assert!(Directories::decode_validate(&bytes).is_err());
    let mut malformed = state.clone();
    malformed.history.push(malformed.history[0].clone());
    assert!(Directories::decode_validate(&Directories::encode(&malformed).unwrap()).is_err());
    let mut g = genesis();
    let mut other = g.seats[0].clone();
    other.peer = NodeId([11; 32]);
    g.seats.push(other);
    assert!(!g.valid());
    g.seats[3].enrollment = op(2);
    assert!(g.valid());
    g.seats[1].principal = Principal::account(IdentityId([9; 32]));
    assert!(!g.valid());
    g.seats[1].principal = Principal::device(IdentityId([4; 32]));
    assert!(!g.valid());
    g.seats.pop();
    g.domain = [0; 32];
    assert!(!g.valid());
}

#[test]
fn full_ordinary_history_reserves_space_for_revocation() {
    let (mut state, ticket) = opened();
    for revision in 0..(MAX_ENTRIES - MAX_SEATS - 1) as u16 {
        assert!(matches!(
            Directories::apply(&mut state, action(ticket, revision)),
            Reply::Account(_)
        ));
    }
    let before = state.clone();
    assert_eq!(
        Directories::apply(
            &mut state,
            action(ticket, (MAX_ENTRIES - MAX_SEATS - 1) as u16)
        ),
        Reply::Capacity
    );
    assert_eq!(state, before);
    assert_eq!(
        Directories::apply(
            &mut state,
            Entry::Revoke {
                peer: ticket.peer,
                enrollment: ticket.enrollment
            }
        ),
        Reply::EnrollmentChanged
    );
    assert!(state.resolve(ticket).is_none());
    assert_eq!(
        Directories::decode_validate(&Directories::encode(&state).unwrap()).unwrap(),
        state
    );
}

#[test]
fn managed_lifecycle_commits_and_restores_the_closed_tombstone() {
    let (mut state, controller) = opened();
    let guardian = state.ticket(NodeId([9; 32])).unwrap();
    let service = state.ticket(NodeId([10; 32])).unwrap();
    let entry = |ticket, operation, revision, action, admitted_at_unix| Entry::Manage {
        ticket,
        intent: Box::new(Intent {
            operation,
            account: AccountId([5; 32]),
            expected_control_epoch: ticket.epoch,
            expected_revision: revision,
            action,
        }),
        admitted_at_unix,
    };
    let closure = op(100);
    assert!(matches!(
        Directories::apply(
            &mut state,
            entry(
                controller,
                closure,
                0,
                Action::RequestClosure {
                    grace_seconds: 60,
                    export: Export::Declined,
                    known_domains: Default::default(),
                },
                100,
            )
        ),
        Reply::Managed(decision) if decision.outcome == Outcome::ClosureRequested
    ));
    assert!(matches!(
        Directories::apply(
            &mut state,
            entry(
                service,
                op(101),
                1,
                Action::RecordDuties {
                    proposal: closure,
                    duties: Duties {
                        settlement: [12; 32],
                        export: None,
                    },
                },
                110,
            )
        ),
        Reply::Managed(decision) if decision.outcome == Outcome::DutiesRecorded
    ));
    assert!(matches!(
        Directories::apply(
            &mut state,
            entry(
                guardian,
                op(102),
                2,
                Action::Approve { proposal: closure },
                120,
            )
        ),
        Reply::Managed(decision) if decision.outcome == Outcome::Approved
    ));
    let finalize = entry(
        controller,
        op(103),
        3,
        Action::FinalizeClosure { proposal: closure },
        160,
    );
    assert_eq!(
        Directories::apply(&mut state, finalize.clone()),
        Reply::ManagedRejected(Refusal::GracePeriod)
    );
    let mut final_at_deadline = finalize;
    if let Entry::Manage {
        admitted_at_unix, ..
    } = &mut final_at_deadline
    {
        *admitted_at_unix = 162;
    }
    assert!(matches!(
        Directories::apply(&mut state, final_at_deadline),
        Reply::Managed(decision)
            if decision.outcome == Outcome::Closed && decision.control_epoch == 1
    ));

    let restored = Directories::decode_validate(&Directories::encode(&state).unwrap()).unwrap();
    assert_eq!(restored, state);
    let current = restored.ticket(controller.peer).unwrap();
    assert_eq!(current.epoch, 1);
    let status = restored
        .managed()
        .unwrap()
        .status(Principal::account(IdentityId([4; 32])), AccountId([5; 32]))
        .unwrap();
    assert!(status.pending.is_none());
    assert_eq!(status.tombstone.as_ref().unwrap().proposal, closure);
    assert_eq!(status.tombstone.as_ref().unwrap().final_control_epoch, 1);
    assert!(restored
        .managed()
        .unwrap()
        .lookup(Principal::account(IdentityId([4; 32])), op(103))
        .is_some());
}

#[test]
fn recovery_policy_can_activate_only_a_genesis_enrolled_candidate() {
    let mut g = genesis();
    let candidate_peer = NodeId([11; 32]);
    let candidate = IdentityId([8; 32]);
    g.seats.push(Seat {
        peer: candidate_peer,
        enrollment: op(11),
        principal: Principal::account(candidate),
        account: Some(AccountId([5; 32])),
    });
    assert!(g.valid());

    let mut state = State::default();
    assert_eq!(
        Directories::apply(&mut state, Entry::Open(Box::new(g))),
        Reply::Ready
    );
    assert!(state.ticket(candidate_peer).is_none());
    let controller = state.ticket(NodeId([3; 32])).unwrap();
    let guardian = state.ticket(NodeId([9; 32])).unwrap();
    let make = |ticket, operation, revision, action| Entry::Manage {
        ticket,
        intent: Box::new(Intent {
            operation,
            account: AccountId([5; 32]),
            expected_control_epoch: ticket.epoch,
            expected_revision: revision,
            action,
        }),
        admitted_at_unix: 200,
    };
    assert!(matches!(
        Directories::apply(
            &mut state,
            make(
                controller,
                op(101),
                0,
                Action::ProposeRecoveryPolicy {
                    proposed: wrp_core::account::RecoveryPolicy {
                        threshold: 1,
                        members: [candidate].into(),
                    },
                }
            )
        ),
        Reply::Managed(decision) if decision.outcome == Outcome::PolicyProposed
    ));
    assert!(matches!(
        Directories::apply(
            &mut state,
            make(
                guardian,
                op(102),
                1,
                Action::Approve { proposal: op(101) }
            )
        ),
        Reply::Managed(decision) if decision.outcome == Outcome::Approved
    ));
    assert!(matches!(
        Directories::apply(
            &mut state,
            make(
                controller,
                op(103),
                2,
                Action::CommitRecoveryPolicy { proposal: op(101) }
            )
        ),
        Reply::Managed(decision)
            if decision.outcome == Outcome::PolicyUpdated && decision.control_epoch == 1
    ));
    assert_eq!(state.ticket(candidate_peer).unwrap().epoch, 1);
    assert!(state.ticket(guardian.peer).is_none());
    let restored = Directories::decode_validate(&Directories::encode(&state).unwrap()).unwrap();
    assert_eq!(restored, state);
    assert_eq!(restored.ticket(candidate_peer).unwrap().epoch, 1);
}

#[test]
fn recovery_policy_rejects_a_candidate_missing_from_genesis_without_mutation() {
    let (mut state, controller) = opened();
    let before = state.clone();
    let candidate = IdentityId([12; 32]);
    let intent = Intent {
        operation: op(120),
        account: AccountId([5; 32]),
        expected_control_epoch: controller.epoch,
        expected_revision: 0,
        action: Action::ProposeRecoveryPolicy {
            proposed: wrp_core::account::RecoveryPolicy {
                threshold: 1,
                members: [candidate].into(),
            },
        },
    };
    let reply = Directories::apply(
        &mut state,
        Entry::Manage {
            ticket: controller,
            intent: Box::new(intent),
            admitted_at_unix: 200,
        },
    );
    assert_eq!(reply, Reply::ManagedRejected(Refusal::InvalidPolicy));
    assert_eq!(state, before);
}
