use super::*;
use wrp_core::{account_directory::DirectoryCommand, IdentityId};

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
        seats: vec![Seat {
            peer: NodeId([3; 32]),
            enrollment: op(7),
            principal: Principal::account(IdentityId([4; 32])),
            account: Some(AccountId([5; 32])),
        }],
    }
}

fn action(ticket: Ticket, revision: u16) -> Entry {
    let account = AccountId([5; 32]);
    let display_name = format!("Account {revision}");
    let command = if revision == 0 {
        DirectoryCommand::Create {
            account,
            controller: IdentityId([4; 32]),
            display_name,
        }
    } else {
        DirectoryCommand::Update {
            account,
            expected_control_epoch: 0,
            display_name,
        }
    };
    Entry::Account {
        ticket,
        intent: DirectoryIntent {
            operation: op(revision + 1),
            expected_revision: revision.into(),
            command,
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
    other.peer = NodeId([9; 32]);
    g.seats.push(other);
    assert!(!g.valid());
    g.seats[1].enrollment = op(2);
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
