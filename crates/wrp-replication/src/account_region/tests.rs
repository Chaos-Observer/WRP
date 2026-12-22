use super::*;
use wrp_core::account::{AccountCommand, RecoveryProposal};
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn control(n: u8, command: AccountCommand) -> Entry {
    Entry::Control {
        account: AccountId([9; 32]),
        peer: NodeId([1; 32]),
        intent: AccountIntent {
            operation: op(n),
            expected_epoch: 0,
            command,
        },
    }
}
fn enroll(n: u8) -> Entry {
    control(
        n,
        AccountCommand::AddDevice {
            device: DeviceId([5; 32]),
            key: [3; 32],
            capabilities: vec![CAPABILITY.into()],
            expires_at_unix: 100,
        },
    )
}
fn revoke(n: u8) -> Entry {
    control(
        n,
        AccountCommand::RevokeDevice {
            device: DeviceId([5; 32]),
        },
    )
}
fn change() -> Change {
    Change {
        account: AccountId([9; 32]),
        device: DeviceId([5; 32]),
        epoch: 0,
        enrollment: op(1),
        operation: op(99),
        seed: 42,
        site: 0,
        action: Action::Sample,
        expected_revision: 0,
    }
}
fn submit(change: Change) -> Entry {
    Entry::Submit {
        world: WorldId([7; 32]),
        peer: NodeId([3; 32]),
        now_unix: 20,
        change,
    }
}
fn setup() -> Vec<Entry> {
    vec![
        Entry::Bootstrap {
            world: WorldId([7; 32]),
            seed: 42,
        },
        Entry::Register {
            account: AccountId([9; 32]),
            controller: NodeId([1; 32]),
            recovery: RecoveryPolicy {
                threshold: 1,
                members: [IdentityId([2; 32])].into(),
            },
        },
        enroll(1),
        submit(change()),
    ]
}
fn initial() -> State {
    let mut state = State::default();
    for entry in setup() {
        AccountRegion::apply(&mut state, entry);
    }
    assert_eq!(
        state.survey().unwrap().history()[0].actor,
        IdentityId([9; 32])
    );
    state
}
#[test]
fn old_peer_epoch_clock_and_enrollment_are_fenced_before_replay() {
    let mut state = initial();
    let prior = state.clone();
    for (world, peer, now_unix) in [(6, 3, 20), (7, 4, 20), (7, 3, 19), (7, 3, 100)] {
        let entry = Entry::Submit {
            world: WorldId([world; 32]),
            peer: NodeId([peer; 32]),
            now_unix,
            change: change(),
        };
        assert_eq!(AccountRegion::apply(&mut state, entry), Reply::Denied);
    }
    for change in [
        Change {
            epoch: 1,
            ..change()
        },
        Change {
            account: AccountId([2; 32]),
            ..change()
        },
        Change {
            enrollment: op(2),
            ..change()
        },
    ] {
        assert_eq!(
            AccountRegion::apply(&mut state, submit(change)),
            Reply::Denied
        );
    }
    assert_eq!(state, prior);
    AccountRegion::apply(&mut state, revoke(2));
    assert_eq!(
        AccountRegion::apply(&mut state, submit(change())),
        Reply::Denied
    );
    AccountRegion::apply(&mut state, enroll(3));
    assert_eq!(
        AccountRegion::apply(&mut state, submit(change())),
        Reply::Denied
    );
    let next = Change {
        enrollment: op(3),
        operation: op(100),
        expected_revision: 1,
        action: Action::Restore,
        ..change()
    };
    assert!(matches!(
        AccountRegion::apply(&mut state, submit(next.clone())),
        Reply::Applied(Decision {
            revision: 2,
            replayed: false
        })
    ));
    assert!(matches!(
        AccountRegion::apply(&mut state, submit(next)),
        Reply::Applied(Decision {
            revision: 2,
            replayed: true
        })
    ));
    assert!(AccountRegion::extends_history(&state, &prior));
    assert!(!AccountRegion::extends_history(&prior, &state));
    let bytes = AccountRegion::encode(&state).unwrap();
    assert_eq!(AccountRegion::decode_validate(&bytes).unwrap(), state);
    state.log.remove(2);
    assert!(AccountRegion::decode_validate(&AccountRegion::encode(&state).unwrap()).is_err());
}
#[test]
fn recovery_fences_every_old_device_and_preserves_account_credit() {
    let mut state = initial();
    let proposal = RecoveryProposal {
        proposal: op(7),
        old_epoch: 0,
        new_controllers: [IdentityId([6; 32])].into(),
        new_recovery: RecoveryPolicy {
            threshold: 1,
            members: [IdentityId([8; 32])].into(),
        },
    };
    let propose = AccountCommand::ProposeRecovery {
        proposal: proposal.clone(),
    };
    AccountRegion::apply(&mut state, control(2, propose.clone()));
    AccountRegion::apply(
        &mut state,
        control(3, AccountCommand::CancelRecovery { proposal: op(7) }),
    );
    assert_eq!(
        AccountRegion::apply(&mut state, control(4, propose)),
        Reply::Denied
    );
    let mut approve = control(6, AccountCommand::ApproveRecovery { proposal: op(8) });
    if let Entry::Control { peer, .. } = &mut approve {
        *peer = NodeId([2; 32])
    }
    let mut new_device = enroll(9);
    if let Entry::Control { peer, intent, .. } = &mut new_device {
        *peer = NodeId([6; 32]);
        intent.expected_epoch = 1;
        if let AccountCommand::AddDevice { key, .. } = &mut intent.command {
            *key = [4; 32]
        }
    }
    for entry in [
        control(
            5,
            AccountCommand::ProposeRecovery {
                proposal: RecoveryProposal {
                    proposal: op(8),
                    ..proposal
                },
            },
        ),
        approve,
        control(7, AccountCommand::CommitRecovery { proposal: op(8) }),
        new_device,
    ] {
        assert!(matches!(
            AccountRegion::apply(&mut state, entry),
            Reply::Controlled(_)
        ));
    }
    assert_eq!(
        AccountRegion::apply(&mut state, submit(change())),
        Reply::Denied
    );
    let mut next = submit(Change {
        epoch: 1,
        enrollment: op(9),
        operation: op(100),
        expected_revision: 1,
        action: Action::Restore,
        ..change()
    });
    if let Entry::Submit { peer, .. } = &mut next {
        *peer = NodeId([4; 32])
    }
    assert!(matches!(
        AccountRegion::apply(&mut state, next),
        Reply::Applied(_)
    ));
    assert!(state
        .survey()
        .unwrap()
        .history()
        .iter()
        .all(|e| e.actor == IdentityId([9; 32])));
    assert_eq!(
        AccountRegion::decode_validate(&AccountRegion::encode(&state).unwrap()).unwrap(),
        state
    );
}
#[test]
fn saturation_reserves_space_for_revocation() {
    let mut state = initial();
    for i in 2..=124u8 {
        let mut entry = enroll(i);
        if let Entry::Control { intent, .. } = &mut entry {
            if let AccountCommand::AddDevice { device, .. } = &mut intent.command {
                *device = DeviceId([i + 10; 32])
            }
        }
        if AccountRegion::apply(&mut state, entry) == Reply::Capacity {
            break;
        }
    }
    let fresh = submit(Change {
        operation: op(100),
        site: 1,
        expected_revision: 1,
        ..change()
    });
    assert!(matches!(
        AccountRegion::apply(&mut state, fresh),
        Reply::Applied(_)
    ));
    assert_eq!(state.log.len() + state.active_devices(), MAX_EVENTS);
    assert_eq!(
        AccountRegion::apply(
            &mut state,
            submit(Change {
                operation: op(101),
                site: 2,
                expected_revision: 2,
                ..change()
            })
        ),
        Reply::Capacity
    );
    assert!(matches!(
        AccountRegion::apply(&mut state, revoke(200)),
        Reply::Controlled(_)
    ));
    assert_eq!(
        AccountRegion::apply(&mut state, submit(change())),
        Reply::Denied
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_members_restore_interleaved_revokes_and_region_actions() {
    let mut entries = setup();
    let delayed = Change {
        operation: op(100),
        action: Action::Restore,
        expected_revision: 1,
        ..change()
    };
    entries.extend([
        revoke(2),
        submit(delayed.clone()),
        enroll(3),
        submit(delayed.clone()),
        submit(Change {
            enrollment: op(3),
            ..delayed
        }),
    ]);
    crate::foundation_cluster_tests::exercise::<AccountRegion>(entries).await;
}
