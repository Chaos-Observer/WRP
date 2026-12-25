use super::*;
fn account() -> AccountId {
    AccountId([1; 32])
}
fn controller() -> IdentityId {
    IdentityId([2; 32])
}
fn guardian(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn service() -> IdentityId {
    IdentityId([9; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn policy() -> Policy {
    Policy {
        account: account(),
        controller: controller(),
        recovery: RecoveryPolicy {
            threshold: 2,
            members: [guardian(3), guardian(4)].into(),
        },
        minimum_grace_seconds: 100,
        duty_service: service(),
        retention_policy: [8; 32],
    }
}
fn directory() -> ManagedAccounts {
    ManagedAccounts::new(&[policy()], "Initial account").unwrap()
}
fn intent(operation: u8, revision: u64, action: Action) -> Intent {
    Intent {
        operation: OperationId([operation; 16]),
        account: account(),
        expected_control_epoch: 0,
        expected_revision: revision,
        action,
    }
}
fn profile(_actor: IdentityId, revision: u64) -> DirectoryIntent {
    DirectoryIntent {
        operation: OperationId([100 + revision as u8; 16]),
        expected_revision: revision,
        command: DirectoryCommand::Update {
            account: account(),
            expected_control_epoch: 0,
            display_name: format!("Name {revision}"),
        },
    }
}

#[test]
fn high_risk_recovery_requires_threshold_and_advances_control_epoch() {
    let mut d = directory();
    let next = RecoveryPolicy {
        threshold: 1,
        members: [guardian(5)].into(),
    };
    let proposed = intent(
        41,
        0,
        Action::ProposeRecoveryPolicy {
            proposed: next.clone(),
        },
    );
    let decision = d
        .apply(Principal::account(controller()), proposed.clone(), 10)
        .unwrap();
    assert_eq!(decision.outcome, Outcome::PolicyProposed);
    assert_eq!(
        d.apply(
            Principal::account(guardian(3)),
            intent(42, 1, Action::Approve { proposal: op(41) }),
            11
        ),
        Ok(Decision {
            operation: op(42),
            account: account(),
            revision: 2,
            control_epoch: 0,
            outcome: Outcome::Approved,
            replayed: false,
        })
    );
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            intent(43, 2, Action::CommitRecoveryPolicy { proposal: op(41) }),
            12
        ),
        Err(Refusal::Threshold)
    );
    assert!(d
        .apply(
            Principal::account(guardian(4)),
            intent(44, 2, Action::Approve { proposal: op(41) }),
            13
        )
        .is_ok());
    let committed = d
        .apply(
            Principal::account(controller()),
            intent(45, 3, Action::CommitRecoveryPolicy { proposal: op(41) }),
            14,
        )
        .unwrap();
    assert_eq!(committed.outcome, Outcome::PolicyUpdated);
    assert_eq!(committed.control_epoch, 1);
    assert_eq!(d.directory().get(account()).unwrap().control_epoch, 1);
    assert_eq!(
        d.apply(Principal::account(controller()), proposed, 15)
            .unwrap(),
        Decision {
            replayed: true,
            ..decision
        }
    );
    let before = d.clone();
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            Intent {
                expected_control_epoch: 1,
                ..intent(
                    46,
                    4,
                    Action::ProposeRecoveryPolicy {
                        proposed: RecoveryPolicy {
                            threshold: 1,
                            members: [guardian(6)].into()
                        }
                    }
                )
            },
            13
        ),
        Err(Refusal::ClockRegression)
    );
    assert_eq!(d, before);
}

#[test]
fn cancellation_and_finalization_obey_threshold_time_service_and_tombstone() {
    let mut d = directory();
    let closure = intent(
        50,
        0,
        Action::RequestClosure {
            grace_seconds: 100,
            export: Export::Requested,
            known_domains: [DomainId([6; 32])].into(),
        },
    );
    let pending = d
        .apply(Principal::account(controller()), closure, 20)
        .unwrap();
    assert_eq!(pending.outcome, Outcome::ClosureRequested);
    assert_eq!(
        d.profile(controller(), profile(controller(), 1)),
        Err(DirectoryError::InvalidOperation)
    );
    assert_eq!(
        d.apply(
            Principal::service(service()),
            intent(
                11,
                1,
                Action::RecordDuties {
                    proposal: op(50),
                    duties: Duties {
                        settlement: [5; 32],
                        export: None
                    },
                }
            ),
            21
        ),
        Err(Refusal::Duties)
    );
    assert!(d
        .apply(
            Principal::service(service()),
            intent(
                12,
                1,
                Action::RecordDuties {
                    proposal: op(50),
                    duties: Duties {
                        settlement: [5; 32],
                        export: Some([6; 32])
                    },
                }
            ),
            22
        )
        .is_ok());
    assert!(d
        .apply(
            Principal::account(guardian(3)),
            intent(53, 2, Action::Approve { proposal: op(50) }),
            23
        )
        .is_ok());
    assert!(d
        .apply(
            Principal::account(guardian(4)),
            intent(54, 3, Action::Approve { proposal: op(50) }),
            24
        )
        .is_ok());
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            intent(55, 4, Action::FinalizeClosure { proposal: op(50) }),
            24
        ),
        Err(Refusal::GracePeriod)
    );
    let closed = d
        .apply(
            Principal::account(controller()),
            intent(56, 4, Action::FinalizeClosure { proposal: op(50) }),
            122,
        )
        .unwrap();
    assert_eq!(closed.outcome, Outcome::Closed);
    assert_eq!(closed.control_epoch, 1);
    let tombstone = d
        .status(Principal::account(controller()), account())
        .unwrap()
        .tombstone
        .as_ref()
        .unwrap();
    assert_eq!(tombstone.unresolved, [DomainId([6; 32])].into());
    assert_eq!(tombstone.retention_policy, [8; 32]);
    assert_eq!(tombstone.final_control_epoch, 1);
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            intent(56, 4, Action::FinalizeClosure { proposal: op(50) }),
            123
        ),
        Ok(Decision {
            replayed: true,
            ..closed
        })
    );
    assert_eq!(
        d.profile(controller(), profile(controller(), 1)),
        Err(DirectoryError::AccountClosed)
    );
}

#[test]
fn cancel_is_an_ordered_terminal_phase_before_settlement() {
    let mut d = directory();
    d.apply(
        Principal::account(controller()),
        intent(
            60,
            0,
            Action::RequestClosure {
                grace_seconds: 100,
                export: Export::Declined,
                known_domains: BTreeSet::new(),
            },
        ),
        10,
    )
    .unwrap();
    let cancel = intent(61, 1, Action::Cancel { proposal: op(60) });
    let result = d
        .apply(Principal::account(controller()), cancel.clone(), 11)
        .unwrap();
    assert_eq!(result.outcome, Outcome::Cancelled);
    let before = d.clone();
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            intent(62, 2, Action::Cancel { proposal: op(60) }),
            12
        ),
        Err(Refusal::WrongProposal)
    );
    assert_eq!(d, before);
    assert!(d.profile(controller(), profile(controller(), 1)).is_ok());
}

#[test]
fn wrong_principal_wrong_operation_and_wrong_account_cannot_change_history() {
    let mut d = directory();
    let before = d.clone();
    assert_eq!(
        d.apply(
            Principal::agent(controller()),
            intent(
                30,
                0,
                Action::RequestClosure {
                    grace_seconds: 100,
                    export: Export::Declined,
                    known_domains: BTreeSet::new(),
                }
            ),
            1
        ),
        Err(Refusal::NotAuthorized)
    );
    let wrong = intent(
        70,
        0,
        Action::RequestClosure {
            grace_seconds: 100,
            export: Export::Declined,
            known_domains: BTreeSet::new(),
        },
    );
    assert_eq!(
        d.apply(
            Principal::account(controller()),
            Intent {
                account: AccountId([7; 32]),
                ..wrong
            },
            1
        ),
        Err(Refusal::MissingAccount)
    );
    assert_eq!(d, before);
    assert!(d.lookup(Principal::device(controller()), op(70)).is_none());
}
