use super::*;

#[test]
fn genesis_has_one_unambiguous_principal_mapping_per_peer_and_no_public_mint() {
    for n in 0..9 {
        let mut g = genesis();
        match n {
            0 => g.principals[0].1 = AccountId([9; 32]),
            1 => g.principals[0].0 = pin(2),
            2 => g.issuers.push(A),
            3 => g.issuers[0] = AccountId([9; 32]),
            4 => g.accounts[0].controller = pin(4),
            5 => g.accounts[0].controller = pin(5),
            6 => g.accounts[0].recovery.threshold = 2,
            7 => g.accounts.swap(0, 1),
            _ => g.world = WorldId([0; 32]),
        }
        rejected(&mut State::default(), Entry::Bootstrap(g), DENIED);
    }
    let mut state = initial();
    rejected(&mut state, Entry::Bootstrap(genesis()), DENIED);
    let mut invalid = issue(2, 1, "iron");
    invalid.account = B;
    invalid.grant = grant(B, 0, 1);
    rejected(&mut state, submit(2, invalid), DENIED);
    assert!(!state.access(B, pin(2), 50).unwrap().issue);
}

#[test]
fn access_cannot_be_inherited_from_mapping_or_an_old_enrollment() {
    let mut s = initial();
    let original = submit(1, issue(1, 0, "iron"));
    let delayed = transfer(2, 1, 4);
    for p in [2, 3, 5, 7] {
        assert!(s.access(A, pin(p), 50).is_none());
        rejected(&mut s, submit(p, delayed.clone()), DENIED);
    }
    for now in [0, 49, 100, 101] {
        assert!(s.access(A, pin(1), now).is_none());
        let mut event = original.clone();
        if let Entry::Submit { now_unix, .. } = &mut event {
            *now_unix = now;
        }
        rejected(&mut s, event, DENIED);
    }
    fresh(&mut s, revoke(2));
    rejected(&mut s, original.clone(), DENIED);
    for bad in [2, 3, 5, 10] {
        rejected(&mut s, add(A, 3, 3, 0, bad, &[READ]), DENIED);
    }
    rejected(&mut s, add(A, 3, 3, 0, 1, &["other"]), DENIED);
    fresh(&mut s, add(A, 3, 3, 0, 1, &[READ, SPEND, ISSUE]));
    assert!(matches!(
        App::apply(&mut s, setup()[1].clone()),
        Reply::Controlled(AccountDecision { replayed: true, .. })
    ));
    for event in [original, submit(1, delayed.clone())] {
        rejected(&mut s, event, DENIED);
    }
    let mut rebound = issue(1, 0, "iron");
    rebound.grant.enrollment = op(3);
    rejected(
        &mut s,
        submit(1, rebound),
        Reply::Rejected(Error::KeyConflict),
    );
    fresh(
        &mut s,
        submit(
            1,
            Change {
                grant: grant(A, 0, 3),
                ..delayed
            },
        ),
    );
    restored(&s);
}

#[test]
fn guardian_cut_preserves_ownership_but_only_a_live_reader_can_recover() {
    let mut s = initial();
    let original = transfer(2, 1, 4);
    fresh(&mut s, submit(1, original.clone()));
    let proposal = RecoveryProposal {
        proposal: op(8),
        old_epoch: 0,
        new_controllers: [IdentityId(pin(5).0)].into(),
        new_recovery: RecoveryPolicy {
            threshold: 1,
            members: [IdentityId(pin(3).0)].into(),
        },
    };
    let propose = Control::ProposeRecovery {
        proposal: proposal.clone(),
    };
    fresh(&mut s, control(A, 5, 2, 0, propose.clone()));
    fresh(
        &mut s,
        control(A, 3, 3, 0, Control::CancelRecovery { proposal: op(8) }),
    );
    rejected(&mut s, control(A, 5, 4, 0, propose), DENIED);
    fresh(
        &mut s,
        control(
            A,
            5,
            4,
            0,
            Control::ProposeRecovery {
                proposal: RecoveryProposal {
                    proposal: op(9),
                    ..proposal
                },
            },
        ),
    );
    let commit = Control::CommitRecovery { proposal: op(9) };
    rejected(&mut s, control(A, 5, 5, 0, commit.clone()), DENIED);
    fresh(
        &mut s,
        control(A, 5, 5, 0, Control::ApproveRecovery { proposal: op(9) }),
    );
    rejected(&mut s, control(A, 1, 6, 0, commit.clone()), DENIED);
    fresh(&mut s, control(A, 5, 6, 0, commit));
    rejected(&mut s, add(A, 3, 7, 1, 7, &[READ]), DENIED);
    fresh(&mut s, add(A, 5, 7, 1, 7, &[READ]));
    let mut s = restored(&s);
    assert_eq!(s.lookup(pin(1), 50, &original), Err(Error::Forbidden));
    assert_eq!(s.lookup(pin(2), 50, &original), Err(Error::Forbidden));
    assert_eq!(
        s.balance(A, pin(7), 50, &item("iron")).unwrap(),
        (
            2,
            Position {
                available: 6,
                reserved: 0
            },
            false
        )
    );
    assert!(s.lookup(pin(7), 50, &original).unwrap().unwrap().replayed);
    rejected(
        &mut s,
        submit(
            7,
            Change {
                grant: grant(A, 1, 7),
                ..transfer(3, 2, 1)
            },
        ),
        DENIED,
    );
    rejected(&mut s, submit(1, original.clone()), DENIED);
    let altered = Change {
        grant: grant(A, 1, 7),
        ..original
    };
    assert_eq!(s.lookup(pin(7), 50, &altered), Err(Error::KeyConflict));
    let unrelated = Change {
        account: B,
        ..altered
    };
    assert_eq!(s.lookup(pin(2), 50, &unrelated), Ok(None));
}

#[test]
fn spend_without_read_does_not_authorize_balance_history_or_mint() {
    let mut s = initial();
    fresh(&mut s, revoke(2));
    fresh(&mut s, add(A, 3, 3, 0, 7, &[SPEND]));
    assert_eq!(
        s.balance(A, pin(7), 50, &item("iron")),
        Err(Error::Forbidden)
    );
    assert_eq!(s.inventory(A, pin(7), 50, 1, None), Err(Error::Forbidden));
    assert_eq!(
        s.lookup(pin(7), 50, &issue(1, 0, "iron")),
        Err(Error::Forbidden)
    );
    rejected(
        &mut s,
        submit(
            7,
            Change {
                grant: grant(A, 0, 3),
                ..issue(2, 1, "iron")
            },
        ),
        DENIED,
    );
    fresh(
        &mut s,
        submit(
            7,
            Change {
                grant: grant(A, 0, 3),
                ..transfer(2, 1, 10)
            },
        ),
    );
    let b = s.inventory(B, pin(2), 50, 1, None).unwrap();
    assert_eq!(b.items[0].1.available, 10);
}
