use super::*;

#[test]
fn competing_spends_reservation_and_replay_preserve_supply_at_each_version() {
    for first in [transfer(2, 1, 7), transfer(3, 1, 6)] {
        let mut s = initial();
        let loser = if first.intent.operation == op(2) {
            transfer(3, 1, 6)
        } else {
            transfer(2, 1, 7)
        };
        for mut invalid in [first.clone(), first.clone(), first.clone()]
            .into_iter()
            .enumerate()
        {
            if let Command::Transfer { from, to, .. } = &mut invalid.1.intent.command {
                match invalid.0 {
                    0 => *from = IdentityId(B.0),
                    1 => *to = IdentityId([9; 32]),
                    _ => invalid.1.intent.operation = op(0),
                }
            }
            rejected(&mut s, submit(1, invalid.1), DENIED);
        }
        let old = s.clone();
        fresh(&mut s, submit(1, first.clone()));
        rejected(
            &mut s,
            submit(1, loser),
            Reply::Rejected(Error::Stale {
                expected: 1,
                actual: 2,
            }),
        );
        let before = s.clone();
        assert!(matches!(
            App::apply(&mut s, submit(1, first.clone())),
            Reply::Applied(Decision {
                replayed: true,
                revision: 2,
                ..
            })
        ));
        assert_eq!(s, before);
        let mut changed = first;
        changed.intent.expected_revision = 2;
        rejected(
            &mut s,
            submit(1, changed),
            Reply::Rejected(Error::KeyConflict),
        );
        fresh(
            &mut s,
            submit(
                1,
                change(
                    4,
                    2,
                    Command::Reserve {
                        item: item("iron"),
                        owner: IdentityId(A.0),
                        quantity: 2,
                    },
                ),
            ),
        );
        rejected(
            &mut s,
            submit(1, transfer(5, 3, 3)),
            Reply::Rejected(Error::InsufficientAvailable),
        );
        assert_eq!(s.ledger.total_supply(&item("iron")), Ok(10));
        fresh(
            &mut s,
            submit(
                1,
                change(
                    6,
                    3,
                    Command::Release {
                        item: item("iron"),
                        owner: IdentityId(A.0),
                        quantity: 2,
                    },
                ),
            ),
        );
        assert_eq!(s.ledger.total_supply(&item("iron")), Ok(10));
        assert!(App::extends_history(&restored(&s), &old));
        assert!(!App::extends_history(&old, &s));
    }
}

#[test]
fn inventory_pages_are_ordered_filtered_and_fenced_by_revision() {
    let mut s = initial();
    for (i, name) in [(2, "zinc"), (3, "amber")] {
        fresh(&mut s, submit(1, issue(i, u64::from(i) - 1, name)));
    }
    let first = s.inventory(A, pin(1), 50, 1, None).unwrap();
    assert_eq!(first.next, Some(item("amber")));
    assert_eq!(first.items.len(), 1);
    let cursor = Some((first.revision, first.next.as_ref().unwrap()));
    assert_eq!(s.inventory(B, pin(2), 50, 1, cursor), Err(Error::Forbidden));
    let second = s.inventory(A, pin(1), 50, 2, cursor).unwrap();
    assert_eq!(
        second
            .items
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>(),
        ["iron", "zinc"]
    );
    assert_eq!(second.next, None);
    for limit in [0, MAX_PAGE + 1] {
        assert_eq!(
            s.inventory(A, pin(1), 50, limit, None),
            Err(Error::Capacity)
        );
    }
    fresh(&mut s, submit(1, transfer(4, 3, 10)));
    assert_eq!(
        s.inventory(A, pin(1), 50, 2, cursor),
        Err(Error::Stale {
            expected: 3,
            actual: 4
        })
    );
    let page = s.inventory(A, pin(1), 50, 16, None).unwrap();
    assert_eq!(page.items.len(), 2);
    assert!(!page.items.iter().any(|(n, _)| n.as_str() == "iron"));
}

#[test]
fn bootstrap_bytes_bad_order_authority_replay_and_divergent_histories_are_fenced() {
    let mut state = initial();
    let valid = App::encode(&state).unwrap();
    for bytes in [
        valid[..valid.len() - 1].to_vec(),
        [valid.as_slice(), &[0]].concat(),
        vec![0; MAX_STATE_BYTES + 1],
    ] {
        assert!(App::decode_validate(&bytes).is_err());
    }
    assert!(crate::assets::Assets::decode_validate(&valid).is_err());
    assert!(crate::account_region::AccountRegion::decode_validate(&valid).is_err());
    for n in 0..6 {
        let mut broken = setup();
        match n {
            0 => broken.swap(1, 3),
            1 => broken.push(broken.last().unwrap().clone()),
            2 => broken.insert(3, revoke(2)),
            3 => {
                if let Entry::Submit { peer, .. } = &mut broken[3] {
                    *peer = pin(2);
                }
            }
            4 => {
                if let Entry::Submit { world, .. } = &mut broken[3] {
                    *world = WorldId([3; 32]);
                }
            }
            _ => {
                if let Entry::Control { intent, .. } = &mut broken[1] {
                    intent.expected_epoch = 1;
                }
            }
        }
        let bytes = postcard::to_stdvec(&(App::PROFILE, broken)).unwrap();
        assert!(App::decode_validate(&bytes).is_err());
    }
    let mut fork = state.clone();
    fresh(&mut fork, revoke(2));
    fresh(&mut state, submit(1, transfer(2, 1, 1)));
    assert!(!App::extends_history(&fork, &state));
    assert!(!App::extends_history(&state, &fork));
}

#[test]
fn saturated_domain_reserves_every_live_revoke_and_keeps_exact_receipts() {
    let mut s = initial();
    for n in 2..=u8::MAX {
        if s.log.len() + s.directory.active_devices() == MAX_EVENTS {
            break;
        }
        fresh(&mut s, submit(1, issue(n, u64::from(n) - 1, "iron")));
    }
    assert_eq!(s.log.len(), MAX_EVENTS - 2);
    let revision = s.ledger.revision();
    rejected(
        &mut s,
        submit(1, issue(255, revision, "iron")),
        Reply::Rejected(Error::Capacity),
    );
    assert!(s
        .lookup(pin(1), 50, &issue(1, 0, "iron"))
        .unwrap()
        .is_some());
    fresh(&mut s, revoke(2));
    fresh(
        &mut s,
        control(
            B,
            4,
            2,
            0,
            Control::RevokeDevice {
                device: DeviceId(B.0),
            },
        ),
    );
    assert_eq!(s.log.len(), MAX_EVENTS);
    assert_eq!(restored(&s).directory.active_devices(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_quic_stores_recover_interleaved_authorization_and_balance() {
    let mut events = setup();
    events.extend([
        submit(1, transfer(2, 1, 4)),
        revoke(2),
        submit(1, transfer(3, 2, 4)),
        add(A, 3, 3, 0, 7, &[SPEND, READ]),
        submit(
            7,
            Change {
                grant: grant(A, 0, 3),
                ..transfer(3, 2, 4)
            },
        ),
    ]);
    crate::foundation_cluster_tests::exercise::<App>(events).await;
}
