use super::*;

fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn account(n: u8) -> AccountId {
    AccountId([n; 32])
}
fn item(n: u8) -> AssetInstanceId {
    AssetInstanceId([n; 32])
}
const DOMAIN: DomainId = DomainId([80; 32]);
const DEVICE: DeviceId = DeviceId([81; 32]);
fn genesis() -> Genesis {
    Genesis {
        domain: DOMAIN,
        recipe_digest: [22; 32],
        accounts: (1..=2)
            .map(|n| Founder {
                account: account(n),
                controller: IdentityId([n; 32]),
                recovery: IdentityId([n + 50; 32]),
            })
            .collect(),
        materials: vec![item(1), item(2)],
    }
}
fn entry(who: u8, peer: u8, key: u8, action: Action) -> Entry {
    Entry::Submit {
        peer: IdentityId([peer; 32]),
        at: 10,
        intent: Intent {
            account: account(who),
            domain: DOMAIN,
            operation: op(key),
            action,
        },
    }
}
fn at(mut entry: Entry, time: u64) -> Entry {
    if let Entry::Submit { at, .. } = &mut entry {
        *at = time;
    }
    entry
}
fn enroll(who: u8, key: u8) -> Entry {
    entry(
        who,
        who,
        key,
        Action::Enroll {
            device: DEVICE,
            epoch: 0,
            key: [who + 10; 32],
            expires: 100,
        },
    )
}
fn permit(who: u8, key: u8, enrollment: u8, uses: u16) -> Entry {
    entry(
        who,
        who + 10,
        key,
        Action::Delegate {
            device: DEVICE,
            epoch: 0,
            enrollment: op(enrollment),
            agents: vec![AgentId([who + 20; 32]), AgentId([who + 30; 32])],
            uses,
            expires: 90,
        },
    )
}
fn craft(who: u8, peer: u8, key: u8, material: u8) -> Entry {
    entry(
        who,
        peer,
        key,
        Action::Craft {
            grant: op(2),
            material: item(material),
        },
    )
}
fn decided(s: &mut Workshop, e: Entry) -> Outcome {
    let pos = s.history().len() as u64 + 1;
    let Reply::Decided {
        position,
        outcome,
        replayed: false,
    } = s.apply(e)
    else {
        panic!("expected ordered decision")
    };
    assert_eq!(pos, position);
    outcome
}
fn no_change(s: &mut Workshop, e: Entry, expected: Reply) {
    let before = s.clone();
    assert_eq!(s.apply(e), expected);
    assert_eq!(s, &before);
}
fn setup(uses: u16) -> Workshop {
    let mut s = Workshop::default();
    assert_eq!(s.apply(Entry::Open(genesis())), Reply::Ready);
    for who in 1..=2 {
        assert_eq!(decided(&mut s, enroll(who, 1)), Outcome::Enrolled);
        assert_eq!(decided(&mut s, permit(who, 2, 1, uses)), Outcome::Delegated);
    }
    s
}

#[test]
fn competing_agents_have_one_grant_even_with_distinct_keys_and_materials() {
    for order in [[21, 31], [31, 21]] {
        let mut s = setup(1);
        let a = craft(1, order[0], 3, 1);
        let b = craft(1, order[1], 4, 2);
        let made = Outcome::Crafted {
            item: item(1),
            event: 1,
        };
        assert_eq!(decided(&mut s, a.clone()), made);
        assert_eq!(decided(&mut s, b.clone()), Outcome::Exhausted);
        assert_eq!(s.remaining(account(1), op(2)), Some(0));
        assert_eq!(s.events_after(0).unwrap().len(), 1);
        assert_eq!(s.events_after(0).unwrap()[0].actor, AgentId([order[0]; 32]));
        assert_eq!(s.events_after(1), Some([].as_slice()));
        assert_eq!(s.events_after(2), None);
        assert!(s.item(item(2)).is_none());
        no_change(
            &mut s,
            at(a, 11),
            Reply::Decided {
                position: 6,
                outcome: made,
                replayed: true,
            },
        );
        no_change(
            &mut s,
            b,
            Reply::Decided {
                position: 7,
                outcome: Outcome::Exhausted,
                replayed: true,
            },
        );
        no_change(
            &mut s,
            craft(1, order[0], 3, 2),
            Reply::Refused(Refusal::Conflict),
        );
        no_change(
            &mut s,
            craft(1, order[1], 3, 1),
            Reply::Refused(Refusal::Conflict),
        );
        assert!(matches!(
            decided(&mut s, craft(2, 22, 3, 2)),
            Outcome::Crafted { event: 2, .. }
        ));
        assert_eq!(s.lookup(account(1), op(3)), Some((6, made)));
        assert_ne!(s.lookup(account(2), op(3)), s.lookup(account(1), op(3)));
    }
}

#[test]
fn competing_accounts_share_stock_and_not_keys() {
    for [first, second] in [[1, 2], [2, 1]] {
        let mut s = setup(1);
        assert!(matches!(
            decided(&mut s, craft(first, first + 20, 3, 1)),
            Outcome::Crafted { event: 1, .. }
        ));
        assert_eq!(
            decided(&mut s, craft(second, second + 20, 3, 1)),
            Outcome::NoMaterial
        );
        assert_eq!(s.remaining(account(second), op(2)), Some(1));
        assert_eq!(
            s.item(item(1)).unwrap().location,
            AssetLocation::Owned {
                owner: IdentityId([first; 32])
            }
        );
        assert!(matches!(
            decided(&mut s, craft(second, second + 20, 4, 2)),
            Outcome::Crafted { event: 2, .. }
        ));
        assert_eq!(s.events_after(1).unwrap()[0].account, account(second));
    }
}

#[test]
fn revocation_fences_existing_grant_and_same_key_device_reenrollment() {
    let mut s = setup(2);
    let request = craft(1, 21, 3, 1);
    decided(&mut s, request.clone());
    let revoke = entry(
        1,
        1,
        4,
        Action::RevokeDevice {
            device: DEVICE,
            epoch: 0,
        },
    );
    assert_eq!(decided(&mut s, revoke), Outcome::DeviceRevoked);
    no_change(&mut s, request, Reply::Refused(Refusal::Unauthorized));
    assert!(s.lookup(account(1), op(3)).is_some());
    decided(&mut s, enroll(1, 5));
    no_change(
        &mut s,
        craft(1, 21, 6, 2),
        Reply::Refused(Refusal::Unauthorized),
    );
    no_change(
        &mut s,
        permit(1, 6, 1, 2),
        Reply::Refused(Refusal::Unauthorized),
    );
    decided(&mut s, permit(1, 6, 5, 1));
    let made = entry(
        1,
        21,
        7,
        Action::Craft {
            grant: op(6),
            material: item(2),
        },
    );
    assert!(matches!(
        decided(&mut s, made),
        Outcome::Crafted { event: 2, .. }
    ));
}

#[test]
fn grant_revocation_and_craft_have_one_order() {
    for revoke_first in [true, false] {
        let mut s = setup(1);
        let revoke = entry(1, 1, 4, Action::RevokeGrant { grant: op(2) });
        if !revoke_first {
            decided(&mut s, craft(1, 21, 3, 1));
        }
        assert_eq!(decided(&mut s, revoke), Outcome::GrantRevoked);
        no_change(
            &mut s,
            craft(1, 31, 5, 1),
            Reply::Refused(Refusal::Unauthorized),
        );
        assert_eq!(s.events_after(0).unwrap().len(), usize::from(!revoke_first));
        assert_eq!(
            s.remaining(account(1), op(2)),
            Some(u16::from(revoke_first))
        );
    }
}

#[test]
fn wrong_domain_actor_epoch_and_expiry_never_install() {
    let mut s = setup(2);
    let mut other = craft(1, 21, 3, 1);
    if let Entry::Submit { intent, .. } = &mut other {
        intent.domain = DomainId([99; 32]);
    }
    no_change(&mut s, other, Reply::Refused(Refusal::WrongDomain));
    no_change(
        &mut s,
        craft(1, 22, 3, 1),
        Reply::Refused(Refusal::Unauthorized),
    );
    no_change(
        &mut s,
        at(craft(1, 21, 3, 1), 90),
        Reply::Refused(Refusal::Unauthorized),
    );
    no_change(
        &mut s,
        at(craft(1, 21, 3, 1), 9),
        Reply::Refused(Refusal::TimeRegression),
    );
    no_change(
        &mut s,
        entry(
            1,
            1,
            3,
            Action::RevokeDevice {
                device: DEVICE,
                epoch: 1,
            },
        ),
        Reply::Refused(Refusal::Invalid),
    );
    no_change(&mut s, permit(1, 3, 1, 0), Reply::Refused(Refusal::Invalid));
    let mut bad = permit(1, 3, 1, 1);
    if let Entry::Submit { intent, .. } = &mut bad {
        if let Action::Delegate { agents, .. } = &mut intent.action {
            agents[0] = agents[1];
        }
    }
    no_change(&mut s, bad, Reply::Refused(Refusal::Invalid));
}

#[test]
fn exhausted_history_preserves_all_revocations_and_replay() {
    let mut s = setup(1);
    let first = craft(1, 21, 3, 1);
    let made = decided(&mut s, first.clone());
    let mut key = 4;
    while s.history().len() < MAX_ENTRIES - 4 {
        assert_eq!(decided(&mut s, craft(1, 21, key, 2)), Outcome::Exhausted);
        key += 1;
    }
    no_change(
        &mut s,
        craft(2, 22, key, 2),
        Reply::Refused(Refusal::Capacity),
    );
    assert!(s.item(item(2)).is_none());
    assert_eq!(s.remaining(account(2), op(2)), Some(1));
    no_change(
        &mut s,
        first,
        Reply::Decided {
            position: 6,
            outcome: made,
            replayed: true,
        },
    );
    for who in 1..=2 {
        decided(
            &mut s,
            entry(who, who, 201, Action::RevokeGrant { grant: op(2) }),
        );
        decided(
            &mut s,
            entry(
                who,
                who,
                202,
                Action::RevokeDevice {
                    device: DEVICE,
                    epoch: 0,
                },
            ),
        );
    }
    assert_eq!(s.history().len(), MAX_ENTRIES);
}

#[test]
fn bad_genesis_is_atomic_and_cannot_reset_a_workshop() {
    let mut bad = genesis();
    bad.materials.push(item(1));
    no_change(
        &mut Workshop::default(),
        Entry::Open(bad),
        Reply::Refused(Refusal::Invalid),
    );
    no_change(
        &mut setup(1),
        Entry::Open(genesis()),
        Reply::Refused(Refusal::Invalid),
    );
}

#[test]
fn receipt_rechecks_actor_and_intent_and_allows_owner_reconciliation() {
    let mut s = setup(1);
    let agent = IdentityId([21; 32]);
    let owner = IdentityId([1; 32]);
    let request = craft(1, 21, 3, 1);
    let Entry::Submit { intent, .. } = request.clone() else {
        unreachable!()
    };
    assert_eq!(s.receipt_for(agent, 11, agent, &intent), Ok(None));
    let outcome = decided(&mut s, request);
    assert_eq!(
        s.receipt_for(agent, 11, agent, &intent),
        Ok(Some((6, outcome)))
    );
    assert_eq!(
        s.receipt_for(owner, 11, IdentityId([31; 32]), &intent),
        Ok(None)
    );
    let mut changed = intent.clone();
    changed.action = Action::Craft {
        grant: op(2),
        material: item(2),
    };
    assert_eq!(s.receipt_for(agent, 11, agent, &changed), Ok(None));
    assert_eq!(
        s.receipt_for(IdentityId([2; 32]), 11, agent, &intent),
        Err(Refusal::Unauthorized)
    );
    assert_eq!(
        s.receipt_for(agent, 90, agent, &intent),
        Err(Refusal::Unauthorized)
    );
    decided(&mut s, entry(1, 1, 4, Action::RevokeGrant { grant: op(2) }));
    for operation in [op(3), op(9)] {
        let q = Intent {
            operation,
            ..intent.clone()
        };
        assert_eq!(
            s.receipt_for(agent, 11, agent, &q),
            Err(Refusal::Unauthorized)
        );
    }
    assert_eq!(
        s.receipt_for(owner, 11, agent, &intent),
        Ok(Some((6, outcome)))
    );
}

#[test]
fn event_pages_require_controller_and_own_cursor() {
    let mut s = setup(1);
    decided(&mut s, craft(1, 21, 3, 1));
    decided(&mut s, craft(2, 22, 3, 2));
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);
    assert_eq!(s.events_for(a, account(1), 0, 1).unwrap()[0].sequence, 1);
    assert_eq!(s.events_for(b, account(2), 0, 1).unwrap()[0].sequence, 2);
    assert_eq!(s.events_for(a, account(1), 1, 1), Ok(vec![]));
    assert_eq!(s.events_for(b, account(2), 1, 1), Err(Refusal::Invalid));
    for reader in [b, IdentityId([11; 32]), IdentityId([21; 32])] {
        for cursor in [0, 1, 2, u64::MAX] {
            assert_eq!(
                s.events_for(reader, account(1), cursor, 1),
                Err(Refusal::Unauthorized)
            );
        }
    }
    assert_eq!(s.events_for(a, account(1), 0, 0), Err(Refusal::Invalid));
    assert_eq!(
        s.events_for(a, account(1), 0, MAX_MATERIALS + 1),
        Err(Refusal::Invalid)
    );
    assert_eq!(
        s.events_for(a, account(1), u64::MAX, 1),
        Err(Refusal::Invalid)
    );
}
