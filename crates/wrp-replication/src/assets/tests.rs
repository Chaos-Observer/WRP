use super::*;
use crate::application::{SocialApplication, WorldApplication};
fn actor(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn key(n: u64) -> OperationId {
    let mut value = [0; 16];
    value[..8].copy_from_slice(&n.to_le_bytes());
    OperationId(value)
}
fn item() -> ItemName {
    ItemName::new("survey-alloy").unwrap()
}
fn submit(who: u8, operation: u64, expected_revision: u64, command: Command) -> Proposal {
    Proposal::Submit {
        actor: actor(who),
        intent: Intent {
            operation: key(operation),
            expected_revision,
            command,
        },
    }
}
fn issue(operation: u64, revision: u64, quantity: u64) -> Proposal {
    submit(
        1,
        operation,
        revision,
        Command::Issue {
            item: item(),
            to: actor(2),
            quantity,
        },
    )
}
#[test]
fn original_intent_reads_are_private_exact_and_stable_across_checkpoints() {
    let mut state = AssetState::default();
    initialize(&mut state);
    let Proposal::Submit { intent, .. } = issue(1, 0, 4) else {
        unreachable!()
    };
    assert_eq!(state.lookup_intent(actor(1), &intent), Ok(None));
    assert!(matches!(
        Assets::apply(&mut state, issue(1, 0, 4)),
        Reply::Applied(_)
    ));
    assert!(matches!(
        Assets::apply(&mut state, issue(2, 1, 2)),
        Reply::Applied(_)
    ));
    let checkpoint = Assets::encode(&state).unwrap();
    let state = Assets::decode_validate(&checkpoint).unwrap();
    let original = state.lookup_intent(actor(1), &intent).unwrap().unwrap();
    assert!(original.replayed);
    assert_eq!(original.revision, 1);
    assert_eq!(state.lookup_intent(actor(2), &intent), Ok(None));
    for (revision, name, recipient, quantity) in [
        (1, "survey-alloy", 2, 4),
        (0, "ore", 2, 4),
        (0, "survey-alloy", 3, 4),
        (0, "survey-alloy", 2, 3),
    ] {
        let changed = Intent {
            operation: key(1),
            expected_revision: revision,
            command: Command::Issue {
                item: ItemName::new(name).unwrap(),
                to: actor(recipient),
                quantity,
            },
        };
        assert_eq!(
            state.lookup_intent(actor(1), &changed),
            Err(Error::KeyConflict)
        );
        assert_eq!(state.lookup_intent(actor(2), &changed), Ok(None));
    }
    assert_eq!(Assets::encode(&state).unwrap(), checkpoint);
}

fn initialize(state: &mut AssetState) {
    assert_eq!(
        Assets::apply(
            state,
            Proposal::Initialize {
                issuers: vec![actor(1)]
            }
        ),
        Reply::Initialized { replayed: false }
    );
}
#[test]
fn asset_issuer_and_owner_authorization_cannot_be_bypassed_by_key_reuse() {
    let mut state = AssetState::default();
    assert_eq!(
        Assets::apply(&mut state, issue(1, 0, 10)),
        Reply::Rejected(Error::NotInitialized)
    );
    for issuers in [
        vec![],
        vec![actor(1), actor(1)],
        vec![actor(1); MAX_ISSUERS + 1],
    ] {
        assert_eq!(
            Assets::apply(&mut state, Proposal::Initialize { issuers }),
            Reply::Rejected(Error::InvalidIssuers)
        );
        assert_eq!(state, AssetState::default());
    }
    initialize(&mut state);
    let empty = state.clone();
    assert_eq!(
        Assets::apply(
            &mut state,
            Proposal::Initialize {
                issuers: vec![actor(2)]
            }
        ),
        Reply::Rejected(Error::AlreadyInitialized)
    );
    assert_eq!(
        Assets::apply(
            &mut state,
            submit(
                2,
                1,
                0,
                Command::Issue {
                    item: item(),
                    to: actor(2),
                    quantity: 10
                }
            )
        ),
        Reply::Rejected(Error::Forbidden)
    );
    assert_eq!(state, empty);
    assert!(matches!(
        Assets::apply(&mut state, issue(1, 0, 10)),
        Reply::Applied(_)
    ));
    let issued = state.clone();
    assert_eq!(
        Assets::apply(
            &mut state,
            submit(
                3,
                2,
                1,
                Command::Transfer {
                    item: item(),
                    from: actor(2),
                    to: actor(3),
                    quantity: 1
                }
            )
        ),
        Reply::Rejected(Error::Forbidden)
    );
    assert_eq!(
        Assets::apply(
            &mut state,
            submit(
                2,
                1,
                0,
                Command::Reserve {
                    item: item(),
                    owner: actor(2),
                    quantity: 1
                }
            )
        ),
        Reply::Rejected(Error::KeyConflict)
    );
    assert_eq!(state, issued);
    assert!(state.lookup(actor(2), key(1)).is_none());
    assert!(state.lookup(actor(1), key(1)).is_some());
}
#[test]
fn asset_transfers_reservations_and_original_decisions_preserve_supply() {
    let mut state = AssetState::default();
    initialize(&mut state);
    let original = issue(1, 0, 10);
    assert!(matches!(
        Assets::apply(&mut state, original.clone()),
        Reply::Applied(_)
    ));
    let reserve = submit(
        2,
        2,
        1,
        Command::Reserve {
            item: item(),
            owner: actor(2),
            quantity: 4,
        },
    );
    assert!(matches!(
        Assets::apply(&mut state, reserve),
        Reply::Applied(_)
    ));
    assert_eq!(
        state.position(&item(), actor(2)),
        Position {
            available: 6,
            reserved: 4
        }
    );
    let before = state.clone();
    assert_eq!(
        Assets::apply(
            &mut state,
            submit(
                2,
                3,
                2,
                Command::Transfer {
                    item: item(),
                    from: actor(2),
                    to: actor(3),
                    quantity: 7
                }
            )
        ),
        Reply::Rejected(Error::InsufficientAvailable)
    );
    assert_eq!(state, before);
    assert!(matches!(
        Assets::apply(
            &mut state,
            submit(
                2,
                3,
                2,
                Command::Transfer {
                    item: item(),
                    from: actor(2),
                    to: actor(3),
                    quantity: 6
                }
            )
        ),
        Reply::Applied(_)
    ));
    assert!(matches!(
        Assets::apply(
            &mut state,
            submit(
                2,
                4,
                3,
                Command::Release {
                    item: item(),
                    owner: actor(2),
                    quantity: 4
                }
            )
        ),
        Reply::Applied(_)
    ));
    assert_eq!(
        state.position(&item(), actor(2)),
        Position {
            available: 4,
            reserved: 0
        }
    );
    assert_eq!(
        state.position(&item(), actor(3)),
        Position {
            available: 6,
            reserved: 0
        }
    );
    assert_eq!(state.total_supply(&item()).unwrap(), 10);
    let before = state.clone();
    assert!(matches!(
        Assets::apply(&mut state, original),
        Reply::Applied(Decision {
            revision: 1,
            replayed: true,
            ..
        })
    ));
    assert_eq!(state, before);
    assert_eq!(
        Assets::apply(&mut state, issue(1, 0, 11)),
        Reply::Rejected(Error::KeyConflict)
    );
    assert_eq!(state, before);
}
#[test]
fn asset_checkpoint_replays_authorized_history_and_rejects_domain_confusion() {
    let mut state = AssetState::default();
    let empty = Assets::encode_checkpoint(&state).unwrap();
    assert_eq!(Assets::decode_checkpoint(&empty).unwrap(), state);
    initialize(&mut state);
    let genesis = state.clone();
    assert!(matches!(
        Assets::apply(&mut state, issue(1, 0, 3)),
        Reply::Applied(_)
    ));
    assert!(Assets::extends_history(&state, &genesis));
    assert!(!Assets::extends_history(&genesis, &state));
    let encoded = Assets::encode(&state).unwrap();
    assert_eq!(Assets::decode_validate(&encoded).unwrap(), state);
    let checkpoint = Assets::encode_checkpoint(&state).unwrap();
    assert!(WorldApplication::decode_checkpoint(&checkpoint).is_err());
    assert!(SocialApplication::decode_checkpoint(&checkpoint).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(Assets::decode_validate(&trailing).is_err());
    let mut forged = state.history.clone();
    forged[0].actor = actor(9);
    assert!(Assets::decode_validate(
        &postcard::to_stdvec(&(Assets::PROFILE, &state.issuers, &forged)).unwrap()
    )
    .is_err());
    let mut duplicate = state.history.clone();
    duplicate.extend(state.history.clone());
    assert!(Assets::decode_validate(
        &postcard::to_stdvec(&(Assets::PROFILE, &state.issuers, &duplicate)).unwrap()
    )
    .is_err());
    assert!(Assets::decode_validate(
        &postcard::to_stdvec(&("wrong-profile", &state.issuers, &state.history)).unwrap()
    )
    .is_err());
    assert!(Assets::decode_validate(&vec![0; MAX_ASSET_STATE_BYTES + 1]).is_err());
    let mut other = AssetState::default();
    assert!(matches!(
        Assets::apply(
            &mut other,
            Proposal::Initialize {
                issuers: vec![actor(2)]
            }
        ),
        Reply::Initialized { .. }
    ));
    assert!(!Assets::extends_history(&other, &genesis));
}
#[test]
fn asset_capacity_rejects_before_state_mutation_and_keeps_original_key() {
    let mut state = AssetState::default();
    initialize(&mut state);
    let original = issue(1, 0, 1);
    assert!(matches!(
        Assets::apply(&mut state, original.clone()),
        Reply::Applied(_)
    ));
    let long = ItemName::new("a".repeat(wrp_core::MAX_ITEM_NAME_BYTES)).unwrap();
    let mut exhausted = false;
    for operation in 2..=(MAX_ASSET_OPERATIONS as u64 + 1) {
        let before = state.clone();
        let revision = state.revision();
        let response = Assets::apply(
            &mut state,
            submit(
                1,
                operation,
                revision,
                Command::Issue {
                    item: long.clone(),
                    to: actor(2),
                    quantity: 1,
                },
            ),
        );
        match response {
            Reply::Applied(_) => {}
            Reply::Rejected(Error::Capacity) => {
                assert_eq!(state, before);
                exhausted = true;
                break;
            }
            other => panic!("unexpected asset capacity result {other:?}"),
        }
    }
    assert!(exhausted);
    let before = state.clone();
    assert!(matches!(
        Assets::apply(&mut state, original),
        Reply::Applied(Decision { replayed: true, .. })
    ));
    assert_eq!(state, before);
    assert_eq!(
        Assets::decode_validate(&Assets::encode(&state).unwrap()).unwrap(),
        state
    );
}

mod cluster;
mod storage;

#[test]
fn shared_asset_vectors_reproduce_decisions_and_preserve_rejected_state() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../specs/assets/vectors.json")).unwrap();
    assert_eq!(vectors["profile"], Assets::PROFILE);
    let mut state = AssetState::default();
    for step in vectors["steps"].as_array().unwrap() {
        let proposal: Proposal = serde_json::from_value(step["proposal"].clone()).unwrap();
        assert_eq!(serde_json::to_value(&proposal).unwrap(), step["proposal"]);
        let before = state.clone();
        let reply = Assets::apply(&mut state, proposal);
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            step["reply"],
            "vector {}",
            step["name"]
        );
        if matches!(reply, Reply::Rejected(_)) {
            assert_eq!(state, before);
        }
        assert_eq!(
            Assets::decode_validate(&Assets::encode(&state).unwrap()).unwrap(),
            state
        );
    }
    assert_eq!(
        state.revision(),
        vectors["final"]["revision"].as_u64().unwrap()
    );
    assert_eq!(
        state.total_supply(&item()).unwrap(),
        vectors["final"]["supply"].as_u64().unwrap()
    );
    assert_eq!(
        serde_json::to_value(state.position(&item(), actor(2))).unwrap(),
        vectors["final"]["owner_2"]
    );
    assert_eq!(
        serde_json::to_value(state.position(&item(), actor(3))).unwrap(),
        vectors["final"]["owner_3"]
    );
}

#[test]
fn deterministic_asset_scenarios_keep_supply_and_recover_every_accepted_operation() {
    for seed in [1_u64, 7, 29, 997] {
        let mut random = seed;
        let mut next = || {
            // Reproducible test selection only. This is never security randomness.
            random = random
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            random >> 32
        };
        let items: Vec<_> = ["alloy", "energy", "water"]
            .into_iter()
            .map(|name| ItemName::new(name).unwrap())
            .collect();
        let mut state = AssetState::default();
        initialize(&mut state);
        let mut supply = [0_u64; 3];
        let mut accepted = Vec::new();
        for step in 1..=1200_u64 {
            if step % 13 == 0 && !accepted.is_empty() {
                let (original, decision): &(Proposal, Decision) =
                    &accepted[next() as usize % accepted.len()];
                let before = state.clone();
                let mut replay = decision.clone();
                replay.replayed = true;
                assert_eq!(
                    Assets::apply(&mut state, original.clone()),
                    Reply::Applied(replay)
                );
                assert_eq!(state, before);
                continue;
            }
            let index = next() as usize % items.len();
            let who = (next() % 6 + 1) as u8;
            let other = (next() % 6 + 1) as u8;
            let quantity = next() % 21;
            let kind = next() % 4;
            let command = match kind {
                0 => Command::Issue {
                    item: items[index].clone(),
                    to: actor(other),
                    quantity,
                },
                1 => Command::Transfer {
                    item: items[index].clone(),
                    from: actor(who),
                    to: actor(other),
                    quantity,
                },
                2 => Command::Reserve {
                    item: items[index].clone(),
                    owner: actor(who),
                    quantity,
                },
                _ => Command::Release {
                    item: items[index].clone(),
                    owner: actor(who),
                    quantity,
                },
            };
            let revision = if step % 17 == 0 {
                state.revision().saturating_sub(1)
            } else {
                state.revision()
            };
            let proposal = submit(who, step, revision, command);
            let before = state.clone();
            match Assets::apply(&mut state, proposal.clone()) {
                Reply::Applied(decision) => {
                    assert!(!decision.replayed);
                    assert_eq!(decision.revision, before.revision() + 1);
                    if kind == 0 {
                        supply[index] += quantity;
                    }
                    assert_eq!(state.lookup(actor(who), key(step)), Some(decision.clone()));
                    assert!(state.lookup(actor(10), key(step)).is_none());
                    accepted.push((proposal, decision));
                }
                Reply::Rejected(_) => {
                    assert_eq!(state, before);
                    assert!(state.lookup(actor(who), key(step)).is_none());
                }
                reply => panic!("unexpected scenario reply {reply:?}"),
            }
            for (i, item) in items.iter().enumerate() {
                let sum: u64 = (1..=6)
                    .map(|n| {
                        let p = state.position(item, actor(n));
                        p.available + p.reserved
                    })
                    .sum();
                assert_eq!(sum, supply[i], "seed {seed} step {step}");
                assert_eq!(state.total_supply(item).unwrap(), supply[i]);
            }
            if step % 101 == 0 {
                state = Assets::decode_validate(&Assets::encode(&state).unwrap()).unwrap();
            }
        }
        assert!(
            accepted.len() > 50,
            "scenario must exercise committed operations"
        );
    }
}
