use super::{WorkshopApplication as App, *};
use wrp_core::{
    account::{AccountId, DeviceId},
    agent::AgentId,
    asset_instance::{AssetInstanceId, DomainId},
    IdentityId, OperationId,
};
use wrp_world::workshop::{Action, Founder, Genesis, Intent, Outcome};

fn trace() -> Vec<Entry> {
    let domain = DomainId([11; 32]);
    let controller = IdentityId([1; 32]);
    let account = AccountId([2; 32]);
    let device = DeviceId([3; 32]);
    let action = |peer, op, action| Entry::Submit {
        peer: IdentityId([peer; 32]),
        at: 10,
        intent: Intent {
            domain,
            account,
            operation: OperationId([op; 16]),
            action,
        },
    };
    let grant = OperationId([2; 16]);
    let tool = AssetInstanceId([9; 32]);
    let spare = AssetInstanceId([10; 32]);
    let first = action(
        5,
        3,
        Action::Craft {
            grant,
            material: tool,
        },
    );
    vec![
        Entry::Open(Genesis {
            domain,
            recipe_digest: [4; 32],
            accounts: vec![Founder {
                account,
                controller,
                recovery: IdentityId([7; 32]),
            }],
            materials: vec![tool, spare],
        }),
        action(
            1,
            1,
            Action::Enroll {
                device,
                key: [4; 32],
                epoch: 0,
                expires: 100,
            },
        ),
        action(
            4,
            2,
            Action::Delegate {
                device,
                epoch: 0,
                enrollment: OperationId([1; 16]),
                agents: vec![AgentId([5; 32]), AgentId([6; 32])],
                uses: 1,
                expires: 90,
            },
        ),
        first.clone(),
        action(
            6,
            4,
            Action::Craft {
                grant,
                material: spare,
            },
        ),
        first,
        action(1, 5, Action::RevokeDevice { device, epoch: 0 }),
        action(
            6,
            6,
            Action::Craft {
                grant,
                material: spare,
            },
        ),
    ]
}

#[test]
fn replay_restores_budget_refusals_rights_and_event_cursor() {
    let mut state = Workshop::default();
    let mut before = state.clone();
    for entry in trace() {
        let reply = App::apply(&mut state, entry);
        if matches!(
            reply,
            Reply::Decided {
                outcome: Outcome::Delegated,
                ..
            }
        ) {
            before = state.clone();
        }
    }
    assert!(App::extends_history(&state, &before));
    assert!(!App::extends_history(&before, &state));
    assert_eq!(state.history().len(), 6);
    let restored = App::decode_checkpoint(&App::encode_checkpoint(&state).unwrap()).unwrap();
    assert_eq!(restored, state);
    assert_eq!(
        restored.remaining(AccountId([2; 32]), OperationId([2; 16])),
        Some(0)
    );
    assert_eq!(
        restored.lookup(AccountId([2; 32]), OperationId([4; 16])),
        Some((5, Outcome::Exhausted))
    );
    assert!(restored.item(AssetInstanceId([9; 32])).is_some());
    assert!(restored.item(AssetInstanceId([10; 32])).is_none());
    assert_eq!(restored.events_after(0).unwrap().len(), 1);
    assert!(restored.events_after(1).unwrap().is_empty());
    let mut restarted = restored;
    assert_eq!(
        App::apply(&mut restarted, trace()[3].clone()),
        Reply::Refused(Refusal::Unauthorized)
    );
}

#[test]
fn reject_wrong_profile_truncation_duplicate_and_rejected_entries() {
    let entries = trace();
    for (profile, records) in [
        ("other", &entries[..4]),
        (App::PROFILE, &entries[..6]),
        (App::PROFILE, &entries[1..4]),
    ] {
        let data = postcard::to_stdvec(&(profile, records)).unwrap();
        assert!(App::decode_validate(&data).is_err());
    }
    let mut log = entries[..5].to_vec();
    log.extend_from_slice(&entries[6..]);
    assert!(App::decode_validate(&postcard::to_stdvec(&(App::PROFILE, log)).unwrap()).is_err());
    let mut data = postcard::to_stdvec(&(App::PROFILE, &entries[..5])).unwrap();
    assert!(App::decode_validate(&data).is_ok());
    assert!(App::decode_validate(&data[..data.len() - 1]).is_err());
    data.push(0);
    assert!(App::decode_validate(&data).is_err());
    assert!(App::decode_validate(&vec![0; STATE_BYTES + 1]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workshop_quic_replicas_converge_and_restore_actual_snapshot() {
    crate::foundation_cluster_tests::exercise::<App>(trace()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_share_the_last_authorized_use() {
    let entries = trace();
    let mut batches: Vec<_> = entries[..3].iter().cloned().map(|r| vec![r]).collect();
    batches.push(entries[3..5].to_vec());
    batches.push(entries[3..5].to_vec());
    batches.push(vec![entries[6].clone()]);
    batches.push(vec![entries[7].clone()]);
    let replies = crate::foundation_cluster_tests::exercise_batches::<App>(batches).await;
    assert!(matches!(
        replies[3],
        Reply::Decided {
            outcome: Outcome::Crafted { event: 1, .. },
            position: 4,
            replayed: false
        }
    ));
    assert_eq!(
        replies[4],
        Reply::Decided {
            outcome: Outcome::Exhausted,
            position: 5,
            replayed: false
        }
    );
    for position in [4, 5] {
        assert_eq!(
            replies[5..7]
                .iter()
                .filter(|r| matches!(r,Reply::Decided{position:n,replayed:true,..} if *n==position))
                .count(),
            1
        );
    }
    assert!(matches!(
        replies[7],
        Reply::Decided {
            outcome: Outcome::DeviceRevoked,
            ..
        }
    ));
    assert_eq!(replies[8], Reply::Refused(Refusal::Unauthorized));
}
