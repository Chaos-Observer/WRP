use super::{SharedAgents as App, *};
use crate::{agent::Agents, foundation_cluster_tests::exercise_batches};
use wrp_core::{
    account::AccountId,
    agent::{
        shared::{Call, Command, Grant, Intent, Outcome, Scope},
        AgentId, TaskId, ToolCapability,
    },
    asset_instance::DomainId,
    IdentityId, OperationId,
};

fn setup() -> (Vec<Entry>, [Entry; 2]) {
    let scope = Scope {
        domain: DomainId([1; 32]),
        account: AccountId([2; 32]),
        epoch: 1,
        root: OperationId([3; 16]),
    };
    let mut setup = vec![Entry::Open(Grant {
        scope,
        controller: IdentityId([1; 32]),
        executor: IdentityId([2; 32]),
        agents: vec![AgentId([3; 32]), AgentId([4; 32])],
        capability: ToolCapability("sample.analyze/1".into()),
        not_before: 10,
        expires: 100,
        max_budget: 5,
        max_calls: 2,
        per_call: 5,
        require_approval: true,
    })];
    let send = |actor, op, command| Entry::Submit {
        actor: IdentityId([actor; 32]),
        at: 10,
        intent: Intent {
            scope,
            operation: OperationId([op; 16]),
            command,
        },
    };
    let actions = [3, 4].map(|n| {
        let task = TaskId([n; 32]);
        let call = Call {
            task,
            sequence: 0,
            operation: OperationId([7; 16]),
            cost: 4,
            action_digest: [n; 32],
        };
        setup.push(send(
            1,
            n,
            Command::Create {
                agent: AgentId([n; 32]),
                task,
                input_digest: [1; 32],
            },
        ));
        setup.push(send(n, n, Command::Start { task }));
        setup.push(send(1, n + 10, Command::Approve(call)));
        send(
            n,
            7,
            Command::Authorize {
                call,
                approval: Some(OperationId([n + 10; 16])),
            },
        )
    });
    (setup, actions)
}

#[test]
fn restores_exact_budget_and_pending_tool_without_importing_legacy_history() {
    let (setup, actions) = setup();
    let mut state = SharedTasks::default();
    for entry in setup {
        App::apply(&mut state, entry);
    }
    let before = state.clone();
    for action in &actions {
        App::apply(&mut state, action.clone());
    }
    let checkpoint = App::encode_checkpoint(&state).unwrap();
    let mut restored = App::decode_checkpoint(&checkpoint).unwrap();
    assert_eq!(restored, state);
    assert_eq!(restored.remaining(), Some((1, 1)));
    assert_eq!(
        restored
            .tool_record(AgentId([3; 32]), OperationId([7; 16]))
            .unwrap()
            .result_digest,
        None
    );
    assert!(matches!(
        App::apply(&mut restored, actions[0].clone()),
        Reply::Decided { replayed: true, .. }
    ));
    assert!(matches!(
        App::apply(&mut restored, actions[1].clone()),
        Reply::Decided {
            outcome: Outcome::Exhausted,
            replayed: true,
            ..
        }
    ));
    assert_eq!(restored, state);
    assert!(App::extends_history(&restored, &before));
    assert!(!App::extends_history(&before, &restored));
    assert!(Agents::decode_checkpoint(&checkpoint).is_err());
    assert!(
        App::decode_checkpoint(&Agents::encode_checkpoint(&Default::default()).unwrap()).is_err()
    );
    assert_ne!(App::DATABASE_ID, Agents::DATABASE_ID);
    assert_ne!(App::REPLICATION_PROFILE, Agents::REPLICATION_PROFILE);
    let mut entries = state.history().to_vec();
    entries.push(actions[0].clone());
    assert!(App::decode_validate(&postcard::to_stdvec(&(App::PROFILE, entries)).unwrap()).is_err());
    let bytes = App::encode(&state).unwrap();
    assert!(App::decode_validate(&bytes[..bytes.len() - 1]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_orders_two_authorized_calls_for_one_remaining_budget() {
    let (setup, actions) = setup();
    let mut batches: Vec<_> = setup.into_iter().map(|e| vec![e]).collect();
    batches.push(actions.to_vec());
    let mut revoke = actions[0].clone();
    if let Entry::Submit { intent, actor, .. } = &mut revoke {
        *actor = IdentityId([1; 32]);
        intent.operation = OperationId([20; 16]);
        intent.command = Command::Revoke;
    }
    batches.push(vec![revoke]);
    batches.push(actions.to_vec());
    let replies = exercise_batches::<App>(batches).await;
    assert_eq!(replies.len(), 12);
    assert!(matches!(
        replies[7],
        Reply::Decided {
            outcome: Outcome::Authorized {
                budget_left: 1,
                calls_left: 1
            },
            replayed: false,
            ..
        }
    ));
    assert!(matches!(
        replies[8],
        Reply::Decided {
            outcome: Outcome::Exhausted,
            replayed: false,
            ..
        }
    ));
    assert!(matches!(
        replies[9],
        Reply::Decided {
            outcome: Outcome::Revoked,
            ..
        }
    ));
    assert_eq!(
        replies[10..],
        [
            Reply::Refused(AgentError::Forbidden),
            Reply::Refused(AgentError::Forbidden)
        ]
    );
}
