//! Application-level conformance on the shared three-voter QUIC harness.
use crate as runtime;
use crate::{accounts, agent, instances};
use std::collections::BTreeSet;
use wrp_core::{IdentityId, OperationId};
#[path = "../tests/support/quic.rs"]
mod quic;
pub(crate) use quic::{exercise, exercise_batches};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pelagos_quic_restores_seed_and_contended_habitat_deltas() {
    use crate::pelagos::{Pelagos, Request};
    use wrp_world::pelagos::{Action, Intent};
    let first = Intent {
        actor: IdentityId([1; 32]),
        operation: OperationId([1; 16]),
        site: 0,
        seed: u32::MAX,
        expected_revision: 0,
        action: Action::Sample,
    };
    let second = Intent {
        actor: IdentityId([2; 32]),
        operation: OperationId([2; 16]),
        ..first
    };
    exercise::<Pelagos>(vec![
        Request::Initialize(first.seed),
        Request::Submit(first),
        Request::Submit(second),
        Request::Submit(Intent {
            expected_revision: 1,
            ..second
        }),
        Request::Submit(Intent {
            expected_revision: 1,
            action: Action::Restore,
            ..second
        }),
        Request::Initialize(42),
        Request::Submit(first),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_transfer_finality_is_replicated_and_restored_with_original_receipts() {
    use crate::transfers::{Request, TransferApplication};
    use wrp_core::{
        asset_instance::{AssetInstanceId, DomainId},
        transfer::{Command, Contract, Transfers},
    };
    let contract = Contract {
        transfer: OperationId([1; 16]),
        source: DomainId([2; 32]),
        target: DomainId([3; 32]),
        asset: AssetInstanceId([4; 32]),
        generation: 0,
        beneficiary: IdentityId([5; 32]),
        terms: [6; 32],
        source_configuration: [7; 32],
        target_configuration: [8; 32],
    };
    let mut source = Transfers::new(contract.source);
    let mut target = Transfers::new(contract.target);
    let lock = source.apply(Command::Lock(contract.clone())).unwrap();
    let prepared = target.apply(Command::Prepare(lock)).unwrap();
    exercise::<TransferApplication>(vec![
        Request::Initialize {
            domain: contract.source,
        },
        Request::Apply(Command::Lock(contract.clone())),
        Request::Apply(Command::Export(prepared.clone())),
        Request::Apply(Command::Abort {
            transfer: contract.transfer,
        }),
        Request::Apply(Command::Export(prepared)),
        Request::Apply(Command::Lock(contract)),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_transfer_prepare_and_activation_restore_on_all_replicas() {
    use crate::transfers::{Request, TransferApplication};
    use wrp_core::{
        asset_instance::{AssetInstanceId, DomainId},
        transfer::{Command, Contract, Transfers},
    };
    let contract = Contract {
        transfer: OperationId([1; 16]),
        source: DomainId([2; 32]),
        target: DomainId([3; 32]),
        asset: AssetInstanceId([4; 32]),
        generation: 0,
        beneficiary: IdentityId([5; 32]),
        terms: [6; 32],
        source_configuration: [7; 32],
        target_configuration: [8; 32],
    };
    let mut source = Transfers::new(contract.source);
    let mut target = Transfers::new(contract.target);
    let lock = source.apply(Command::Lock(contract.clone())).unwrap();
    let prepared = target.apply(Command::Prepare(lock.clone())).unwrap();
    let exported = source.apply(Command::Export(prepared)).unwrap();
    exercise::<TransferApplication>(vec![
        Request::Initialize {
            domain: contract.target,
        },
        Request::Apply(Command::Prepare(lock.clone())),
        Request::Apply(Command::Activate(exported.clone())),
        Request::Apply(Command::Activate(exported)),
        Request::Apply(Command::Prepare(lock)),
        Request::Apply(Command::Abort {
            transfer: contract.transfer,
        }),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_quic_recovery_revokes_device_and_restores_original_decisions() {
    use wrp_core::account::*;
    let proposal = RecoveryProposal {
        proposal: OperationId([10; 16]),
        old_epoch: 0,
        new_controllers: BTreeSet::from([IdentityId([3; 32])]),
        new_recovery: RecoveryPolicy {
            threshold: 1,
            members: BTreeSet::from([IdentityId([4; 32])]),
        },
    };
    let apply = |actor, op, command| accounts::Request::Apply {
        actor: IdentityId([actor; 32]),
        intent: AccountIntent {
            operation: OperationId([op; 16]),
            expected_epoch: 0,
            command,
        },
    };
    let device = apply(
        1,
        1,
        AccountCommand::AddDevice {
            device: DeviceId([7; 32]),
            key: [8; 32],
            capabilities: vec!["world.submit".into()],
            expires_at_unix: 100,
        },
    );
    exercise::<accounts::Accounts>(vec![
        accounts::Request::Initialize {
            account: AccountId([9; 32]),
            controllers: BTreeSet::from([IdentityId([1; 32])]),
            recovery: RecoveryPolicy {
                threshold: 1,
                members: BTreeSet::from([IdentityId([2; 32])]),
            },
        },
        device.clone(),
        apply(2, 2, AccountCommand::ProposeRecovery { proposal }),
        apply(
            2,
            3,
            AccountCommand::ApproveRecovery {
                proposal: OperationId([10; 16]),
            },
        ),
        apply(
            3,
            4,
            AccountCommand::CommitRecovery {
                proposal: OperationId([10; 16]),
            },
        ),
        device,
        apply(
            1,
            5,
            AccountCommand::RevokeDevice {
                device: DeviceId([7; 32]),
            },
        ),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_quic_transfer_replay_and_destroy_restore_on_every_replica() {
    use wrp_core::asset_instance::*;
    let apply = |actor, op, revision, action| instances::Request::Submit {
        actor: IdentityId([actor; 32]),
        intent: AssetIntent {
            operation: OperationId([op; 16]),
            expected_revision: revision,
            action,
        },
    };
    let id = AssetInstanceId([1; 32]);
    let mint = apply(
        1,
        1,
        0,
        AssetAction::Mint {
            instance: id,
            class: "medkit".into(),
            location: AssetLocation::Owned {
                owner: IdentityId([1; 32]),
            },
            metadata_digest: [5; 32],
        },
    );
    let transfer = apply(
        1,
        2,
        1,
        AssetAction::Transfer {
            instance: id,
            to: AssetLocation::Owned {
                owner: IdentityId([2; 32]),
            },
        },
    );
    exercise::<instances::Instances>(vec![
        mint,
        transfer.clone(),
        transfer,
        apply(1, 3, 2, AssetAction::Burn { instance: id }),
        apply(2, 4, 2, AssetAction::Burn { instance: id }),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_quic_unknown_tool_result_and_revocation_restore_on_every_replica() {
    use wrp_core::{account::AccountId, agent::*};
    let task = TaskId([1; 32]);
    let apply = |actor, op, command| agent::Request::Apply {
        actor: IdentityId([actor; 32]),
        operation: OperationId([op; 16]),
        now_unix: 10,
        command,
    };
    let capability = ToolCapability("world.query".into());
    let grant = Delegation {
        account: AccountId([9; 32]),
        grantor: IdentityId([1; 32]),
        agent: AgentId([2; 32]),
        capabilities: BTreeSet::from([capability.clone()]),
        expires_at_unix: 100,
        max_budget: 10,
        nonce: OperationId([8; 16]),
    };
    exercise::<agent::Agents>(vec![
        apply(
            1,
            1,
            AgentCommand::CreateTask {
                task,
                delegation: grant.clone(),
                capability,
                input_digest: [0; 32],
            },
        ),
        apply(2, 2, AgentCommand::StartTask { task }),
        apply(
            2,
            3,
            AgentCommand::ToolResult {
                task,
                call_sequence: 0,
                cost: 3,
                result_digest: None,
                unknown: true,
            },
        ),
        apply(
            2,
            4,
            AgentCommand::CompleteTask {
                task,
                result_digest: [1; 32],
            },
        ),
        apply(
            2,
            5,
            AgentCommand::ResolveToolResult {
                task,
                call_sequence: 0,
                result_digest: [1; 32],
            },
        ),
        apply(1, 6, AgentCommand::RevokeDelegation { nonce: grant.nonce }),
        apply(
            2,
            7,
            AgentCommand::CompleteTask {
                task,
                result_digest: [1; 32],
            },
        ),
    ])
    .await;
}
