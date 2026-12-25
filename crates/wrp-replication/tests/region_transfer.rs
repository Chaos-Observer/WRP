//! Application-level conformance on the shared three-voter QUIC harness.
use wrp_core::{IdentityId, OperationId};
use wrp_replication as runtime;
#[path = "support/quic.rs"]
mod quic;
use quic::exercise;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pelagos_quic_restores_seed_and_contended_habitat_deltas() {
    use runtime::pelagos::{Pelagos, Request};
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
    use runtime::transfers::{Request, TransferApplication};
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
    use runtime::transfers::{Request, TransferApplication};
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
