//! Three independent SQLite stores and QUIC endpoints on IPv6 loopback.
//! This exercises new applications through the real replication/storage path.
use crate::{
    accounts, agent,
    application::Application,
    instances,
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
};
use openraft::{storage::RaftStateMachine, RaftSnapshotBuilder};
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::time::{sleep, timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::NodeId;
use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};

pub(crate) async fn exercise<A: Application>(requests: Vec<A::Request>) {
    exercise_batches::<A>(requests.into_iter().map(|request| vec![request]).collect()).await;
}

pub(crate) async fn exercise_batches<A: Application>(
    batches: Vec<Vec<A::Request>>,
) -> Vec<A::Response> {
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::TempDir::new().unwrap();
        let certs: Vec<_> = (0..3)
            .map(|_| {
                let rcgen::CertifiedKey { cert, key_pair } =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                (cert.der().clone(), key_pair.serialize_der())
            })
            .collect();
        let roots = || {
            let mut roots = RootCertStore::empty();
            for (certificate, _) in &certs {
                roots.add(certificate.clone()).unwrap();
            }
            roots
        };
        let mut servers = Vec::new();
        let mut clients = Vec::new();
        for (certificate, key) in &certs {
            servers.push(
                server_endpoint(
                    "[::1]:0".parse().unwrap(),
                    vec![certificate.clone()],
                    PrivatePkcs8KeyDer::from(key.clone()).into(),
                    roots(),
                )
                .unwrap(),
            );
            clients.push(
                client_endpoint(
                    "[::1]:0".parse().unwrap(),
                    vec![certificate.clone()],
                    PrivatePkcs8KeyDer::from(key.clone()).into(),
                    roots(),
                )
                .unwrap(),
            );
        }
        let peers: Vec<_> = certs
            .iter()
            .enumerate()
            .map(|(index, (certificate, _))| Peer {
                id: index as u64 + 1,
                certificate: certificate_id(certificate),
                address: servers[index].local_addr().unwrap(),
                server_name: "localhost".into(),
            })
            .collect();
        let config = Arc::new(
            openraft::Config {
                heartbeat_interval: 150,
                election_timeout_min: 800,
                election_timeout_max: 1400,
                max_payload_entries: 32,
                enable_pre_vote: Some(true),
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );
        let enrolled = BTreeMap::from([(NodeId([90; 32]), IdentityId([1; 32]))]);
        let mut nodes: BTreeMap<u64, ApplicationNode<A>> = BTreeMap::new();
        let mut stores = BTreeMap::new();
        let mut tasks = Vec::new();
        for id in 1..=3 {
            let store =
                ApplicationStore::<A>::open(dir.path().join(format!("node-{id}.db"))).unwrap();
            let outgoing = ApplicationNetwork::<A>::new(
                id,
                [11; 32],
                clients[id as usize - 1].clone(),
                peers.clone(),
            )
            .unwrap()
            .with_application_policy(A::PROFILE, &enrolled)
            .unwrap();
            let node = outgoing.start(config.clone(), store.clone()).await.unwrap();
            let incoming = ApplicationNetwork::<A>::new(
                id,
                [11; 32],
                servers[id as usize - 1].clone(),
                peers.clone(),
            )
            .unwrap()
            .with_application_policy(A::PROFILE, &enrolled)
            .unwrap();
            let serving = node.clone();
            tasks.push(tokio::spawn(async move {
                incoming.serve(serving).await.unwrap()
            }));
            nodes.insert(id, node);
            stores.insert(id, store);
        }
        nodes[&1]
            .initialize(
                (1..=3)
                    .map(|id| (id, openraft::BasicNode::default()))
                    .collect::<BTreeMap<_, _>>(),
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(20), async {
            loop {
                for (id, node) in &nodes {
                    if node.is_leader() {
                        return *id;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let initial = stores.get_mut(&1).unwrap().build_snapshot().await.unwrap();
        let mut expected = A::State::default();
        let mut results = Vec::new();
        for batch in batches {
            let writes = batch.into_iter().map(|request| {
                let nodes = &nodes;
                async move {
                    // Leadership can change after the discovery check under a loaded
                    // workspace run. Retry only an explicit pre-admission redirect.
                    // A timeout or any other write error remains a test failure, since
                    // it can represent an unknown outcome.
                    let reply = timeout(Duration::from_secs(30), async {
                        loop {
                            for node in nodes.values().filter(|node| node.is_leader()) {
                                match node.client_write(request.clone()).await {
                                    Ok(reply) => return reply,
                                    Err(openraft::errors::RaftError::APIError(
                                        openraft::errors::ClientWriteError::ForwardToLeader(_),
                                    )) => {}
                                    Err(error) => {
                                        panic!("foundation write failed without redirect: {error}")
                                    }
                                }
                            }
                            sleep(Duration::from_millis(50)).await;
                        }
                    })
                    .await
                    .expect("foundation write admission deadline");
                    (reply.log_id.index, request, reply.data)
                }
            });
            // Futures in each batch are polled concurrently. Validate effects
            // against the committed log order, independent of completion order.
            let mut committed = futures_util::future::join_all(writes).await;
            committed.sort_by_key(|(index, _, _)| *index);
            assert!(committed.windows(2).all(|pair| pair[0].0 < pair[1].0));
            for (_, request, actual) in committed {
                let expected_reply = A::apply(&mut expected, request);
                assert_eq!(
                    serde_json::to_vec(&actual).unwrap(),
                    serde_json::to_vec(&expected_reply).unwrap()
                );
                results.push(actual);
            }
        }
        timeout(Duration::from_secs(15), async {
            loop {
                let mut converged = true;
                for store in stores.values() {
                    converged &= store.local_state().await.unwrap() == expected;
                }
                if converged {
                    break;
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        for node in nodes.values() {
            node.shutdown().await.unwrap();
        }
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        for endpoint in servers.into_iter().chain(clients) {
            endpoint.close(0_u32.into(), b"test complete");
        }
        // Restore the actual committed snapshot into a fresh independent DB.
        // A delayed pre-write snapshot must never discard accepted history.
        let snapshot = stores.get_mut(&1).unwrap().build_snapshot().await.unwrap();
        let restored_path = dir.path().join("snapshot-restored.db");
        let mut restored = ApplicationStore::<A>::open(&restored_path).unwrap();
        restored
            .install_snapshot(&snapshot.meta, snapshot.snapshot.clone())
            .await
            .unwrap();
        assert_eq!(restored.local_state().await.unwrap(), expected);
        assert!(restored
            .install_snapshot(&initial.meta, initial.snapshot)
            .await
            .is_err());
        assert!(restored
            .install_snapshot(
                &snapshot.meta,
                snapshot.snapshot[..snapshot.snapshot.len() - 1].to_vec()
            )
            .await
            .is_err());
        assert_eq!(restored.local_state().await.unwrap(), expected);
        drop(restored);
        let mut restored = ApplicationStore::<A>::open(&restored_path).unwrap();
        assert_eq!(restored.local_state().await.unwrap(), expected);
        let retained = restored.get_current_snapshot().await.unwrap().unwrap();
        assert_eq!(retained.meta, snapshot.meta);
        assert_eq!(retained.snapshot, snapshot.snapshot);
        drop(nodes);
        drop(stores);
        for id in 1..=3 {
            let store =
                ApplicationStore::<A>::open(dir.path().join(format!("node-{id}.db"))).unwrap();
            assert_eq!(store.local_state().await.unwrap(), expected);
        }
        results
    })
    .await
    .expect("foundation application cluster deadline")
}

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
