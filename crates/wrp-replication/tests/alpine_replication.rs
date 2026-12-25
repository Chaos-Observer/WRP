//! In-process three-voter IPv6 loopback test using distinct SQLite stores.
use tempfile::TempDir;
use wrp_core::{IdentityId, OperationId};
use wrp_replication::{
    alpine::{Alpine, Proposal, Reply},
    application::{Application, WorldApplication},
    store::ApplicationStore,
};
use wrp_world::alpine::{Action, Error, Intent};
fn actor(n: u8) -> IdentityId {
    IdentityId([n; 32])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn alpine_quic_competing_writers_preserve_credit_after_leader_loss() {
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use tokio::time::{sleep, timeout};
    use wrp_protocol::NodeId;
    use wrp_replication::quic::{ApplicationNetwork, ApplicationNode, Peer};
    use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};
    type Node = ApplicationNode<Alpine>;
    async fn leader(nodes: &BTreeMap<u64, Node>, allowed: &[u64]) -> u64 {
        timeout(Duration::from_secs(25), async {
            loop {
                for id in allowed {
                    if nodes[id].is_leader()
                        && matches!(
                            timeout(
                                Duration::from_secs(2),
                                nodes[id].ensure_linearizable(
                                    openraft::raft::linearizable_read::LinearizerOption::new(
                                        Some(Duration::ZERO),
                                        true
                                    )
                                )
                            )
                            .await,
                            Ok(Ok(_))
                        )
                    {
                        return *id;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    }
    fn proposal(actor_id: u8, revision: u64, action: Action) -> Proposal {
        Proposal::Submit(Intent {
            actor: actor(actor_id),
            operation: OperationId([revision as u8; 16]),
            expected_revision: revision,
            action,
        })
    }
    async fn write(node: &Node, request: Proposal) -> Reply {
        timeout(Duration::from_secs(10), node.client_write(request))
            .await
            .unwrap()
            .unwrap()
            .data
    }
    timeout(Duration::from_secs(100), async {
        let dir = TempDir::new().unwrap();
        let certs: Vec<_> = (0..3)
            .map(|_| {
                let rcgen::CertifiedKey { cert, key_pair } =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                (cert.der().clone(), key_pair.serialize_der())
            })
            .collect();
        let roots = || {
            let mut roots = RootCertStore::empty();
            for (der, _) in &certs {
                roots.add(der.clone()).unwrap();
            }
            roots
        };
        let mut servers = Vec::new();
        let mut clients = Vec::new();
        for (der, key) in &certs {
            let key_der = || PrivatePkcs8KeyDer::from(key.clone()).into();
            servers.push(
                server_endpoint(
                    "[::1]:0".parse().unwrap(),
                    vec![der.clone()],
                    key_der(),
                    roots(),
                )
                .unwrap(),
            );
            clients.push(
                client_endpoint(
                    "[::1]:0".parse().unwrap(),
                    vec![der.clone()],
                    key_der(),
                    roots(),
                )
                .unwrap(),
            );
        }
        let peers: Vec<Peer> = certs
            .iter()
            .enumerate()
            .map(|(i, (der, _))| Peer {
                id: i as u64 + 1,
                certificate: certificate_id(der),
                address: servers[i].local_addr().unwrap(),
                server_name: "localhost".into(),
            })
            .collect();
        let enrolled = BTreeMap::from([(NodeId([90; 32]), actor(1)), (NodeId([91; 32]), actor(2))]);
        let config = Arc::new(
            openraft::Config {
                heartbeat_interval: 150,
                election_timeout_min: 800,
                election_timeout_max: 1400,
                max_payload_entries: 32,
                snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(5),
                max_in_snapshot_log_to_keep: 0,
                purge_batch_size: 1,
                replication_lag_threshold: 3,
                enable_pre_vote: Some(true),
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );
        let mut nodes = BTreeMap::new();
        let mut stores = BTreeMap::new();
        let mut tasks = BTreeMap::new();
        for id in 1..=3 {
            let store =
                ApplicationStore::<Alpine>::open(dir.path().join(format!("alpine-{id}.db")))
                    .unwrap();
            let make_network = |endpoint| {
                ApplicationNetwork::<Alpine>::new(id, [7; 32], endpoint, peers.clone())
                    .unwrap()
                    .with_application_policy(Alpine::PROFILE, &enrolled)
                    .unwrap()
            };
            let outgoing = make_network(clients[id as usize - 1].clone());
            let node = outgoing.start(config.clone(), store.clone()).await.unwrap();
            let incoming = make_network(servers[id as usize - 1].clone());
            let serving = node.clone();
            tasks.insert(
                id,
                tokio::spawn(async move { incoming.serve(serving).await.unwrap() }),
            );
            stores.insert(id, store);
            nodes.insert(id, node);
        }
        nodes[&1]
            .initialize(BTreeMap::from([
                (1, openraft::BasicNode::default()),
                (2, openraft::BasicNode::default()),
                (3, openraft::BasicNode::default()),
            ]))
            .await
            .unwrap();
        let initial = leader(&nodes, &[1, 2, 3]).await;

        let node = &nodes[&initial];
        let mut rev = 0;
        for who in [1, 2] {
            assert!(matches!(
                write(node, proposal(who, rev, Action::Join)).await,
                Reply::Applied(_)
            ));
            rev += 1;
        }
        for tick in 1..=10 {
            assert_eq!(write(node, Proposal::TickTo(tick)).await, Reply::Tick(tick));
            for who in [1, 2] {
                assert!(matches!(
                    write(node, proposal(who, rev, Action::Move { x: -1, z: 0 })).await,
                    Reply::Applied(_)
                ));
                rev += 1;
            }
        }
        let calibrate = |who| proposal(who, rev, Action::Calibrate { station: 0 });
        let (a, b) = tokio::join!(write(node, calibrate(1)), write(node, calibrate(2)));
        let winner = match (a, b) {
            (Reply::Applied(_), Reply::Rejected(Error::Stale)) => 1,
            (Reply::Rejected(Error::Stale), Reply::Applied(_)) => 2,
            _ => panic!("exactly one calibration must commit"),
        };
        let confirmed = stores[&initial].local_state().await.unwrap();
        assert_eq!(confirmed.calibrated(), &[actor(winner)]);
        let bytes = Alpine::encode_checkpoint(&confirmed).unwrap();
        assert!(WorldApplication::decode_checkpoint(&bytes).is_err());
        assert_eq!(Alpine::decode_checkpoint(&bytes).unwrap(), confirmed);
        let mut trailing = Alpine::encode(&confirmed).unwrap();
        trailing.push(0);
        assert!(Alpine::decode_validate(&trailing).is_err());
        nodes[&initial].shutdown().await.unwrap();
        tasks.remove(&initial).unwrap().abort();
        servers[initial as usize - 1].close(0_u32.into(), b"leader process simulation ended");
        let remaining: Vec<_> = (1..=3).filter(|id| *id != initial).collect();
        let replacement = leader(&nodes, &remaining).await;

        let replay = write(&nodes[&replacement], calibrate(winner)).await;
        assert!(matches!(
            replay,
            Reply::Applied(wrp_world::Decision { replayed: true, .. })
        ));
        assert_eq!(stores[&replacement].local_state().await.unwrap(), confirmed);
        assert_eq!(
            write(
                &nodes[&replacement],
                proposal(3 - winner, rev + 1, Action::Calibrate { station: 0 })
            )
            .await,
            Reply::Rejected(Error::Sequence)
        );
        for id in remaining {
            nodes[&id].shutdown().await.unwrap();
        }
        for (_, task) in tasks {
            task.abort();
            let _ = task.await;
        }
        for endpoint in servers.into_iter().chain(clients) {
            endpoint.close(0_u32.into(), b"test complete");
        }
    })
    .await
    .unwrap();
}
