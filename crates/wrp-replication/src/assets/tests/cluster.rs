//! Three distinct SQLite stores over actual mTLS QUIC on one host's IPv6 loopback.
use super::*;
use crate::store::ApplicationStore;
use openraft::storage::{RaftLogStorage, RaftStateMachine};
use tempfile::TempDir;
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asset_quic_competing_writers_snapshot_catchup_failover_and_minority_fencing() {
    exercise(3).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asset_twenty_four_voters_preserve_supply_and_original_keys_across_restart() {
    exercise(24).await;
}
async fn exercise(voters: u64) {
    use crate::quic::{ApplicationNetwork, ApplicationNode, Peer};
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use tokio::time::{sleep, timeout};
    use wrp_protocol::NodeId;
    use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};
    type Node = ApplicationNode<Assets>;
    async fn leader(nodes: &BTreeMap<u64, Node>, allowed: &[u64], stage: &str) -> u64 {
        timeout(Duration::from_secs(90), async {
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
        .unwrap_or_else(|_| {
            panic!(
                "asset quorum leader deadline at {stage}, voters {}",
                nodes.len()
            )
        })
    }
    async fn write(node: &Node, request: Proposal) -> Reply {
        timeout(Duration::from_secs(10), node.client_write(request))
            .await
            .unwrap()
            .unwrap()
            .data
    }
    timeout(Duration::from_secs(360), async {
        let dir = TempDir::new().unwrap();
        let certs: Vec<_> = (0..voters)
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
                heartbeat_interval: if voters > 3 { 500 } else { 150 },
                election_timeout_min: if voters > 3 { 4000 } else { 800 },
                election_timeout_max: if voters > 3 { 7000 } else { 1400 },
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
        for id in 1..=voters {
            let store =
                ApplicationStore::<Assets>::open(dir.path().join(format!("assets-{id}.db")))
                    .unwrap();
            let make_network = |endpoint| {
                ApplicationNetwork::<Assets>::new(id, [7; 32], endpoint, peers.clone())
                    .unwrap()
                    .with_application_policy(Assets::PROFILE, &enrolled)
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
            .initialize(
                (1..=voters)
                    .map(|id| (id, openraft::BasicNode::default()))
                    .collect::<BTreeMap<_, _>>(),
            )
            .await
            .unwrap();
        let all: Vec<_> = (1..=voters).collect();
        let initial = leader(&nodes, &all, "initial startup").await;

        assert_eq!(
            write(
                &nodes[&initial],
                Proposal::Initialize {
                    issuers: vec![actor(1)]
                }
            )
            .await,
            Reply::Initialized { replayed: false }
        );
        assert!(matches!(
            write(&nodes[&initial], issue(1, 0, 10)).await,
            Reply::Applied(_)
        ));
        let lagging = (1..=voters).find(|id| *id != initial).unwrap();
        tasks.remove(&lagging).unwrap().abort();
        let transfer = |operation, to| {
            submit(
                2,
                operation,
                1,
                Command::Transfer {
                    item: item(),
                    from: actor(2),
                    to: actor(to),
                    quantity: 7,
                },
            )
        };
        let (a, b) = tokio::join!(
            write(&nodes[&initial], transfer(2, 3)),
            write(&nodes[&initial], transfer(3, 4)),
        );
        let (winning_key, recipient) = match (a, b) {
            (Reply::Applied(_), Reply::Rejected(Error::Stale { .. })) => (2, 3),
            (Reply::Rejected(Error::Stale { .. }), Reply::Applied(_)) => (3, 4),
            other => panic!("exactly one conditional transfer must commit: {other:?}"),
        };
        for n in 4..=18 {
            let revision = stores[&initial].local_state().await.unwrap().revision();
            assert!(matches!(
                write(&nodes[&initial], issue(n, revision, 1)).await,
                Reply::Applied(_)
            ));
        }
        timeout(Duration::from_secs(15), async {
            loop {
                if stores
                    .get_mut(&initial)
                    .unwrap()
                    .get_log_state()
                    .await
                    .unwrap()
                    .last_purged_log_id
                    .is_some_and(|l| l.index >= 10)
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let expected = stores[&initial].local_state().await.unwrap();
        assert_eq!(expected.total_supply(&item()).unwrap(), 25);
        assert_eq!(expected.position(&item(), actor(2)).available, 18);
        assert_eq!(expected.position(&item(), actor(recipient)).available, 7);
        let incoming = ApplicationNetwork::<Assets>::new(
            lagging,
            [7; 32],
            servers[lagging as usize - 1].clone(),
            peers.clone(),
        )
        .unwrap()
        .with_application_policy(Assets::PROFILE, &enrolled)
        .unwrap();
        let serving = nodes[&lagging].clone();
        tasks.insert(
            lagging,
            tokio::spawn(async move { incoming.serve(serving).await.unwrap() }),
        );
        timeout(Duration::from_secs(20), async {
            loop {
                if stores[&lagging].local_state().await.unwrap() == expected {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(stores
            .get_mut(&lagging)
            .unwrap()
            .get_current_snapshot()
            .await
            .unwrap()
            .is_some());
        nodes[&initial].shutdown().await.unwrap();
        tasks.remove(&initial).unwrap().abort();
        servers[initial as usize - 1].close(0_u32.into(), b"leader stopped");
        let remaining: Vec<_> = (1..=voters).filter(|id| *id != initial).collect();
        let replacement = leader(&nodes, &remaining, "leader replacement").await;
        assert!(matches!(
            write(&nodes[&replacement], transfer(winning_key, recipient)).await,
            Reply::Applied(Decision { replayed: true, .. })
        ));
        assert_eq!(stores[&replacement].local_state().await.unwrap(), expected);
        assert!(expected.lookup(actor(3), key(winning_key)).is_none());
        let cut: Vec<_> = remaining
            .iter()
            .copied()
            .filter(|id| *id != replacement)
            .take(remaining.len() - voters as usize / 2)
            .collect();
        for id in &cut {
            nodes[id].shutdown().await.unwrap();
            tasks.remove(id).unwrap().abort();
            servers[*id as usize - 1].close(0_u32.into(), b"minority cut");
        }
        assert!(!matches!(
            timeout(
                Duration::from_secs(2),
                nodes[&replacement].ensure_linearizable(
                    openraft::raft::linearizable_read::LinearizerOption::new(
                        Some(Duration::ZERO),
                        true
                    )
                )
            )
            .await,
            Ok(Ok(_))
        ));
        assert!(!matches!(
            timeout(
                Duration::from_secs(2),
                nodes[&replacement].client_write(issue(30, expected.revision(), 1))
            )
            .await,
            Ok(Ok(_))
        ));
        assert_eq!(stores[&replacement].local_state().await.unwrap(), expected);
        for id in &remaining {
            if !cut.contains(id) {
                nodes[id].shutdown().await.unwrap();
            }
        }
        for (_, task) in tasks {
            task.abort();
            let _ = task.await;
        }
        for endpoint in servers.into_iter().chain(clients) {
            endpoint.close(0_u32.into(), b"test complete");
        }
        drop(nodes);
        drop(stores);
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
                heartbeat_interval: if voters > 3 { 500 } else { 150 },
                election_timeout_min: if voters > 3 { 4000 } else { 800 },
                election_timeout_max: if voters > 3 { 7000 } else { 1400 },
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
        for id in 1..=voters {
            let store =
                ApplicationStore::<Assets>::open(dir.path().join(format!("assets-{id}.db")))
                    .unwrap();
            let make_network = |endpoint| {
                ApplicationNetwork::<Assets>::new(id, [7; 32], endpoint, peers.clone())
                    .unwrap()
                    .with_application_policy(Assets::PROFILE, &enrolled)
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

        // Existing membership is recovered from disk. Never re-initialize it.
        let recovered_leader = leader(&nodes, &all, "retained database restart").await;
        let recovered = stores[&recovered_leader].local_state().await.unwrap();
        // The minority write had an unknown outcome. Restoring quorum can commit
        // the retained original proposal, or a new leader can truncate it.
        let mut with_unknown = expected.clone();
        assert!(matches!(
            Assets::apply(&mut with_unknown, issue(30, expected.revision(), 1)),
            Reply::Applied(_)
        ));
        assert!(recovered == expected || recovered == with_unknown);
        assert!(matches!(
            write(&nodes[&recovered_leader], transfer(winning_key, recipient)).await,
            Reply::Applied(Decision { replayed: true, .. })
        ));
        assert_eq!(
            stores[&recovered_leader].local_state().await.unwrap(),
            recovered
        );
        assert!(matches!(
            write(
                &nodes[&recovered_leader],
                submit(
                    recipient,
                    40,
                    recovered.revision(),
                    Command::Reserve {
                        item: item(),
                        owner: actor(recipient),
                        quantity: 2,
                    }
                )
            )
            .await,
            Reply::Applied(_)
        ));
        let final_state = stores[&recovered_leader].local_state().await.unwrap();
        assert_eq!(
            final_state.total_supply(&item()).unwrap(),
            recovered.total_supply(&item()).unwrap()
        );
        assert_eq!(
            final_state.position(&item(), actor(recipient)),
            Position {
                available: 5,
                reserved: 2
            }
        );
        for node in nodes.values() {
            node.shutdown().await.unwrap();
        }
        for (_, task) in tasks {
            task.abort();
            let _ = task.await;
        }
        for endpoint in servers.into_iter().chain(clients) {
            endpoint.close(0_u32.into(), b"restart test complete");
        }
    })
    .await
    .unwrap();
}
