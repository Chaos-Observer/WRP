//! Three independent SQLite stores and QUIC endpoints on IPv6 loopback.
//! This exercises new applications through the real replication/storage path.
use super::runtime::{
    application::Application,
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
};
use openraft::{storage::RaftStateMachine, RaftSnapshotBuilder};
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};
use wrp_core::IdentityId;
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
