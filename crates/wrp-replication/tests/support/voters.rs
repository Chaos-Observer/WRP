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

pub(crate) struct Voters<A: Application> {
    dir: tempfile::TempDir,
    pub servers: Vec<quinn::Endpoint>,
    clients: Vec<quinn::Endpoint>,
    pub nodes: BTreeMap<u64, ApplicationNode<A>>,
    stores: BTreeMap<u64, ApplicationStore<A>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    initial: super::runtime::Snapshot,
}

impl<A: Application> Voters<A> {
    pub async fn start(cluster: [u8; 32]) -> Self {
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
                cluster,
                clients[id as usize - 1].clone(),
                peers.clone(),
            )
            .unwrap()
            .with_application_policy(A::PROFILE, &enrolled)
            .unwrap();
            let node = outgoing.start(config.clone(), store.clone()).await.unwrap();
            let incoming = ApplicationNetwork::<A>::new(
                id,
                cluster,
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
                    if node.is_leader()
                        && node
                            .ensure_linearizable(openraft::raft::ReadPolicy::ReadIndex)
                            .await
                            .is_ok()
                    {
                        return *id;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let initial = stores.get_mut(&1).unwrap().build_snapshot().await.unwrap();
        Self {
            dir,
            servers,
            clients,
            nodes,
            stores,
            tasks,
            initial,
        }
    }

    pub async fn converge(&self, expected: &A::State) {
        timeout(Duration::from_secs(15), async {
            loop {
                let mut converged = true;
                for store in self.stores.values() {
                    converged &= &store.local_state().await.unwrap() == expected;
                }
                if converged {
                    break;
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
    }

    /// Check all replicas, independently restore a committed snapshot and
    /// reopen every database after the voters have stopped.
    pub async fn finish(self, expected: A::State) {
        self.converge(&expected).await;
        let Self {
            dir,
            servers,
            clients,
            nodes,
            mut stores,
            tasks,
            initial,
        } = self;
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
    }
}
