//! Storage tests exercise the social application through the actual OpenRaft
//! storage traits. They do not constitute a user-facing social replica service.
use crate::application::{Application, SocialApplication, SocialRequest};
use crate::store::{ApplicationStore, Store};
use crate::{decode, encode, IdentityId, LogId, OperationId, SocialTypeConfig, State};
use openraft::storage::{IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::testing::log::{StoreBuilder, Suite};
use openraft::type_config::TypeConfigExt;
use openraft::vote::RaftLeaderId;
use openraft::RaftSnapshotBuilder;
use tempfile::TempDir;
use wrp_social::{Command, MailboxScope, RoomId, SocialState};
type SocialStore = ApplicationStore<SocialApplication>;
type Entry = openraft::type_config::alias::EntryOf<SocialTypeConfig>;
struct Builder;
impl StoreBuilder<SocialTypeConfig, SocialStore, SocialStore, TempDir> for Builder {
    async fn build(
        &self,
    ) -> Result<(TempDir, SocialStore, SocialStore), openraft::StorageError<SocialTypeConfig>> {
        let dir = TempDir::new().unwrap();
        let store = SocialStore::open(dir.path().join("social.db")).unwrap();
        Ok((dir, store.clone(), store))
    }
}
#[test]
fn upstream_social_storage_contracts() {
    SocialTypeConfig::run(async {
        Suite::test_all(Builder).await.unwrap();
    });
}
fn id(index: u64) -> LogId {
    LogId::new(
        openraft::type_config::alias::CommittedLeaderIdOf::<SocialTypeConfig>::new(1, 1),
        index,
    )
}
fn actor(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn entry(index: u64, who: u8, operation: u8, command: Command) -> Entry {
    Entry {
        log_id: id(index),
        payload: openraft::EntryPayload::Normal(SocialRequest::Admit {
            actor: actor(who),
            operation: OperationId([operation; 16]),
            command,
        }),
    }
}
async fn apply(store: &mut SocialStore, entries: Vec<Entry>) {
    store
        .append(entries.clone(), IOFlushed::noop())
        .await
        .unwrap();
    store
        .apply(futures_util::stream::iter(
            entries.into_iter().map(|e| Ok((e, None))),
        ))
        .await
        .unwrap();
}
#[tokio::test]
async fn social_snapshot_install_reopen_and_readmission_preserve_private_history() {
    let dir = TempDir::new().unwrap();
    let room = RoomId([7; 16]);
    let path = dir.path().join("source.db");
    let mut source = SocialStore::open(&path).unwrap();
    source.bind_member([4; 32], 1).await.unwrap();
    source.bind_policy([5; 32]).await.unwrap();
    apply(
        &mut source,
        vec![
            entry(0, 1, 1, Command::CreateRoom(room)),
            entry(
                1,
                1,
                2,
                Command::Post {
                    room,
                    envelope: vec![1],
                },
            ),
            entry(
                2,
                1,
                3,
                Command::Invite {
                    room,
                    member: actor(2),
                },
            ),
            entry(3, 2, 1, Command::AcceptInvite(room)),
            entry(
                4,
                1,
                4,
                Command::Post {
                    room,
                    envelope: vec![2],
                },
            ),
        ],
    )
    .await;
    let previous = source.local_state().await.unwrap();
    let page = previous
        .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
        .unwrap();
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.messages[0].envelope, vec![2]);
    let snapshot = source.build_snapshot().await.unwrap();
    let mut target = SocialStore::open(dir.path().join("target.db")).unwrap();
    target
        .install_snapshot(&snapshot.meta, snapshot.snapshot.clone())
        .await
        .unwrap();
    assert_eq!(target.local_state().await.unwrap(), previous);
    apply(
        &mut target,
        vec![
            entry(5, 2, 2, Command::LeaveRoom(room)),
            entry(
                6,
                1,
                5,
                Command::Invite {
                    room,
                    member: actor(2),
                },
            ),
            entry(7, 2, 3, Command::AcceptInvite(room)),
            entry(
                8,
                1,
                6,
                Command::Post {
                    room,
                    envelope: vec![3],
                },
            ),
        ],
    )
    .await;
    let current = target.local_state().await.unwrap();
    assert!(SocialApplication::extends_history(&current, &previous));
    assert_eq!(
        current.read_mailbox(actor(2), MailboxScope::Room(room), Some(&page.cursor), 10),
        Err(wrp_social::Error::InvalidCursor)
    );
    let page = current
        .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
        .unwrap();
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.messages[0].envelope, vec![3]);
    let retained = target.build_snapshot().await.unwrap();
    assert!(target
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .is_err());
    drop(target);
    let reopened = SocialStore::open(dir.path().join("target.db")).unwrap();
    assert_eq!(reopened.local_state().await.unwrap(), current);
    assert!(!retained.snapshot.is_empty());
    drop(source);
    let source = SocialStore::open(path).unwrap();
    source.bind_member([4; 32], 1).await.unwrap();
    source.bind_policy([5; 32]).await.unwrap();
    assert!(source.bind_policy([6; 32]).await.is_err());
    assert_eq!(source.local_state().await.unwrap(), previous);
}
#[tokio::test]
async fn application_databases_and_snapshot_bytes_cannot_be_reinterpreted() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("db.sqlite");
    let mut social = SocialStore::open(&path).unwrap();
    apply(&mut social, vec![entry(0, 1, 1, Command::Follow(actor(2)))]).await;
    let snapshot = social.build_snapshot().await.unwrap();
    let expected = social.local_state().await.unwrap();
    drop(social);
    assert!(Store::open(&path).is_err());
    let mut world = Store::open(dir.path().join("world.db")).unwrap();
    assert!(world
        .install_snapshot(&snapshot.meta, snapshot.snapshot.clone())
        .await
        .is_err());
    let world_snapshot = world.build_snapshot().await.unwrap();
    let mut social = SocialStore::open(&path).unwrap();
    assert!(social
        .install_snapshot(&world_snapshot.meta, world_snapshot.snapshot)
        .await
        .is_err());
    let mut changed: State = decode(&snapshot.snapshot).unwrap();
    let mut alternative = SocialState::default();
    alternative
        .submit(actor(1), OperationId([1; 16]), Command::Follow(actor(3)))
        .unwrap();
    changed.last = Some(id(3));
    changed.world = SocialApplication::encode(&alternative).unwrap();
    assert!(social
        .install_snapshot(&changed.meta(), encode(&changed).unwrap())
        .await
        .is_err());
    assert_eq!(social.local_state().await.unwrap(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_social_quic_quorum_snapshot_catchup_failover_and_minority_fencing() {
    use crate::application::SocialResponse;
    use crate::quic::{ApplicationNetwork, ApplicationNode, Peer};
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use tokio::time::{sleep, timeout};
    use wrp_protocol::NodeId;
    use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};
    type Node = ApplicationNode<SocialApplication>;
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
    fn request(who: u8, key: u8, command: Command) -> SocialRequest {
        SocialRequest::Admit {
            actor: actor(who),
            operation: OperationId([key; 16]),
            command,
        }
    }
    async fn write(node: &Node, request: SocialRequest) -> SocialResponse {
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
            let store = SocialStore::open(dir.path().join(format!("social-{id}.db"))).unwrap();
            let make_network = |endpoint| {
                ApplicationNetwork::<SocialApplication>::new(id, [7; 32], endpoint, peers.clone())
                    .unwrap()
                    .with_application_policy("wrp-social-application/1", &enrolled)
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
        assert!(matches!(
            write(&nodes[&initial], request(2, 1, Command::Follow(actor(1)))).await,
            SocialResponse::Applied(_)
        ));
        let direct = request(
            1,
            1,
            Command::Direct {
                to: actor(2),
                envelope: vec![42],
            },
        );
        assert!(matches!(
            write(&nodes[&initial], direct.clone()).await,
            SocialResponse::Applied(_)
        ));
        let lagging = (1..=3).find(|id| *id != initial).unwrap();
        tasks.remove(&lagging).unwrap().abort();
        for n in 2..=15 {
            assert!(matches!(
                write(
                    &nodes[&initial],
                    request(1, n, Command::Follow(actor(n + 10)))
                )
                .await,
                SocialResponse::Applied(_)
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
        let incoming = ApplicationNetwork::<SocialApplication>::new(
            lagging,
            [7; 32],
            servers[lagging as usize - 1].clone(),
            peers.clone(),
        )
        .unwrap()
        .with_application_policy("wrp-social-application/1", &enrolled)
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
        servers[initial as usize - 1].close(0_u32.into(), b"leader process simulation ended");
        let remaining: Vec<_> = (1..=3).filter(|id| *id != initial).collect();
        let replacement = leader(&nodes, &remaining).await;
        assert!(matches!(
            write(&nodes[&replacement], direct).await,
            SocialResponse::Applied(wrp_social::Decision { replayed: true, .. })
        ));
        assert_eq!(stores[&replacement].local_state().await.unwrap(), expected);
        assert!(matches!(
            write(
                &nodes[&replacement],
                request(2, 2, Command::Block(actor(1)))
            )
            .await,
            SocialResponse::Applied(_)
        ));
        assert_eq!(
            write(
                &nodes[&replacement],
                request(
                    1,
                    20,
                    Command::Direct {
                        to: actor(2),
                        envelope: vec![43]
                    }
                )
            )
            .await,
            SocialResponse::Rejected(wrp_social::Error::Forbidden)
        );
        assert!(stores[&replacement]
            .local_state()
            .await
            .unwrap()
            .read_mailbox(actor(2), MailboxScope::Direct, None, 10)
            .unwrap()
            .messages
            .is_empty());
        let stopped = *remaining.iter().find(|id| **id != replacement).unwrap();
        nodes[&stopped].shutdown().await.unwrap();
        tasks.remove(&stopped).unwrap().abort();
        servers[stopped as usize - 1].close(0_u32.into(), b"minority cut");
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
        let before = stores[&replacement].local_state().await.unwrap();
        assert!(!matches!(
            timeout(
                Duration::from_secs(2),
                nodes[&replacement].client_write(request(2, 3, Command::Unblock(actor(1))))
            )
            .await,
            Ok(Ok(_))
        ));
        assert_eq!(stores[&replacement].local_state().await.unwrap(), before);
        nodes[&replacement].shutdown().await.unwrap();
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
