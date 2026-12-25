//! Four independent pre-enrolled QUIC identities on IPv6 loopback. Three
//! votes before and after, separate SQLite stores, a changing membership log.
use openraft::storage::RaftStateMachine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{
    membership::{Governors, Signature},
    NodeId,
};
use wrp_replication::{
    application::{Application, WorldApplication as App},
    quic::{membership::*, ApplicationNetwork, Peer},
    store::Store,
    Request, Response,
};
use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};

fn signers(root: u8) -> Vec<Ed25519KeyPair> {
    (root..=root + 2)
        .map(|i| Ed25519KeyPair::from_seed_unchecked(&[i; 32]).unwrap())
        .collect()
}

fn approve(p: &Proposal) -> Approval {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let statement = p.statement(now - 30, now + 300);
    let bytes = statement
        .signing_bytes()
        .expect("only valid governance statements can be signed");
    let signatures = signers(16)
        .iter()
        .take(2)
        .map(|key| Signature {
            key: key.public_key().as_ref().try_into().unwrap(),
            proof: key.sign(&bytes).as_ref().try_into().unwrap(),
        })
        .collect();
    Approval {
        not_before: statement.not_before,
        expires: statement.expires,
        signatures,
    }
}

struct Lab {
    folder: tempfile::TempDir,
    peers: Vec<Peer>,
    servers: Vec<quinn::Endpoint>,
    clients: Vec<quinn::Endpoint>,
    groups: BTreeMap<u64, Group<App>>,
    stores: BTreeMap<u64, Store>,
    tasks: BTreeMap<u64, JoinHandle<()>>,
}

impl Lab {
    fn new() -> Self {
        let certs: Vec<_> = (0..4)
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

        Self {
            folder: tempfile::tempdir().unwrap(),
            peers,
            servers,
            clients,
            groups: BTreeMap::new(),
            stores: BTreeMap::new(),
            tasks: BTreeMap::new(),
        }
    }

    fn governors(root: u8) -> Governors {
        let keys = signers(root);
        let ids = keys
            .iter()
            .map(|k| k.public_key().as_ref().try_into().unwrap())
            .collect::<Vec<[u8; 32]>>();
        Governors::new(&ids, 2).unwrap()
    }

    fn network(&self, id: u64, server: bool, root: u8) -> ManagedNetwork<App> {
        let endpoints = if server { &self.servers } else { &self.clients };
        let net = ApplicationNetwork::<App>::new(
            id,
            [19; 32],
            endpoints[id as usize - 1].clone(),
            self.peers.clone(),
        )
        .unwrap()
        .with_application_policy(
            App::PROFILE,
            &BTreeMap::from([(NodeId([77; 32]), IdentityId([9; 32]))]),
        )
        .unwrap();
        ManagedNetwork::new(
            net,
            Enrollment {
                governance: Self::governors(root),
                genesis: [1, 2, 3].into(),
            },
        )
        .unwrap()
    }

    fn config() -> Arc<openraft::Config> {
        Arc::new(
            openraft::Config {
                heartbeat_interval: 150,
                election_timeout_min: 1000,
                election_timeout_max: 1800,
                max_payload_entries: 32,
                snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(5),
                max_in_snapshot_log_to_keep: 1,
                purge_batch_size: 1,
                replication_lag_threshold: 5,
                enable_pre_vote: Some(true),
                ..Default::default()
            }
            .validate()
            .unwrap(),
        )
    }

    async fn start(&mut self, id: u64) {
        let store = Store::open(self.folder.path().join(format!("member-{id}.db"))).unwrap();
        let group = self
            .network(id, false, 16)
            .start(Self::config(), store.clone())
            .await
            .unwrap();
        let net = self.network(id, true, 16);
        let incoming = group.clone();
        let task = tokio::spawn(async move {
            net.serve(&incoming).await.unwrap();
        });
        assert!(self.tasks.insert(id, task).is_none());
        self.groups.insert(id, group);
        self.stores.insert(id, store);
    }

    async fn stop(&mut self, id: u64) {
        let t = self.tasks.remove(&id).unwrap();
        t.abort();
        let _ = t.await;
        self.groups.remove(&id).unwrap().shutdown().await.unwrap();
        self.stores.remove(&id);
    }

    async fn stop_all(&mut self) {
        let ids: Vec<_> = self.groups.keys().copied().collect();
        for id in ids {
            self.stop(id).await;
        }
    }

    async fn leader(&self) -> u64 {
        timeout(Duration::from_secs(25), async {
            loop {
                for (id, g) in &self.groups {
                    if g.leader_hint()
                        && matches!(
                            timeout(Duration::from_secs(2), g.observe()).await,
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
        .expect("a majority leader")
    }

    async fn observed(&self, leader: u64, check: impl Fn(&Observation) -> bool) -> Observation {
        timeout(Duration::from_secs(18), async {
            loop {
                if let Ok(view) = self.groups[&leader].observe().await {
                    if check(&view) {
                        return view;
                    }
                }
                sleep(Duration::from_millis(35)).await;
            }
        })
        .await
        .expect("a committed configuration and applied prefix")
    }

    async fn all_applied(&self, goal: &Observation) {
        timeout(Duration::from_secs(20), async {
            loop {
                let mut matched = true;
                for s in self.stores.values() {
                    let (position, config) = s.clone().applied_state().await.unwrap();
                    matched &= position.is_some_and(|p| p.index >= goal.applied.index)
                        && config.log_id() == &Some(goal.configuration.epoch)
                        && config.get_joint_config() == &goal.configuration.voters;
                }
                if matched {
                    break;
                }
                sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("all stores applied the committed voter set");
    }
}

fn proposal(n: u8, base: &Observation, change: Change) -> Proposal {
    Proposal {
        reference: [n; 32],
        base: base.clone(),
        change,
    }
}
fn join() -> Request {
    Request::Admit {
        actor: IdentityId([9; 32]),
        operation: OperationId([7; 16]),
        command: wrp_world::Command::Join,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn learner_must_catch_up_and_only_the_new_quorum_survives_restart() {
    timeout(Duration::from_secs(110), async {
        let mut lab = Lab::new();
        for id in 1..=3 {
            lab.start(id).await;
        }
        lab.groups[&1].initialize_genesis().await.unwrap();
        let id = lab.leader().await;
        let g = lab.groups[&id].clone();
        let Response::Applied(original) = g.submit(join()).await.unwrap() else {
            panic!()
        };
        let old = lab
            .observed(id, |p| p.applied.index > p.configuration.epoch.index)
            .await;
        let old_seats: Seats = [1, 2, 3].into();
        assert_eq!(old.configuration.voters, vec![old_seats.clone()]);
        let outgoing = *old_seats.iter().find(|n| **n != id).unwrap();
        let replacement = Change::Replace {
            outgoing,
            incoming: 4,
        };
        let add = proposal(2, &old, Change::AddLearner(4));
        let approval = approve(&add);
        let unadmitted = proposal(1, &old, replacement.clone());
        assert_eq!(
            g.prepare(unadmitted.clone(), &approval).err(),
            Some(Error::Invalid)
        );
        for change in [
            Change::AddLearner(5),
            Change::AddLearner(1),
            Change::FinishJoint,
        ] {
            let bad = proposal(25, &old, change);
            assert_eq!(
                g.prepare(bad.clone(), &approval).err(),
                Some(Error::Invalid)
            );
        }
        let mut foreign = add.clone();
        foreign.base.configuration.domain = [41; 32];
        assert_eq!(
            g.prepare(foreign.clone(), &approve(&foreign)).err(),
            Some(Error::Scope)
        );
        assert_eq!(
            g.prepare(add.clone(), &approve(&foreign)).err(),
            Some(Error::NotApproved)
        );
        let mut one = approval.clone();
        one.signatures.pop();
        assert_eq!(g.prepare(add.clone(), &one).err(), Some(Error::NotApproved));
        assert_eq!(
            g.prepare(
                add.clone(),
                &Approval {
                    not_before: 0,
                    expires: 0,
                    signatures: approval.signatures.clone()
                }
            )
            .err(),
            Some(Error::NotApproved)
        );
        let plan = g.prepare(add.clone(), &approval).unwrap();
        assert_eq!(
            g.activate(&plan, &approve(&foreign)).await,
            Err(Error::NotApproved)
        );
        assert_eq!(plan.observe(&old.configuration), Resolution::BaseOnly);
        let accepted = g.activate(&plan, &approval).await.unwrap();
        let added = lab
            .observed(id, |p| p.configuration.epoch == accepted.activation)
            .await;
        assert_eq!(
            plan.observe(&added.configuration),
            Resolution::TargetObserved
        );
        assert_eq!(added.configuration.voters, vec![old_seats.clone()]);
        assert_eq!(added.configuration.nodes.len(), 4);
        assert_eq!(g.activate(&plan, &approval).await, Err(Error::Stale));
        let add_early = proposal(3, &added, replacement.clone());
        let early_approval = approve(&add_early);
        let premature = g.prepare(add_early, &early_approval).unwrap();
        assert_eq!(
            g.activate(&premature, &early_approval).await,
            Err(Error::NotCaughtUp)
        );
        for tick in 1..=15 {
            assert_eq!(
                g.submit(Request::TickTo(tick)).await.unwrap(),
                Response::Tick(tick)
            );
        }
        let current = lab
            .observed(id, |p| p.applied.index >= added.applied.index + 15)
            .await;
        assert_eq!(
            g.activate(&premature, &early_approval).await,
            Err(Error::Stale)
        );
        lab.start(4).await;
        assert_eq!(lab.groups[&4].initialize_genesis().await, Err(Error::Scope));
        lab.all_applied(&current).await;
        assert_eq!(
            lab.stores[&4].local_world().await.unwrap(),
            lab.stores[&id].local_world().await.unwrap()
        );
        assert!(!lab.groups[&4].leader_hint());
        let replace = proposal(4, &current, replacement);
        let final_approval = approve(&replace);
        let prepared = g.prepare(replace, &final_approval).unwrap();
        let committed = timeout(Duration::from_secs(15), async {
            loop {
                match g.activate(&prepared, &final_approval).await {
                    Err(Error::NotCaughtUp) => sleep(Duration::from_millis(50)).await,
                    result => break result.unwrap(),
                }
            }
        })
        .await
        .unwrap();
        let after = lab
            .observed(id, |p| p.configuration.epoch == committed.activation)
            .await;
        assert_eq!(
            prepared.observe(&after.configuration),
            Resolution::TargetObserved
        );
        assert!(
            committed.activation.index >= current.applied.index + 2,
            "replacement needs joint and final entries"
        );
        assert_eq!(
            after.configuration.voters,
            vec![committed.target.voters.clone()]
        );
        assert!(!committed.target.voters.contains(&outgoing));
        assert!(committed.target.voters.contains(&4));
        assert!(committed.target.nodes.contains(&outgoing));
        lab.all_applied(&after).await;
        assert_eq!(
            g.activate(&prepared, &final_approval).await,
            Err(Error::Stale)
        );
        // Leave the leader and demoted peer. They previously formed a majority.
        let remaining: Vec<_> = committed
            .target
            .voters
            .iter()
            .copied()
            .filter(|n| *n != id)
            .collect();
        for &n in &remaining {
            lab.stop(n).await;
        }
        sleep(Duration::from_millis(550)).await;
        assert!(!matches!(
            timeout(Duration::from_secs(2), g.observe()).await,
            Ok(Ok(_))
        ));
        assert!(!matches!(
            timeout(Duration::from_secs(2), g.submit(Request::TickTo(16))).await,
            Ok(Ok(_))
        ));
        drop(g);
        lab.stop_all().await;
        // Only the two voters in the new majority restart. The previous
        // majority cannot supply any data or participate in this election.
        for &n in &remaining {
            lab.start(n).await;
        }
        let winner = lab.leader().await;
        let live = &lab.groups[&winner];
        let view = live.observe().await.unwrap();
        assert_eq!(view.configuration, after.configuration);
        let Response::Applied(replayed) = live.submit(join()).await.unwrap() else {
            panic!()
        };
        assert!(replayed.replayed);
        assert_eq!(replayed.revision, original.revision);
        assert_eq!(
            live.submit(Request::TickTo(17)).await.unwrap(),
            Response::Tick(17)
        );
        lab.start(outgoing).await;
        lab.start(id).await;
        let final_view = lab
            .observed(winner, |p| p.applied.index > view.applied.index)
            .await;
        lab.all_applied(&final_view).await;
        assert!(!lab.groups[&outgoing].leader_hint());
        assert_eq!(
            lab.stores[&outgoing].local_world().await.unwrap(),
            lab.stores[&winner].local_world().await.unwrap()
        );
        lab.stop_all().await;
        let store = Store::open(lab.folder.path().join("member-4.db")).unwrap();
        assert!(lab
            .network(4, false, 99)
            .start(Lab::config(), store)
            .await
            .is_err());
    })
    .await
    .expect("membership trial deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_signed_edits_at_the_same_boundary_can_install_only_one_voter_set() {
    timeout(Duration::from_secs(60), async {
        let mut lab = Lab::new();
        for n in 1..=4 {
            lab.start(n).await;
        }
        lab.groups[&1].initialize_genesis().await.unwrap();
        let id = lab.leader().await;
        let g = lab.groups[&id].clone();
        let first = g.observe().await.unwrap();
        let add = proposal(41, &first, Change::AddLearner(4));
        let ballots = approve(&add);
        let prepared = g.prepare(add, &ballots).unwrap();
        let added = g.activate(&prepared, &ballots).await.unwrap();
        let base = lab
            .observed(id, |o| o.configuration.epoch == added.activation)
            .await;
        lab.all_applied(&base).await;
        let others: Vec<_> = (1..=3).filter(|n| *n != id).collect();
        let make = |i: usize| {
            let p = proposal(
                50 + i as u8,
                &base,
                Change::Replace {
                    outgoing: others[i],
                    incoming: 4,
                },
            );
            let auth = approve(&p);
            (g.prepare(p, &auth).unwrap(), auth)
        };
        let (left, a) = make(0);
        let (right, b) = make(1);
        assert_ne!(left.target(), right.target());
        assert_eq!(
            g.prepare(left.proposal().clone(), &b).err(),
            Some(Error::NotApproved)
        );
        let (x, y) = timeout(Duration::from_secs(16), async {
            loop {
                let results = tokio::join!(g.activate(&left, &a), g.activate(&right, &b));
                if results != (Err(Error::NotCaughtUp), Err(Error::NotCaughtUp)) {
                    return results;
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        let (winning, losing, result) = match (x, y) {
            (Ok(done), Err(_)) => (&left, &right, done),
            (Err(_), Ok(done)) => (&right, &left, done),
            other => panic!("expected exactly one winner, got {other:?}"),
        };
        let installed = lab
            .observed(id, |o| o.configuration.epoch == result.activation)
            .await;
        assert_eq!(
            winning.observe(&installed.configuration),
            Resolution::TargetObserved
        );
        assert_eq!(
            losing.observe(&installed.configuration),
            Resolution::Different
        );
        assert_eq!(
            installed.configuration.voters,
            vec![winning.target().voters.clone()]
        );
        assert_eq!(g.activate(&left, &a).await, Err(Error::Stale));
        assert_eq!(g.activate(&right, &b).await, Err(Error::Stale));
        lab.all_applied(&installed).await;
        assert!(matches!(g.submit(join()).await, Ok(Response::Applied(_))));
        lab.stop_all().await;
    })
    .await
    .expect("concurrent seat trial deadline");
}
