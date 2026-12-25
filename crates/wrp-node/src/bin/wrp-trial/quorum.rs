//! Ephemeral, fixed, mutually authenticated replication only on loopback.
//! Each trial domain owns different certificates, databases and elections.
//! Host admission remains in-process. No client RPC or global coordinator.
use openraft::{
    errors::{ClientWriteError, RaftError},
    raft::ReadPolicy,
    BasicNode,
};
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};
use wrp_core::IdentityId;
use wrp_node::Result;
use wrp_protocol::NodeId;
use wrp_replication::{
    application::Application,
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
};
use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};

const DEADLINE: Duration = Duration::from_secs(25);

struct Member<A: Application> {
    node: ApplicationNode<A>,
    store: ApplicationStore<A>,
    incoming: quinn::Endpoint,
    outgoing: quinn::Endpoint,
    serving: JoinHandle<std::io::Result<()>>,
}
impl<A: Application> Member<A> {
    async fn stop(&self) -> Result<()> {
        self.incoming.close(0u32.into(), b"local trial stop");
        self.outgoing.close(0u32.into(), b"local trial stop");
        self.serving.abort();
        self.node.shutdown().await.map_err(|_| "shutdown_failed")?;
        Ok(())
    }
}
impl<A: Application> Drop for Member<A> {
    fn drop(&mut self) {
        self.incoming.close(0u32.into(), b"local trial exit");
        self.outgoing.close(0u32.into(), b"local trial exit");
        self.serving.abort();
    }
}

struct Quorum<A: Application> {
    members: BTreeMap<u64, Member<A>>,
    root: PathBuf,
}

impl<A: Application> Quorum<A> {
    async fn start(bind: SocketAddr, cluster: [u8; 32], root: PathBuf) -> Result<Self> {
        if !bind.ip().is_loopback() || bind.port() != 0 {
            return Err("loopback_required".into());
        }
        std::fs::create_dir(&root)?;
        let mut roots = RootCertStore::empty();
        let mut identities = Vec::new();
        for _ in 0..3 {
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
            roots.add(cert.der().clone())?;
            identities.push((cert.der().clone(), key_pair.serialize_der()));
        }
        let mut peers = Vec::new();
        let mut endpoints = Vec::new();
        for (i, (cert, key)) in identities.into_iter().enumerate() {
            let incoming = server_endpoint(
                bind,
                vec![cert.clone()],
                PrivatePkcs8KeyDer::from(key.clone()).into(),
                roots.clone(),
            )?;
            let outgoing = client_endpoint(
                bind,
                vec![cert.clone()],
                PrivatePkcs8KeyDer::from(key).into(),
                roots.clone(),
            )?;
            let id = i as u64 + 1;
            peers.push(Peer {
                id,
                certificate: certificate_id(&cert),
                address: incoming.local_addr()?,
                server_name: "localhost".into(),
            });
            endpoints.push((id, incoming, outgoing));
        }
        let config = Arc::new(
            openraft::Config {
                heartbeat_interval: 150,
                election_timeout_min: 1000,
                election_timeout_max: 1800,
                max_payload_entries: 32,
                enable_pre_vote: Some(true),
                ..Default::default()
            }
            .validate()
            .map_err(|_| "invalid_trial_config")?,
        );
        // No client endpoint is opened. Bind an explicit synthetic ingress
        // policy to replication so independently restarted stores agree.
        let enrollment = BTreeMap::from([(NodeId([91; 32]), IdentityId([1; 32]))]);
        let mut members = BTreeMap::new();
        for (id, incoming, outgoing) in endpoints {
            let network = |endpoint| {
                ApplicationNetwork::<A>::new(id, cluster, endpoint, peers.clone())?
                    .with_application_policy(A::PROFILE, &enrollment)
            };
            let store = ApplicationStore::<A>::open(root.join(format!("{id}.db")))?;
            let listener = network(incoming.clone())?;
            let node = network(outgoing.clone())?
                .start(config.clone(), store.clone())
                .await?;
            let service = node.clone();
            let serving = tokio::spawn(async move { listener.serve(service).await });
            members.insert(
                id,
                Member {
                    node,
                    store,
                    incoming,
                    outgoing,
                    serving,
                },
            );
        }
        let voters = (1..=3)
            .map(|id| (id, BasicNode::default()))
            .collect::<BTreeMap<_, _>>();
        members[&1]
            .node
            .initialize(voters)
            .await
            .map_err(|_| "initialize_failed")?;
        let quorum = Self { members, root };
        quorum.leader().await?;
        Ok(quorum)
    }

    async fn leader(&self) -> Result<u64> {
        timeout(DEADLINE, async {
            loop {
                for (id, m) in &self.members {
                    if m.serving.is_finished() {
                        return Err("listener_stopped".into());
                    }
                    if m.node.is_leader()
                        && m.node
                            .ensure_linearizable(ReadPolicy::ReadIndex)
                            .await
                            .is_ok()
                    {
                        return Ok(*id);
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .map_err(|_| "read_barrier_timeout")?
    }
    async fn read(&self) -> Result<A::State> {
        let id = self.leader().await?;
        Ok(self.members[&id].store.local_state().await?)
    }
    async fn propose(&self, request: A::Request) -> Result<A::Response> {
        timeout(DEADLINE, async {
            loop {
                let id = self.leader().await?;
                match self.members[&id].node.client_write(request.clone()).await {
                    Ok(reply) => return Ok(reply.data),
                    // This is the only explicit pre-admission redirect. A
                    // timeout or other unknown result cannot be resubmitted.
                    Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {}
                    Err(_) => return Err("unconfirmed_write".into()),
                }
            }
        })
        .await
        .map_err(|_| "unconfirmed_write")?
    }
    async fn converge(&self, expected: &A::State) -> Result<()> {
        timeout(DEADLINE, async {
            loop {
                let mut same = true;
                for m in self.members.values() {
                    same &= m.store.local_state().await? == *expected;
                }
                if same {
                    return Ok(());
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .map_err(|_| "replica_divergence")?
    }
    async fn lose_leader(&mut self, expected: &A::State) -> Result<()> {
        self.converge(expected).await?;
        let id = self.leader().await?;
        let former = self.members.remove(&id).ok_or("missing_leader")?;
        former.stop().await?;
        drop(former);
        if &self.read().await? != expected {
            return Err("failover_mismatch".into());
        }
        Ok(())
    }

    async fn finish(mut self, expected: &A::State) -> Result<()> {
        self.converge(expected).await?;
        for (_, member) in std::mem::take(&mut self.members) {
            member.stop().await?;
        }
        // The stopped leader was removed only after applying all
        // earlier writes. No further mutations are expected for that group.
        for id in 1..=3 {
            let reopened = ApplicationStore::<A>::open(self.root.join(format!("{id}.db")))?;
            if reopened.local_state().await? != *expected {
                return Err("reopen_mismatch".into());
            }
        }
        Ok(())
    }
}

/// Same typed application and admitted requests in local and replicated runs.
pub(super) struct Decisions<A: Application> {
    pub state: A::State,
    group: Option<Quorum<A>>,
}
impl<A: Application> Decisions<A> {
    pub async fn open(bind: Option<SocketAddr>, domain: [u8; 32], root: &Path) -> Result<Self> {
        let group = match bind {
            Some(addr) => Some(
                Box::pin(Quorum::start(
                    addr,
                    domain,
                    root.join(format!(
                        "group-{}-{:032x}{:032x}",
                        A::DATABASE_ID,
                        u128::from_be_bytes(domain[..16].try_into().expect("domain prefix")),
                        u128::from_be_bytes(domain[16..].try_into().expect("domain suffix"))
                    )),
                ))
                .await?,
            ),
            None => None,
        };
        Ok(Self {
            group,
            state: A::State::default(),
        })
    }
    pub async fn apply(&mut self, request: A::Request) -> Result<A::Response> {
        let Some(q) = &self.group else {
            return Ok(A::apply(&mut self.state, request));
        };
        let reply = q.propose(request).await?;
        self.refresh().await?;
        Ok(reply)
    }
    pub async fn refresh(&mut self) -> Result<()> {
        if let Some(q) = &self.group {
            let fresh = q.read().await?;
            if !A::extends_history(&fresh, &self.state) {
                return Err("regressed_history".into());
            }
            self.state = fresh;
        }
        Ok(())
    }
    pub async fn replace_leader(&mut self) -> Result<()> {
        if let Some(q) = &mut self.group {
            q.lose_leader(&self.state).await?;
        }
        self.refresh().await
    }
    pub fn checkpoint(&mut self) -> Result<()> {
        let restored = A::decode_checkpoint(&A::encode_checkpoint(&self.state)?)?;
        if restored != self.state {
            return Err("checkpoint_mismatch".into());
        }
        self.state = restored;
        Ok(())
    }
    pub async fn finish(self) -> Result<()> {
        if let Some(q) = self.group {
            q.finish(&self.state).await?;
        }
        Ok(())
    }
}
