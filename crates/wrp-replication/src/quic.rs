//! Explicit-enrollment replica RPCs. Separate from person/client commands.
//! Callers construct TLS endpoints using the established WRP transport adapter.
//! No discovery, dynamic membership authorization or global reachability implied.
mod committed;
pub use committed::{read_committed, Committed};
pub mod membership;

use crate::application::{Application, WorldApplication};
use crate::store::ApplicationStore;
use crate::*;
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, StreamAppendResult,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::vote::RaftLeaderId;
use openraft::{BasicNode, OptionalSend, Raft};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::marker::PhantomData;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use wrp_protocol::NodeId;
use wrp_transport_quic::{connect, PeerPins};

pub const PROFILE: &str = "wrp-raft-quic-alpha/2";
pub const MAX_RPC_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RPC_ENTRIES: usize = 64;
pub type ApplicationNode<A> = Raft<ApplicationConfig<A>, ApplicationStore<A>>;
pub type Node = ApplicationNode<WorldApplication>;
#[derive(Clone, Debug)]
pub struct Peer {
    pub id: u64,
    pub certificate: NodeId,
    pub address: SocketAddr,
    pub server_name: String,
}
#[derive(Clone)]
pub struct ApplicationNetwork<A: Application> {
    application: PhantomData<A>,
    source: u64,
    target: u64,
    cluster: [u8; 32],
    policy: [u8; 32],
    endpoint: quinn::Endpoint,
    peers: Arc<BTreeMap<u64, Peer>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    profile: String,
    cluster: [u8; 32],
    policy: [u8; 32],
    from: u64,
    to: u64,
    request: [u8; 16],
    body: T,
}
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
enum RequestRpc<A: Application> {
    Append(AppendEntriesRequest<ApplicationConfig<A>>),
    Vote(VoteRequest<ApplicationConfig<A>>),
    PreVote(VoteRequest<ApplicationConfig<A>>),
    Snapshot {
        vote: Vote,
        meta: Meta,
        data: Vec<u8>,
    },
    Transfer(TransferLeaderRequest<ApplicationConfig<A>>),
}
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
enum ReplyRpc<A: Application> {
    Append(StreamAppendResult<ApplicationConfig<A>>),
    Vote(VoteResponse<ApplicationConfig<A>>),
    Snapshot(SnapshotResponse<ApplicationConfig<A>>),
    Transfer(TransferLeaderResponse<ApplicationConfig<A>>),
    Unavailable,
}
fn policy_digest(
    application: &str,
    peers: &BTreeMap<u64, Peer>,
    clients: &BTreeMap<NodeId, IdentityId>,
) -> io::Result<[u8; 32]> {
    #[derive(Serialize)]
    struct Policy<'a> {
        profile: &'static str,
        application: &'a str,
        voters: Vec<(u64, NodeId)>,
        clients: Vec<(NodeId, IdentityId)>,
    }
    let bytes = encode(&Policy {
        profile: "wrp-static-enrollment/1",
        application,
        voters: peers
            .values()
            .map(|peer| (peer.id, peer.certificate))
            .collect(),
        clients: clients
            .iter()
            .map(|(certificate, actor)| (*certificate, *actor))
            .collect(),
    })?;
    Ok(Sha256::digest(bytes).into())
}
fn unreachable<A: Application>(error: impl ToString) -> RPCError<ApplicationConfig<A>> {
    RPCError::Unreachable(Unreachable::from_string(error))
}
fn valid_sender<A: Application>(rpc: &RequestRpc<A>, sender: u64) -> bool {
    let vote = match rpc {
        RequestRpc::Append(r) => &r.vote,
        RequestRpc::Vote(r) | RequestRpc::PreVote(r) => &r.vote,
        RequestRpc::Snapshot { vote, .. } => vote,
        RequestRpc::Transfer(r) => r.from_leader(),
    };
    *vote.leader_id().node_id() == sender
}
impl<A: Application> ApplicationNetwork<A> {
    pub fn new(
        source: u64,
        cluster: [u8; 32],
        endpoint: quinn::Endpoint,
        peers: Vec<Peer>,
    ) -> io::Result<Self> {
        if peers.is_empty() || peers.len() > 64 || source == 0 {
            return Err(invalid("replica enrollment budget"));
        }
        let mut map = BTreeMap::new();
        let mut pins = BTreeSet::new();
        for peer in peers {
            if peer.id == 0
                || peer.server_name.is_empty()
                || peer.server_name.len() > 253
                || !pins.insert(peer.certificate)
                || map.insert(peer.id, peer).is_some()
            {
                return Err(invalid("invalid or duplicate replica enrollment"));
            }
        }
        if !map.contains_key(&source) {
            return Err(invalid("local replica is not enrolled"));
        }
        let policy = policy_digest("wrp-raw-replication/1", &map, &BTreeMap::new())?;
        Ok(Self {
            application: PhantomData,
            policy,
            source,
            target: source,
            cluster,
            endpoint,
            peers: Arc::new(map),
        })
    }
    /// A user-facing host must bind its application and complete user mapping.
    /// Endpoint locations are excluded because they do not confer authority.
    pub fn with_application_policy(
        mut self,
        application: &str,
        clients: &BTreeMap<NodeId, IdentityId>,
    ) -> io::Result<Self> {
        if application.is_empty()
            || application.len() > 128
            || clients.is_empty()
            || clients.len() > 64
            || self
                .peers
                .values()
                .any(|peer| clients.contains_key(&peer.certificate))
        {
            return Err(invalid("invalid static application enrollment"));
        }
        self.policy = policy_digest(application, &self.peers, clients)?;
        Ok(self)
    }
    /// Bind canonical application governance into a separately versioned static
    /// policy. The caller must invoke this after with_application_policy and use
    /// the same bounded canonical bytes for every enrolled voter.
    pub fn with_governance_policy(mut self, bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(invalid("governance policy budget"));
        }
        self.policy =
            Sha256::digest(encode(&("wrp-static-governance/1", self.policy, bytes))?).into();
        Ok(self)
    }
    pub fn policy_id(&self) -> [u8; 32] {
        self.policy
    }
    /// Start a durably bound member. The same member id must never be reused
    /// with empty state in an already formed cluster. Initialize once elsewhere.
    pub async fn start(
        &self,
        config: Arc<openraft::Config>,
        store: ApplicationStore<A>,
    ) -> io::Result<ApplicationNode<A>> {
        if config.max_payload_entries > MAX_RPC_ENTRIES as u64 {
            return Err(invalid("Raft append configuration exceeds wire budget"));
        }
        store.bind_member(self.cluster, self.source).await?;
        store.bind_policy(self.policy).await?;
        Raft::new(self.source, config, self.clone(), store.clone(), store)
            .await
            .map_err(io_error)
    }
    async fn exchange(
        &self,
        body: RequestRpc<A>,
        budget: Duration,
    ) -> Result<ReplyRpc<A>, RPCError<ApplicationConfig<A>>> {
        let peer = self
            .peers
            .get(&self.target)
            .ok_or_else(|| unreachable::<A>("replica not enrolled"))?;
        if !valid_sender::<A>(&body, self.source) {
            return Err(unreachable::<A>("local RPC source binding"));
        }
        let pins = PeerPins::new([peer.certificate]).map_err(unreachable::<A>)?;
        let mut request = [0; 16];
        getrandom::getrandom(&mut request)
            .map_err(|e| unreachable::<A>(format!("request randomness failed {e}")))?;
        let envelope = Envelope {
            profile: A::REPLICATION_PROFILE.into(),
            cluster: self.cluster,
            policy: self.policy,
            from: self.source,
            to: self.target,
            request,
            body,
        };
        let bytes = encode(&envelope).map_err(unreachable::<A>)?;
        if bytes.len() > MAX_RPC_BYTES {
            return Err(unreachable::<A>("replica RPC budget"));
        }
        timeout(budget, async {
            let connection = connect(&self.endpoint, peer.address, &peer.server_name, &pins)
                .await
                .map_err(unreachable::<A>)?;
            let result = async {
                let (mut send, mut recv) = connection.open_bi().await.map_err(unreachable::<A>)?;
                send.write_all(&bytes).await.map_err(unreachable::<A>)?;
                send.finish().map_err(unreachable::<A>)?;
                let bytes = recv
                    .read_to_end(MAX_RPC_BYTES)
                    .await
                    .map_err(unreachable::<A>)?;
                let reply: Envelope<ReplyRpc<A>> = decode(&bytes).map_err(unreachable::<A>)?;
                if reply.profile != A::REPLICATION_PROFILE
                    || reply.cluster != self.cluster
                    || reply.policy != self.policy
                    || reply.from != self.target
                    || reply.to != self.source
                    || reply.request != request
                {
                    return Err(unreachable::<A>("replica response binding"));
                }
                Ok(reply.body)
            }
            .await;
            connection.close(0_u32.into(), b"replica RPC complete");
            result
        })
        .await
        .map_err(unreachable::<A>)?
    }
    /// Bounded replica-only listener. Dropping this future or aborting its task cancels
    /// child tasks through JoinSet. Close the endpoint for graceful shutdown.
    pub async fn serve(&self, node: ApplicationNode<A>) -> io::Result<()> {
        if *node.node_id() != self.source {
            return Err(invalid("raft/listener identity mismatch"));
        }
        let pins = PeerPins::new(self.peers.values().map(|p| p.certificate)).map_err(io_error)?;
        let admission = Arc::new(Semaphore::new(16));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                incoming=self.endpoint.accept()=>{
                    let Some(incoming)=incoming else {break};
                    let Ok(permit)=admission.clone().try_acquire_owned() else {incoming.refuse();continue};
                    let this=self.clone();let node=node.clone();let pins=pins.clone();
                    tasks.spawn(async move {
                        let _permit=permit;
                        let result=timeout(Duration::from_secs(5),async {
                            let connection=incoming.await.map_err(io_error)?;
                            let result=this.receive(&node,&pins,&connection).await;
                            connection.close(0_u32.into(),b"replica session ended");result
                        }).await;
                        let _=result;
                    });
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
    async fn receive(
        &self,
        node: &ApplicationNode<A>,
        pins: &PeerPins,
        connection: &quinn::Connection,
    ) -> io::Result<()> {
        let certificate = pins.verify(connection).map_err(io_error)?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(io_error)?;
        let bytes = recv.read_to_end(MAX_RPC_BYTES).await.map_err(io_error)?;
        let envelope: Envelope<RequestRpc<A>> = decode(&bytes)?;
        let peer = self
            .peers
            .get(&envelope.from)
            .ok_or_else(|| invalid("unenrolled replica"))?;
        if envelope.profile != A::REPLICATION_PROFILE
            || envelope.cluster != self.cluster
            || envelope.policy != self.policy
            || envelope.to != self.source
            || envelope.from == self.source
            || peer.certificate != certificate
            || !valid_sender::<A>(&envelope.body, envelope.from)
        {
            return Err(invalid("replica request binding"));
        }
        let body = match envelope.body {
            RequestRpc::Append(request) => {
                if request.entries.len() > MAX_RPC_ENTRIES {
                    return Err(invalid("append entry budget"));
                }
                match node.append_entries(request).await {
                    Ok(r) => ReplyRpc::Append(r.map_err(Into::into)),
                    Err(_) => ReplyRpc::Unavailable,
                }
            }
            RequestRpc::Vote(request) => match node.vote(request).await {
                Ok(r) => ReplyRpc::Vote(r),
                Err(_) => ReplyRpc::Unavailable,
            },
            RequestRpc::PreVote(request) => match node.pre_vote(request).await {
                Ok(r) => ReplyRpc::Vote(r),
                Err(_) => ReplyRpc::Unavailable,
            },
            RequestRpc::Snapshot { vote, meta, data } => match node
                .install_full_snapshot(
                    vote,
                    Snapshot {
                        meta,
                        snapshot: data,
                    },
                )
                .await
            {
                Ok(r) => ReplyRpc::Snapshot(r),
                Err(_) => ReplyRpc::Unavailable,
            },
            RequestRpc::Transfer(request) => match node.handle_transfer_leader(request).await {
                Ok(r) => ReplyRpc::Transfer(r),
                Err(_) => ReplyRpc::Unavailable,
            },
        };
        let reply = Envelope {
            profile: A::REPLICATION_PROFILE.into(),
            cluster: self.cluster,
            policy: self.policy,
            from: self.source,
            to: envelope.from,
            request: envelope.request,
            body,
        };
        let bytes = encode(&reply)?;
        if bytes.len() > MAX_RPC_BYTES {
            return Err(invalid("response budget"));
        }
        send.write_all(&bytes).await.map_err(io_error)?;
        send.finish().map_err(io_error)?;
        // Keep the connection alive until the initiator has consumed its reply.
        let _ = timeout(Duration::from_secs(1), send.stopped()).await;
        Ok(())
    }
}
impl<A: Application> RaftNetworkFactory<ApplicationConfig<A>> for ApplicationNetwork<A> {
    type Network = Self;
    async fn new_client(&mut self, target: u64, _node: &BasicNode) -> Self {
        Self {
            target,
            ..self.clone()
        }
    }
}
impl<A: Application> RaftNetworkV2<ApplicationConfig<A>> for ApplicationNetwork<A> {
    type SnapshotData = Vec<u8>;
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<ApplicationConfig<A>>,
        option: RPCOption,
    ) -> Result<AppendResult<ApplicationConfig<A>>, RPCError<ApplicationConfig<A>>> {
        if rpc.entries.len() > MAX_RPC_ENTRIES {
            return Err(unreachable::<A>("append entry budget"));
        }
        match self
            .exchange(RequestRpc::Append(rpc), option.soft_ttl())
            .await?
        {
            ReplyRpc::Append(r) => Ok(r.map_err(Into::into)),
            _ => Err(unreachable::<A>("append RPC failed")),
        }
    }
    async fn vote(
        &mut self,
        rpc: VoteRequest<ApplicationConfig<A>>,
        option: RPCOption,
    ) -> Result<VoteResponse<ApplicationConfig<A>>, RPCError<ApplicationConfig<A>>> {
        match self
            .exchange(RequestRpc::Vote(rpc), option.soft_ttl())
            .await?
        {
            ReplyRpc::Vote(r) => Ok(r),
            _ => Err(unreachable::<A>("vote RPC failed")),
        }
    }
    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<ApplicationConfig<A>>,
        option: RPCOption,
    ) -> Result<VoteResponse<ApplicationConfig<A>>, RPCError<ApplicationConfig<A>>> {
        match self
            .exchange(RequestRpc::PreVote(rpc), option.soft_ttl())
            .await?
        {
            ReplyRpc::Vote(r) => Ok(r),
            _ => Err(unreachable::<A>("pre-vote RPC failed")),
        }
    }
    async fn full_snapshot(
        &mut self,
        vote: Vote,
        snapshot: Snapshot,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<ApplicationConfig<A>>, StreamingError<ApplicationConfig<A>>> {
        tokio::select! {
            closed=cancel=>Err(StreamingError::Closed(closed)),
            reply=self.exchange(RequestRpc::Snapshot{vote,meta:snapshot.meta,data:snapshot.snapshot},option.soft_ttl())=>match reply? {ReplyRpc::Snapshot(r)=>Ok(r),_=>Err(unreachable::<A>("snapshot RPC failed").into())},
        }
    }
    async fn transfer_leader(
        &mut self,
        rpc: TransferLeaderRequest<ApplicationConfig<A>>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<ApplicationConfig<A>>, RPCError<ApplicationConfig<A>>> {
        match self
            .exchange(RequestRpc::Transfer(rpc), option.soft_ttl())
            .await?
        {
            ReplyRpc::Transfer(r) => Ok(r),
            _ => Err(unreachable::<A>("transfer RPC failed")),
        }
    }
}

pub type Network = ApplicationNetwork<WorldApplication>;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    use openraft::RaftLogReader;
    use rustls::{
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
        RootCertStore,
    };
    use tokio::time::sleep;
    use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint};
    struct Cert {
        der: CertificateDer<'static>,
        key: Vec<u8>,
    }
    impl Cert {
        fn new() -> Self {
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            Self {
                der: cert.der().clone(),
                key: key_pair.serialize_der(),
            }
        }
        fn key(&self) -> rustls::pki_types::PrivateKeyDer<'static> {
            PrivatePkcs8KeyDer::from(self.key.clone()).into()
        }
    }
    fn roots(certs: &[Cert]) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots.add(cert.der.clone()).unwrap();
        }
        roots
    }
    fn make_config() -> Arc<openraft::Config> {
        Arc::new(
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
        )
    }
    async fn find_leader(nodes: &BTreeMap<u64, Node>, allowed: &[u64]) -> u64 {
        timeout(Duration::from_secs(20), async {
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
    async fn write(node: &Node, r: Request) -> Response {
        timeout(Duration::from_secs(10), node.client_write(r))
            .await
            .unwrap()
            .unwrap()
            .data
    }
    fn join(n: u8) -> Request {
        Request::Admit {
            actor: IdentityId([n; 32]),
            operation: OperationId([1; 16]),
            command: wrp_world::Command::Join,
        }
    }
    #[test]
    fn static_policy_covers_authority_while_route_changes_preserve_it() {
        let peers = BTreeMap::from([
            (
                1,
                Peer {
                    id: 1,
                    certificate: NodeId([1; 32]),
                    address: "[::1]:4001".parse().unwrap(),
                    server_name: "one.example".into(),
                },
            ),
            (
                2,
                Peer {
                    id: 2,
                    certificate: NodeId([2; 32]),
                    address: "[::1]:4002".parse().unwrap(),
                    server_name: "two.example".into(),
                },
            ),
        ]);
        let clients = BTreeMap::from([(NodeId([3; 32]), IdentityId([4; 32]))]);
        let original = policy_digest("world/1", &peers, &clients).unwrap();
        let reordered = peers.iter().rev().map(|(id, p)| (*id, p.clone())).collect();
        assert_eq!(
            policy_digest("world/1", &reordered, &clients).unwrap(),
            original
        );
        let mut routes = peers.clone();
        routes.get_mut(&1).unwrap().address = "127.0.0.1:5001".parse().unwrap();
        routes.get_mut(&1).unwrap().server_name = "new.example".into();
        assert_eq!(
            policy_digest("world/1", &routes, &clients).unwrap(),
            original
        );
        let changed_actor = BTreeMap::from([(NodeId([3; 32]), IdentityId([5; 32]))]);
        assert_ne!(
            policy_digest("world/1", &peers, &changed_actor).unwrap(),
            original
        );
        assert_ne!(
            policy_digest("world/2", &peers, &clients).unwrap(),
            original
        );
        let mut changed_voter = peers.clone();
        changed_voter.get_mut(&1).unwrap().certificate = NodeId([9; 32]);
        assert_ne!(
            policy_digest("world/1", &changed_voter, &clients).unwrap(),
            original
        );
        changed_voter.remove(&1);
        assert_ne!(
            policy_digest("world/1", &changed_voter, &clients).unwrap(),
            original
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn real_ipv6_mutual_tls_replication_snapshot_catchup_and_leader_loss() {
        timeout(Duration::from_secs(100), async {
            let dir = tempfile::TempDir::new().unwrap();
            let certs: Vec<_> = (0..3).map(|_| Cert::new()).collect();
            let mut servers = Vec::new();
            let mut clients = Vec::new();
            for cert in &certs {
                servers.push(
                    server_endpoint(
                        "[::1]:0".parse().unwrap(),
                        vec![cert.der.clone()],
                        cert.key(),
                        roots(&certs),
                    )
                    .unwrap(),
                );
                clients.push(
                    client_endpoint(
                        "[::1]:0".parse().unwrap(),
                        vec![cert.der.clone()],
                        cert.key(),
                        roots(&certs),
                    )
                    .unwrap(),
                );
            }
            let peers: Vec<_> = certs
                .iter()
                .enumerate()
                .map(|(i, c)| Peer {
                    id: i as u64 + 1,
                    certificate: certificate_id(&c.der),
                    address: servers[i].local_addr().unwrap(),
                    server_name: "localhost".into(),
                })
                .collect();
            let mut nodes = BTreeMap::new();
            let mut stores = BTreeMap::new();
            let mut tasks = BTreeMap::new();
            for id in 1..=3 {
                let store = Store::open(dir.path().join(format!("replica-{id}.db"))).unwrap();
                let outgoing =
                    Network::new(id, [7; 32], clients[id as usize - 1].clone(), peers.clone())
                        .unwrap();
                let node = outgoing.start(make_config(), store.clone()).await.unwrap();
                let incoming =
                    Network::new(id, [7; 32], servers[id as usize - 1].clone(), peers.clone())
                        .unwrap();
                let serving = node.clone();
                tasks.insert(
                    id,
                    tokio::spawn(async move { incoming.serve(serving).await.unwrap() }),
                );
                nodes.insert(id, node);
                stores.insert(id, store);
            }
            nodes[&1]
                .initialize(BTreeMap::from([
                    (1, BasicNode::default()),
                    (2, BasicNode::default()),
                    (3, BasicNode::default()),
                ]))
                .await
                .unwrap();
            let initial = find_leader(&nodes, &[1, 2, 3]).await;
            assert!(matches!(
                write(&nodes[&initial], join(1)).await,
                Response::Applied(_)
            ));
            // Stop a follower listener while retaining its old applied state.
            let lagging = (1..=3).find(|id| *id != initial).unwrap();
            tasks.remove(&lagging).unwrap().abort();
            for tick in 1..=14 {
                write(&nodes[&initial], Request::TickTo(tick)).await;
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
            let incoming = Network::new(
                lagging,
                [7; 32],
                servers[lagging as usize - 1].clone(),
                peers.clone(),
            )
            .unwrap();
            let serving = nodes[&lagging].clone();
            tasks.insert(
                lagging,
                tokio::spawn(async move { incoming.serve(serving).await.unwrap() }),
            );
            timeout(Duration::from_secs(20), async {
                loop {
                    if stores[&lagging].local_world().await.unwrap().tick() == 14 {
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
            let expected = stores[&initial].local_world().await.unwrap();
            // Loss of the authority process leaves two actual QUIC voters.
            nodes[&initial].shutdown().await.unwrap();
            tasks.remove(&initial).unwrap().abort();
            servers[initial as usize - 1].close(0_u32.into(), b"test leader loss");
            let remaining: Vec<_> = (1..=3).filter(|id| *id != initial).collect();
            let replacement = find_leader(&nodes, &remaining).await;
            assert!(matches!(
                write(&nodes[&replacement], join(1)).await,
                Response::Applied(Decision { replayed: true, .. })
            ));
            assert_eq!(stores[&replacement].local_world().await.unwrap(), expected);
            assert!(matches!(
                write(&nodes[&replacement], join(2)).await,
                Response::Applied(Decision { revision: 2, .. })
            ));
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
    #[tokio::test]
    async fn foreign_cluster_and_forged_candidate_are_rejected_before_raft() {
        let certs = vec![Cert::new(), Cert::new()];
        let server = server_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![certs[1].der.clone()],
            certs[1].key(),
            roots(&certs),
        )
        .unwrap();
        let client = client_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![certs[0].der.clone()],
            certs[0].key(),
            roots(&certs),
        )
        .unwrap();
        let peers = vec![
            Peer {
                id: 1,
                certificate: certificate_id(&certs[0].der),
                address: client.local_addr().unwrap(),
                server_name: "localhost".into(),
            },
            Peer {
                id: 2,
                certificate: certificate_id(&certs[1].der),
                address: server.local_addr().unwrap(),
                server_name: "localhost".into(),
            },
        ];
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path().join("replica.db")).unwrap();
        let network = Network::new(2, [1; 32], server.clone(), peers.clone()).unwrap();
        let node = Raft::new(
            2,
            make_config(),
            network.clone(),
            store.clone(),
            store.clone(),
        )
        .await
        .unwrap();
        let policy = network.policy;
        let serving = node.clone();
        let task = tokio::spawn(async move { network.serve(serving).await.unwrap() });
        let pins = PeerPins::new([certificate_id(&certs[1].der)]).unwrap();
        // Raw, authenticated requests exercise receiver checks without the
        // outbound adapter's own early source check masking a missing guard.
        for (cluster, from, candidate, destination, profile, request_policy) in [
            ([2; 32], 1, 1, 2, PROFILE, policy), // Foreign cluster.
            ([1; 32], 1, 3, 2, PROFILE, policy), // Candidate differs from TLS member.
            ([1; 32], 2, 2, 2, PROFILE, policy), // TLS certificate differs from source.
            ([1; 32], 1, 1, 3, PROFILE, policy), // Wrong destination.
            ([1; 32], 1, 1, 2, "unrecognized-profile", policy),
            ([1; 32], 1, 1, 2, PROFILE, [0; 32]),
        ] {
            let connection = connect(&client, server.local_addr().unwrap(), "localhost", &pins)
                .await
                .unwrap();
            let envelope = Envelope {
                profile: profile.into(),
                cluster,
                policy: request_policy,
                from,
                to: destination,
                request: [8; 16],
                body: RequestRpc::<WorldApplication>::Vote(VoteRequest {
                    vote: Vote::new(2, candidate),
                    last_log_id: None,
                    leadership_transfer_from: None,
                }),
            };
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&encode(&envelope).unwrap()).await.unwrap();
            send.finish().unwrap();
            let response = timeout(Duration::from_secs(3), recv.read_to_end(MAX_RPC_BYTES))
                .await
                .unwrap();
            assert!(response.is_err(), "invalid binding must close the stream");
            connection.close(0_u32.into(), b"negative case complete");
            assert!(!node.is_initialized().await.unwrap());
            assert_eq!(store.clone().read_vote().await.unwrap(), None);
            assert_eq!(store.local_world().await.unwrap(), World::default());
        }
        node.shutdown().await.unwrap();
        task.abort();
        let _ = task.await;
        server.close(0_u32.into(), b"done");
        client.close(0_u32.into(), b"done");
    }
}
