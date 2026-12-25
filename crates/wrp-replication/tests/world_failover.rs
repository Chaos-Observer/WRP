//! In-process RPC routing with real OpenRaft tasks and independent SQLite stores.
//! This harness supplies no physical network or peer-authentication evidence.
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};
use openraft::raft::linearizable_read::LinearizerOption;
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::{BasicNode, OptionalSend, Raft};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_replication::{store::Store, Request, Response, Snapshot, TypeConfig, Vote};
use wrp_world::{Command, Decision, World};
type Node = Raft<TypeConfig, Store>;
#[derive(Default)]
struct Routes {
    nodes: BTreeMap<u64, Node>,
    blocked: BTreeSet<(u64, u64)>,
}
#[derive(Clone)]
struct Network {
    source: u64,
    target: u64,
    routes: Arc<Mutex<Routes>>,
}
fn unreachable(error: impl ToString) -> RPCError<TypeConfig> {
    RPCError::Unreachable(Unreachable::from_string(error))
}
impl Network {
    fn peer(&self) -> Result<Node, RPCError<TypeConfig>> {
        let routes = self.routes.lock().unwrap();
        if routes.blocked.contains(&(self.source, self.target)) {
            return Err(unreachable("partition"));
        }
        routes
            .nodes
            .get(&self.target)
            .cloned()
            .ok_or_else(|| unreachable("stopped peer"))
    }
}
impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Self;
    async fn new_client(&mut self, target: u64, _node: &BasicNode) -> Self {
        Self {
            target,
            ..self.clone()
        }
    }
}
impl RaftNetworkV2<TypeConfig> for Network {
    type SnapshotData = Vec<u8>;
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        timeout(option.soft_ttl(), self.peer()?.append_entries(rpc))
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }
    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        timeout(option.soft_ttl(), self.peer()?.vote(rpc))
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }
    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        timeout(option.soft_ttl(), self.peer()?.pre_vote(rpc))
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }
    async fn full_snapshot(
        &mut self,
        vote: Vote,
        snapshot: Snapshot,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let peer = self.peer()?;
        tokio::select! {
            closed=cancel=>Err(StreamingError::Closed(closed)),
            result=timeout(option.soft_ttl(),peer.install_full_snapshot(vote,snapshot))=>result.map_err(unreachable)?.map_err(|e|unreachable(e).into()),
        }
    }
    async fn transfer_leader(
        &mut self,
        request: TransferLeaderRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RPCError<TypeConfig>> {
        timeout(
            option.soft_ttl(),
            self.peer()?.handle_transfer_leader(request),
        )
        .await
        .map_err(unreachable)?
        .map_err(unreachable)
    }
}
async fn start(id: u64, path: &std::path::Path, routes: &Arc<Mutex<Routes>>) -> (Node, Store) {
    let store = Store::open(path).unwrap();
    let config = openraft::Config {
        heartbeat_interval: 40,
        election_timeout_min: 180,
        election_timeout_max: 360,
        enable_pre_vote: Some(true),
        ..Default::default()
    }
    .validate()
    .unwrap();
    let network = Network {
        source: id,
        target: id,
        routes: routes.clone(),
    };
    let node = Raft::new(id, Arc::new(config), network, store.clone(), store.clone())
        .await
        .unwrap();
    routes.lock().unwrap().nodes.insert(id, node.clone());
    (node, store)
}
async fn leader(nodes: &BTreeMap<u64, Node>, allowed: &[u64]) -> u64 {
    timeout(Duration::from_secs(15), async {
        loop {
            for id in allowed {
                if nodes[id].is_leader()
                    && nodes[id]
                        .ensure_linearizable(LinearizerOption::new(Some(Duration::ZERO), true))
                        .await
                        .is_ok()
                {
                    return *id;
                }
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("majority did not elect leader")
}
async fn write(node: &Node, request: Request) -> Response {
    timeout(Duration::from_secs(8), node.client_write(request))
        .await
        .unwrap()
        .unwrap()
        .data
}
fn join(actor: u8, op: u8) -> Request {
    Request::Admit {
        actor: IdentityId([actor; 32]),
        operation: OperationId([op; 16]),
        command: Command::Join,
    }
}
async fn converge(stores: &BTreeMap<u64, Store>, expected: &World) {
    timeout(Duration::from_secs(15), async {
        loop {
            let mut equal = true;
            for store in stores.values() {
                if store.local_world().await.unwrap() != *expected {
                    equal = false;
                    break;
                }
            }
            if equal {
                break;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("world replicas did not converge");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn majority_failover_minority_fencing_and_full_restart_preserve_world() {
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::TempDir::new().unwrap();
        let routes = Arc::new(Mutex::new(Routes::default()));
        let mut nodes = BTreeMap::new();
        let mut stores = BTreeMap::new();
        for id in 1..=3 {
            let (node, store) = start(id, &dir.path().join(format!("node-{id}.db")), &routes).await;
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
        let original = leader(&nodes, &[1, 2, 3]).await;
        assert!(matches!(
            write(&nodes[&original], join(1, 1)).await,
            Response::Applied(Decision {
                revision: 1,
                replayed: false,
                ..
            })
        ));
        let accepted = stores[&original].local_world().await.unwrap();
        converge(&stores, &accepted).await;
        // Symmetric cut isolates the old leader. Its state remains readable locally,
        // but neither its new mutation nor its authoritative read may succeed.
        {
            let mut r = routes.lock().unwrap();
            for id in 1..=3 {
                if id != original {
                    r.blocked.insert((id, original));
                    r.blocked.insert((original, id));
                }
            }
        }
        let old = nodes[&original].clone();
        let pending = tokio::spawn(async move {
            timeout(Duration::from_secs(2), old.client_write(join(9, 9))).await
        });
        let majority: Vec<_> = (1..=3).filter(|id| *id != original).collect();
        let replacement = leader(&nodes, &majority).await;
        assert_ne!(replacement, original);
        assert!(!matches!(pending.await.unwrap(), Ok(Ok(_))));
        assert!(!matches!(
            timeout(
                Duration::from_secs(1),
                nodes[&original]
                    .ensure_linearizable(LinearizerOption::new(Some(Duration::ZERO), true))
            )
            .await,
            Ok(Ok(_))
        ));
        assert!(matches!(
            write(&nodes[&replacement], join(1, 1)).await,
            Response::Applied(Decision {
                revision: 1,
                replayed: true,
                ..
            })
        ));
        assert!(matches!(
            write(&nodes[&replacement], join(2, 1)).await,
            Response::Applied(Decision {
                revision: 2,
                replayed: false,
                ..
            })
        ));
        write(&nodes[&replacement], Request::TickTo(33)).await;
        let expected = stores[&replacement].local_world().await.unwrap();
        assert!(expected.player(IdentityId([9; 32])).is_none());
        routes.lock().unwrap().blocked.clear();
        converge(&stores, &expected).await;
        // Stop all Raft tasks and release every SQLite handle before reopening.
        for node in nodes.values() {
            node.shutdown().await.unwrap();
        }
        routes.lock().unwrap().nodes.clear();
        nodes.clear();
        stores.clear();
        for id in 1..=3 {
            let (node, store) = start(id, &dir.path().join(format!("node-{id}.db")), &routes).await;
            nodes.insert(id, node);
            stores.insert(id, store);
        }
        let restarted = leader(&nodes, &[1, 2, 3]).await;
        converge(&stores, &expected).await;
        assert!(matches!(
            write(&nodes[&restarted], join(1, 1)).await,
            Response::Applied(Decision {
                revision: 1,
                replayed: true,
                ..
            })
        ));
        assert!(matches!(
            write(&nodes[&restarted], join(3, 1)).await,
            Response::Applied(Decision {
                revision: 3,
                replayed: false,
                ..
            })
        ));
        let final_state = stores[&restarted].local_world().await.unwrap();
        converge(&stores, &final_state).await;
        assert_eq!(final_state.tick(), 33);
        assert_eq!(final_state.players().count(), 3);
        // No voter is left running after the test, even in the shared router.
        for node in nodes.values() {
            node.shutdown().await.unwrap();
        }
        routes.lock().unwrap().nodes.clear();
    })
    .await
    .unwrap();
}
