//! One QUIC, policy and SQLite setup for trusted static-voter applications.
//! Legacy import paths are re-exported by the services.
mod governance;
mod services;
use crate::{config, Result, MAX_ENROLLED_PEERS};
pub(crate) use governance::Genesis;
pub use governance::{HostConfig, Member};
use openraft::{BasicNode, Config};
use rustls::RootCertStore;
pub(crate) use services::Registered;
pub use services::{Registration, REGISTRATIONS};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;
use wrp_core::IdentityId;
use wrp_protocol::{NodeId, WorldId};
use wrp_replication::{
    application::{Application, WorldApplication},
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
};
use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint, PeerPins};

use crate::replicated_world::PROFILE;
pub(crate) const WORK_LIMIT: usize = 8;
pub const WORK_TIMEOUT: Duration = Duration::from_secs(3);

pub struct ReplicatedHost<A: Application = WorldApplication> {
    pub(crate) genesis: Genesis,
    pub(crate) enrollment_policy: [u8; 32],
    pub(crate) world: WorldId,
    pub(crate) node_id: NodeId,
    pub(crate) clients: BTreeMap<NodeId, IdentityId>,
    pub(crate) pins: PeerPins,
    pub raft: ApplicationNode<A>,
    pub(crate) store: ApplicationStore<A>,
    pub(crate) admission: Arc<Semaphore>,
}
pub struct Running<A: Application = WorldApplication> {
    pub replica_endpoint: quinn::Endpoint,
    pub client_endpoint: quinn::Endpoint,
    pub replica_network: ApplicationNetwork<A>,
    pub host: Arc<ReplicatedHost<A>>,
    pub members: BTreeMap<u64, BasicNode>,
    pub member: u64,
    pub asset_issuers: Option<Vec<IdentityId>>,
}

/// Validate all enrollment and TLS configuration before opening durable state.
pub async fn open(path: &Path) -> Result<Running> {
    open_for(path).await
}
pub async fn open_alpine(path: &Path) -> Result<Running<wrp_replication::alpine::Alpine>> {
    open_for(path).await
}
pub async fn open_account_region(
    path: &Path,
) -> Result<Running<wrp_replication::account_region::AccountRegion>> {
    open_for(path).await
}
pub async fn open_directory(
    path: &Path,
) -> Result<Running<wrp_replication::directory::Directories>> {
    open_for(path).await
}
pub async fn open_workshop(
    path: &Path,
) -> Result<Running<wrp_replication::workshop::WorkshopApplication>> {
    open_for(path).await
}
pub async fn open_assets(path: &Path) -> Result<Running<wrp_replication::assets::Assets>> {
    open_for(path).await
}
pub async fn open_account_assets(
    path: &Path,
) -> Result<Running<wrp_replication::account_assets::AccountAssets>> {
    open_for(path).await
}
async fn open_for<A: Registered>(path: &Path) -> Result<Running<A>> {
    open_config(path, config::read_config(path)?).await
}
pub(crate) async fn open_config<A: Registered>(
    path: &Path,
    mut c: HostConfig,
) -> Result<Running<A>> {
    // The Rust application type selects the host, database and replication
    // formats as a unit. Operator input may confirm that binding, never replace it.
    let profile = A::REGISTRATION.host_profile;
    if c.host_profile.as_deref().unwrap_or(PROFILE) != profile {
        return Err("world host profile mismatch".into());
    }
    if c.members.len() < 3
        || c.members.len() > 64
        || c.clients.is_empty()
        || c.clients.len() > MAX_ENROLLED_PEERS
    {
        return Err("replicated enrollment count outside alpha budget".into());
    }
    let base = config::base(path);
    let certificate = config::certificate(base, &c.certificate)?;
    let node_id = certificate_id(&certificate);
    let mut replica_roots = RootCertStore::empty();
    let mut peers = Vec::new();
    let mut ids = BTreeSet::new();
    let mut certificates = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for m in c.members.drain(..) {
        let cert = config::certificate(base, &m.certificate)?;
        let pin = certificate_id(&cert);
        if m.id == 0
            || !ids.insert(m.id)
            || !certificates.insert(pin)
            || !addresses.insert(m.address)
            || m.address.port() == 0
            || m.address.ip().is_unspecified()
            || m.address.ip().is_multicast()
            || m.server_name.is_empty()
            || m.server_name.len() > 253
        {
            return Err("invalid or duplicate replica enrollment".into());
        }
        replica_roots.add(cert)?;
        peers.push(Peer {
            id: m.id,
            certificate: pin,
            address: m.address,
            server_name: m.server_name,
        });
    }
    if !peers
        .iter()
        .any(|p| p.id == c.member && p.certificate == node_id)
    {
        return Err("local member certificate is not its enrolled identity".into());
    }
    let mut client_roots = RootCertStore::empty();
    let mut clients = BTreeMap::new();
    for p in c.clients.drain(..) {
        let cert = config::certificate(base, &p.certificate)?;
        let pin = certificate_id(&cert);
        if certificates.contains(&pin) || clients.insert(pin, p.actor).is_some() {
            return Err("client and voter certificates must have disjoint enrollments".into());
        }
        client_roots.add(cert)?;
    }
    let genesis = Genesis::validate(&mut c, profile, base, &clients)?;
    let policy = genesis.policy()?;
    let replica_endpoint = server_endpoint(
        c.replica_bind,
        vec![certificate.clone()],
        config::private_key(base, &c.private_key)?,
        replica_roots.clone(),
    )?;
    let outbound_bind = SocketAddr::new(
        if c.replica_bind.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        },
        0,
    );
    let outbound = client_endpoint(
        outbound_bind,
        vec![certificate.clone()],
        config::private_key(base, &c.private_key)?,
        replica_roots,
    )?;
    let client_endpoint = server_endpoint(
        c.client_bind,
        vec![certificate],
        config::private_key(base, &c.private_key)?,
        client_roots,
    )?;
    let network = |endpoint| -> Result<_> {
        let network = ApplicationNetwork::<A>::new(c.member, c.world.0, endpoint, peers.clone())?
            .with_application_policy(profile, &clients)?;
        Ok(if let Some(bytes) = &policy {
            network.with_governance_policy(bytes)?
        } else {
            network
        })
    };
    let outgoing = network(outbound)?;
    let replica_network = network(replica_endpoint.clone())?;
    let raft_config = Arc::new(
        Config {
            heartbeat_interval: 200,
            election_timeout_min: 1500,
            election_timeout_max: 2500,
            max_payload_entries: 32,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(100),
            max_in_snapshot_log_to_keep: 20,
            purge_batch_size: 10,
            replication_lag_threshold: 50,
            enable_pre_vote: Some(true),
            ..Default::default()
        }
        .validate()?,
    );
    let store = ApplicationStore::<A>::open(base.join(c.database))?;
    let raft = outgoing.start(raft_config, store.clone()).await?;
    let asset_issuers = genesis.issuers().map(<[_]>::to_vec);
    let host = Arc::new(ReplicatedHost {
        enrollment_policy: replica_network.policy_id(),
        world: c.world,
        node_id,
        pins: PeerPins::new(clients.keys().copied())?,
        clients,
        raft,
        store,
        admission: Arc::new(Semaphore::new(WORK_LIMIT)),
        genesis,
    });
    Ok(Running {
        replica_endpoint,
        client_endpoint,
        replica_network,
        host,
        members: ids
            .into_iter()
            .map(|id| (id, BasicNode::default()))
            .collect(),
        member: c.member,
        asset_issuers,
    })
}
