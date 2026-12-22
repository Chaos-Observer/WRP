//! Explicit-enrollment crash-fault world service. No portal dependency.
//! Statically configured trusted voters only. No Byzantine fault tolerance.
use crate::{config, validate_world_request, Result, WorldReply, WorldRequest, MAX_ENROLLED_PEERS};
use openraft::{raft::ReadPolicy, BasicNode, Config};
use rustls::RootCertStore;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use wrp_core::IdentityId;
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_replication::{
    application::{Application, WorldApplication},
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
    Request, Response,
};
use wrp_transport_quic::{
    certificate_id, client_endpoint, receive_request, respond, server_endpoint, PeerPins,
};

pub const PROFILE: &str = "helios-raft-host/1";
pub const WORK_TIMEOUT: Duration = Duration::from_secs(3);

/// An operator clock attempt is distinct from a committed logical tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TickAdvance {
    NotLeader,
    Committed { tick: u64 },
    OutcomeUnknown { attempted_tick: u64 },
}
impl TickAdvance {
    pub(crate) fn confirmed(attempted_tick: u64, actual: u64) -> Result<Self> {
        if attempted_tick != actual {
            return Err("logical clock confirmation mismatch".into());
        }
        Ok(Self::Committed { tick: actual })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub id: u64,
    pub certificate: PathBuf,
    pub address: SocketAddr,
    pub server_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    #[serde(default)]
    pub host_profile: Option<String>,
    #[serde(default)]
    pub asset_issuers: Option<Vec<IdentityId>>,
    #[serde(default)]
    pub account_genesis: Option<crate::account_region::Genesis>,
    #[serde(default)]
    pub workshop_genesis: Option<wrp_world::workshop::Genesis>,
    pub member: u64,
    pub world: WorldId,
    pub replica_bind: SocketAddr,
    pub client_bind: SocketAddr,
    pub database: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub members: Vec<Member>,
    pub clients: Vec<config::Enrollment>,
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
    open_for(path, PROFILE).await
}
pub async fn open_alpine(path: &Path) -> Result<Running<wrp_replication::alpine::Alpine>> {
    open_for(path, crate::alpine::PROFILE).await
}
pub async fn open_account_region(
    path: &Path,
) -> Result<Running<wrp_replication::account_region::AccountRegion>> {
    open_for(path, crate::account_region::PROFILE).await
}
pub async fn open_workshop(
    path: &Path,
) -> Result<Running<wrp_replication::workshop::WorkshopApplication>> {
    open_for(path, crate::workshop::PROFILE).await
}
pub async fn open_assets(path: &Path) -> Result<Running<wrp_replication::assets::Assets>> {
    open_for(path, crate::asset_service::PROFILE).await
}
async fn open_for<A: Application>(path: &Path, profile: &str) -> Result<Running<A>> {
    let c: HostConfig = config::read_config(path)?;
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
    let asset_issuers = if profile == crate::asset_service::PROFILE {
        let mut issuers = c
            .asset_issuers
            .clone()
            .ok_or("asset issuer configuration required")?;
        if issuers.is_empty() || issuers.len() > wrp_replication::assets::MAX_ISSUERS {
            return Err("asset issuer configuration budget".into());
        }
        issuers.sort();
        if issuers.windows(2).any(|pair| pair[0] == pair[1])
            || issuers
                .iter()
                .any(|actor| !c.clients.iter().any(|client| client.actor == *actor))
        {
            return Err("asset issuers must be unique enrolled actors".into());
        }
        Some(issuers)
    } else {
        if c.asset_issuers.is_some() {
            return Err("asset governance requires asset profile".into());
        }
        None
    };
    let base = config::base(path);
    let certificate = config::certificate(base, &c.certificate)?;
    let node_id = certificate_id(&certificate);
    let mut replica_roots = RootCertStore::empty();
    let mut peers = Vec::new();
    let mut ids = BTreeSet::new();
    let mut certificates = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for m in c.members {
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
    for p in c.clients {
        let cert = config::certificate(base, &p.certificate)?;
        let pin = certificate_id(&cert);
        if certificates.contains(&pin) || clients.insert(pin, p.actor).is_some() {
            return Err("client and voter certificates must have disjoint enrollments".into());
        }
        client_roots.add(cert)?;
    }
    let genesis = match c.account_genesis {
        Some(config) if profile == crate::account_region::PROFILE => {
            Some(config.validate(c.world, &clients)?)
        }
        Some(_) => return Err("account genesis requires account region profile".into()),
        None => None,
    };
    let workshop_genesis = match (c.workshop_genesis, profile == crate::workshop::PROFILE) {
        (Some(input), true) => Some(crate::workshop::validate_genesis(input, c.world, &clients)?),
        (None, false) => None,
        _ => return Err("workshop genesis and host profile must agree".into()),
    };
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
    let mut outgoing = ApplicationNetwork::<A>::new(c.member, c.world.0, outbound, peers.clone())?
        .with_application_policy(profile, &clients)?;
    let mut replica_network =
        ApplicationNetwork::<A>::new(c.member, c.world.0, replica_endpoint.clone(), peers)?
            .with_application_policy(profile, &clients)?;
    if let Some(issuers) = &asset_issuers {
        let bytes = serde_json::to_vec(&("wrp-asset-issuers/1", issuers))?;
        outgoing = outgoing.with_governance_policy(&bytes)?;
        replica_network = replica_network.with_governance_policy(&bytes)?;
    }
    if let Some(entries) = &genesis {
        let bytes = serde_json::to_vec(&("wrp-account-genesis/1", entries))?;
        outgoing = outgoing.with_governance_policy(&bytes)?;
        replica_network = replica_network.with_governance_policy(&bytes)?;
    }
    if let Some(workshop) = &workshop_genesis {
        // The largest accepted genesis exceeds the raw governance byte cap in
        // JSON. Bind its typed, canonical input with a separate purpose tag.
        let bytes = serde_json::to_vec(&("wrp-workshop-genesis/1", workshop))?;
        let hash = ring::digest::digest(&ring::digest::SHA256, &bytes);
        outgoing = outgoing.with_governance_policy(hash.as_ref())?;
        replica_network = replica_network.with_governance_policy(hash.as_ref())?;
    }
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
    let host = Arc::new(ReplicatedHost {
        enrollment_policy: replica_network.policy_id(),
        world: c.world,
        node_id,
        pins: PeerPins::new(clients.keys().copied())?,
        clients,
        raft,
        store,
        admission: Arc::new(Semaphore::new(8)),
        genesis,
        workshop_genesis,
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

pub struct ReplicatedHost<A: Application = WorldApplication> {
    pub(crate) genesis: Option<Vec<wrp_replication::account_region::Entry>>,
    pub(crate) workshop_genesis: Option<wrp_world::workshop::Genesis>,
    pub(crate) enrollment_policy: [u8; 32],
    pub(crate) world: WorldId,
    pub(crate) node_id: NodeId,
    pub(crate) clients: BTreeMap<NodeId, IdentityId>,
    pub(crate) pins: PeerPins,
    pub raft: ApplicationNode<A>,
    pub(crate) store: ApplicationStore<A>,
    pub(crate) admission: Arc<Semaphore>,
}
impl ReplicatedHost {
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.clients.get(&peer).ok_or("client not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(permit) => match timeout(WORK_TIMEOUT, self.handle(actor, &frame, permit)).await {
                Ok(reply) => reply,
                Err(_) => WorldReply::Unavailable,
            },
            Err(_) => WorldReply::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.kind = if matches!(reply, WorldReply::Unavailable | WorldReply::Rejected(_)) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        header.hop = 0;
        respond(send, &Frame::new(header, serde_json::to_vec(&reply)?)?).await
    }
    async fn handle(
        &self,
        actor: IdentityId,
        frame: &Frame,
        _permit: OwnedSemaphorePermit,
    ) -> WorldReply {
        let request = match validate_world_request(actor, self.world, frame) {
            Ok(request) => request,
            Err(e) => return WorldReply::Rejected(e),
        };
        let proposal = match request {
            WorldRequest::Describe => {
                let mut description = crate::ServiceDescription::single(self.world, actor);
                description.host_profile = PROFILE.into();
                description.enrollment_policy = Some(self.enrollment_policy);
                description.authority = "trusted-raft-cft".into();
                description.member = Some(self.raft.node_id().to_string());
                description.read_policy = "quorum-read-index".into();
                return WorldReply::Description(description);
            }
            WorldRequest::Submit { intent } => Request::Submit(intent),
            WorldRequest::Admit { operation, command } => Request::Admit {
                actor,
                operation,
                command,
            },
            WorldRequest::Snapshot | WorldRequest::Lookup { .. } => {
                // Fresh quorum acknowledgement, then wait for application. Never
                // fall back to a follower-local projection on failure.
                if self
                    .raft
                    .ensure_linearizable(ReadPolicy::ReadIndex)
                    .await
                    .is_err()
                {
                    return WorldReply::Unavailable;
                }
                let state = match self.store.local_world().await {
                    Ok(state) => state,
                    Err(_) => return WorldReply::Unavailable,
                };
                return match request {
                    WorldRequest::Snapshot => WorldReply::Snapshot(state.into()),
                    WorldRequest::Lookup { operation } => {
                        WorldReply::Found(state.lookup(actor, operation).map(Into::into))
                    }
                    _ => unreachable!(),
                };
            }
        };
        match self.raft.client_write(proposal).await {
            Ok(reply) => match reply.data {
                Response::Applied(d) => WorldReply::Applied(d.into()),
                Response::Rejected(e) if e != wrp_world::Error::InvariantViolation => {
                    WorldReply::Rejected(e.into())
                }
                _ => WorldReply::Unavailable,
            },
            Err(_) => WorldReply::Unavailable,
        }
    }
    /// Operator task only. A timed-out proposal has an unknown outcome.
    pub async fn advance_tick(&self) -> Result<TickAdvance> {
        if !self.raft.is_leader() {
            return Ok(TickAdvance::NotLeader);
        }
        let tick = self
            .store
            .local_world()
            .await?
            .tick()
            .checked_add(1)
            .ok_or("logical clock exhausted")?;
        // Leadership can change after the local hint. Raft arbitrates the write.
        match timeout(WORK_TIMEOUT, self.raft.client_write(Request::TickTo(tick))).await {
            Ok(Ok(reply)) => match reply.data {
                Response::Tick(actual) => TickAdvance::confirmed(tick, actual),
                _ => Err("logical clock application failed".into()),
            },
            Ok(Err(_)) | Err(_) => Ok(TickAdvance::OutcomeUnknown {
                attempted_tick: tick,
            }),
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    #[test]
    fn clock_confirmation_and_unknown_outcomes_are_distinct() {
        assert_eq!(
            TickAdvance::confirmed(9, 9).unwrap(),
            TickAdvance::Committed { tick: 9 }
        );
        assert!(TickAdvance::confirmed(9, 8).is_err());
        assert_eq!(
            serde_json::to_value(TickAdvance::OutcomeUnknown { attempted_tick: 9 }).unwrap(),
            serde_json::json!({"outcome":"outcome_unknown","attempted_tick":9})
        );
        assert_ne!(
            TickAdvance::NotLeader,
            TickAdvance::OutcomeUnknown { attempted_tick: 9 }
        );
    }
}
