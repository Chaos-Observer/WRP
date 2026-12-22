//! Explicit-enrollment world and social services over QUIC.
//! Original hosts are single-authority. The replicated_world service uses
//! trusted CFT voters. No production accounts, federation or live rotation.
pub mod account_client;
pub mod account_region;
pub mod alpine;
pub mod asset_service;
pub mod companion;
pub mod config;
pub mod discovery;
mod pinned_group;
pub mod replica_runtime;
pub mod replicated_social;
pub mod replicated_world;
pub mod social_client;
pub mod social_service;
pub mod stun;
pub mod tunnel;
pub mod turn_relay;
pub mod workshop;
pub mod workshop_client;
pub mod world_client;

use quinn::Connection;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_transport_quic::{receive_request, respond, PeerPins};
use wrp_world::{Decision, Intent, Player, World};
use wrp_world_store::{StoreError, WorldJournal};

pub const HOST_PROFILE: &str = "helios-single-host/1";
pub const MAX_ENROLLED_PEERS: usize = 64;
type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WorldRequest {
    /// Static authenticated service claim, independent of authority health.
    Describe,
    Snapshot,
    Submit {
        intent: Intent,
    },
    Admit {
        operation: OperationId,
        command: wrp_world::Command,
    },
    Lookup {
        operation: OperationId,
    },
}

/// Description attests only what this enrolled endpoint declares. It does not
/// attest current quorum health, independent operators or public reachability.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDescription {
    pub actor: IdentityId,
    pub enrollment_policy: Option<[u8; 32]>,
    pub host_profile: String,
    pub world: WorldId,
    pub simulation_profile: String,
    pub authority: String,
    pub member: Option<String>,
    pub read_policy: String,
    pub max_players: u16,
    pub max_accepted_operations: u32,
}
impl ServiceDescription {
    pub(crate) fn single(world: WorldId, actor: IdentityId) -> Self {
        Self {
            actor,
            enrollment_policy: None,
            host_profile: HOST_PROFILE.into(),
            world,
            simulation_profile: wrp_world::PROFILE.into(),
            authority: "single-host".into(),
            member: None,
            read_policy: "local-authority".into(),
            max_players: wrp_world::MAX_PLAYERS as u16,
            max_accepted_operations: wrp_world::MAX_OPERATIONS as u32,
        }
    }
    pub fn validate(&self, world: WorldId) -> bool {
        self.world == world
            && self.simulation_profile == wrp_world::PROFILE
            && self.max_players == wrp_world::MAX_PLAYERS as u16
            && self.max_accepted_operations == wrp_world::MAX_OPERATIONS as u32
            && match self.host_profile.as_str() {
                HOST_PROFILE => {
                    self.authority == "single-host"
                        && self.enrollment_policy.is_none()
                        && self.member.is_none()
                        && self.read_policy == "local-authority"
                }
                replicated_world::PROFILE => {
                    self.authority == "trusted-raft-cft"
                        && self.enrollment_policy.is_some()
                        && self.read_policy == "quorum-read-index"
                        && self.member.as_ref().is_some_and(|n| {
                            n.parse::<u64>()
                                .is_ok_and(|value| value > 0 && value.to_string() == *n)
                        })
                }
                _ => false,
            }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlayerView {
    pub actor: IdentityId,
    pub position: wrp_world::Point,
    pub materials: u8,
}
impl PlayerView {
    fn new(actor: IdentityId, player: &Player) -> Self {
        Self {
            actor,
            position: player.position,
            materials: player.materials,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldView {
    pub profile: String,
    pub revision: String,
    pub tick: String,
    pub players: Vec<PlayerView>,
    pub harvested: Vec<u8>,
    pub beacon: bool,
}
impl From<World> for WorldView {
    fn from(state: World) -> Self {
        Self {
            profile: wrp_world::PROFILE.into(),
            revision: state.revision().to_string(),
            tick: state.tick().to_string(),
            players: state
                .players()
                .map(|(actor, player)| PlayerView::new(*actor, player))
                .collect(),
            harvested: state.harvested().collect(),
            beacon: state.beacon(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Rejection {
    WrongWorld,
    WrongKind,
    InvalidPayload,
    ActorMismatch,
    OperationMismatch,
    Stale,
    Conflict,
    Capacity,
    InvalidMove,
    MissingPlayer,
    AlreadyJoined,
    AlreadyMoved,
    OutOfRange,
    ResourceGone,
    InvalidResource,
    MaterialsRequired,
    AlreadyBuilt,
    Internal,
}
impl From<wrp_world::Error> for Rejection {
    fn from(error: wrp_world::Error) -> Self {
        match error {
            wrp_world::Error::Stale => Self::Stale,
            wrp_world::Error::Conflict => Self::Conflict,
            wrp_world::Error::Capacity => Self::Capacity,
            wrp_world::Error::InvalidMove => Self::InvalidMove,
            wrp_world::Error::MissingPlayer => Self::MissingPlayer,
            wrp_world::Error::AlreadyJoined => Self::AlreadyJoined,
            wrp_world::Error::AlreadyMoved => Self::AlreadyMoved,
            wrp_world::Error::OutOfRange => Self::OutOfRange,
            wrp_world::Error::ResourceGone => Self::ResourceGone,
            wrp_world::Error::InvalidResource => Self::InvalidResource,
            wrp_world::Error::MaterialsRequired => Self::MaterialsRequired,
            wrp_world::Error::AlreadyBuilt => Self::AlreadyBuilt,
            wrp_world::Error::InvariantViolation => Self::Internal,
        }
    }
}
impl From<StoreError> for Rejection {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Rejected(error) => error.into(),
            _ => Self::Internal,
        }
    }
}

/// Shared authorization binding for single-host and replicated user services.
fn validate_world_request(
    actor: IdentityId,
    world: WorldId,
    frame: &Frame,
) -> std::result::Result<WorldRequest, Rejection> {
    if frame.header.world != world {
        return Err(Rejection::WrongWorld);
    }
    if frame.header.kind != MessageKind::Intent {
        return Err(Rejection::WrongKind);
    }
    let request: WorldRequest =
        serde_json::from_slice(&frame.payload).map_err(|_| Rejection::InvalidPayload)?;
    match &request {
        WorldRequest::Submit { intent } => {
            if intent.actor != actor {
                return Err(Rejection::ActorMismatch);
            }
            if intent.operation != frame.header.request {
                return Err(Rejection::OperationMismatch);
            }
        }
        WorldRequest::Admit { operation, .. } if *operation != frame.header.request => {
            return Err(Rejection::OperationMismatch);
        }
        _ => {}
    }
    Ok(request)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionView {
    pub revision: String,
    pub tick: String,
    pub replayed: bool,
}
impl From<Decision> for DecisionView {
    fn from(decision: Decision) -> Self {
        Self {
            revision: decision.revision.to_string(),
            tick: decision.tick.to_string(),
            replayed: decision.replayed,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WorldReply {
    Description(ServiceDescription),
    Snapshot(WorldView),
    Applied(DecisionView),
    Found(Option<DecisionView>),
    Rejected(Rejection),
    /// A storage or worker failure gives no definitive mutation outcome.
    /// Retain the original intent and resolve it with lookup or identical retry.
    Unavailable,
}

pub struct WorldHost {
    world: WorldId,
    node: NodeId,
    enrollment: BTreeMap<NodeId, IdentityId>,
    pins: PeerPins,
    journal: Arc<Mutex<WorldJournal>>,
    requests: Arc<tokio::sync::Semaphore>,
}
impl WorldHost {
    pub fn new(
        world: WorldId,
        node: NodeId,
        enrollment: BTreeMap<NodeId, IdentityId>,
        journal: WorldJournal,
    ) -> Result<Self> {
        if enrollment.is_empty() || enrollment.len() > MAX_ENROLLED_PEERS {
            return Err("enrollment count outside alpha budget".into());
        }
        let pins = PeerPins::new(enrollment.keys().copied())?;
        Ok(Self {
            world,
            node,
            enrollment,
            pins,
            journal: Arc::new(Mutex::new(journal)),
            requests: Arc::new(tokio::sync::Semaphore::new(8)),
        })
    }

    /// Called only by the operator's host loop, never by a remote request.
    pub async fn advance_tick(&self) -> Result<u64> {
        let journal = self.journal.clone();
        tokio::task::spawn_blocking(move || -> Result<u64> {
            Ok(journal
                .lock()
                .map_err(|_| "journal lock poisoned")?
                .advance_tick()?)
        })
        .await?
    }

    pub async fn serve_once(&self, connection: &Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.enrollment.get(&peer).ok_or("peer not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = self.dispatch(actor, &frame).await;
        let kind = if matches!(reply, WorldReply::Rejected(_) | WorldReply::Unavailable) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        let mut header = frame.header;
        header.sender = self.node;
        header.kind = kind;
        header.hop = 0;
        let frame = Frame::new(header, serde_json::to_vec(&reply)?)?;
        respond(send, &frame).await
    }

    async fn dispatch(&self, actor: IdentityId, frame: &Frame) -> WorldReply {
        match self.requests.clone().try_acquire_owned() {
            Ok(permit) => self.handle(actor, frame, permit).await,
            // An original-key retry may already have committed. Admission load
            // cannot make a definitive business decision about that key.
            Err(_) => WorldReply::Unavailable,
        }
    }

    async fn handle(
        &self,
        actor: IdentityId,
        frame: &Frame,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> WorldReply {
        let request = match validate_world_request(actor, self.world, frame) {
            Ok(request) => request,
            Err(error) => return WorldReply::Rejected(error),
        };
        if matches!(request, WorldRequest::Describe) {
            return WorldReply::Description(ServiceDescription::single(self.world, actor));
        }
        let journal = self.journal.clone();
        match tokio::task::spawn_blocking(move || {
            // Cancellation cannot release admission while a storage worker is live.
            let _permit = permit;
            let mut journal = journal.lock().map_err(|_| Rejection::Internal)?;
            match request {
                WorldRequest::Describe => unreachable!("description handled before storage"),
                WorldRequest::Snapshot => journal
                    .snapshot()
                    .map(|state| WorldReply::Snapshot(state.into()))
                    .map_err(Rejection::from),
                WorldRequest::Admit { operation, command } => journal
                    .admit(actor, operation, command)
                    .map(|decision| WorldReply::Applied(decision.into()))
                    .map_err(Rejection::from),
                WorldRequest::Submit { intent } => journal
                    .apply(intent)
                    .map(|decision| WorldReply::Applied(decision.into()))
                    .map_err(Rejection::from),
                WorldRequest::Lookup { operation } => journal
                    .snapshot()
                    .map(|state| WorldReply::Found(state.lookup(actor, operation).map(Into::into)))
                    .map_err(Rejection::from),
            }
        })
        .await
        {
            Ok(Ok(reply)) => reply,
            Ok(Err(Rejection::Internal)) | Err(_) => WorldReply::Unavailable,
            Ok(Err(error)) => WorldReply::Rejected(error),
        }
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    #[test]
    fn service_description_requires_supported_and_coherent_profiles() {
        let world = WorldId([9; 32]);
        let valid = ServiceDescription::single(world, IdentityId([1; 32]));
        assert!(valid.validate(world));
        assert!(!valid.validate(WorldId([8; 32])));
        let mut wrong = valid.clone();
        wrong.host_profile = "invented/1".into();
        assert!(!wrong.validate(world));
        let mut replicated = valid.clone();
        replicated.host_profile = replicated_world::PROFILE.into();
        assert!(!replicated.validate(world));
        replicated.authority = "trusted-raft-cft".into();
        replicated.read_policy = "quorum-read-index".into();
        replicated.member = Some("3".into());
        assert!(!replicated.validate(world));
        replicated.enrollment_policy = Some([4; 32]);
        assert!(replicated.validate(world));
        for member in ["0", "03", "+3", "", "18446744073709551616"] {
            replicated.member = Some(member.into());
            assert!(!replicated.validate(world));
        }
    }
    #[test]
    fn user_contract_cannot_propose_ticks_or_cross_world_commands() {
        let actor = IdentityId([1; 32]);
        let world = WorldId([9; 32]);
        let mut frame = Frame::new(
            wrp_protocol::FrameHeader {
                protocol: wrp_protocol::ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: OperationId([1; 16]),
                sender: NodeId([1; 32]),
                world,
                hop: 0,
                ttl_seconds: 5,
            },
            br#"{"TickTo":900}"#.to_vec(),
        )
        .unwrap();
        assert!(matches!(
            validate_world_request(actor, world, &frame),
            Err(Rejection::InvalidPayload)
        ));
        frame.payload = serde_json::to_vec(&WorldRequest::Snapshot).unwrap();
        assert!(matches!(
            validate_world_request(actor, WorldId([8; 32]), &frame),
            Err(Rejection::WrongWorld)
        ));
    }
    #[tokio::test]
    async fn request_saturation_keeps_unknown_outcomes_and_accepted_keys() {
        let path =
            std::env::temp_dir().join(format!("wrp-world-admission-{}.sqlite", std::process::id()));
        let actor = IdentityId([1; 32]);
        let operation = OperationId([1; 16]);
        let world = WorldId([9; 32]);
        let host = WorldHost::new(
            world,
            NodeId([9; 32]),
            BTreeMap::from([(NodeId([1; 32]), actor)]),
            WorldJournal::open(&path).unwrap(),
        )
        .unwrap();
        let frame = Frame::new(
            wrp_protocol::FrameHeader {
                protocol: wrp_protocol::ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: operation,
                sender: NodeId([1; 32]),
                world,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&WorldRequest::Admit {
                operation,
                command: wrp_world::Command::Join,
            })
            .unwrap(),
        )
        .unwrap();
        let held = host.requests.clone().acquire_many_owned(8).await.unwrap();
        assert_eq!(host.dispatch(actor, &frame).await, WorldReply::Unavailable);
        assert!(host
            .journal
            .lock()
            .unwrap()
            .snapshot()
            .unwrap()
            .lookup(actor, operation)
            .is_none());
        drop(held);
        assert!(
            matches!(host.dispatch(actor, &frame).await, WorldReply::Applied(d) if !d.replayed)
        );
        let held = host.requests.clone().acquire_many_owned(8).await.unwrap();
        assert_eq!(host.dispatch(actor, &frame).await, WorldReply::Unavailable);
        drop(held);
        assert!(matches!(host.dispatch(actor, &frame).await, WorldReply::Applied(d) if d.replayed));
        drop(host);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
