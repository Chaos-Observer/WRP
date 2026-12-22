//! Authenticated, portal-independent asset access for trusted static CFT groups.
//! Actor and issuer authority come from operator enrollment, never request fields.
use crate::{
    config::{self, Client, ClientTarget},
    replicated_world::{ReplicatedHost, WORK_TIMEOUT},
    Result,
};
use openraft::raft::ReadPolicy;
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{Command, IdentityId, Intent, ItemName, OperationId};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_replication::assets::{Assets, Error, Proposal, Reply as Decision};
use wrp_transport_quic::{connect, receive_request, request, respond, PeerPins};
pub const PROFILE: &str = "assets-raft-host/1";
pub const MAX_REQUEST_BYTES: usize = 8192;
pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}
fn decimal(value: &str) -> Result<u64> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("expected canonical unsigned decimal".into());
    }
    Ok(value.parse()?)
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Issue {
        item: ItemName,
        to: IdentityId,
        quantity: String,
    },
    Transfer {
        item: ItemName,
        to: IdentityId,
        quantity: String,
    },
    Reserve {
        item: ItemName,
        quantity: String,
    },
    Release {
        item: ItemName,
        quantity: String,
    },
}
impl Action {
    fn command(self, actor: IdentityId) -> Result<Command> {
        Ok(match self {
            Self::Issue { item, to, quantity } => Command::Issue {
                item,
                to,
                quantity: decimal(&quantity)?,
            },
            Self::Transfer { item, to, quantity } => Command::Transfer {
                item,
                from: actor,
                to,
                quantity: decimal(&quantity)?,
            },
            Self::Reserve { item, quantity } => Command::Reserve {
                item,
                owner: actor,
                quantity: decimal(&quantity)?,
            },
            Self::Release { item, quantity } => Command::Release {
                item,
                owner: actor,
                quantity: decimal(&quantity)?,
            },
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub operation: OperationId,
    pub request: Request,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Describe,
    Balance {
        item: ItemName,
    },
    Lookup {
        operation: OperationId,
    },
    Submit {
        operation: OperationId,
        expected_revision: String,
        action: Action,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub host_profile: String,
    pub actor: IdentityId,
    pub world: WorldId,
    pub enrollment_policy: [u8; 32],
    pub read_policy: String,
    pub maximum_encoded_state_bytes: usize,
    pub maximum_accepted_operations: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionView {
    pub operation: OperationId,
    pub revision: String,
    pub outcome: wrp_core::Outcome,
    pub replayed: bool,
}
impl From<wrp_core::Decision> for DecisionView {
    fn from(value: wrp_core::Decision) -> Self {
        Self {
            operation: value.operation,
            revision: value.revision.to_string(),
            outcome: value.outcome,
            replayed: value.replayed,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceView {
    pub item: ItemName,
    pub actor: IdentityId,
    pub revision: String,
    pub available: String,
    pub reserved: String,
    pub may_issue: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ErrorView {
    NotInitialized,
    AlreadyInitialized,
    InvalidIssuers,
    Forbidden,
    KeyConflict,
    Stale { expected: String, actual: String },
    ZeroQuantity,
    InvalidItemName,
    InsufficientAvailable,
    QuantityOverflow,
    Capacity,
    RevisionExhausted,
    InvariantViolation,
}
impl From<Error> for ErrorView {
    fn from(value: Error) -> Self {
        match value {
            Error::NotInitialized => Self::NotInitialized,
            Error::AlreadyInitialized => Self::AlreadyInitialized,
            Error::InvalidIssuers => Self::InvalidIssuers,
            Error::Forbidden => Self::Forbidden,
            Error::KeyConflict => Self::KeyConflict,
            Error::ZeroQuantity => Self::ZeroQuantity,
            Error::InvalidItemName => Self::InvalidItemName,
            Error::InsufficientAvailable => Self::InsufficientAvailable,
            Error::QuantityOverflow => Self::QuantityOverflow,
            Error::Capacity => Self::Capacity,
            Error::RevisionExhausted => Self::RevisionExhausted,
            Error::InvariantViolation => Self::InvariantViolation,
            Error::Stale { expected, actual } => Self::Stale {
                expected: expected.to_string(),
                actual: actual.to_string(),
            },
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Description(Description),
    Balance(BalanceView),
    Found(Option<DecisionView>),
    Applied(DecisionView),
    Rejected(ErrorView),
    Invalid,
    Unavailable,
}
impl ReplicatedHost<Assets> {
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.clients.get(&peer).ok_or("client not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(_permit) => timeout(WORK_TIMEOUT, self.handle_assets(actor, &frame))
                .await
                .unwrap_or(Reply::Unavailable),
            Err(_) => Reply::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.hop = 0;
        header.kind = if matches!(
            reply,
            Reply::Rejected(_) | Reply::Invalid | Reply::Unavailable
        ) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        respond(send, &Frame::new(header, serde_json::to_vec(&reply)?)?).await
    }
    async fn handle_assets(&self, actor: IdentityId, frame: &Frame) -> Reply {
        if frame.header.world != self.world
            || frame.header.kind != MessageKind::Intent
            || frame.payload.len() > MAX_REQUEST_BYTES
        {
            return Reply::Invalid;
        }
        let Ok(body) = serde_json::from_slice::<Request>(&frame.payload) else {
            return Reply::Invalid;
        };
        match body {
            Request::Describe => Reply::Description(Description {
                host_profile: PROFILE.into(),
                actor,
                world: self.world,
                enrollment_policy: self.enrollment_policy,
                read_policy: "quorum-read-index".into(),
                maximum_encoded_state_bytes: wrp_replication::assets::MAX_ASSET_STATE_BYTES,
                maximum_accepted_operations: wrp_replication::assets::MAX_ASSET_OPERATIONS,
            }),
            Request::Submit {
                operation,
                expected_revision,
                action,
            } => {
                if operation != frame.header.request {
                    return Reply::Invalid;
                }
                let Ok(expected_revision) = decimal(&expected_revision) else {
                    return Reply::Invalid;
                };
                let Ok(command) = action.command(actor) else {
                    return Reply::Invalid;
                };
                let proposal = Proposal::Submit {
                    actor,
                    intent: Intent {
                        operation,
                        expected_revision,
                        command,
                    },
                };
                match self.raft.client_write(proposal).await {
                    Ok(reply) => match reply.data {
                        Decision::Applied(value) => Reply::Applied(value.into()),
                        Decision::Rejected(error) => Reply::Rejected(error.into()),
                        _ => Reply::Unavailable,
                    },
                    Err(_) => Reply::Unavailable,
                }
            }
            query => {
                if self
                    .raft
                    .ensure_linearizable(ReadPolicy::ReadIndex)
                    .await
                    .is_err()
                {
                    return Reply::Unavailable;
                }
                let Ok(state) = self.store.local_state().await else {
                    return Reply::Unavailable;
                };
                let Some(issuers) = state.issuers() else {
                    return Reply::Unavailable;
                };
                match query {
                    Request::Balance { item } => {
                        let position = state.position(&item, actor);
                        Reply::Balance(BalanceView {
                            item,
                            actor,
                            revision: state.revision().to_string(),
                            available: position.available.to_string(),
                            reserved: position.reserved.to_string(),
                            may_issue: issuers.binary_search(&actor).is_ok(),
                        })
                    }
                    Request::Lookup { operation } => {
                        Reply::Found(state.lookup(actor, operation).map(Into::into))
                    }
                    _ => Reply::Invalid,
                }
            }
        }
    }
    /// Internal governance only. Every voter binds the same issuer set into its
    /// persisted policy before Raft starts. The user request type has no Initialize.
    pub async fn initialize_assets(&self, issuers: Vec<IdentityId>) -> Result<()> {
        loop {
            if let Some(existing) = self.store.local_state().await?.issuers() {
                if existing != issuers.as_slice() {
                    return Err("asset issuer configuration mismatch".into());
                }
                return Ok(());
            }
            if self.raft.is_leader() {
                match timeout(
                    WORK_TIMEOUT,
                    self.raft.client_write(Proposal::Initialize {
                        issuers: issuers.clone(),
                    }),
                )
                .await
                {
                    Ok(Ok(reply)) if matches!(reply.data, Decision::Initialized { .. }) => {
                        return Ok(())
                    }
                    Ok(Ok(_)) => return Err("asset initialization rejected".into()),
                    _ => {} // Unknown outcome. Same idempotent configuration only.
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}
struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"asset request ended");
    }
}
#[derive(Clone)]
struct Probe {
    endpoint: quinn::Endpoint,
    sender: NodeId,
    world: WorldId,
    actor: IdentityId,
    operation: OperationId,
    policy: [u8; 32],
}
impl Probe {
    async fn call(&self, channel: &Channel, body: &Request) -> Result<Reply> {
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: self.operation,
                sender: self.sender,
                world: self.world,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(body)?,
        )?;
        let response = request(&channel.connection, &channel.pins, &frame).await?;
        Ok(serde_json::from_slice(&response.payload)?)
    }
    async fn open(&self, target: ClientTarget) -> Result<(Channel, Reply)> {
        let connection = connect(
            &self.endpoint,
            target.address,
            &target.server_name,
            &target.pins,
        )
        .await?;
        let channel = Channel {
            connection,
            pins: target.pins,
        };
        let description = self.call(&channel, &Request::Describe).await?;
        if !matches!(&description, Reply::Description(d) if d.host_profile==PROFILE && d.world==self.world && d.actor==self.actor &&
            d.enrollment_policy==self.policy && d.read_policy=="quorum-read-index" && d.maximum_encoded_state_bytes==wrp_replication::assets::MAX_ASSET_STATE_BYTES && d.maximum_accepted_operations==wrp_replication::assets::MAX_ASSET_OPERATIONS)
        {
            return Err("asset enrollment mismatch".into());
        }
        if !matches!(
            self.call(
                &channel,
                &Request::Lookup {
                    operation: OperationId([0; 16])
                }
            )
            .await?,
            Reply::Found(_)
        ) {
            return Err("no asset quorum read".into());
        }
        Ok((channel, description))
    }
}
pub async fn execute(client: &Client, operation: OperationId, body: &Request) -> Result<Reply> {
    let group = client
        .replicas
        .as_ref()
        .ok_or("asset route requires explicit replica group")?;
    if matches!(body, Request::Submit { operation: key, .. } if *key!=operation) {
        return Err("asset operation mismatch".into());
    }
    let probe = Probe {
        endpoint: client.endpoint.clone(),
        sender: client.node,
        world: client.config.world,
        actor: client.config.actor.ok_or("asset route requires actor")?,
        operation,
        policy: group.policy,
    };
    timeout(Duration::from_secs(12), async {
        let mut tasks = JoinSet::new();
        for target in &group.targets {
            let mut probe = probe.clone();
            probe.endpoint = client.endpoint_for(target.address)?.clone();
            let target = target.clone();
            let delay = client.probe_delay(target.address);
            tasks.spawn(async move {
                tokio::time::sleep(delay).await;
                timeout(Duration::from_secs(4), probe.open(target)).await
            });
        }
        let mut found = None;
        while let Some(reply) = tasks.join_next().await {
            if let Ok(Ok(Ok(selected))) = reply {
                found = Some(selected);
                break;
            }
        }
        tasks.shutdown().await;
        let (channel, description) =
            found.ok_or("no enrolled asset replica provided a matching quorum read")?;
        if matches!(body, Request::Describe) {
            return Ok(description);
        }
        probe.call(&channel, body).await
    })
    .await
    .map_err(|_| "asset request timed out")?
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Uses the public decoder and the same bounded integer / command conversion
    /// called by handle_assets. This helper is not an authorization simulator.
    fn validate_public_vector_request(vector: &Value) -> Result<()> {
        let body: Request = serde_json::from_value(vector["request"].clone())?;
        let actor = vector
            .get("actor")
            .cloned()
            .map(serde_json::from_value::<IdentityId>)
            .transpose()?
            .unwrap_or(IdentityId([1; 32]));
        let operation = vector
            .get("frame_operation")
            .cloned()
            .map(serde_json::from_value::<OperationId>)
            .transpose()?
            .unwrap_or(match &body {
                Request::Submit { operation, .. } => *operation,
                _ => OperationId([0; 16]),
            });
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: operation,
                sender: NodeId([1; 32]),
                world: WorldId([5; 32]),
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&body)?,
        )?;
        // Request serialization is part of the shared public JSON contract.
        assert_eq!(serde_json::to_value(&body)?, vector["request"]);
        if let Request::Submit {
            operation,
            expected_revision,
            action,
        } = body
        {
            if operation != frame.header.request {
                return Err("asset operation mismatch".into());
            }
            decimal(&expected_revision)?;
            let command = action.command(actor)?;
            match command {
                Command::Transfer { from, .. } => assert_eq!(from, actor),
                Command::Reserve { owner, .. } | Command::Release { owner, .. } => {
                    assert_eq!(owner, actor)
                }
                Command::Issue { .. } => {}
            }
        }
        Ok(())
    }

    fn validate_public_vector_reply(reply: &Reply) {
        match reply {
            Reply::Applied(decision) | Reply::Found(Some(decision)) => {
                decimal(&decision.revision).unwrap();
            }
            Reply::Balance(balance) => {
                for value in [&balance.revision, &balance.available, &balance.reserved] {
                    decimal(value).unwrap();
                }
            }
            Reply::Rejected(ErrorView::Stale { expected, actual }) => {
                decimal(expected).unwrap();
                decimal(actual).unwrap();
            }
            _ => {}
        }
    }

    #[test]
    fn asset_public_shared_vectors_decode_replies_and_reject_unsafe_requests() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../../specs/assets/public-vectors.json"))
                .unwrap();
        assert_eq!(vectors["profile"], PROFILE);
        let valid = vectors["valid"].as_array().unwrap();
        assert!(!valid.is_empty());
        let mut ownership_samples = 0;
        for vector in valid {
            let name = vector["name"].as_str().unwrap();
            validate_public_vector_request(vector)
                .unwrap_or_else(|error| panic!("public asset vector {name}: {error}"));
            let reply: Reply = serde_json::from_value(vector["reply"].clone())
                .unwrap_or_else(|error| panic!("public asset reply {name}: {error}"));
            validate_public_vector_reply(&reply);
            assert_eq!(
                serde_json::to_value(&reply).unwrap(),
                vector["reply"],
                "{name}"
            );
            if vector["semantic"] == "lookup-owner-mismatch" {
                // This sample only freezes the response shape. Actor authorization
                // must be proved by the real state-machine / authenticated CLI tests.
                let actor: IdentityId = serde_json::from_value(vector["actor"].clone()).unwrap();
                let owner: IdentityId =
                    serde_json::from_value(vector["lookup_owner"].clone()).unwrap();
                assert_ne!(actor, owner);
                assert!(matches!(reply, Reply::Found(None)));
                ownership_samples += 1;
            }
        }
        assert_eq!(ownership_samples, 1);
        let rejected = vectors["reject"].as_array().unwrap();
        assert!(!rejected.is_empty());
        for vector in rejected {
            let name = vector["name"].as_str().unwrap();
            let error = validate_public_vector_request(vector)
                .expect_err(&format!("unsafe public asset vector accepted: {name}"));
            if vector["reason"] == "frame-key-mismatch" {
                assert_eq!(error.to_string(), "asset operation mismatch");
                assert_eq!(vector["expected_reply"], "Invalid");
            }
        }
    }

    #[test]
    fn asset_public_contract_excludes_governance_actor_and_unsafe_integers() {
        for value in [
            serde_json::json!({"Initialize":{"issuers":[vec![1;32]]}}),
            serde_json::json!({"Balance":{"item":"alloy","actor":vec![2;32]}}),
        ] {
            assert!(serde_json::from_value::<Request>(value).is_err());
        }
        for value in [
            "",
            "00",
            "01",
            "-1",
            "1.0",
            " 1",
            "1 ",
            "18446744073709551616",
        ] {
            assert!(decimal(value).is_err());
        }
        for value in ["0", "1", "9007199254740993", "18446744073709551615"] {
            assert_eq!(decimal(value).unwrap().to_string(), value);
        }
        let command = Action::Transfer {
            item: ItemName::new("alloy").unwrap(),
            to: IdentityId([2; 32]),
            quantity: "7".into(),
        }
        .command(IdentityId([1; 32]))
        .unwrap();
        assert!(
            matches!(command, Command::Transfer { from, quantity:7, .. } if from == IdentityId([1;32]))
        );
    }
}
