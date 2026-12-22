//! User-facing cooperative weather station. Actor comes only from mutual TLS.
use crate::{
    config::{self, Client, ClientTarget},
    replicated_world::{ReplicatedHost, TickAdvance, WORK_TIMEOUT},
    DecisionView, Result,
};
use openraft::raft::ReadPolicy;
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_replication::alpine::{Alpine, Proposal, Reply as Decision};
use wrp_transport_quic::{connect, receive_request, request, respond, PeerPins};
use wrp_world::{
    alpine::{Action, Error, Intent},
    Point,
};
pub const PROFILE: &str = "alpine-raft-host/1";
pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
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
    Snapshot,
    Lookup {
        operation: OperationId,
    },
    Submit {
        operation: OperationId,
        expected_revision: u64,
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
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Description(Description),
    Snapshot {
        revision: u64,
        tick: String,
        players: Vec<(IdentityId, Point)>,
        calibrated: Vec<IdentityId>,
        uploaded_by: Option<IdentityId>,
    },
    Found(Option<DecisionView>),
    Applied(DecisionView),
    Rejected(Error),
    Invalid,
    Unavailable,
}
impl ReplicatedHost<Alpine> {
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.clients.get(&peer).ok_or("client not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(_permit) => match timeout(WORK_TIMEOUT, self.handle(actor, &frame)).await {
                Ok(reply) => reply,
                Err(_) => Reply::Unavailable,
            },
            Err(_) => Reply::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.kind = if matches!(
            reply,
            Reply::Unavailable | Reply::Invalid | Reply::Rejected(_)
        ) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        header.hop = 0;
        respond(send, &Frame::new(header, serde_json::to_vec(&reply)?)?).await
    }

    async fn handle(&self, actor: IdentityId, frame: &Frame) -> Reply {
        if frame.header.world != self.world
            || frame.header.kind != MessageKind::Intent
            || frame.payload.len() > 8192
        {
            return Reply::Invalid;
        }
        let Ok(req) = serde_json::from_slice::<Request>(&frame.payload) else {
            return Reply::Invalid;
        };
        match req {
            Request::Describe => Reply::Description(Description {
                host_profile: PROFILE.into(),
                world: self.world,
                actor,
                enrollment_policy: self.enrollment_policy,
            }),
            Request::Submit {
                operation,
                expected_revision,
                action,
            } => {
                if operation != frame.header.request {
                    return Reply::Invalid;
                }
                let proposal = Proposal::Submit(Intent {
                    actor,
                    operation,
                    expected_revision,
                    action,
                });
                match self.raft.client_write(proposal).await {
                    Ok(res) => match res.data {
                        Decision::Applied(d) => Reply::Applied(d.into()),
                        Decision::Rejected(e) => Reply::Rejected(e),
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
                match query {
                    Request::Lookup { operation } => {
                        Reply::Found(state.lookup(actor, operation).map(Into::into))
                    }
                    Request::Snapshot => Reply::Snapshot {
                        revision: state.revision(),
                        tick: state.tick().to_string(),
                        players: state.positions().collect(),
                        calibrated: state.calibrated().to_vec(),
                        uploaded_by: state.uploaded_by(),
                    },
                    _ => Reply::Invalid,
                }
            }
        }
    }
    /// Operator task only. A timed-out proposal has an unknown outcome.
    pub async fn advance_tick(&self) -> Result<TickAdvance> {
        if !self.raft.is_leader() {
            return Ok(TickAdvance::NotLeader);
        }
        let tick = self
            .store
            .local_state()
            .await?
            .tick()
            .checked_add(1)
            .ok_or("logical clock exhausted")?;
        // Leadership can change after the local hint. Raft arbitrates the write.
        match timeout(WORK_TIMEOUT, self.raft.client_write(Proposal::TickTo(tick))).await {
            Ok(Ok(reply)) => match reply.data {
                Decision::Tick(actual) => TickAdvance::confirmed(tick, actual),
                _ => Err("logical clock application failed".into()),
            },
            Ok(Err(_)) | Err(_) => Ok(TickAdvance::OutcomeUnknown {
                attempted_tick: tick,
            }),
        }
    }
}
struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"survey request ended");
    }
}
#[derive(Clone)]
struct Probe {
    endpoint: quinn::Endpoint,
    sender: NodeId,
    domain: WorldId,
    actor: IdentityId,
    operation: OperationId,
    policy: Option<[u8; 32]>,
}
impl Probe {
    async fn call(&self, channel: &Channel, body: &Request) -> Result<Reply> {
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: self.operation,
                sender: self.sender,
                world: self.domain,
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
        if !matches!(&description,Reply::Description(d) if d.world==self.domain && d.actor==self.actor && d.host_profile==PROFILE && Some(d.enrollment_policy)==self.policy)
        {
            return Err("survey enrollment mismatch".into());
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
            return Err("no survey quorum read".into());
        }
        Ok((channel, description))
    }
}
pub async fn execute(client: &Client, operation: OperationId, body: &Request) -> Result<Reply> {
    let probe = Probe {
        endpoint: client.endpoint.clone(),
        sender: client.node,
        domain: client.config.world,
        actor: client
            .config
            .actor
            .ok_or("survey route requires configured actor")?,
        operation,
        policy: client.replicas.as_ref().map(|r| r.policy),
    };

    if probe.policy.is_none() || matches!(body,Request::Submit{operation:key,..} if *key!=operation)
    {
        return Err("invalid survey routing or operation".into());
    }
    timeout(Duration::from_secs(12), async {
        let (channel, description) = if let Some(group) = &client.replicas {
            let mut tasks = JoinSet::new();
            for target in &group.targets {
                let mut probe = probe.clone();
                probe.endpoint = client.endpoint_for(target.address)?.clone();
                let delay = client.probe_delay(target.address);
                let target = target.clone();
                tasks.spawn(async move {
                    tokio::time::sleep(delay).await;
                    timeout(Duration::from_secs(4), probe.open(target)).await
                });
            }
            let mut selected = None;
            while let Some(result) = tasks.join_next().await {
                if let Ok(Ok(Ok(route))) = result {
                    selected = Some(route);
                    break;
                }
            }
            tasks.shutdown().await;
            selected.ok_or("no enrolled survey replica provided a matching quorum read")?
        } else {
            probe.open(client.primary_target()).await?
        };
        if matches!(body, Request::Describe) {
            return Ok(description);
        }
        probe.call(&channel, body).await
    })
    .await
    .map_err(|_| "survey request timed out")?
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    #[test]
    fn shared_wire_vectors_and_locations_match_service() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../specs/alpine-station/vectors.json"
        ))
        .unwrap();
        for value in vectors["valid"].as_array().unwrap() {
            let input: Input = serde_json::from_value(value.clone()).unwrap();
            if let Request::Submit { operation, .. } = input.request {
                assert_eq!(input.operation, operation);
            }
            assert_eq!(
                serde_json::to_value(input).unwrap(),
                *value,
                "valid wire vector did not round-trip canonically"
            );
        }
        for value in vectors["invalid"].as_array().unwrap() {
            let mut wire = value.clone();
            wire.as_object_mut().unwrap().remove("name");
            let input: Input = serde_json::from_value(wire).unwrap();
            let Request::Submit {
                operation, action, ..
            } = input.request
            else {
                panic!("invalid vectors must describe submit requests")
            };
            let mismatch = input.operation != operation;
            let invalid_action = match action {
                Action::Move { x, z } => x == 0 && z == 0,
                Action::Calibrate { station } => {
                    usize::from(station) >= wrp_world::alpine::STATIONS.len()
                }
                Action::Join | Action::Upload => false,
            };
            assert!(
                mismatch || invalid_action,
                "invalid vector was not invalid: {value}"
            );
        }
        for value in vectors["invalid_wire"].as_array().unwrap() {
            let input = &value["value"];
            assert!(
                serde_json::from_value::<Input>(input.clone()).is_err(),
                "invalid wire vector was accepted: {value}"
            );
        }
        for (location, station) in vectors["station_order"]
            .as_array()
            .unwrap()
            .iter()
            .zip(wrp_world::alpine::STATIONS)
        {
            assert_eq!(
                location["position_mm"]["x"].as_i64(),
                Some(i64::from(station.x))
            );
            assert_eq!(
                location["position_mm"]["z"].as_i64(),
                Some(i64::from(station.z))
            );
        }
        assert!(serde_json::from_value::<Input>(
            serde_json::json!({"operation":vec![0;16],"request":{"TickTo":1}})
        )
        .is_err());
    }
}
