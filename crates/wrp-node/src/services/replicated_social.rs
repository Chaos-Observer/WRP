//! Independently enrolled crash-fault social replicas. No portal dependency.
//! Synthetic opaque envelopes only. This service does not implement E2EE.
//! Statically configured trusted voters only. No Byzantine fault tolerance.
use crate::social_service::{
    SocialCursor, SocialMessageView, SocialPageView, SocialReject, SocialReply, SocialRequest,
    SocialResponse, MAX_PAGE_MESSAGES, MAX_REQUEST_BYTES,
};
use crate::{config, runtime::group, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use openraft::{raft::ReadPolicy, BasicNode};
use serde::Deserialize;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{sync::OwnedSemaphorePermit, time::timeout};
use wrp_core::IdentityId;
use wrp_protocol::{Frame, MessageKind, WorldId};
use wrp_replication::{
    application::{
        SocialApplication, SocialRequest as Proposal, SocialResponse as Decision,
        MAX_SOCIAL_REPLICA_STATE_BYTES,
    },
    quic::ApplicationNetwork,
};
use wrp_transport_quic::{receive_request, respond};

pub const PROFILE: &str = "social-raft-host/1";
type Network = ApplicationNetwork<SocialApplication>;
pub type ReplicatedHost = group::ReplicatedHost<SocialApplication>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialReplicaDescription {
    pub domain: WorldId,
    pub actor: IdentityId,
    pub host_profile: String,
    pub enrollment_policy: [u8; 32],
    pub end_to_end_encryption: bool,
    pub replicated: bool,
    pub delivery_receipts: bool,
    pub read_policy: String,
    pub maximum_encoded_state_bytes: usize,
}
pub use group::{Member, WORK_TIMEOUT};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub member: u64,
    pub domain: WorldId,
    pub replica_bind: SocketAddr,
    pub client_bind: SocketAddr,
    pub database: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub members: Vec<Member>,
    pub clients: Vec<config::Enrollment>,
}

pub struct Running {
    pub replica_endpoint: quinn::Endpoint,
    pub client_endpoint: quinn::Endpoint,
    pub replica_network: Network,
    pub host: Arc<ReplicatedHost>,
    pub members: BTreeMap<u64, BasicNode>,
    pub member: u64,
}

/// Validate all enrollment and TLS configuration before opening durable state.
pub async fn open(path: &Path) -> Result<Running> {
    let c: HostConfig = config::read_config(path)?;
    let common = group::HostConfig {
        host_profile: Some(PROFILE.into()),
        member: c.member,
        world: c.domain,
        replica_bind: c.replica_bind,
        client_bind: c.client_bind,
        database: c.database,
        certificate: c.certificate,
        private_key: c.private_key,
        members: c.members,
        clients: c.clients,
        asset_issuers: None,
        account_genesis: None,
        workshop_genesis: None,
        account_assets_genesis: None,
    };
    let group = group::open_config::<SocialApplication>(path, common, PROFILE).await?;
    Ok(Running {
        replica_endpoint: group.replica_endpoint,
        client_endpoint: group.client_endpoint,
        replica_network: group.replica_network,
        host: group.host,
        members: group.members,
        member: group.member,
    })
}

impl ReplicatedHost {
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.clients.get(&peer).ok_or("client not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(permit) => match timeout(WORK_TIMEOUT, self.handle(actor, &frame, permit)).await {
                Ok(reply) => reply,
                Err(_) => SocialReply::Unavailable,
            },
            Err(_) => SocialReply::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.kind = if matches!(reply, SocialReply::Unavailable | SocialReply::Rejected(_)) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        header.hop = 0;
        respond(
            send,
            &Frame::new(
                header,
                serde_json::to_vec(&SocialResponse {
                    profile: PROFILE.into(),
                    reply,
                })?,
            )?,
        )
        .await
    }
    async fn handle(
        &self,
        actor: IdentityId,
        frame: &Frame,
        _permit: OwnedSemaphorePermit,
    ) -> SocialReply {
        if frame.header.world != self.world {
            return SocialReply::Rejected(SocialReject::WrongDomain);
        }
        if frame.header.kind != MessageKind::Intent {
            return SocialReply::Rejected(SocialReject::WrongKind);
        }
        if frame.payload.len() > MAX_REQUEST_BYTES {
            return SocialReply::Rejected(SocialReject::InvalidRequest);
        }
        let request: SocialRequest = match serde_json::from_slice(&frame.payload) {
            Ok(request) => request,
            Err(_) => return SocialReply::Rejected(SocialReject::InvalidRequest),
        };
        if request.profile() != PROFILE {
            return SocialReply::Rejected(SocialReject::InvalidProfile);
        }
        match request {
            SocialRequest::Describe { .. } => {
                SocialReply::ReplicaDescription(SocialReplicaDescription {
                    domain: self.world,
                    actor,
                    host_profile: PROFILE.into(),
                    enrollment_policy: self.enrollment_policy,
                    end_to_end_encryption: false,
                    replicated: true,
                    delivery_receipts: false,
                    read_policy: "quorum-read-index".into(),
                    maximum_encoded_state_bytes: MAX_SOCIAL_REPLICA_STATE_BYTES,
                })
            }
            SocialRequest::Submit {
                operation, command, ..
            } => {
                if operation != frame.header.request {
                    return SocialReply::Rejected(SocialReject::InvalidRequest);
                }
                let command = match command.decode() {
                    Ok(command) => command,
                    Err(error) => return SocialReply::Rejected(error),
                };
                match self
                    .raft
                    .client_write(Proposal::Admit {
                        actor,
                        operation,
                        command,
                    })
                    .await
                {
                    Ok(response) => match response.data {
                        Decision::Applied(decision) => SocialReply::Accepted {
                            replayed: decision.replayed,
                        },
                        Decision::Rejected(error) => {
                            SocialReply::Rejected(crate::social_service::reject(
                                wrp_social_store::JournalError::Rejected(error),
                            ))
                        }
                        Decision::Noop => SocialReply::Unavailable,
                    },
                    Err(_) => SocialReply::Unavailable,
                }
            }
            query => {
                if self
                    .raft
                    .ensure_linearizable(ReadPolicy::ReadIndex)
                    .await
                    .is_err()
                {
                    return SocialReply::Unavailable;
                }
                let state = match self.store.local_state().await {
                    Ok(state) => state,
                    Err(_) => return SocialReply::Unavailable,
                };
                match query {
                    SocialRequest::Relationship { target, .. } => {
                        SocialReply::Relationship(state.relationship(actor, target))
                    }
                    SocialRequest::RoomRole { room, .. } => match state.room_role(actor, room) {
                        Ok(role) => SocialReply::RoomRole { room, role },
                        Err(_) => SocialReply::Rejected(SocialReject::Forbidden),
                    },
                    SocialRequest::Lookup { operation, .. } => {
                        SocialReply::Found(state.lookup(actor, operation).is_some())
                    }
                    SocialRequest::ReadMailbox { scope, cursor, .. } => {
                        let cursor = match cursor.map(TryInto::try_into).transpose() {
                            Ok(cursor) => cursor,
                            Err(_) => return SocialReply::Rejected(SocialReject::InvalidCursor),
                        };
                        match state.read_mailbox(actor, scope, cursor.as_ref(), MAX_PAGE_MESSAGES) {
                            Ok(page) => SocialReply::Page(SocialPageView {
                                cursor: SocialCursor::from(page.cursor),
                                messages: page
                                    .messages
                                    .into_iter()
                                    .map(|message| SocialMessageView {
                                        position: message.position.to_string(),
                                        sender: message.sender,
                                        audience: message.audience,
                                        envelope_base64: STANDARD.encode(message.envelope),
                                    })
                                    .collect(),
                            }),
                            Err(error) => SocialReply::Rejected(crate::social_service::reject(
                                wrp_social_store::JournalError::Rejected(error),
                            )),
                        }
                    }
                    _ => SocialReply::Unavailable,
                }
            }
        }
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::*;
    use openraft::{async_runtime::WatchReceiver, Config};
    use tokio::sync::Semaphore;
    use wrp_protocol::NodeId;
    use wrp_replication::{quic::Peer, store::ApplicationStore};
    use wrp_transport_quic::PeerPins;
    type Store = ApplicationStore<SocialApplication>;
    use wrp_core::OperationId;

    #[tokio::test]
    async fn plaintext_rejection_leaves_replicated_checkpoint_unchanged() {
        let path = std::env::temp_dir().join(format!(
            "wrp-social-replica-plaintext-{}.sqlite",
            std::process::id()
        ));
        let domain = WorldId([9; 32]);
        let actor = IdentityId([1; 32]);
        let client = NodeId([1; 32]);
        let voter = NodeId([9; 32]);
        let endpoint = quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap();
        let network = Network::new(
            1,
            domain.0,
            endpoint.clone(),
            vec![Peer {
                id: 1,
                certificate: voter,
                address: endpoint.local_addr().unwrap(),
                server_name: "localhost".into(),
            }],
        )
        .unwrap()
        .with_application_policy(PROFILE, &BTreeMap::from([(client, actor)]))
        .unwrap();
        let store = Store::open(&path).unwrap();
        let raft = network
            .start(
                Arc::new(
                    Config {
                        max_payload_entries: 32,
                        ..Config::default()
                    }
                    .validate()
                    .unwrap(),
                ),
                store.clone(),
            )
            .await
            .unwrap();
        let host = ReplicatedHost {
            enrollment_policy: network.policy_id(),
            world: domain,
            genesis: group::Genesis::None,
            node_id: voter,
            clients: BTreeMap::from([(client, actor)]),
            pins: PeerPins::new([client]).unwrap(),
            raft,
            store,
            admission: Arc::new(Semaphore::new(8)),
        };
        let before = host
            .store
            .local_state()
            .await
            .unwrap()
            .encode_checkpoint()
            .unwrap();
        for command in [
            crate::social_service::WireCommand::Direct {
                to: IdentityId([2; 32]),
                envelope_base64: STANDARD.encode(b"private plaintext"),
            },
            crate::social_service::WireCommand::Post {
                room: wrp_social::RoomId([7; 16]),
                envelope_base64: STANDARD.encode(b"private plaintext"),
            },
        ] {
            let operation = OperationId([77; 16]);
            let frame = Frame::new(
                wrp_protocol::FrameHeader {
                    protocol: wrp_protocol::ProtocolVersion::CURRENT,
                    kind: MessageKind::Intent,
                    request: operation,
                    sender: client,
                    world: domain,
                    hop: 0,
                    ttl_seconds: 5,
                },
                serde_json::to_vec(&SocialRequest::Submit {
                    profile: PROFILE.into(),
                    operation,
                    command,
                })
                .unwrap(),
            )
            .unwrap();
            let permit = host.admission.clone().acquire_owned().await.unwrap();
            assert_eq!(
                host.handle(actor, &frame, permit).await,
                SocialReply::Rejected(SocialReject::InvalidRequest)
            );
            assert_eq!(
                host.store
                    .local_state()
                    .await
                    .unwrap()
                    .encode_checkpoint()
                    .unwrap(),
                before
            );
            assert_eq!(host.raft.metrics().borrow_watched().last_log_index, None);
        }
        host.raft.shutdown().await.unwrap();
        drop(host);
        endpoint.close(0u32.into(), b"done");
        drop(endpoint);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
