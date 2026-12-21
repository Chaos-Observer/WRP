//! Independently enrolled crash-fault social replicas. No portal dependency.
//! Synthetic opaque envelopes only. This service does not implement E2EE.
//! Statically configured trusted voters only. No Byzantine fault tolerance.
use crate::social_service::{
    SocialCursor, SocialMessageView, SocialPageView, SocialReject, SocialReply, SocialRequest,
    SocialResponse, MAX_PAGE_MESSAGES, MAX_REQUEST_BYTES,
};
use crate::{config, Result, MAX_ENROLLED_PEERS};
use base64::{engine::general_purpose::STANDARD, Engine};
use openraft::{raft::ReadPolicy, BasicNode, Config};
use rustls::RootCertStore;
use serde::Deserialize;
use serde::Serialize;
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
    application::{
        SocialApplication, SocialRequest as Proposal, SocialResponse as Decision,
        MAX_SOCIAL_REPLICA_STATE_BYTES,
    },
    quic::{ApplicationNetwork, ApplicationNode, Peer},
    store::ApplicationStore,
};
use wrp_transport_quic::{
    certificate_id, client_endpoint, receive_request, respond, server_endpoint, PeerPins,
};

pub const PROFILE: &str = "social-raft-host/1";
type Network = ApplicationNetwork<SocialApplication>;
type Node = ApplicationNode<SocialApplication>;
type Store = ApplicationStore<SocialApplication>;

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
pub const WORK_TIMEOUT: Duration = Duration::from_secs(3);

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
    let outgoing = Network::new(c.member, c.domain.0, outbound, peers.clone())?
        .with_application_policy(PROFILE, &clients)?;
    let replica_network = Network::new(c.member, c.domain.0, replica_endpoint.clone(), peers)?
        .with_application_policy(PROFILE, &clients)?;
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
    let store = Store::open(base.join(c.database))?;
    let raft = outgoing.start(raft_config, store.clone()).await?;
    let host = Arc::new(ReplicatedHost {
        enrollment_policy: replica_network.policy_id(),
        domain: c.domain,
        node_id,
        pins: PeerPins::new(clients.keys().copied())?,
        clients,
        raft,
        store,
        admission: Arc::new(Semaphore::new(8)),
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
    })
}

pub struct ReplicatedHost {
    enrollment_policy: [u8; 32],
    domain: WorldId,
    node_id: NodeId,
    clients: BTreeMap<NodeId, IdentityId>,
    pins: PeerPins,
    pub raft: Node,
    store: Store,
    admission: Arc<Semaphore>,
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
        if frame.header.world != self.domain {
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
                    domain: self.domain,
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
    use openraft::async_runtime::WatchReceiver;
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
            domain,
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
