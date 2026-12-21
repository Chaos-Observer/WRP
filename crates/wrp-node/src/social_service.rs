//! Independent operator-run social service over mutually authenticated QUIC.
//! This single-host alpha has no federation, replication or E2EE.
use crate::{Result, MAX_ENROLLED_PEERS};
use base64::{engine::general_purpose::STANDARD, Engine};
use quinn::Connection;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_social::{Audience, Command, MailboxCursor, MailboxScope};
use wrp_social_store::{JournalError, SocialJournal};
use wrp_transport_quic::{receive_request, respond, PeerPins};

pub const SOCIAL_PROFILE: &str = "social-single-host/1";
/// Fixed test prefix accepted by the alpha social profiles, optionally followed
/// by zero padding within the envelope budget. This is not an
/// encrypted-message format. A real MLS profile requires a separately
/// versioned protocol change with reviewed cryptographic implementations.
pub const SYNTHETIC_ENVELOPE_BYTES: &[u8] = b"WRP synthetic mailbox test / 1";
pub const SYNTHETIC_ENVELOPE_BASE64: &str = "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx";
pub const MAX_REQUEST_BYTES: usize = 96 * 1024;
pub const MAX_PAGE_MESSAGES: usize = 2;

/// Decimal strings preserve all cursor bits across JavaScript clients.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialCursor {
    pub actor: IdentityId,
    pub scope: MailboxScope,
    pub generation: String,
    pub position: String,
}
impl From<MailboxCursor> for SocialCursor {
    fn from(value: MailboxCursor) -> Self {
        Self {
            actor: value.actor,
            scope: value.scope,
            generation: value.generation.to_string(),
            position: value.position.to_string(),
        }
    }
}
impl TryFrom<SocialCursor> for MailboxCursor {
    type Error = SocialReject;
    fn try_from(value: SocialCursor) -> std::result::Result<Self, Self::Error> {
        fn number(value: &str) -> std::result::Result<u64, SocialReject> {
            let parsed: u64 = value.parse().map_err(|_| SocialReject::InvalidCursor)?;
            if parsed.to_string() != value {
                return Err(SocialReject::InvalidCursor);
            }
            Ok(parsed)
        }
        Ok(Self {
            actor: value.actor,
            scope: value.scope,
            generation: number(&value.generation)?,
            position: number(&value.position)?,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialResponse {
    pub profile: String,
    pub reply: SocialReply,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WireCommand {
    Follow(IdentityId),
    Unfollow(IdentityId),
    Block(IdentityId),
    Unblock(IdentityId),
    CreateRoom(wrp_social::RoomId),
    Invite {
        room: wrp_social::RoomId,
        member: IdentityId,
    },
    AcceptInvite(wrp_social::RoomId),
    LeaveRoom(wrp_social::RoomId),
    RemoveMember {
        room: wrp_social::RoomId,
        member: IdentityId,
    },
    Direct {
        to: IdentityId,
        envelope_base64: String,
    },
    Post {
        room: wrp_social::RoomId,
        envelope_base64: String,
    },
}
impl WireCommand {
    pub(crate) fn decode(self) -> std::result::Result<Command, SocialReject> {
        fn envelope(value: String) -> std::result::Result<Vec<u8>, SocialReject> {
            if value.len() > 90_000 {
                return Err(SocialReject::InvalidRequest);
            }
            let bytes = STANDARD
                .decode(&value)
                .map_err(|_| SocialReject::InvalidRequest)?;
            if bytes.is_empty()
                || bytes.len() > wrp_social::MAX_ENVELOPE_BYTES
                || STANDARD.encode(&bytes) != value
                || !bytes.starts_with(SYNTHETIC_ENVELOPE_BYTES)
                || bytes[SYNTHETIC_ENVELOPE_BYTES.len()..]
                    .iter()
                    .any(|byte| *byte != 0)
            {
                return Err(SocialReject::InvalidRequest);
            }
            Ok(bytes)
        }
        Ok(match self {
            Self::Follow(id) => Command::Follow(id),
            Self::Unfollow(id) => Command::Unfollow(id),
            Self::Block(id) => Command::Block(id),
            Self::Unblock(id) => Command::Unblock(id),
            Self::CreateRoom(room) => Command::CreateRoom(room),
            Self::Invite { room, member } => Command::Invite { room, member },
            Self::AcceptInvite(room) => Command::AcceptInvite(room),
            Self::LeaveRoom(room) => Command::LeaveRoom(room),
            Self::RemoveMember { room, member } => Command::RemoveMember { room, member },
            Self::Direct {
                to,
                envelope_base64,
            } => Command::Direct {
                to,
                envelope: envelope(envelope_base64)?,
            },
            Self::Post {
                room,
                envelope_base64,
            } => Command::Post {
                room,
                envelope: envelope(envelope_base64)?,
            },
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SocialRequest {
    Describe {
        profile: String,
    },
    Relationship {
        profile: String,
        target: IdentityId,
    },
    RoomRole {
        profile: String,
        room: wrp_social::RoomId,
    },
    Submit {
        profile: String,
        operation: OperationId,
        command: WireCommand,
    },
    Lookup {
        profile: String,
        operation: OperationId,
    },
    ReadMailbox {
        profile: String,
        scope: MailboxScope,
        cursor: Option<SocialCursor>,
    },
}
impl SocialRequest {
    pub fn profile(&self) -> &str {
        match self {
            Self::Describe { profile }
            | Self::Relationship { profile, .. }
            | Self::RoomRole { profile, .. }
            | Self::Submit { profile, .. }
            | Self::Lookup { profile, .. }
            | Self::ReadMailbox { profile, .. } => profile,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SocialReject {
    WrongDomain,
    WrongKind,
    InvalidProfile,
    InvalidRequest,
    Conflict,
    StaleRevision,
    Capacity,
    Forbidden,
    MissingRoom,
    DuplicateRoom,
    InvalidAction,
    InvalidCursor,
    Internal,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialMessageView {
    pub position: String,
    pub sender: IdentityId,
    pub audience: Audience,
    pub envelope_base64: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialPageView {
    pub cursor: SocialCursor,
    pub messages: Vec<SocialMessageView>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SocialReply {
    Description(SocialDescription),
    ReplicaDescription(crate::replicated_social::SocialReplicaDescription),
    Relationship(wrp_social::RelationshipView),
    RoomRole {
        room: wrp_social::RoomId,
        role: wrp_social::RoomRole,
    },
    Accepted {
        replayed: bool,
    },
    Found(bool),
    Page(SocialPageView),
    Rejected(SocialReject),
    Unavailable,
}
/// Capabilities of this bounded service, obtained through authenticated QUIC.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocialDescription {
    pub domain: WorldId,
    pub actor: IdentityId,
    pub host_profile: String,
    pub end_to_end_encryption: bool,
    pub replicated: bool,
    pub delivery_receipts: bool,
}
impl SocialDescription {
    pub fn validate(&self, domain: WorldId, actor: IdentityId) -> bool {
        self.domain == domain
            && self.actor == actor
            && self.host_profile == SOCIAL_PROFILE
            && !self.end_to_end_encryption
            && !self.replicated
            && !self.delivery_receipts
    }
}
fn storage_reply(error: JournalError) -> SocialReply {
    match reject(error) {
        SocialReject::Internal => SocialReply::Unavailable,
        rejection => SocialReply::Rejected(rejection),
    }
}
pub(crate) fn reject(error: JournalError) -> SocialReject {
    match error {
        JournalError::Rejected(error) => match error {
            wrp_social::Error::Conflict => SocialReject::Conflict,
            wrp_social::Error::StaleRevision => SocialReject::StaleRevision,
            wrp_social::Error::Capacity => SocialReject::Capacity,
            wrp_social::Error::Forbidden => SocialReject::Forbidden,
            wrp_social::Error::MissingRoom => SocialReject::MissingRoom,
            wrp_social::Error::DuplicateRoom => SocialReject::DuplicateRoom,
            wrp_social::Error::InvalidCursor => SocialReject::InvalidCursor,
            wrp_social::Error::InvalidEnvelope | wrp_social::Error::PageTooLarge => {
                SocialReject::InvalidRequest
            }
            wrp_social::Error::InvalidAction => SocialReject::InvalidAction,
        },
        _ => SocialReject::Internal,
    }
}
pub struct SocialHost {
    domain: WorldId,
    node: NodeId,
    enrollment: BTreeMap<NodeId, IdentityId>,
    pins: PeerPins,
    journal: Arc<Mutex<SocialJournal>>,
    requests: Arc<tokio::sync::Semaphore>,
}
impl SocialHost {
    pub fn new(
        domain: WorldId,
        node: NodeId,
        enrollment: BTreeMap<NodeId, IdentityId>,
        mut journal: SocialJournal,
    ) -> Result<Self> {
        if enrollment.is_empty() || enrollment.len() > MAX_ENROLLED_PEERS {
            return Err("social enrollment outside alpha budget".into());
        }
        let pins = PeerPins::new(enrollment.keys().copied())?;
        journal.bind_domain(domain.0)?;
        Ok(Self {
            domain,
            node,
            enrollment,
            pins,
            journal: Arc::new(Mutex::new(journal)),
            requests: Arc::new(tokio::sync::Semaphore::new(8)),
        })
    }
    pub async fn serve_once(&self, connection: &Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self
            .enrollment
            .get(&peer)
            .ok_or("social device is not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let mut header = frame.header.clone();
        let reply = self.dispatch(actor, frame).await;
        let kind = if matches!(reply, SocialReply::Rejected(_) | SocialReply::Unavailable) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        header.sender = self.node;
        header.kind = kind;
        header.hop = 0;
        let response = Frame::new(
            header,
            serde_json::to_vec(&SocialResponse {
                profile: SOCIAL_PROFILE.into(),
                reply,
            })?,
        )?;
        respond(send, &response).await
    }
    async fn dispatch(&self, actor: IdentityId, frame: Frame) -> SocialReply {
        match self.requests.clone().try_acquire_owned() {
            Ok(permit) => self.handle(actor, frame, permit).await,
            // Admission cannot decide whether an earlier attempt committed.
            Err(_) => SocialReply::Unavailable,
        }
    }

    async fn handle(
        &self,
        actor: IdentityId,
        frame: Frame,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> SocialReply {
        let header = frame.header.clone();
        if header.world != self.domain {
            return SocialReply::Rejected(SocialReject::WrongDomain);
        }
        if header.kind != MessageKind::Intent {
            return SocialReply::Rejected(SocialReject::WrongKind);
        }
        if frame.payload.len() > MAX_REQUEST_BYTES {
            return SocialReply::Rejected(SocialReject::InvalidRequest);
        }
        let request = match serde_json::from_slice::<SocialRequest>(&frame.payload) {
            Ok(v) => v,
            Err(_) => return SocialReply::Rejected(SocialReject::InvalidRequest),
        };
        let domain = self.domain;
        let journal = self.journal.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut journal = match journal.lock() {
                Ok(v) => v,
                Err(_) => return SocialReply::Unavailable,
            };
            match request {
                SocialRequest::Describe { profile } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    SocialReply::Description(SocialDescription {
                        domain,
                        actor,
                        host_profile: SOCIAL_PROFILE.into(),
                        end_to_end_encryption: false,
                        replicated: false,
                        delivery_receipts: false,
                    })
                }
                SocialRequest::Relationship { profile, target } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    match journal.snapshot() {
                        Ok(state) => SocialReply::Relationship(state.relationship(actor, target)),
                        Err(_) => SocialReply::Unavailable,
                    }
                }
                SocialRequest::RoomRole { profile, room } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    match journal.snapshot() {
                        Ok(state) => match state.room_role(actor, room) {
                            Ok(role) => SocialReply::RoomRole { room, role },
                            Err(_) => SocialReply::Rejected(SocialReject::Forbidden),
                        },
                        Err(_) => SocialReply::Unavailable,
                    }
                }
                SocialRequest::Submit {
                    profile,
                    operation,
                    command,
                } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    if operation != header.request {
                        return SocialReply::Rejected(SocialReject::InvalidRequest);
                    }
                    let command = match command.decode() {
                        Ok(v) => v,
                        Err(e) => return SocialReply::Rejected(e),
                    };
                    match journal.submit(actor, operation, command) {
                        Ok(d) => SocialReply::Accepted {
                            replayed: d.replayed,
                        },
                        Err(e) => storage_reply(e),
                    }
                }
                SocialRequest::Lookup { profile, operation } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    match journal.snapshot() {
                        Ok(state) => SocialReply::Found(state.lookup(actor, operation).is_some()),
                        Err(_) => SocialReply::Unavailable,
                    }
                }
                SocialRequest::ReadMailbox {
                    profile,
                    scope,
                    cursor,
                } => {
                    if profile != SOCIAL_PROFILE {
                        return SocialReply::Rejected(SocialReject::InvalidProfile);
                    }
                    let cursor = match cursor.map(TryInto::try_into).transpose() {
                        Ok(cursor) => cursor,
                        Err(_) => return SocialReply::Rejected(SocialReject::InvalidCursor),
                    };
                    match journal.read_mailbox(actor, scope, cursor.as_ref(), MAX_PAGE_MESSAGES) {
                        Ok(page) => SocialReply::Page(SocialPageView {
                            cursor: page.cursor.into(),
                            messages: page
                                .messages
                                .into_iter()
                                .map(|m| SocialMessageView {
                                    position: m.position.to_string(),
                                    sender: m.sender,
                                    audience: m.audience,
                                    envelope_base64: STANDARD.encode(m.envelope),
                                })
                                .collect(),
                        }),
                        Err(e) => storage_reply(e),
                    }
                }
            }
        })
        .await
        .unwrap_or(SocialReply::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn alpha_wire_commands_reject_plain_bytes_without_changing_checkpoint() {
        let actor = IdentityId([1; 32]);
        let mut state = wrp_social::SocialState::default();
        state
            .submit(
                IdentityId([2; 32]),
                OperationId([1; 16]),
                Command::Follow(actor),
            )
            .unwrap();
        let before = state.encode_checkpoint().unwrap();
        for command in [
            WireCommand::Direct {
                to: IdentityId([2; 32]),
                envelope_base64: STANDARD.encode(b"private plaintext"),
            },
            WireCommand::Post {
                room: wrp_social::RoomId([7; 16]),
                envelope_base64: STANDARD.encode(b"private plaintext"),
            },
        ] {
            assert_eq!(command.decode(), Err(SocialReject::InvalidRequest));
            assert_eq!(state.encode_checkpoint().unwrap(), before);
        }
        assert_eq!(
            STANDARD.encode(SYNTHETIC_ENVELOPE_BYTES),
            SYNTHETIC_ENVELOPE_BASE64
        );
        assert!(WireCommand::Direct {
            to: IdentityId([2; 32]),
            envelope_base64: SYNTHETIC_ENVELOPE_BASE64.into(),
        }
        .decode()
        .is_ok());
        let mut padded = SYNTHETIC_ENVELOPE_BYTES.to_vec();
        padded.resize(wrp_social::MAX_ENVELOPE_BYTES, 0);
        assert!(WireCommand::Post {
            room: wrp_social::RoomId([7; 16]),
            envelope_base64: STANDARD.encode(&padded),
        }
        .decode()
        .is_ok());
        *padded.last_mut().unwrap() = 1;
        assert_eq!(
            WireCommand::Post {
                room: wrp_social::RoomId([7; 16]),
                envelope_base64: STANDARD.encode(&padded),
            }
            .decode(),
            Err(SocialReject::InvalidRequest)
        );
    }
    #[tokio::test]
    async fn plaintext_rejection_leaves_local_journal_checkpoint_unchanged() {
        let path = std::env::temp_dir().join(format!(
            "wrp-social-plaintext-rejection-{}.sqlite",
            std::process::id()
        ));
        let actor = IdentityId([1; 32]);
        let domain = WorldId([9; 32]);
        let host = SocialHost::new(
            domain,
            NodeId([9; 32]),
            BTreeMap::from([(NodeId([1; 32]), actor)]),
            SocialJournal::open(&path).unwrap(),
        )
        .unwrap();
        let before = host
            .journal
            .lock()
            .unwrap()
            .snapshot()
            .unwrap()
            .encode_checkpoint()
            .unwrap();
        for command in [
            WireCommand::Direct {
                to: IdentityId([2; 32]),
                envelope_base64: STANDARD.encode(b"private plaintext"),
            },
            WireCommand::Post {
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
                    sender: NodeId([1; 32]),
                    world: domain,
                    hop: 0,
                    ttl_seconds: 5,
                },
                serde_json::to_vec(&SocialRequest::Submit {
                    profile: SOCIAL_PROFILE.into(),
                    operation,
                    command,
                })
                .unwrap(),
            )
            .unwrap();
            assert_eq!(
                host.dispatch(actor, frame).await,
                SocialReply::Rejected(SocialReject::InvalidRequest)
            );
            assert_eq!(
                host.journal
                    .lock()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .encode_checkpoint()
                    .unwrap(),
                before
            );
        }
        drop(host);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
    #[test]
    fn cursor_decimal_encoding_is_canonical_and_preserves_u64_max() {
        let cursor = MailboxCursor {
            actor: IdentityId([1; 32]),
            scope: MailboxScope::Direct,
            generation: u64::MAX,
            position: u64::MAX,
        };
        let wire: SocialCursor = cursor.clone().into();
        assert_eq!(wire.position, u64::MAX.to_string());
        assert_eq!(MailboxCursor::try_from(wire.clone()).unwrap(), cursor);
        for invalid in ["01", "+1", " 1", "-1", "18446744073709551616", ""] {
            let changed = SocialCursor {
                position: invalid.into(),
                ..wire.clone()
            };
            assert!(MailboxCursor::try_from(changed).is_err());
        }
    }
    #[tokio::test]
    async fn cancelled_request_keeps_storage_permit_until_blocking_work_finishes() {
        let path =
            std::env::temp_dir().join(format!("wrp-social-cancel-{}.sqlite", std::process::id()));
        let journal = SocialJournal::open(&path).unwrap();
        let host = Arc::new(
            SocialHost::new(
                WorldId([5; 32]),
                NodeId([1; 32]),
                BTreeMap::from([(NodeId([2; 32]), IdentityId([2; 32]))]),
                journal,
            )
            .unwrap(),
        );
        let blocker_journal = host.journal.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = std::thread::spawn(move || {
            let _held = blocker_journal.lock().unwrap();
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let frame = Frame::new(
            wrp_protocol::FrameHeader {
                protocol: wrp_protocol::ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: OperationId([1; 16]),
                sender: NodeId([2; 32]),
                world: WorldId([5; 32]),
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&SocialRequest::Submit {
                profile: SOCIAL_PROFILE.into(),
                operation: OperationId([1; 16]),
                command: WireCommand::Follow(IdentityId([3; 32])),
            })
            .unwrap(),
        )
        .unwrap();
        let permit = host.requests.clone().acquire_many_owned(8).await.unwrap();
        let worker_host = host.clone();
        let worker =
            tokio::spawn(
                async move { worker_host.handle(IdentityId([2; 32]), frame, permit).await },
            );
        tokio::time::timeout(Duration::from_secs(3), async {
            while Arc::strong_count(&host.journal) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert_eq!(host.requests.available_permits(), 0);
        release_tx.send(()).unwrap();
        blocker.join().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while host.requests.available_permits() != 8 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(host
            .journal
            .lock()
            .unwrap()
            .snapshot()
            .unwrap()
            .lookup(IdentityId([2; 32]), OperationId([1; 16]))
            .is_some());
        drop(host);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
    #[tokio::test]
    async fn saturation_never_rejects_an_already_accepted_social_operation() {
        let path = std::env::temp_dir().join(format!(
            "wrp-social-admission-{}.sqlite",
            std::process::id()
        ));
        let actor = IdentityId([1; 32]);
        let operation = OperationId([1; 16]);
        let domain = WorldId([9; 32]);
        let host = SocialHost::new(
            domain,
            NodeId([9; 32]),
            BTreeMap::from([(NodeId([1; 32]), actor)]),
            SocialJournal::open(&path).unwrap(),
        )
        .unwrap();
        let frame = Frame::new(
            wrp_protocol::FrameHeader {
                protocol: wrp_protocol::ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: operation,
                sender: NodeId([1; 32]),
                world: domain,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&SocialRequest::Submit {
                profile: SOCIAL_PROFILE.into(),
                operation,
                command: WireCommand::Follow(IdentityId([2; 32])),
            })
            .unwrap(),
        )
        .unwrap();
        let held = host.requests.clone().acquire_many_owned(8).await.unwrap();
        assert_eq!(
            host.dispatch(actor, frame.clone()).await,
            SocialReply::Unavailable
        );
        assert!(host
            .journal
            .lock()
            .unwrap()
            .snapshot()
            .unwrap()
            .lookup(actor, operation)
            .is_none());
        drop(held);
        assert_eq!(
            host.dispatch(actor, frame.clone()).await,
            SocialReply::Accepted { replayed: false }
        );
        let held = host.requests.clone().acquire_many_owned(8).await.unwrap();
        assert_eq!(
            host.dispatch(actor, frame.clone()).await,
            SocialReply::Unavailable
        );
        drop(held);
        assert_eq!(
            host.dispatch(actor, frame).await,
            SocialReply::Accepted { replayed: true }
        );
        drop(host);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
