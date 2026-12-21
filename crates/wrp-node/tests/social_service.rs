use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use wrp_core::{IdentityId, OperationId};
use wrp_node::social_service::{
    SocialHost, SocialReject, SocialReply, SocialRequest, SocialResponse, WireCommand,
    SOCIAL_PROFILE,
};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_social::{MailboxScope, RoomId};
use wrp_social_store::SocialJournal;
use wrp_transport_quic::{
    certificate_id, client_endpoint, connect, request, server_endpoint, PeerPins,
};

struct Certificate {
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
}
impl Certificate {
    fn generate() -> Self {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        Self {
            certificate: cert.der().clone(),
            key: key_pair.serialize_der(),
        }
    }
    fn key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.clone()).into()
    }
    fn id(&self) -> NodeId {
        certificate_id(&self.certificate)
    }
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        roots
    }
}
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Db(PathBuf);
impl Db {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "wrp-social-node-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Db {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}
struct Session {
    _endpoint: quinn::Endpoint,
    client: quinn::Connection,
    server: quinn::Connection,
    peer: NodeId,
    pins: PeerPins,
}
struct Harness {
    db: Db,
    server_certificate: Certificate,
    client_certificates: Vec<Certificate>,
    endpoint: quinn::Endpoint,
}
fn actor(index: u8) -> IdentityId {
    IdentityId([index; 32])
}
fn operation(index: u16) -> OperationId {
    let mut bytes = [0; 16];
    bytes[..2].copy_from_slice(&index.to_le_bytes());
    OperationId(bytes)
}
fn world() -> WorldId {
    WorldId([5; 32])
}
impl Harness {
    fn new() -> Self {
        let server_certificate = Certificate::generate();
        let client_certificates: Vec<_> = (0..3).map(|_| Certificate::generate()).collect();
        let mut roots = RootCertStore::empty();
        for cert in &client_certificates {
            roots.add(cert.certificate.clone()).unwrap();
        }
        let endpoint = server_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![server_certificate.certificate.clone()],
            server_certificate.key(),
            roots,
        )
        .unwrap();
        Self {
            db: Db::new(),
            server_certificate,
            client_certificates,
            endpoint,
        }
    }
    fn host(&self) -> SocialHost {
        let enrollment: BTreeMap<_, _> = self
            .client_certificates
            .iter()
            .take(2)
            .enumerate()
            .map(|(index, cert)| (cert.id(), actor(index as u8 + 1)))
            .collect();
        SocialHost::new(
            world(),
            self.server_certificate.id(),
            enrollment,
            SocialJournal::open(&self.db.0).unwrap(),
        )
        .unwrap()
    }
    async fn session(&self, index: usize) -> Session {
        let cert = &self.client_certificates[index];
        let endpoint = client_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![cert.certificate.clone()],
            cert.key(),
            self.server_certificate.roots(),
        )
        .unwrap();
        let pins = PeerPins::new([self.server_certificate.id()]).unwrap();
        let accepting = async { self.endpoint.accept().await.unwrap().await.unwrap() };
        let (client, server) = tokio::join!(
            connect(
                &endpoint,
                self.endpoint.local_addr().unwrap(),
                "localhost",
                &pins
            ),
            accepting
        );
        Session {
            _endpoint: endpoint,
            client: client.unwrap(),
            server,
            peer: cert.id(),
            pins,
        }
    }
}
async fn exchange(
    host: &SocialHost,
    session: &Session,
    key: u16,
    request_value: SocialRequest,
) -> SocialReply {
    let payload = serde_json::to_vec(&request_value).unwrap();
    raw_exchange(host, session, key, world(), payload).await
}
async fn raw_exchange(
    host: &SocialHost,
    session: &Session,
    key: u16,
    world: WorldId,
    payload: Vec<u8>,
) -> SocialReply {
    let frame = Frame::new(
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Intent,
            request: operation(key),
            sender: session.peer,
            world,
            hop: 0,
            ttl_seconds: 5,
        },
        payload,
    )
    .unwrap();
    let (response, serving) = tokio::join!(
        request(&session.client, &session.pins, &frame),
        host.serve_once(&session.server)
    );
    serving.unwrap();
    let response = response.unwrap();
    assert!(response.encoded_json().unwrap().len() <= wrp_protocol::MAX_FRAME_BYTES);
    let response: SocialResponse = serde_json::from_slice(&response.payload).unwrap();
    assert_eq!(response.profile, SOCIAL_PROFILE);
    response.reply
}

fn submit(key: u16, command: WireCommand) -> SocialRequest {
    SocialRequest::Submit {
        profile: SOCIAL_PROFILE.into(),
        operation: operation(key),
        command,
    }
}
fn lookup(key: u16) -> SocialRequest {
    SocialRequest::Lookup {
        profile: SOCIAL_PROFILE.into(),
        operation: operation(key),
    }
}
fn mailbox(
    scope: MailboxScope,
    cursor: Option<wrp_node::social_service::SocialCursor>,
) -> SocialRequest {
    SocialRequest::ReadMailbox {
        profile: SOCIAL_PROFILE.into(),
        scope,
        cursor,
    }
}
fn page(reply: SocialReply) -> wrp_node::social_service::SocialPageView {
    match reply {
        SocialReply::Page(p) => p,
        other => panic!("expected page, got {other:?}"),
    }
}
fn accepted(reply: SocialReply, replayed: bool) {
    assert_eq!(reply, SocialReply::Accepted { replayed });
}
#[tokio::test]
async fn real_quic_consent_private_mailboxes_original_keys_and_reopen() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    let send = submit(
        1,
        WireCommand::Direct {
            to: actor(2),
            envelope_base64: wrp_node::social_service::SYNTHETIC_ENVELOPE_BASE64.into(),
        },
    );
    assert_eq!(
        exchange(&host, &one, 1, send.clone()).await,
        SocialReply::Rejected(SocialReject::Forbidden)
    );
    accepted(
        exchange(&host, &two, 1, submit(1, WireCommand::Follow(actor(1)))).await,
        false,
    );
    // Discard the first durable acceptance, keeping the exact command/key.
    let _lost_confirmation = exchange(&host, &one, 1, send.clone()).await;
    assert_eq!(
        exchange(&host, &one, 9, lookup(1)).await,
        SocialReply::Found(true)
    );
    accepted(exchange(&host, &one, 1, send.clone()).await, true);
    assert_eq!(
        exchange(&host, &one, 1, submit(1, WireCommand::Block(actor(2)))).await,
        SocialReply::Rejected(SocialReject::Conflict)
    );
    // Another actor has no access to actor one's key, even on the same TLS host.
    assert_eq!(
        exchange(&host, &one, 9, lookup(55)).await,
        SocialReply::Found(false)
    );
    let first = page(exchange(&host, &two, 10, mailbox(MailboxScope::Direct, None)).await);
    assert_eq!(first.messages.len(), 1);
    assert_eq!(first.cursor.position, "1");
    assert_eq!(
        STANDARD.decode(&first.messages[0].envelope_base64).unwrap(),
        wrp_node::social_service::SYNTHETIC_ENVELOPE_BYTES
    );
    let copied = first.cursor.clone();
    assert_eq!(
        exchange(&host, &one, 11, mailbox(MailboxScope::Direct, Some(copied))).await,
        SocialReply::Rejected(SocialReject::InvalidCursor)
    );
    accepted(
        exchange(&host, &two, 55, submit(55, WireCommand::Block(actor(1)))).await,
        false,
    );
    assert!(
        page(exchange(&host, &two, 12, mailbox(MailboxScope::Direct, None)).await)
            .messages
            .is_empty()
    );
    assert_eq!(
        exchange(&host, &one, 9, lookup(55)).await,
        SocialReply::Found(false)
    );
    drop(host);
    let host = harness.host();
    accepted(exchange(&host, &one, 1, send).await, true);
    assert_eq!(
        exchange(&host, &two, 9, lookup(55)).await,
        SocialReply::Found(true)
    );
    assert_eq!(
        exchange(
            &host,
            &one,
            2,
            submit(
                2,
                WireCommand::Direct {
                    to: actor(2),
                    envelope_base64: wrp_node::social_service::SYNTHETIC_ENVELOPE_BASE64.into()
                }
            )
        )
        .await,
        SocialReply::Rejected(SocialReject::Forbidden)
    );
    let encoded = serde_json::to_string(&exchange(&host, &one, 9, lookup(1)).await).unwrap();
    assert!(!encoded.contains("revision"));
    assert!(!encoded.contains("message_cursor"));
}
#[tokio::test]
async fn real_quic_maximum_synthetic_envelopes_resume_page_and_plaintext_is_rejected() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    accepted(
        exchange(&host, &two, 1, submit(1, WireCommand::Follow(actor(1)))).await,
        false,
    );
    let rejected = WireCommand::Direct {
        to: actor(2),
        envelope_base64: STANDARD.encode(b"private plaintext"),
    };
    assert_eq!(
        exchange(&host, &one, 77, submit(77, rejected)).await,
        SocialReply::Rejected(SocialReject::InvalidRequest)
    );
    assert_eq!(
        exchange(&host, &one, 78, lookup(77)).await,
        SocialReply::Found(false)
    );
    assert!(
        page(exchange(&host, &two, 79, mailbox(MailboxScope::Direct, None)).await)
            .messages
            .is_empty()
    );
    let mut bytes = wrp_node::social_service::SYNTHETIC_ENVELOPE_BYTES.to_vec();
    bytes.resize(wrp_social::MAX_ENVELOPE_BYTES, 0);
    for key in 1..=3 {
        accepted(
            exchange(
                &host,
                &one,
                key,
                submit(
                    key,
                    WireCommand::Direct {
                        to: actor(2),
                        envelope_base64: STANDARD.encode(&bytes),
                    },
                ),
            )
            .await,
            false,
        );
    }
    let first = page(exchange(&host, &two, 10, mailbox(MailboxScope::Direct, None)).await);
    assert_eq!(first.messages.len(), 2);
    assert_eq!(first.cursor.position, "2");
    for message in &first.messages {
        assert_eq!(STANDARD.decode(&message.envelope_base64).unwrap(), bytes);
    }
    let last = page(
        exchange(
            &host,
            &two,
            11,
            mailbox(MailboxScope::Direct, Some(first.cursor)),
        )
        .await,
    );
    assert_eq!(last.messages.len(), 1);
    assert_eq!(last.cursor.position, "3");
}
#[tokio::test]
async fn real_quic_room_read_access_changes_immediately_and_rejoin_invalidates_cursor() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    let room = RoomId([7; 16]);
    for (key, command) in [
        (1, WireCommand::CreateRoom(room)),
        (
            2,
            WireCommand::Post {
                room,
                envelope_base64: wrp_node::social_service::SYNTHETIC_ENVELOPE_BASE64.into(),
            },
        ),
        (
            3,
            WireCommand::Invite {
                room,
                member: actor(2),
            },
        ),
    ] {
        accepted(
            exchange(&host, &one, key, submit(key, command)).await,
            false,
        );
    }
    assert_eq!(
        exchange(&host, &two, 10, mailbox(MailboxScope::Room(room), None)).await,
        SocialReply::Rejected(SocialReject::Forbidden)
    );
    accepted(
        exchange(&host, &two, 1, submit(1, WireCommand::AcceptInvite(room))).await,
        false,
    );
    let first = page(exchange(&host, &two, 10, mailbox(MailboxScope::Room(room), None)).await);
    assert!(first.messages.is_empty());
    assert_eq!(first.cursor.position, "0");
    accepted(
        exchange(
            &host,
            &one,
            4,
            submit(
                4,
                WireCommand::Post {
                    room,
                    envelope_base64: wrp_node::social_service::SYNTHETIC_ENVELOPE_BASE64.into(),
                },
            ),
        )
        .await,
        false,
    );
    assert_eq!(
        page(
            exchange(
                &host,
                &two,
                10,
                mailbox(MailboxScope::Room(room), Some(first.cursor.clone()))
            )
            .await
        )
        .messages
        .len(),
        1
    );
    accepted(
        exchange(&host, &two, 2, submit(2, WireCommand::LeaveRoom(room))).await,
        false,
    );
    assert_eq!(
        exchange(&host, &two, 10, mailbox(MailboxScope::Room(room), None)).await,
        SocialReply::Rejected(SocialReject::Forbidden)
    );
    accepted(
        exchange(
            &host,
            &one,
            5,
            submit(
                5,
                WireCommand::Invite {
                    room,
                    member: actor(2),
                },
            ),
        )
        .await,
        false,
    );
    accepted(
        exchange(&host, &two, 3, submit(3, WireCommand::AcceptInvite(room))).await,
        false,
    );
    assert_eq!(
        exchange(
            &host,
            &two,
            10,
            mailbox(MailboxScope::Room(room), Some(first.cursor))
        )
        .await,
        SocialReply::Rejected(SocialReject::InvalidCursor)
    );
    assert!(
        page(exchange(&host, &two, 10, mailbox(MailboxScope::Room(room), None)).await)
            .messages
            .is_empty()
    );
}
#[tokio::test]
async fn real_quic_rejects_unenrolled_peer_domain_profile_keys_and_unknown_actor() {
    let harness = Harness::new();
    let host = harness.host();
    let stranger = harness.session(2).await;
    assert!(host.serve_once(&stranger.server).await.is_err());
    assert!(stranger.server.close_reason().is_some());
    let one = harness.session(0).await;
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            1,
            WorldId([8; 32]),
            serde_json::to_vec(&lookup(1)).unwrap()
        )
        .await,
        SocialReply::Rejected(SocialReject::WrongDomain)
    );
    assert_eq!(
        exchange(
            &host,
            &one,
            1,
            SocialRequest::Lookup {
                profile: "future/2".into(),
                operation: operation(1)
            }
        )
        .await,
        SocialReply::Rejected(SocialReject::InvalidProfile)
    );
    assert_eq!(
        exchange(&host, &one, 1, submit(2, WireCommand::Follow(actor(2)))).await,
        SocialReply::Rejected(SocialReject::InvalidRequest)
    );
    let mut forged = serde_json::to_value(submit(1, WireCommand::Follow(actor(2)))).unwrap();
    forged["Submit"]["actor"] = serde_json::json!(vec![2; 32]);
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            1,
            world(),
            serde_json::to_vec(&forged).unwrap()
        )
        .await,
        SocialReply::Rejected(SocialReject::InvalidRequest)
    );
    assert_eq!(
        exchange(&host, &one, 9, lookup(1)).await,
        SocialReply::Found(false)
    );
    assert_eq!(
        exchange(
            &host,
            &one,
            1,
            submit(
                1,
                WireCommand::Direct {
                    to: actor(2),
                    envelope_base64: "!!!!".into()
                }
            )
        )
        .await,
        SocialReply::Rejected(SocialReject::InvalidRequest)
    );
}

#[tokio::test]
async fn storage_failure_reports_unknown_and_same_key_can_be_resolved_without_payload_leak() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let sql = rusqlite::Connection::open(&harness.db.0).unwrap();
    sql.execute_batch("CREATE TRIGGER reject_social_write BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT,'sensitive-fixture-error'); END;").unwrap();
    let original = submit(1, WireCommand::Follow(actor(2)));
    assert_eq!(
        exchange(&host, &one, 1, original.clone()).await,
        SocialReply::Unavailable
    );
    assert_eq!(
        exchange(&host, &one, 9, lookup(1)).await,
        SocialReply::Found(false)
    );
    sql.execute_batch("DROP TRIGGER reject_social_write;")
        .unwrap();
    accepted(exchange(&host, &one, 1, original.clone()).await, false);
    accepted(exchange(&host, &one, 1, original).await, true);
}

#[tokio::test]
async fn authenticated_private_projections_follow_consent_and_room_lifecycle() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    let describe = SocialRequest::Describe {
        profile: SOCIAL_PROFILE.into(),
    };
    let SocialReply::Description(description) = exchange(&host, &one, 90, describe).await else {
        panic!("expected authenticated description");
    };
    assert!(description.validate(world(), actor(1)));
    assert!(!description.validate(world(), actor(2)));
    assert!(!description.validate(WorldId([9; 32]), actor(1)));
    let mut changed = description.clone();
    changed.end_to_end_encryption = true;
    assert!(!changed.validate(world(), actor(1)));
    accepted(
        exchange(&host, &one, 1, submit(1, WireCommand::Follow(actor(2)))).await,
        false,
    );
    let relation = |target| SocialRequest::Relationship {
        profile: SOCIAL_PROFILE.into(),
        target,
    };
    assert_eq!(
        exchange(&host, &one, 90, relation(actor(2))).await,
        SocialReply::Relationship(wrp_social::RelationshipView {
            target: actor(2),
            following: true,
            blocked: false
        })
    );
    // Following actor two does not disclose that incoming choice to actor two.
    assert_eq!(
        exchange(&host, &two, 90, relation(actor(1))).await,
        SocialReply::Relationship(wrp_social::RelationshipView {
            target: actor(1),
            following: false,
            blocked: false
        })
    );
    accepted(
        exchange(&host, &one, 2, submit(2, WireCommand::Block(actor(2)))).await,
        false,
    );
    assert_eq!(
        exchange(&host, &one, 90, relation(actor(2))).await,
        SocialReply::Relationship(wrp_social::RelationshipView {
            target: actor(2),
            following: false,
            blocked: true
        })
    );
    accepted(
        exchange(&host, &one, 3, submit(3, WireCommand::Unblock(actor(2)))).await,
        false,
    );
    let room = RoomId([7; 16]);
    let role = |room| SocialRequest::RoomRole {
        profile: SOCIAL_PROFILE.into(),
        room,
    };
    let forbidden = SocialReply::Rejected(SocialReject::Forbidden);
    assert_eq!(exchange(&host, &two, 90, role(room)).await, forbidden);
    accepted(
        exchange(&host, &one, 4, submit(4, WireCommand::CreateRoom(room))).await,
        false,
    );
    assert_eq!(exchange(&host, &two, 90, role(room)).await, forbidden);
    assert_eq!(
        exchange(&host, &one, 90, role(room)).await,
        SocialReply::RoomRole {
            room,
            role: wrp_social::RoomRole::Owner
        }
    );
    accepted(
        exchange(
            &host,
            &one,
            5,
            submit(
                5,
                WireCommand::Invite {
                    room,
                    member: actor(2),
                },
            ),
        )
        .await,
        false,
    );
    assert_eq!(
        exchange(&host, &two, 90, role(room)).await,
        SocialReply::RoomRole {
            room,
            role: wrp_social::RoomRole::Invited
        }
    );
    accepted(
        exchange(&host, &two, 1, submit(1, WireCommand::AcceptInvite(room))).await,
        false,
    );
    assert_eq!(
        exchange(&host, &two, 90, role(room)).await,
        SocialReply::RoomRole {
            room,
            role: wrp_social::RoomRole::Member
        }
    );
    accepted(
        exchange(
            &host,
            &one,
            6,
            submit(
                6,
                WireCommand::RemoveMember {
                    room,
                    member: actor(2),
                },
            ),
        )
        .await,
        false,
    );
    assert_eq!(exchange(&host, &two, 90, role(room)).await, forbidden);
    drop(host);
    let host = harness.host();
    assert_eq!(exchange(&host, &two, 90, role(room)).await, forbidden);
    assert_eq!(
        exchange(&host, &one, 90, relation(actor(2))).await,
        SocialReply::Relationship(wrp_social::RelationshipView {
            target: actor(2),
            following: false,
            blocked: false
        })
    );
    for input in [
        SocialRequest::Describe {
            profile: "unknown/1".into(),
        },
        SocialRequest::Relationship {
            profile: "unknown/1".into(),
            target: actor(2),
        },
        SocialRequest::RoomRole {
            profile: "unknown/1".into(),
            room,
        },
    ] {
        assert_eq!(
            exchange(&host, &one, 90, input).await,
            SocialReply::Rejected(SocialReject::InvalidProfile)
        );
    }
    let mut forged = serde_json::to_value(relation(actor(2))).unwrap();
    forged["Relationship"]["actor"] = serde_json::json!(vec![2; 32]);
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            90,
            world(),
            serde_json::to_vec(&forged).unwrap()
        )
        .await,
        SocialReply::Rejected(SocialReject::InvalidRequest)
    );
}
