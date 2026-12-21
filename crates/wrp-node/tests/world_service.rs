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
use wrp_node::{Rejection, WorldHost, WorldReply, WorldRequest, WorldView};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{
    certificate_id, client_endpoint, connect, request, server_endpoint, PeerPins,
};
use wrp_world::{Command, Intent};
use wrp_world_store::WorldJournal;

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
            "wrp-world-node-{}-{}.sqlite",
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
    fn host(&self) -> WorldHost {
        let enrollment: BTreeMap<_, _> = self
            .client_certificates
            .iter()
            .take(2)
            .enumerate()
            .map(|(index, cert)| (cert.id(), actor(index as u8 + 1)))
            .collect();
        WorldHost::new(
            world(),
            self.server_certificate.id(),
            enrollment,
            WorldJournal::open(&self.db.0).unwrap(),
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
    host: &WorldHost,
    session: &Session,
    key: u16,
    request_value: WorldRequest,
) -> WorldReply {
    let payload = serde_json::to_vec(&request_value).unwrap();
    raw_exchange(host, session, key, world(), payload).await
}
async fn raw_exchange(
    host: &WorldHost,
    session: &Session,
    key: u16,
    world: WorldId,
    payload: Vec<u8>,
) -> WorldReply {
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
    serde_json::from_slice(&response.unwrap().payload).unwrap()
}
fn submit(n: u8, key: u16, revision: u64, command: Command) -> WorldRequest {
    WorldRequest::Submit {
        intent: Intent {
            actor: actor(n),
            operation: operation(key),
            expected_revision: revision,
            command,
        },
    }
}
async fn snapshot(host: &WorldHost, session: &Session) -> WorldView {
    match exchange(host, session, 60000, WorldRequest::Snapshot).await {
        WorldReply::Snapshot(state) => state,
        other => panic!("unexpected snapshot {other:?}"),
    }
}
fn applied(reply: WorldReply) -> wrp_node::DecisionView {
    match reply {
        WorldReply::Applied(decision) => decision,
        other => panic!("expected applied {other:?}"),
    }
}

#[tokio::test]
async fn multiple_authenticated_clients_share_one_durable_world_and_original_keys() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    applied(exchange(&host, &one, 1, submit(1, 1, 0, Command::Join)).await);
    applied(exchange(&host, &two, 1, submit(2, 1, 1, Command::Join)).await);
    let mut revision = 2;
    for step in 0..6_u16 {
        host.advance_tick().await.unwrap();
        for (session, n) in [(&one, 1), (&two, 2)] {
            let key = 10 + step;
            applied(
                exchange(
                    &host,
                    session,
                    key,
                    submit(n, key, revision, Command::Move { x: 1, z: 0 }),
                )
                .await,
            );
            revision += 1;
        }
    }
    let a = submit(1, 100, revision, Command::Gather { resource: 0 });
    let b = submit(2, 100, revision, Command::Gather { resource: 0 });
    let (result_one, result_two) = tokio::join!(
        exchange(&host, &one, 100, a.clone()),
        exchange(&host, &two, 100, b.clone())
    );
    let results = [result_one, result_two];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, WorldReply::Applied(_)))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == WorldReply::Rejected(Rejection::Stale))
            .count(),
        1
    );
    let winner = if matches!(results[0], WorldReply::Applied(_)) {
        1
    } else {
        2
    };
    let (winner_session, loser_session, original) = if winner == 1 {
        (&one, &two, a)
    } else {
        (&two, &one, b)
    };
    let loser = if winner == 1 { 2 } else { 1 };
    assert_eq!(
        exchange(
            &host,
            loser_session,
            101,
            submit(loser, 101, revision + 1, Command::Gather { resource: 0 })
        )
        .await,
        WorldReply::Rejected(Rejection::ResourceGone)
    );
    let state_one = snapshot(&host, &one).await;
    let state_two = snapshot(&host, &two).await;
    assert_eq!(state_one, state_two);
    assert_eq!(state_one.harvested, vec![0]);
    assert_eq!(
        state_one
            .players
            .iter()
            .map(|p| u16::from(p.materials))
            .sum::<u16>(),
        1
    );
    assert_eq!(state_one.tick, "6");
    // Drop the host and reopen its actual SQLite database while clients retain
    // their original operation keys. The portal never participates.
    drop(host);
    let host = harness.host();
    let restored = exchange(
        &host,
        winner_session,
        100,
        WorldRequest::Lookup {
            operation: operation(100),
        },
    )
    .await;
    assert!(matches!(restored, WorldReply::Found(Some(_))));
    assert!(applied(exchange(&host, winner_session, 100, original).await).replayed);
    assert_eq!(
        exchange(
            &host,
            loser_session,
            100,
            WorldRequest::Lookup {
                operation: operation(100)
            }
        )
        .await,
        WorldReply::Found(None)
    );
    assert_eq!(snapshot(&host, &one).await, state_one);
}

#[tokio::test]
async fn actor_world_operation_and_payload_checks_precede_storage_mutation() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    assert_eq!(
        exchange(&host, &one, 1, submit(2, 1, 0, Command::Join)).await,
        WorldReply::Rejected(Rejection::ActorMismatch)
    );
    assert_eq!(
        exchange(&host, &one, 1, submit(1, 2, 0, Command::Join)).await,
        WorldReply::Rejected(Rejection::OperationMismatch)
    );
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            1,
            WorldId([7; 32]),
            serde_json::to_vec(&WorldRequest::Snapshot).unwrap()
        )
        .await,
        WorldReply::Rejected(Rejection::WrongWorld)
    );
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            1,
            world(),
            br#"{"Snapshot":{"admin":true}}"#.to_vec()
        )
        .await,
        WorldReply::Rejected(Rejection::InvalidPayload)
    );
    let initial = snapshot(&host, &one).await;
    assert_eq!(initial.revision, "0");
    assert_eq!(initial.tick, "0");
    assert!(initial.players.is_empty());
    applied(exchange(&host, &one, 1, submit(1, 1, 0, Command::Join)).await);
    assert_eq!(snapshot(&host, &one).await.tick, "0");
    assert_eq!(
        exchange(&host, &one, 1, submit(1, 1, 1, Command::Join)).await,
        WorldReply::Rejected(Rejection::Conflict)
    );
}

#[tokio::test]
async fn trusted_but_unenrolled_transport_peer_has_no_world_access() {
    let harness = Harness::new();
    let host = harness.host();
    let stranger = harness.session(2).await;
    assert!(host.serve_once(&stranger.server).await.is_err());
    assert!(stranger.server.close_reason().is_some());
    let one = harness.session(0).await;
    assert_eq!(snapshot(&host, &one).await.revision, "0");
}

fn admit(key: u16, command: Command) -> WorldRequest {
    WorldRequest::Admit {
        operation: operation(key),
        command,
    }
}

#[tokio::test]
async fn execution_time_admission_orders_independent_moves_and_scarce_resources() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    let two = harness.session(1).await;
    let (a, b) = tokio::join!(
        exchange(&host, &one, 1, admit(1, Command::Join)),
        exchange(&host, &two, 1, admit(1, Command::Join))
    );
    let mut revisions = vec![applied(a).revision, applied(b).revision];
    revisions.sort();
    assert_eq!(revisions, vec!["1", "2"]);
    for key in 2..=7 {
        host.advance_tick().await.unwrap();
        let (a, b) = tokio::join!(
            exchange(&host, &one, key, admit(key, Command::Move { x: 1, z: 0 })),
            exchange(&host, &two, key, admit(key, Command::Move { x: 1, z: 0 }))
        );
        assert!(!applied(a).replayed);
        assert!(!applied(b).replayed);
    }
    let state = snapshot(&host, &one).await;
    assert_eq!(state.players.len(), 2);
    assert_eq!(state.players[0].position, state.players[1].position);
    let (a, b) = tokio::join!(
        exchange(&host, &one, 10, admit(10, Command::Gather { resource: 0 })),
        exchange(&host, &two, 10, admit(10, Command::Gather { resource: 0 }))
    );
    let (winner, loser) = if matches!(a, WorldReply::Applied(_)) {
        (&one, &two)
    } else {
        (&two, &one)
    };
    assert_eq!(
        [&a, &b]
            .into_iter()
            .filter(|r| matches!(r, WorldReply::Applied(_)))
            .count(),
        1
    );
    assert_eq!(
        [&a, &b]
            .into_iter()
            .filter(|r| **r == WorldReply::Rejected(Rejection::ResourceGone))
            .count(),
        1
    );
    assert_eq!(snapshot(&host, &one).await, snapshot(&host, &two).await);
    drop(host);
    let host = harness.host();
    assert!(
        applied(
            exchange(
                &host,
                winner,
                10,
                admit(10, Command::Gather { resource: 0 })
            )
            .await
        )
        .replayed
    );
    assert_eq!(
        exchange(&host, winner, 10, admit(10, Command::BuildBeacon)).await,
        WorldReply::Rejected(Rejection::Conflict)
    );
    assert!(matches!(
        exchange(
            &host,
            winner,
            90,
            WorldRequest::Lookup {
                operation: operation(10)
            }
        )
        .await,
        WorldReply::Found(Some(_))
    ));
    assert_eq!(
        exchange(
            &host,
            loser,
            90,
            WorldRequest::Lookup {
                operation: operation(10)
            }
        )
        .await,
        WorldReply::Found(None)
    );
}

#[tokio::test]
async fn admission_derives_actor_from_tls_and_rejects_key_mismatch_and_unknown_fields() {
    let harness = Harness::new();
    let host = harness.host();
    let one = harness.session(0).await;
    assert_eq!(
        exchange(&host, &one, 1, admit(2, Command::Join)).await,
        WorldReply::Rejected(Rejection::OperationMismatch)
    );
    let mut forged = serde_json::to_value(admit(1, Command::Join)).unwrap();
    forged["Admit"]["actor"] = serde_json::json!(vec![2; 32]);
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            1,
            world(),
            serde_json::to_vec(&forged).unwrap()
        )
        .await,
        WorldReply::Rejected(Rejection::InvalidPayload)
    );
    let mut nested = serde_json::to_value(admit(2, Command::Move { x: 1, z: 0 })).unwrap();
    nested["Admit"]["command"]["Move"]["actor"] = serde_json::json!(vec![2; 32]);
    assert_eq!(
        raw_exchange(
            &host,
            &one,
            2,
            world(),
            serde_json::to_vec(&nested).unwrap()
        )
        .await,
        WorldReply::Rejected(Rejection::InvalidPayload)
    );
    assert_eq!(snapshot(&host, &one).await.revision, "0");
    applied(exchange(&host, &one, 1, admit(1, Command::Join)).await);
    assert_eq!(snapshot(&host, &one).await.players[0].actor, actor(1));
    assert!(applied(exchange(&host, &one, 1, submit(1, 1, 0, Command::Join)).await).replayed);
    assert_eq!(
        exchange(&host, &one, 1, submit(1, 1, 1, Command::Join)).await,
        WorldReply::Rejected(Rejection::Conflict)
    );
}
