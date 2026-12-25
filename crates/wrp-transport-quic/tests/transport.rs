use quinn::Endpoint;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use std::time::Duration;
use wrp_core::OperationId;
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{
    certificate_id, client_endpoint, connect, receive_request, request, respond, server_endpoint,
    PeerPins,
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
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        roots
    }
    fn id(&self) -> NodeId {
        certificate_id(&self.certificate)
    }
}
struct Peers {
    server: Endpoint,
    client: Endpoint,
    server_pins: PeerPins,
    client_pins: PeerPins,
    server_id: NodeId,
    client_id: NodeId,
}
impl Peers {
    fn new() -> Self {
        let server = Certificate::generate();
        let client = Certificate::generate();
        Self {
            server: server_endpoint(
                "[::1]:0".parse().unwrap(),
                vec![server.certificate.clone()],
                server.key(),
                client.roots(),
            )
            .unwrap(),
            client: client_endpoint(
                "[::1]:0".parse().unwrap(),
                vec![client.certificate.clone()],
                client.key(),
                server.roots(),
            )
            .unwrap(),
            server_pins: PeerPins::new([client.id()]).unwrap(),
            client_pins: PeerPins::new([server.id()]).unwrap(),
            server_id: server.id(),
            client_id: client.id(),
        }
    }
    async fn pair(&self) -> (quinn::Connection, quinn::Connection) {
        let accept = async {
            tokio::time::timeout(Duration::from_secs(5), self.server.accept().await.unwrap())
                .await
                .unwrap()
                .unwrap()
        };
        let (client, server) = tokio::join!(
            connect(
                &self.client,
                self.server.local_addr().unwrap(),
                "localhost",
                &self.client_pins
            ),
            accept
        );
        (client.unwrap(), server)
    }
}
fn frame(sender: NodeId) -> Frame {
    Frame::new(
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Hello,
            request: OperationId([3; 16]),
            sender,
            world: WorldId([4; 32]),
            hop: 0,
            ttl_seconds: 5,
        },
        b"hello".to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn real_ipv6_quic_roundtrip_authenticates_both_peers() {
    let peers = Peers::new();
    assert!(peers.server.local_addr().unwrap().is_ipv6());
    let (client, server) = peers.pair().await;
    assert_eq!(peers.server_pins.verify(&server).unwrap(), peers.client_id);
    let query = frame(peers.client_id);
    let serving = async {
        let (incoming, send) = receive_request(&server, &peers.server_pins).await.unwrap();
        assert_eq!(incoming, query);
        let mut reply = incoming;
        reply.header.sender = peers.server_id;
        reply.header.kind = MessageKind::Decision;
        respond(send, &reply).await.unwrap();
    };
    let (response, _) = tokio::join!(request(&client, &peers.client_pins, &query), serving);
    assert_eq!(response.unwrap().header.sender, peers.server_id);
}

#[tokio::test]
async fn trusted_certificate_still_requires_an_explicit_pin() {
    let peers = Peers::new();
    let (_, server) = peers.pair().await;
    let wrong = PeerPins::new([NodeId([0; 32])]).unwrap();
    assert!(wrong.verify(&server).is_err());
    assert!(server.close_reason().is_some());
}

#[tokio::test]
async fn unrelated_server_certificate_is_rejected_by_tls() {
    let peers = Peers::new();
    let unrelated = Certificate::generate();
    let client = client_endpoint(
        "[::1]:0".parse().unwrap(),
        vec![unrelated.certificate.clone()],
        unrelated.key(),
        unrelated.roots(),
    )
    .unwrap();
    let accepting = async {
        let incoming = peers.server.accept().await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), incoming)
            .await
            .unwrap()
            .is_err());
    };
    let connecting = connect(
        &client,
        peers.server.local_addr().unwrap(),
        "localhost",
        &peers.client_pins,
    );
    let (result, _) = tokio::join!(connecting, accepting);
    assert!(result.is_err());
}

#[tokio::test]
async fn claimed_sender_cannot_impersonate_another_enrolled_peer() {
    let peers = Peers::new();
    let (client, server) = peers.pair().await;
    let sending = async {
        let (mut send, _receive) = client.open_bi().await.unwrap();
        send.write_all(&frame(NodeId([8; 32])).encoded_json().unwrap())
            .await
            .unwrap();
        send.finish().unwrap();
        let _ = send.stopped().await;
    };
    let (result, _) = tokio::join!(receive_request(&server, &peers.server_pins), sending);
    assert!(result.is_err());
}

#[tokio::test]
async fn response_must_bind_original_request_world_and_peer() {
    for changed in 0..3 {
        let peers = Peers::new();
        let (client, server) = peers.pair().await;
        let query = frame(peers.client_id);
        let serving = async {
            let (mut reply, send) = receive_request(&server, &peers.server_pins).await.unwrap();
            reply.header.sender = peers.server_id;
            match changed {
                0 => reply.header.request = OperationId([7; 16]),
                1 => reply.header.world = WorldId([7; 32]),
                _ => reply.header.sender = NodeId([7; 32]),
            }
            respond(send, &reply).await.unwrap();
        };
        let (result, _) = tokio::join!(request(&client, &peers.client_pins, &query), serving);
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn incomplete_stream_has_one_fixed_receive_deadline() {
    let peers = Peers::new();
    let (client, server) = peers.pair().await;
    let (mut send, _receive) = client.open_bi().await.unwrap();
    send.write_all(b"{").await.unwrap();
    let started = std::time::Instant::now();
    let result = receive_request(&server, &peers.server_pins).await;
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn enrollment_configuration_is_bounded_and_nonempty() {
    assert!(PeerPins::new([]).is_err());
    let pins = (0..=256_u16).map(|number| {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&number.to_le_bytes());
        NodeId(bytes)
    });
    assert!(PeerPins::new(pins).is_err());
}

mod migration {
    use super::*;
    use std::net::SocketAddr;
    use wrp_protocol::connectivity::path;
    use wrp_transport_quic::migration::{Binding, Policy, Session, Target};

    const WORLD: WorldId = WorldId([4; 32]);
    struct Trust {
        server: NodeId,
        refuse_new: Option<SocketAddr>,
    }
    impl Policy for Trust {
        fn allows(&self, b: Binding) -> bool {
            b.server == self.server
                && b.world == WORLD
                && b.local.ip().is_loopback()
                && self.refuse_new.is_none_or(|old| b.local == old)
        }
    }

    async fn open(bind: SocketAddr) -> (Endpoint, Session, quinn::Connection, PeerPins, Trust) {
        let server = Certificate::generate();
        let client = Certificate::generate();
        let listener = server_endpoint(
            bind,
            vec![server.certificate.clone()],
            server.key(),
            client.roots(),
        )
        .unwrap();
        let peer = PeerPins::new([client.id()]).unwrap();
        let policy = Trust {
            server: server.id(),
            refuse_new: None,
        };
        let target = Target {
            address: listener.local_addr().unwrap(),
            server_name: "localhost",
            server: server.id(),
            world: WORLD,
        };
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (session, connection) = tokio::join!(
            Session::establish(
                bind,
                vec![client.certificate.clone()],
                client.key(),
                server.roots(),
                target,
                &policy
            ),
            accepting
        );
        (listener, session.unwrap(), connection, peer, policy)
    }

    async fn migrate(bind: SocketAddr) {
        let (server, mut session, connection, peer, mut policy) = open(bind).await;
        let first = session.binding().unwrap();
        let stable = session.stable_id();
        let remote_stable = connection.stable_id();
        assert_eq!(first.local, connection.remote_address());
        policy.refuse_new = Some(first.local);
        assert!(session.migrate_path(bind, &policy).await.is_err());
        assert_eq!(session.binding(), Some(first));
        policy.refuse_new = None;
        let mut intent = frame(first.client);
        intent.header.kind = MessageKind::Intent;
        let server_side = async {
            let (mut original, send) = receive_request(&connection, &peer).await.unwrap();
            assert_eq!(original, intent);
            original.header.sender = policy.server;
            original.header.kind = MessageKind::Decision;
            respond(send, &original).await.unwrap();
        };
        let (response, _) = tokio::join!(session.exchange(&intent, &policy), server_side);
        assert_eq!(response.unwrap().header.kind, MessageKind::Decision);
        let probe = async {
            let (incoming, send) = receive_request(&connection, &peer).await.unwrap();
            assert_ne!(connection.remote_address(), first.local);
            let response =
                path::acknowledge(&incoming, first.client, policy.server, WORLD).unwrap();
            respond(send, &response).await.unwrap();
        };
        let (after, _) = tokio::join!(session.migrate_path(bind, &policy), probe);
        let next = after.unwrap();
        assert_eq!(next.local, connection.remote_address());
        assert_ne!(first.local, next.local);
        assert_eq!(first.server, next.server);
        assert_eq!(session.stable_id(), stable);
        assert_eq!(connection.stable_id(), remote_stable);
        assert_eq!(server.open_connections(), 1);
        assert!(connection.stats().frame_rx.path_response > 0);
        assert!(connection.stats().frame_tx.path_challenge > 0);
        let mut lookup = frame(first.client);
        lookup.header.request = OperationId([5; 16]);
        let serve = async {
            let (mut read, send) = receive_request(&connection, &peer).await.unwrap();
            assert_eq!(read, lookup);
            read.header.sender = policy.server;
            respond(send, &read).await.unwrap();
        };
        let (response, _) = tokio::join!(session.exchange(&lookup, &policy), serve);
        assert_eq!(response.unwrap().header.request, lookup.header.request);
    }

    #[tokio::test]
    async fn ipv6_rebinding_preserves_one_authenticated_connection_without_replaying_an_intent() {
        migrate("[::1]:0".parse().unwrap()).await
    }
    #[tokio::test]
    async fn ipv4_rebinding_preserves_one_authenticated_connection_without_replaying_an_intent() {
        migrate("127.0.0.1:0".parse().unwrap()).await
    }

    #[tokio::test]
    async fn unconfirmed_migration_or_a_dropped_probe_fences_business_traffic() {
        for cancel in [true, false] {
            let bind = "[::1]:0".parse().unwrap();
            let (_listener, mut session, c, pins, trust) = open(bind).await;
            let initial = session.binding().unwrap();
            assert!(session
                .migrate_path("127.0.0.1:0".parse().unwrap(), &trust)
                .await
                .is_err());
            assert_eq!(session.binding(), Some(initial));
            if cancel {
                let migrating = session.migrate_path(bind, &trust);
                tokio::select! {
                    result=migrating=>panic!("unexpected {result:?}"),
                    received=receive_request(&c,&pins)=>{received.unwrap();}
                }
            } else {
                let broken = async {
                    let (mut wrong, send) = receive_request(&c, &pins).await.unwrap();
                    wrong.header.sender = trust.server;
                    respond(send, &wrong).await.unwrap();
                };
                let (result, _) = tokio::join!(session.migrate_path(bind, &trust), broken);
                assert!(result.is_err());
            }
            assert_eq!(session.binding(), None);
            assert!(session
                .exchange(&frame(initial.client), &trust)
                .await
                .is_err());
        }
    }
}
