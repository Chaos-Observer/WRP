//! Checked world requests and bounded selection among explicitly enrolled replicas.
//! Business writes are sent once. Unknown outcomes require original-key recovery.
use crate::{
    config::{Client, ClientTarget},
    Result, ServiceDescription, WorldReply, WorldRequest,
};
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{connect, request, PeerPins};

const PROBE_BUDGET: Duration = Duration::from_secs(4);
const CALL_BUDGET: Duration = Duration::from_secs(12);

struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
struct Selected {
    channel: Channel,
    description: ServiceDescription,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"world request ended");
    }
}
#[derive(Clone)]
struct Probe {
    endpoint: quinn::Endpoint,
    sender: NodeId,
    world: WorldId,
    actor: Option<IdentityId>,
    policy: Option<[u8; 32]>,
    operation: OperationId,
}
impl Probe {
    fn frame(&self, body: &WorldRequest) -> Result<Frame> {
        Ok(Frame::new(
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
        )?)
    }
    async fn open(&self, target: ClientTarget) -> Result<Selected> {
        let connection = connect(
            &self.endpoint,
            target.address,
            &target.server_name,
            &target.pins,
        )
        .await?;
        // Install the close guard before any cancellable request.
        let channel = Channel {
            connection,
            pins: target.pins,
        };
        let response = request(
            &channel.connection,
            &channel.pins,
            &self.frame(&WorldRequest::Describe)?,
        )
        .await?;
        let WorldReply::Description(description) = serde_json::from_slice(&response.payload)?
        else {
            return Err("world description unavailable".into());
        };
        if !description.validate(self.world)
            || self.actor.is_some_and(|actor| description.actor != actor)
            || self.policy.is_some_and(|policy| {
                description.enrollment_policy != Some(policy)
                    || description.host_profile != crate::replicated_world::PROFILE
            })
        {
            return Err("world description does not match local enrollment".into());
        }
        if self.policy.is_some() {
            let response = request(
                &channel.connection,
                &channel.pins,
                &self.frame(&WorldRequest::Snapshot)?,
            )
            .await?;
            if !matches!(serde_json::from_slice::<WorldReply>(&response.payload)?, WorldReply::Snapshot(view) if view.profile == wrp_world::PROFILE)
            {
                return Err("candidate has no confirmed quorum read".into());
            }
        }
        Ok(Selected {
            channel,
            description,
        })
    }
}

/// One business request on one authenticated connection, after checking its
/// configured actor and world. Replica selection probes only read-only methods.
/// No transport failure triggers an automatic business request resubmission.
pub async fn execute(
    client: &Client,
    operation: OperationId,
    body: &WorldRequest,
) -> Result<WorldReply> {
    timeout(CALL_BUDGET, async {
        let probe = Probe {
            endpoint: client.endpoint.clone(),
            sender: client.node,
            world: client.config.world,
            actor: client.config.actor,
            policy: client.replicas.as_ref().map(|r| r.policy),
            operation,
        };
        let selected = if let Some(group) = &client.replicas {
            let mut probes = JoinSet::new();
            for target in &group.targets {
                let mut probe = probe.clone();
                probe.endpoint = client.endpoint_for(target.address)?.clone();
                let delay = client.probe_delay(target.address);
                let target = target.clone();
                probes.spawn(async move {
                    tokio::time::sleep(delay).await;
                    timeout(PROBE_BUDGET, probe.open(target))
                        .await
                        .map_err(|_| "replica probe timed out")?
                });
            }
            let mut found = None;
            while let Some(result) = probes.join_next().await {
                if let Ok(Ok(selected)) = result {
                    found = Some(selected);
                    break;
                }
            }
            probes.abort_all();
            // Drop completed unselected connections and await cancellation guards.
            while probes.join_next().await.is_some() {}
            found.ok_or("no enrolled replica provided a matching quorum read")?
        } else {
            probe.open(client.primary_target()).await?
        };
        if matches!(body, WorldRequest::Describe) {
            return Ok(WorldReply::Description(selected.description.clone()));
        }
        let response = request(
            &selected.channel.connection,
            &selected.channel.pins,
            &probe.frame(body)?,
        )
        .await?;
        Ok(serde_json::from_slice(&response.payload)?)
    })
    .await
    .map_err(|_| "world request timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ReplicaGroup};
    use rustls::{
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
        RootCertStore,
    };
    use std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };
    use tokio::sync::Barrier;
    use wrp_transport_quic::{
        certificate_id, client_endpoint, receive_request, respond, server_endpoint,
    };

    struct Cert {
        der: CertificateDer<'static>,
        key: Vec<u8>,
    }
    impl Cert {
        fn new() -> Self {
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            Self {
                der: cert.der().clone(),
                key: key_pair.serialize_der(),
            }
        }
        fn key(&self) -> rustls::pki_types::PrivateKeyDer<'static> {
            PrivatePkcs8KeyDer::from(self.key.clone()).into()
        }
    }
    struct SessionCount(Arc<AtomicUsize>);
    impl Drop for SessionCount {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Fixture {
        client: Client,
        endpoints: Vec<quinn::Endpoint>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
        active: Arc<AtomicUsize>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        unavailable: Arc<AtomicUsize>,
        probe_reads: Arc<AtomicUsize>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.client.endpoint.close(0_u32.into(), b"test ended");
            if let Some(endpoint) = &self.client.alternate_endpoint {
                endpoint.close(0_u32.into(), b"test ended");
            }
            for endpoint in &self.endpoints {
                endpoint.close(0_u32.into(), b"test ended");
            }
            for task in &self.tasks {
                task.abort();
            }
        }
    }
    impl Fixture {
        fn new() -> Self {
            Self::with_address_families(false)
        }
        fn with_address_families(mixed: bool) -> Self {
            let person = Cert::new();
            let person_id = certificate_id(&person.der);
            let active = Arc::new(AtomicUsize::new(0));
            let writes = Arc::new(Mutex::new(Vec::new()));
            let unavailable = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(if mixed { 1 } else { 2 }));
            let probe_reads = Arc::new(AtomicUsize::new(0));
            let mut roots = RootCertStore::empty();
            let mut endpoints = Vec::new();
            let mut targets = Vec::new();
            let mut tasks = Vec::new();
            for member in 1..=2 {
                let cert = Cert::new();
                let node = certificate_id(&cert.der);
                roots.add(cert.der.clone()).unwrap();
                let mut client_roots = RootCertStore::empty();
                client_roots.add(person.der.clone()).unwrap();
                let endpoint = server_endpoint(
                    if mixed && member == 2 {
                        "127.0.0.1:0"
                    } else {
                        "[::1]:0"
                    }
                    .parse()
                    .unwrap(),
                    vec![cert.der.clone()],
                    cert.key(),
                    client_roots,
                )
                .unwrap();
                targets.push(ClientTarget {
                    address: endpoint.local_addr().unwrap(),
                    server_name: "localhost".into(),
                    pins: PeerPins::new([node]).unwrap(),
                });
                let serving = endpoint.clone();
                let active = active.clone();
                let writes = writes.clone();
                let unavailable = unavailable.clone();
                let barrier = barrier.clone();
                let probe_reads = probe_reads.clone();
                tasks.push(tokio::spawn(async move {
                    let mut sessions = JoinSet::new();
                    loop {
                        tokio::select! {
                            Some(_) = sessions.join_next(), if !sessions.is_empty() => {},
                            incoming = serving.accept() => {
                                let Some(incoming) = incoming else { break };
                                let active = active.clone(); let writes = writes.clone(); let unavailable = unavailable.clone(); let barrier = barrier.clone(); let probe_reads = probe_reads.clone();
                                sessions.spawn(async move {
                                    let Ok(connection) = incoming.await else {return};
                                    active.fetch_add(1, Ordering::SeqCst); let _active = SessionCount(active);
                                    let pins = PeerPins::new([person_id]).unwrap();
                                    while let Ok((frame, send)) = receive_request(&connection, &pins).await {
                                        let body: WorldRequest = serde_json::from_slice(&frame.payload).unwrap();
                                        let reply = match body {
                                            WorldRequest::Describe => {
                                                let mut d = ServiceDescription::single(WorldId([9;32]), IdentityId([1;32]));
                                                d.host_profile = crate::replicated_world::PROFILE.into(); d.authority = "trusted-raft-cft".into();
                                                d.member = Some(member.to_string()); d.read_policy = "quorum-read-index".into(); d.enrollment_policy = Some([7;32]);
                                                WorldReply::Description(d)
                                            }
                                            WorldRequest::Snapshot => {
                                                probe_reads.fetch_add(1, Ordering::SeqCst);
                                                // Both read-only probes must be live before selecting a path.
                                                barrier.wait().await;
                                                if unavailable.load(Ordering::SeqCst) == 2 { connection.closed().await; break; }
                                                WorldReply::Snapshot(wrp_world::World::default().into())
                                            }
                                            WorldRequest::Submit {..} | WorldRequest::Admit {..} => {
                                                writes.lock().unwrap().push(frame.payload.clone());
                                                if unavailable.load(Ordering::SeqCst) == 0 {
                                                    // Model a committed request whose reply never reaches caller.
                                                    connection.close(1_u32.into(), b"acknowledgement dropped"); break;
                                                }
                                                WorldReply::Unavailable
                                            }
                                            WorldRequest::Lookup {..} => WorldReply::Found(None),
                                        };
                                        let mut header = frame.header; header.sender = node; header.kind = MessageKind::Decision;
                                        let response = Frame::new(header, serde_json::to_vec(&reply).unwrap()).unwrap();
                                        if respond(send, &response).await.is_err() { break }
                                    }
                                    connection.close(0_u32.into(), b"test session ended");
                                });
                            }
                        }
                    }
                }));
                endpoints.push(endpoint);
            }
            let alternate_endpoint = mixed.then(|| {
                client_endpoint(
                    "127.0.0.1:0".parse().unwrap(),
                    vec![person.der.clone()],
                    person.key(),
                    roots.clone(),
                )
                .unwrap()
            });
            let endpoint = client_endpoint(
                "[::1]:0".parse().unwrap(),
                vec![person.der.clone()],
                person.key(),
                roots,
            )
            .unwrap();
            let config = ClientConfig {
                actor: Some(IdentityId([1; 32])),
                replica_group: None,
                alternate_bind: alternate_endpoint.as_ref().map(|e| e.local_addr().unwrap()),
                bind: endpoint.local_addr().unwrap(),
                server_address: targets[0].address,
                server_name: "localhost".into(),
                world: WorldId([9; 32]),
                certificate: PathBuf::new(),
                private_key: PathBuf::new(),
                server_certificate: PathBuf::new(),
                discovery_file: None,
            };
            let client = Client {
                endpoint,
                alternate_endpoint,
                node: person_id,
                pins: targets[0].pins.clone(),
                config,
                replicas: Some(ReplicaGroup {
                    policy: [7; 32],
                    targets,
                }),
                discovery: Vec::new(),
            };
            Self {
                client,
                endpoints,
                tasks,
                active,
                writes,
                unavailable,
                probe_reads,
            }
        }
        async fn assert_closed(&self) {
            timeout(Duration::from_secs(2), async {
                while self.active.load(Ordering::SeqCst) != 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("selected and unselected probe sessions must close");
        }
    }
    #[tokio::test]
    async fn lost_ack_and_unavailable_never_resubmit_business_to_another_target() {
        let f = Fixture::new();
        let operation = OperationId([1; 16]);
        let body = WorldRequest::Admit {
            operation,
            command: wrp_world::Command::Join,
        };
        assert!(execute(&f.client, operation, &body).await.is_err());
        assert_eq!(
            f.writes.lock().unwrap().len(),
            1,
            "lost acknowledgement must not trigger a second send"
        );
        f.assert_closed().await;
        f.unavailable.store(1, Ordering::SeqCst);
        // This second send is an explicit caller retry with exactly the original bytes.
        assert_eq!(
            execute(&f.client, operation, &body).await.unwrap(),
            WorldReply::Unavailable
        );
        f.assert_closed().await;
        let writes = f.writes.lock().unwrap();
        assert_eq!(writes.len(), 2);
        assert_eq!(
            writes[0], writes[1],
            "explicit retry must preserve original command bytes"
        );
    }
    #[tokio::test]
    async fn configured_actor_policy_and_per_target_pins_are_required_before_mutation() {
        let mut f = Fixture::new();
        let operation = OperationId([2; 16]);
        let body = WorldRequest::Admit {
            operation,
            command: wrp_world::Command::Join,
        };
        f.client.config.actor = Some(IdentityId([2; 32]));
        assert!(execute(&f.client, operation, &body).await.is_err());
        f.assert_closed().await;
        f.client.config.actor = Some(IdentityId([1; 32]));
        f.client.replicas.as_mut().unwrap().policy = [8; 32];
        assert!(execute(&f.client, operation, &body).await.is_err());
        f.assert_closed().await;
        f.client.replicas.as_mut().unwrap().policy = [7; 32];
        let targets = &mut f.client.replicas.as_mut().unwrap().targets;
        let address = targets[0].address;
        targets[0].address = targets[1].address;
        targets[1].address = address;
        // Both certificates are trusted TLS roots. Each path still needs its own exact pin.
        assert!(execute(&f.client, operation, &body).await.is_err());
        f.assert_closed().await;
        assert!(f.writes.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn cancelling_selection_closes_all_live_read_only_probes() {
        let f = Fixture::new();
        f.unavailable.store(2, Ordering::SeqCst);
        let operation = OperationId([3; 16]);
        let body = WorldRequest::Admit {
            operation,
            command: wrp_world::Command::Join,
        };
        let mut pending = Box::pin(execute(&f.client, operation, &body));
        tokio::select! {
            _ = &mut pending => panic!("stalled probes must not select a node"),
            result = timeout(Duration::from_secs(2), async {
                while f.probe_reads.load(Ordering::SeqCst) < 2 { tokio::time::sleep(Duration::from_millis(5)).await; }
            }) => result.expect("both read-only probes should be live"),
        }
        drop(pending);
        f.assert_closed().await;
        assert!(f.writes.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn mixed_family_routes_fallback_to_ipv4_without_repeating_lost_ack_write() {
        let f = Fixture::with_address_families(true);
        let group = f.client.replicas.as_ref().unwrap();
        assert_eq!(
            f.client.probe_delay(group.targets[0].address),
            Duration::ZERO
        );
        assert_eq!(
            f.client.probe_delay(group.targets[1].address),
            Duration::from_millis(250)
        );
        assert!(f
            .client
            .endpoint_for(group.targets[0].address)
            .unwrap()
            .local_addr()
            .unwrap()
            .is_ipv6());
        assert!(f
            .client
            .endpoint_for(group.targets[1].address)
            .unwrap()
            .local_addr()
            .unwrap()
            .is_ipv4());
        f.endpoints[0].close(0_u32.into(), b"IPv6 path unavailable");
        let operation = OperationId([11; 16]);
        let body = WorldRequest::Admit {
            operation,
            command: wrp_world::Command::Join,
        };
        assert!(execute(&f.client, operation, &body).await.is_err());
        f.assert_closed().await;
        assert_eq!(f.writes.lock().unwrap().len(), 1);
        f.unavailable.store(1, Ordering::SeqCst);
        assert_eq!(
            execute(&f.client, operation, &body).await.unwrap(),
            WorldReply::Unavailable
        );
        f.assert_closed().await;
        let writes = f.writes.lock().unwrap();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0], writes[1]);
    }
    #[tokio::test]
    async fn mixed_family_route_still_requires_exact_pin_and_explicit_local_socket() {
        let mut f = Fixture::with_address_families(true);
        f.endpoints[0].close(0_u32.into(), b"IPv6 path unavailable");
        let operation = OperationId([12; 16]);
        let body = WorldRequest::Admit {
            operation,
            command: wrp_world::Command::Join,
        };
        let group = f.client.replicas.as_mut().unwrap();
        group.targets[1].pins = group.targets[0].pins.clone();
        assert!(execute(&f.client, operation, &body).await.is_err());
        f.assert_closed().await;
        assert!(f.writes.lock().unwrap().is_empty());
        let endpoint = f.client.alternate_endpoint.take().unwrap();
        assert!(f
            .client
            .endpoint_for("127.0.0.1:1234".parse().unwrap())
            .is_err());
        endpoint.close(0_u32.into(), b"test ended");
    }
}
