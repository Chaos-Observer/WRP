use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use serde_json::{json, Value};
use std::{fs, net::UdpSocket, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};
use wrp_core::{
    account::{AccountId, RecoveryPolicy},
    account_directory::lifecycle::Policy as AccountPolicy,
    authorization::Principal,
    role_directory::RoleCatalog,
    IdentityId, OperationId,
};
use wrp_node::{
    runtime::group::{open_directory, ReplicatedHost},
    services::directory::{Command, Input, Response, PROFILE},
};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_replication::directory::{Directories, Genesis, Kind, Seat};
use wrp_transport_quic::{certificate_id, client_endpoint, connect, request, PeerPins};

pub const DOMAIN: WorldId = WorldId([8; 32]);
pub const ACCOUNT: AccountId = AccountId([9; 32]);

pub fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
pub fn actor(n: u8) -> IdentityId {
    IdentityId([n; 32])
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    certs: Vec<(CertificateDer<'static>, Vec<u8>)>,
    pub keys: Vec<[u8; 32]>,
}
impl Fixture {
    pub fn new(catalog: Option<RoleCatalog>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let mut certs = vec![];
        for i in 0..13 {
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = key_pair.serialize_der();
            fs::write(base.join(format!("{i}.der")), cert.der()).unwrap();
            fs::write(base.join(format!("{i}.key")), &key).unwrap();
            certs.push((cert.der().clone(), key));
        }
        let mut keys = vec![];
        for i in 0..3 {
            let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            fs::write(base.join(format!("document-{i}.key")), bytes.as_ref()).unwrap();
            let signer = Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap();
            keys.push(signer.public_key().as_ref().try_into().unwrap());
        }
        let accounts = catalog.is_none();
        let policies = if accounts {
            vec![
                AccountPolicy {
                    account: ACCOUNT,
                    controller: actor(1),
                    recovery: RecoveryPolicy {
                        threshold: 2,
                        members: [actor(2), actor(3)].into(),
                    },
                    minimum_grace_seconds: 1,
                    duty_service: actor(4),
                    retention_policy: [41; 32],
                },
                AccountPolicy {
                    account: AccountId([10; 32]),
                    controller: actor(5),
                    recovery: RecoveryPolicy {
                        threshold: 2,
                        members: [actor(6), actor(7)].into(),
                    },
                    minimum_grace_seconds: 1,
                    duty_service: actor(8),
                    retention_policy: [42; 32],
                },
            ]
        } else {
            vec![]
        };
        let user_bindings: Vec<(usize, Principal, Option<AccountId>)> = if accounts {
            vec![
                (0, Principal::account(actor(1)), Some(ACCOUNT)),
                (1, Principal::account(actor(1)), Some(ACCOUNT)),
                (2, Principal::account(actor(2)), Some(ACCOUNT)),
                (3, Principal::account(actor(3)), Some(ACCOUNT)),
                (4, Principal::service(actor(4)), Some(ACCOUNT)),
                (5, Principal::account(actor(5)), Some(AccountId([10; 32]))),
                (6, Principal::account(actor(6)), Some(AccountId([10; 32]))),
                (7, Principal::account(actor(7)), Some(AccountId([10; 32]))),
                (8, Principal::service(actor(8)), Some(AccountId([10; 32]))),
                (9, Principal::account(actor(9)), Some(ACCOUNT)),
            ]
        } else {
            (0..3)
                .map(|id| (id, Principal::account(actor(id as u8 + 1)), None))
                .collect()
        };
        let genesis = Genesis {
            domain: DOMAIN.0,
            kind: match catalog {
                None => Kind::Accounts {
                    document_keys: keys.iter().copied().collect(),
                },
                Some(catalog) => Kind::Roles {
                    catalog: Box::new(catalog),
                },
            },
            policies,
            seats: user_bindings
                .into_iter()
                .map(|(user, principal, account)| Seat {
                    peer: certificate_id(&certs[user + 3].0),
                    enrollment: op(user as u8 + 50),
                    principal,
                    account,
                })
                .collect(),
        };
        let sockets: Vec<_> = (0..3)
            .map(|_| UdpSocket::bind("[::1]:0").unwrap())
            .collect();
        let members: Vec<_> = sockets.iter().enumerate().map(|(i,s)| json!({
            "id":i+1, "certificate":format!("{i}.der"), "address":s.local_addr().unwrap(), "server_name":"localhost",
        })).collect();
        let clients: Vec<_> = genesis
            .seats
            .iter()
            .enumerate()
            .map(|(i, s)| {
                json!({
                    "actor": s.principal.id, "certificate": format!("{}.der", i+3)
                })
            })
            .collect();
        for i in 0..3 {
            let config = json!({
                "host_profile":PROFILE, "world":DOMAIN, "members":members, "member":i+1,
                "clients":clients, "replica_bind":members[i]["address"], "client_bind":"[::1]:0",
                "certificate":format!("{i}.der"), "private_key":format!("{i}.key"),
                "database":format!("node-{i}.db"),
                "directory_genesis": {
                    "genesis":genesis, "document_private_key": accounts.then(||format!("document-{i}.key")),
                },
            });
            fs::write(base.join(format!("voter-{i}.json")), config.to_string()).unwrap();
        }
        Self { dir, certs, keys }
    }

    pub fn config(&self, n: usize) -> PathBuf {
        self.dir.path().join(format!("voter-{n}.json"))
    }
    pub fn peer(&self, user: usize) -> NodeId {
        certificate_id(&self.certs[3 + user].0)
    }

    pub fn client_config(&self, addresses: &[String], policy: Value) -> PathBuf {
        let target = |i: usize| json!({"server_address":addresses[i], "server_name":"localhost","server_certificate":format!("{i}.der")});
        let config = json!({
            "bind":"[::1]:0", "world":DOMAIN, "actor":actor(1), "certificate":"3.der", "private_key":"3.key",
            "server_address":addresses[0], "server_name":"localhost", "server_certificate":"0.der",
            "replica_group":{"host_profile":PROFILE,"enrollment_policy":policy,"alternates":[target(1),target(2)]},
        });
        let path = self.dir.path().join("client.json");
        fs::write(&path, config.to_string()).unwrap();
        path
    }
}

pub struct Group {
    pub fixture: Fixture,
    nodes: Vec<Arc<ReplicatedHost<Directories>>>,
    endpoints: Vec<quinn::Endpoint>,
    pub policy: [u8; 32],
    tasks: JoinSet<()>,
    pub index: usize,
}

impl Group {
    pub async fn start(fixture: Fixture) -> Self {
        let mut tasks = JoinSet::new();
        let mut nodes = vec![];
        let mut endpoints = vec![];
        let mut members = Default::default();
        let mut policy = [0; 32];
        for i in 0..3 {
            let r = open_directory(&fixture.config(i)).await.unwrap();
            let raft = r.host.raft.clone();
            policy = r.replica_network.policy_id();
            members = r.members;
            tasks.spawn(async move { r.replica_network.serve(raft).await.unwrap() });
            nodes.push(r.host);
            endpoints.push(r.client_endpoint);
        }
        nodes[0].raft.initialize(members).await.unwrap();
        let index = timeout(Duration::from_secs(30), async {
            loop {
                for (i, node) in nodes.iter().enumerate() {
                    if node.raft.is_leader()
                        && wrp_replication::quic::read_committed(&node.raft)
                            .await
                            .is_ok()
                    {
                        node.initialize_directory().await.unwrap();
                        return i;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        Self {
            fixture,
            nodes,
            endpoints,
            policy,
            tasks,
            index,
        }
    }
    pub fn host(&self) -> &Arc<ReplicatedHost<Directories>> {
        &self.nodes[self.index]
    }
    pub async fn connect(&mut self, user: usize) -> Session {
        let cert = &self.fixture.certs[self.index].0;
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let (client, key) = &self.fixture.certs[user + 3];
        let endpoint = client_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![client.clone()],
            PrivatePkcs8KeyDer::from(key.clone()).into(),
            roots,
        )
        .unwrap();
        let listener = &self.endpoints[self.index];
        let pins = PeerPins::new([certificate_id(cert)]).unwrap();
        let (connection, server) = tokio::join!(
            connect(
                &endpoint,
                listener.local_addr().unwrap(),
                "localhost",
                &pins
            ),
            async { listener.accept().await.unwrap().await.unwrap() }
        );
        let host = self.host().clone();
        self.tasks.spawn(async move {
            let _ = host.serve_directory_session(&server).await;
        });
        Session {
            connection: connection.unwrap(),
            _endpoint: endpoint,
            pins,
            peer: self.fixture.peer(user),
            policy: self.policy,
        }
    }
    pub async fn stop(mut self) {
        for endpoint in self.endpoints {
            endpoint.close(0u32.into(), b"test shutdown");
        }
        for node in self.nodes {
            node.raft.shutdown().await.unwrap();
        }
        self.tasks.shutdown().await;
    }
}

pub struct Session {
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
    pins: PeerPins,
    peer: NodeId,
    policy: [u8; 32],
}
impl Session {
    pub fn frame(&self, operation: u8, command: Command) -> Frame {
        Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: op(operation),
                sender: self.peer,
                world: DOMAIN,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&Input {
                profile: PROFILE.to_owned(),
                enrollment_policy: self.policy,
                command,
            })
            .unwrap(),
        )
        .unwrap()
    }
    pub async fn raw(&self, frame: &Frame) -> Response {
        let result = request(&self.connection, &self.pins, frame).await.unwrap();
        serde_json::from_slice(&result.payload).unwrap()
    }
    pub async fn send(&self, operation: u8, command: Command) -> Response {
        self.raw(&self.frame(operation, command)).await
    }
}
