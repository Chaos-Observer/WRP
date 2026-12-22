//! Real two-layer QUIC test: client to leader, leader to the other two voters.
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use serde_json::{json, Value};
use std::{fs, net::UdpSocket, time::Duration};
use tokio::time::{sleep, timeout};
use wrp_core::{
    account::{AccountCommand, AccountId, AccountIntent, DeviceId, RecoveryPolicy},
    IdentityId, OperationId,
};
use wrp_node::{
    account_region::{Command, Input, Response, PROFILE},
    replicated_world::{open_account_region, ReplicatedHost},
};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_replication::account_region::{AccountRegion, Change, Entry, Reply, CAPABILITY};
use wrp_transport_quic::{certificate_id, client_endpoint, connect, request, PeerPins};
use wrp_world::pelagos::Action;
const WORLD: WorldId = WorldId([9; 32]);
const ACCOUNT: AccountId = AccountId([5; 32]);
struct Fixture(std::path::PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Session {
    client: quinn::Connection,
    _endpoint: quinn::Endpoint,
    server: quinn::Connection,
    peer: NodeId,
    pins: PeerPins,
}
impl Session {
    async fn send(
        &self,
        host: &ReplicatedHost<AccountRegion>,
        operation: u8,
        body: Value,
    ) -> Response {
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: OperationId([operation; 16]),
                sender: self.peer,
                world: WORLD,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (result, served) = tokio::join!(
            request(&self.client, &self.pins, &frame),
            host.serve_once(&self.server)
        );
        served.unwrap();
        serde_json::from_slice(&result.unwrap().payload).unwrap()
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_transport_revokes_an_open_session_in_the_same_log_as_user_actions() {
    timeout(Duration::from_secs(60), run()).await.unwrap()
}
async fn run() {
    let path = std::env::temp_dir().join(format!(
        "wrp-account-region-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    let _fixture = Fixture(path.clone());
    let mut certs = Vec::<(CertificateDer<'static>, Vec<u8>)>::new();
    for i in 0..6 {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = key_pair.serialize_der();
        fs::write(path.join(format!("{i}.der")), cert.der()).unwrap();
        if i < 3 {
            fs::write(path.join(format!("{i}.key")), &key).unwrap();
        }
        certs.push((cert.der().clone(), key));
    }
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("[::1]:0").unwrap())
        .collect();
    let members:Vec<_>=sockets.iter().enumerate().map(|(i,s)|json!({"id":i+1,"address":s.local_addr().unwrap(),"certificate":format!("{i}.der"),"server_name":"localhost"})).collect();
    let clients: Vec<_> = (3..6)
        .map(|i| json!({"certificate":format!("{i}.der"),"actor":ACCOUNT}))
        .collect();
    drop(sockets);
    let mut nodes = vec![];
    let mut tasks = vec![];
    for i in 0..3 {
        let cfg = json!({"host_profile":PROFILE,"member":i+1,"world":WORLD,"replica_bind":members[i]["address"],"client_bind":"[::1]:0","database":format!("{i}.db"),"certificate":format!("{i}.der"),"private_key":format!("{i}.key"),"members":members,"clients":clients});
        let file = path.join(format!("{i}.json"));
        fs::write(&file, cfg.to_string()).unwrap();
        let running = open_account_region(&file).await.unwrap();
        let raft = running.host.raft.clone();
        let policy = running.replica_network.policy_id();
        tasks.push(tokio::spawn(async move {
            running.replica_network.serve(raft).await
        }));
        nodes.push((
            running.host,
            running.client_endpoint,
            running.members,
            policy,
        ));
    }
    nodes[0]
        .0
        .raft
        .initialize(nodes[0].2.clone())
        .await
        .unwrap();
    // The role can change before the first quorum acknowledgement. Confirm
    // readiness before submitting the non-idempotent bootstrap exactly once.
    let index = 'election: loop {
        for (i, (host, _, _, _)) in nodes.iter().enumerate() {
            if host.raft.is_leader()
                && host
                    .raft
                    .ensure_linearizable(openraft::raft::ReadPolicy::ReadIndex)
                    .await
                    .is_ok()
            {
                break 'election i;
            }
        }
        sleep(Duration::from_millis(40)).await;
    };
    let (host, listener, _, policy) = &nodes[index];
    let pin = |i: usize| certificate_id(&certs[i].0);
    for entry in [
        Entry::Bootstrap {
            world: WORLD,
            seed: 42,
        },
        Entry::Register {
            account: ACCOUNT,
            controller: pin(3),
            recovery: RecoveryPolicy {
                threshold: 1,
                members: [IdentityId(pin(5).0)].into(),
            },
        },
    ] {
        assert_eq!(
            host.raft.client_write(entry).await.unwrap().data,
            Reply::Ready
        );
    }
    let mut sessions = vec![];
    for i in 3..6 {
        let mut roots = RootCertStore::empty();
        roots.add(certs[index].0.clone()).unwrap();
        let endpoint = client_endpoint(
            "[::1]:0".parse().unwrap(),
            vec![certs[i].0.clone()],
            PrivatePkcs8KeyDer::from(certs[i].1.clone()).into(),
            roots,
        )
        .unwrap();
        let pins = PeerPins::new([pin(index)]).unwrap();
        let (client, server) = tokio::join!(
            connect(
                &endpoint,
                listener.local_addr().unwrap(),
                "localhost",
                &pins
            ),
            async { listener.accept().await.unwrap().await.unwrap() }
        );
        sessions.push(Session {
            client: client.unwrap(),
            server,
            _endpoint: endpoint,
            pins,
            peer: pin(i),
        });
    }
    let encode = |command| {
        serde_json::to_value(Input {
            profile: PROFILE.into(),
            enrollment_policy: *policy,
            command,
        })
        .unwrap()
    };
    let device = DeviceId([6; 32]);
    let control = |n, command| {
        encode(Command::Control {
            account: ACCOUNT,
            intent: AccountIntent {
                operation: OperationId([n; 16]),
                expected_epoch: 0,
                command,
            },
        })
    };
    let enroll = control(
        1,
        AccountCommand::AddDevice {
            device,
            key: pin(4).0,
            capabilities: vec![CAPABILITY.into()],
            expires_at_unix: 4_000_000_000,
        },
    );
    assert_eq!(
        sessions[1].send(host, 1, enroll.clone()).await,
        Response::Decision(Reply::Denied)
    );
    assert!(matches!(
        sessions[0].send(host, 1, enroll).await,
        Response::Decision(Reply::Controlled(_))
    ));
    let sample = encode(Command::Submit(Change {
        account: ACCOUNT,
        device,
        epoch: 0,
        enrollment: OperationId([1; 16]),
        operation: OperationId([2; 16]),
        seed: 42,
        site: 1,
        action: Action::Sample,
        expected_revision: 0,
    }));
    for mut invalid in [sample.clone(), sample.clone(), sample.clone()]
        .into_iter()
        .enumerate()
    {
        match invalid.0 {
            0 => invalid.1["command"]["Submit"]["actor"] = json!(ACCOUNT),
            1 => invalid.1["command"]["Submit"]["account"] = json!(vec![8; 32]),
            _ => invalid.1["enrollment_policy"] = json!(vec![0; 32]),
        }
        assert_eq!(
            sessions[1].send(host, 2, invalid.1).await,
            Response::Invalid
        );
    }
    assert_eq!(
        sessions[1].send(host, 7, sample.clone()).await,
        Response::Invalid
    );
    assert_eq!(
        sessions[2].send(host, 2, sample.clone()).await,
        Response::Decision(Reply::Denied)
    );
    for replayed in [false, true] {
        assert_eq!(
            sessions[1].send(host, 2, sample.clone()).await,
            Response::Decision(Reply::Applied(wrp_world::pelagos::Decision {
                revision: 1,
                replayed
            }))
        );
    }
    let revoke = control(3, AccountCommand::RevokeDevice { device });
    assert!(matches!(
        sessions[0].send(host, 3, revoke).await,
        Response::Decision(Reply::Controlled(_))
    ));
    assert_eq!(
        sessions[1].send(host, 2, sample).await,
        Response::Decision(Reply::Denied)
    );
    drop(sessions);
    for (host, endpoint, _, _) in &nodes {
        endpoint.close(0u32.into(), b"done");
        host.raft.shutdown().await.unwrap();
    }
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}
