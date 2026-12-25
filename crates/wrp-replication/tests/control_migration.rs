//! Two independent three-voter domains on IPv6 loopback. Inter-domain
//! delivery passes bounded signed JSON through the trusted host API.
use ring::signature::{Ed25519KeyPair, KeyPair};
use runtime::{
    control_migration::{
        host::{HostError, MigrationHost, RemotePermit, MAX_HOST_CONTROLLERS},
        ControlMigrationApplication as App, Response,
    },
    quic::{read_committed, ApplicationNode},
};
use std::time::Duration;
use tokio::time::timeout;
use wrp_core::{
    account::AccountId,
    asset_instance::DomainId,
    control_migration::{Command, Contract, ControlMigration, Error, Phase, Receipt},
    IdentityId, OperationId,
};
use wrp_protocol::control_migration_proof::{
    ControlReceiptTrustAnchor, SignedControlMigrationReceipt,
};
use wrp_replication as runtime;
#[path = "support/voters.rs"]
mod voters;
use voters::Voters;

fn leader(group: &Voters<App>) -> &ApplicationNode<App> {
    group.nodes.values().find(|node| node.is_leader()).unwrap()
}

fn key_and_anchor(domain: DomainId) -> (Ed25519KeyPair, ControlReceiptTrustAnchor) {
    let signer = Ed25519KeyPair::from_seed_unchecked(&domain.0).unwrap();
    let anchor =
        ControlReceiptTrustAnchor::new(domain, signer.public_key().as_ref().try_into().unwrap())
            .unwrap();
    (signer, anchor)
}

fn contract(id: u8) -> Contract {
    Contract {
        migration: OperationId([id; 16]),
        account: AccountId([7; 32]),
        source: DomainId([2; 32]),
        target: DomainId([3; 32]),
        generation: u64::from(id),
        controllers: [IdentityId([4; 32])].into(),
        checkpoint: [5; 32],
        terms: [6; 32],
    }
}

fn applied(result: Result<Response, HostError>, phase: Phase) -> Receipt {
    let Response::Applied(receipt) = result.unwrap() else {
        panic!("expected receipt")
    };
    assert_eq!(receipt.phase, phase);
    *receipt
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bilateral_signed_handoff_cancels_then_resumes_on_two_quic_quorums() {
    timeout(Duration::from_secs(90), async {
        let c = contract(1);
        let (source, target) = tokio::join!(
            Voters::<App>::start(c.source.0),
            Voters::<App>::start(c.target.0),
        );
        let (a_key, a_anchor) = key_and_anchor(c.source);
        let (b_key, b_anchor) = key_and_anchor(c.target);
        let a = MigrationHost::new(leader(&source), c.source, &a_key).unwrap();
        let b = MigrationHost::new(leader(&target), c.target, &b_key).unwrap();
        assert_eq!(a.initialize().await.unwrap(), Response::Initialized);
        assert_eq!(b.initialize().await.unwrap(), Response::Initialized);
        let mut a_state = ControlMigration::new(c.source);
        let mut b_state = ControlMigration::new(c.target);
        let locked = applied(a.lock_authorized(c.clone()).await, Phase::Locked);
        assert_eq!(a_state.apply(Command::Lock(c.clone())).unwrap(), locked);
        let body = a.publish(c.migration).await.unwrap();
        let a_digest = read_committed(leader(&source)).await.unwrap().digest();
        let permit = || RemotePermit {
            enrollment: &a_anchor,
            contract: &c,
            checkpoint: a_digest,
        };
        assert_eq!(
            b.receive(
                &body,
                RemotePermit {
                    checkpoint: [55; 32],
                    ..permit()
                }
            )
            .await,
            Err(HostError::Proof)
        );
        assert_eq!(
            b.receive(
                &body,
                RemotePermit {
                    enrollment: &b_anchor,
                    ..permit()
                }
            )
            .await,
            Err(HostError::Proof)
        );
        assert_eq!(
            b.receive(
                &body,
                RemotePermit {
                    contract: &contract(2),
                    ..permit()
                }
            )
            .await,
            Err(HostError::Policy)
        );
        assert_eq!(b.receive(&[], permit()).await, Err(HostError::Proof));
        assert_eq!(
            read_committed(leader(&target)).await.unwrap().state(),
            &b_state
        );
        let accepted = applied(b.receive(&body, permit()).await, Phase::Accepted);
        assert_eq!(b_state.apply(Command::Accept(locked)).unwrap(), accepted);
        let pending = b.publish(c.migration).await.unwrap();
        let b_digest = read_committed(leader(&target)).await.unwrap().digest();
        let cancelled = applied(a.cancel_authorized(c.migration).await, Phase::Cancelled);
        assert_eq!(
            a_state
                .apply(Command::Cancel {
                    migration: c.migration
                })
                .unwrap(),
            cancelled
        );
        assert_eq!(
            a.receive(
                &pending,
                RemotePermit {
                    enrollment: &b_anchor,
                    contract: &c,
                    checkpoint: b_digest
                }
            )
            .await,
            Ok(Response::Rejected(Error::WrongPhase))
        );
        let cancellation = a.publish(c.migration).await.unwrap();
        let checkpoint = read_committed(leader(&source)).await.unwrap().digest();
        let release = || RemotePermit {
            enrollment: &a_anchor,
            contract: &c,
            checkpoint,
        };
        let released = applied(b.receive(&cancellation, release()).await, Phase::Released);
        assert_eq!(
            b_state.apply(Command::Release(cancelled)).unwrap(),
            released
        );
        assert_eq!(
            applied(b.receive(&cancellation, release()).await, Phase::Released),
            released
        );
        // Replay returns the original response but cannot resurrect or sign it.
        assert_eq!(
            applied(b.receive(&body, permit()).await, Phase::Accepted),
            accepted
        );
        assert_eq!(b.publish(c.migration).await, Err(HostError::LocalTombstone));
        assert_eq!(
            read_committed(leader(&target)).await.unwrap().state(),
            &b_state
        );

        let c = contract(2);
        let locked = applied(a.lock_authorized(c.clone()).await, Phase::Locked);
        assert_eq!(a_state.apply(Command::Lock(c.clone())).unwrap(), locked);
        let body = a.publish(c.migration).await.unwrap();
        let checkpoint = read_committed(leader(&source)).await.unwrap().digest();
        let accepted = applied(
            b.receive(
                &body,
                RemotePermit {
                    enrollment: &a_anchor,
                    contract: &c,
                    checkpoint,
                },
            )
            .await,
            Phase::Accepted,
        );
        assert_eq!(
            b_state.apply(Command::Accept(locked.clone())).unwrap(),
            accepted
        );
        let body = b.publish(c.migration).await.unwrap();
        let checkpoint = read_committed(leader(&target)).await.unwrap().digest();
        let relinquished = applied(
            a.receive(
                &body,
                RemotePermit {
                    enrollment: &b_anchor,
                    contract: &c,
                    checkpoint,
                },
            )
            .await,
            Phase::Relinquished,
        );
        assert_eq!(
            a_state.apply(Command::Relinquish(accepted)).unwrap(),
            relinquished
        );
        assert_eq!(
            a.cancel_authorized(c.migration).await,
            Ok(Response::Rejected(Error::WrongPhase))
        );
        assert_eq!(
            applied(a.lock_authorized(c.clone()).await, Phase::Locked),
            locked
        );
        let body = a.publish(c.migration).await.unwrap();
        let checkpoint = read_committed(leader(&source)).await.unwrap().digest();
        assert_eq!(
            SignedControlMigrationReceipt::decode_json(&body)
                .unwrap()
                .receipt,
            relinquished
        );
        let permit = || RemotePermit {
            enrollment: &a_anchor,
            contract: &c,
            checkpoint,
        };
        let active = applied(b.receive(&body, permit()).await, Phase::Active);
        assert_eq!(
            b_state.apply(Command::Activate(relinquished)).unwrap(),
            active
        );
        assert_eq!(
            applied(b.receive(&body, permit()).await, Phase::Active),
            active
        );
        let proof =
            SignedControlMigrationReceipt::decode_json(&b.publish(c.migration).await.unwrap())
                .unwrap();
        proof
            .verify(
                &b_anchor,
                read_committed(leader(&target)).await.unwrap().digest(),
            )
            .unwrap();
        assert_eq!(proof.receipt, active);
        assert_eq!(a_state.revision(), 4);
        assert_eq!(b_state.revision(), 4);
        tokio::join!(source.finish(a_state), target.finish(b_state));
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publication_needs_a_live_quorum_and_the_correct_domain() {
    timeout(Duration::from_secs(60), async {
        let mut c = contract(255);
        let group = Voters::<App>::start(c.source.0).await;
        let (key, _) = key_and_anchor(c.source);
        let a = MigrationHost::new(leader(&group), c.source, &key).unwrap();
        assert_eq!(a.initialize().await.unwrap(), Response::Initialized);
        assert_eq!(a.publish(c.migration).await, Err(HostError::Missing));
        c.controllers = (0..=MAX_HOST_CONTROLLERS)
            .map(|i| {
                let mut id = [255; 32];
                id[0] -= i as u8;
                IdentityId(id)
            })
            .collect();
        assert_eq!(a.lock_authorized(c.clone()).await, Err(HostError::Policy));
        c.controllers.pop_first();
        let lock = applied(a.lock_authorized(c.clone()).await, Phase::Locked);
        let mut expected = ControlMigration::new(c.source);
        assert_eq!(expected.apply(Command::Lock(c.clone())).unwrap(), lock);
        assert!(a.publish(c.migration).await.is_ok());
        let wrong = MigrationHost::new(leader(&group), c.target, &key).unwrap();
        assert_eq!(wrong.publish(c.migration).await, Err(HostError::Policy));
        assert_eq!(
            wrong.cancel_authorized(c.migration).await,
            Err(HostError::Policy)
        );
        group.converge(&expected).await;
        let follower = group.nodes.values().find(|node| !node.is_leader()).unwrap();
        let stale = MigrationHost::new(follower, c.source, &key).unwrap();
        assert_eq!(
            stale.publish(c.migration).await,
            Err(HostError::Unavailable)
        );
        for endpoint in &group.servers {
            endpoint.close(0_u32.into(), b"quorum offline");
        }
        assert_eq!(a.publish(c.migration).await, Err(HostError::Unavailable));
        group.finish(expected).await;
    })
    .await
    .unwrap()
}
