//! Native users connect to the leader over mutual TLS. No browser, companion
//! or platform is started. Replica RPCs use distinct QUIC endpoints.
#[path = "directory/fixture.rs"]
mod fixture;
#[path = "directory/native.rs"]
mod native;
#[path = "directory/roles.rs"]
mod roles;

use fixture::{actor, op, Fixture, Group, ACCOUNT, DOMAIN};
use serde_json::Value;
use std::{fs, time::Duration};
use tokio::time::timeout;
use wrp_core::{
    account::AccountId,
    account_directory::{
        lifecycle::{Action, Decision, Duties, Export, Intent as LifecycleIntent, Outcome},
        DirectoryCommand, DirectoryIntent, DirectoryOutcome,
    },
    asset_instance::DomainId,
};
use wrp_node::{
    runtime::group::open_directory,
    services::{
        account_directory as account,
        directory::{Command, Response},
    },
};
use wrp_protocol::identity_document::AccountDocumentTrustAnchor;
use wrp_replication::{
    directory::{Entry, Reply},
    quic::read_committed,
};

fn account(request: account::Request) -> Command {
    Command::Account(Box::new(account::Envelope {
        profile: account::PROFILE.to_owned(),
        request,
    }))
}
fn apply(n: u8, revision: u64, command: DirectoryCommand) -> Command {
    account(account::Request::Apply {
        intent: DirectoryIntent {
            operation: op(n),
            expected_revision: revision,
            command,
        },
    })
}
fn update(n: u8, revision: u64, epoch: u64, name: &str) -> Command {
    apply(
        n,
        revision,
        DirectoryCommand::Update {
            account: ACCOUNT,
            expected_control_epoch: epoch,
            display_name: name.into(),
        },
    )
}
fn manage(n: u8, revision: u64, epoch: u64, action: Action) -> Command {
    Command::Manage(Box::new(LifecycleIntent {
        operation: op(n),
        account: ACCOUNT,
        expected_control_epoch: epoch,
        expected_revision: revision,
        action,
    }))
}
fn lifecycle_status() -> Command {
    Command::LifecycleStatus { account: ACCOUNT }
}
fn decision(reply: Response, expected: DirectoryOutcome, replayed: bool) {
    let Response::Account(result) = reply else {
        panic!("expected account decision: {reply:?}");
    };
    let account::Response::Decision(d) = *result else {
        panic!("expected decision: {result:?}");
    };
    assert_eq!(d.outcome, expected);
    assert_eq!(d.replayed, replayed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_quic_commits_competing_writes_and_fences_old_and_revoked_connections() {
    timeout(Duration::from_secs(60), async {
        let mut group = Group::start(Fixture::new(None)).await;
        let a = group.connect(0).await;
        let b = group.connect(1).await;
        let outsider = group.connect(5).await;
        let mut wrong = a.frame(1, update(1, 2, 0, "Aster"));
        wrong.header.world = wrp_protocol::WorldId([10; 32]);
        assert_eq!(a.raw(&wrong).await, Response::Invalid);
        assert_eq!(a.send(9, update(1, 2, 0, "Aster")).await, Response::Invalid);
        let mut wrong = a.frame(1, update(1, 2, 0, "Aster"));
        let mut json: Value = serde_json::from_slice(&wrong.payload).unwrap();
        json["actor"] = serde_json::to_value(actor(3)).unwrap();
        wrong.payload = serde_json::to_vec(&json).unwrap();
        assert_eq!(a.raw(&wrong).await, Response::Invalid);
        let mut wrong = a.frame(1, update(1, 2, 0, "Aster"));
        let mut json: Value = serde_json::from_slice(&wrong.payload).unwrap();
        json["enrollment_policy"] = serde_json::to_value([31; 32]).unwrap();
        wrong.payload = serde_json::to_vec(&json).unwrap();
        assert_eq!(a.raw(&wrong).await, Response::Invalid);
        assert_eq!(
            a.send(
                10,
                account(account::Request::Page {
                    after: None,
                    limit: 10
                })
            )
            .await,
            Response::Invalid
        );
        assert_eq!(
            outsider.send(1, update(1, 2, 0, "Aster")).await,
            Response::SessionExpired
        );
        assert_eq!(
            outsider.send(38, lifecycle_status()).await,
            Response::NotFound
        );
        assert_eq!(
            outsider
                .send(
                    39,
                    manage(
                        39,
                        0,
                        0,
                        Action::ProposeRecoveryPolicy {
                            proposed: wrp_core::account::RecoveryPolicy {
                                threshold: 1,
                                members: [actor(2)].into(),
                            },
                        },
                    ),
                )
                .await,
            Response::SessionExpired
        );
        decision(
            a.send(1, update(1, 2, 0, "Aster")).await,
            DirectoryOutcome::Updated,
            false,
        );
        decision(
            b.send(1, update(1, 2, 0, "Aster")).await,
            DirectoryOutcome::Updated,
            true,
        );
        assert_eq!(
            a.send(
                11,
                apply(
                    11,
                    3,
                    DirectoryCommand::Close {
                        account: ACCOUNT,
                        expected_control_epoch: 0,
                    },
                ),
            )
            .await,
            Response::Account(Box::new(account::Response::Rejected {
                code: account::ErrorCode::InvalidRequest,
            }))
        );
        let read = || account(account::Request::Get { account: ACCOUNT });
        let signed = || account(account::Request::GetSigned { account: ACCOUNT });
        let Response::Account(doc) = a.send(20, signed()).await else {
            panic!("document missing")
        };
        let account::Response::SignedAccount { document } = *doc else {
            panic!("no signature")
        };
        let anchor =
            AccountDocumentTrustAnchor::new(DomainId(DOMAIN.0), group.fixture.keys[group.index])
                .unwrap();
        let checkpoint = read_committed(&group.host().raft).await.unwrap();
        document.verify(&anchor, checkpoint.digest()).unwrap();
        assert_eq!(document.record.display_name, "Aster");
        let (one, two) = tokio::join!(
            a.send(2, update(2, 3, 0, "North")),
            b.send(3, update(3, 3, 0, "South"))
        );
        let mut winner = None;
        for (key, reply) in [(2, one), (3, two)] {
            let Response::Account(body) = reply else {
                panic!("no account decision")
            };
            match *body {
                account::Response::Decision(d) => {
                    assert!(winner.replace(key).is_none());
                    assert_eq!(d.revision, 4);
                    assert_eq!(d.operation, op(key));
                }
                account::Response::Rejected {
                    code: account::ErrorCode::StaleRevision,
                } => {}
                _ => panic!("unexpected write result"),
            }
        }
        let key = winner.unwrap();
        let lookup = || Command::Lookup { operation: op(key) };
        decision(b.send(24, lookup()).await, DirectoryOutcome::Updated, false);
        assert_eq!(outsider.send(25, lookup()).await, Response::NotFound);
        assert_eq!(
            outsider.send(26, read()).await,
            Response::Account(Box::new(account::Response::Rejected {
                code: account::ErrorCode::SessionBinding
            }))
        );
        let current = read_committed(&group.host().raft).await.unwrap();
        assert_ne!(current.digest(), checkpoint.digest());
        assert!(document.verify(&anchor, current.digest()).is_err());
        let peer = group.fixture.peer(0);
        let revoke = Entry::Revoke {
            peer,
            enrollment: op(50),
        };
        assert_eq!(
            group.host().raft.client_write(revoke).await.unwrap().data,
            Reply::EnrollmentChanged
        );
        assert_eq!(a.send(27, read()).await, Response::SessionExpired);
        let replace = Entry::Reinstate {
            peer,
            previous: op(50),
            enrollment: op(90),
        };
        assert_eq!(
            group.host().raft.client_write(replace).await.unwrap().data,
            Reply::EnrollmentChanged
        );
        assert_eq!(a.send(28, signed()).await, Response::SessionExpired);
        let guardians = group.connect(2).await;
        let other_guardian = group.connect(3).await;
        let service = group.connect(4).await;
        let next_recovery = wrp_core::account::RecoveryPolicy {
            threshold: 1,
            members: [actor(9)].into(),
        };
        let proposed = manage(
            40,
            0,
            0,
            Action::ProposeRecoveryPolicy {
                proposed: next_recovery,
            },
        );
        let Response::Managed(Decision {
            outcome: Outcome::PolicyProposed,
            control_epoch: 0,
            ..
        }) = b.send(40, proposed).await
        else {
            panic!("recovery policy proposal was not committed")
        };
        assert!(matches!(
            b.send(60, lifecycle_status()).await,
            Response::ManagedStatus(status)
                if status.revision == 1 && status.pending.as_ref().is_some_and(|p| p.proposal == op(40))
        ));
        assert!(matches!(
            guardians.send(61, lifecycle_status()).await,
            Response::ManagedStatus(status)
                if status.revision == 1 && status.pending.as_ref().is_some_and(|p| p.proposal == op(40))
        ));
        assert_eq!(service.send(62, lifecycle_status()).await, Response::NotFound);
        assert_eq!(
            b.send(
                66,
                manage(
                    66,
                    1,
                    0,
                    Action::ProposeRecoveryPolicy {
                        proposed: wrp_core::account::RecoveryPolicy {
                            threshold: 1,
                            members: [actor(99)].into(),
                        },
                    },
                ),
            )
            .await,
            Response::ManageRejected(
                wrp_core::account_directory::lifecycle::Refusal::InvalidPolicy
            )
        );
        assert!(matches!(
            guardians
                .send(41, manage(41, 1, 0, Action::Approve { proposal: op(40) }))
                .await,
            Response::Managed(Decision {
                outcome: Outcome::Approved,
                ..
            })
        ));
        assert!(matches!(
            other_guardian
                .send(42, manage(42, 2, 0, Action::Approve { proposal: op(40) }))
                .await,
            Response::Managed(Decision {
                outcome: Outcome::Approved,
                ..
            })
        ));
        assert!(matches!(
            b.send(
                43,
                manage(43, 3, 0, Action::CommitRecoveryPolicy { proposal: op(40) })
            )
            .await,
            Response::Managed(Decision {
                outcome: Outcome::PolicyUpdated,
                control_epoch: 1,
                ..
            })
        ));
        assert_eq!(b.send(43, read()).await, Response::SessionExpired);
        assert_eq!(guardians.send(44, read()).await, Response::SessionExpired);
        assert_eq!(other_guardian.send(65, read()).await, Response::SessionExpired);
        assert_eq!(service.send(45, read()).await, Response::SessionExpired);

        let controller = group.connect(1).await;
        decision(
            controller
                .send(46, update(46, 5, 1, "After recovery change"))
                .await,
            DirectoryOutcome::Updated,
            false,
        );
        assert!(matches!(
            controller
                .send(
                    47,
                    manage(
                        47,
                        4,
                        1,
                        Action::RequestClosure {
                            grace_seconds: 1,
                            export: Export::Declined,
                            known_domains: Default::default(),
                        }
                    )
                )
                .await,
            Response::Managed(Decision {
                outcome: Outcome::ClosureRequested,
                ..
            })
        ));
        assert!(matches!(
            controller.send(63, lifecycle_status()).await,
            Response::ManagedStatus(status)
                if status.revision == 5 && status.pending.as_ref().is_some_and(|p| p.proposal == op(47))
        ));
        assert!(matches!(
            controller
                .send(48, manage(48, 5, 1, Action::Cancel { proposal: op(47) }))
                .await,
            Response::Managed(Decision {
                outcome: Outcome::Cancelled,
                ..
            })
        ));
        assert!(matches!(
            controller
                .send(
                    49,
                    manage(
                        49,
                        6,
                        1,
                        Action::RequestClosure {
                            grace_seconds: 1,
                            export: Export::Declined,
                            known_domains: Default::default(),
                        }
                    )
                )
                .await,
            Response::Managed(Decision {
                outcome: Outcome::ClosureRequested,
                ..
            })
        ));
        let duty = group.connect(4).await;
        assert!(matches!(
            duty.send(
                50,
                manage(
                    50,
                    7,
                    1,
                    Action::RecordDuties {
                        proposal: op(49),
                        duties: Duties {
                            settlement: [51; 32],
                            export: None,
                        },
                    }
                )
            )
            .await,
            Response::Managed(Decision {
                outcome: Outcome::DutiesRecorded,
                ..
            })
        ));
        assert!(matches!(
            guardians
                .send(51, manage(51, 8, 1, Action::Approve { proposal: op(49) }))
                .await,
            Response::SessionExpired
        ));
        let guardian = group.connect(9).await;
        assert!(matches!(
            guardian
                .send(52, manage(52, 8, 1, Action::Approve { proposal: op(49) }))
                .await,
            Response::Managed(Decision {
                outcome: Outcome::Approved,
                ..
            })
        ));
        let finalize = || manage(53, 9, 1, Action::FinalizeClosure { proposal: op(49) });
        assert_eq!(
            controller.send(53, finalize()).await,
            Response::ManageRejected(wrp_core::account_directory::lifecycle::Refusal::GracePeriod)
        );
        tokio::time::sleep(Duration::from_millis(2_200)).await;
        assert!(matches!(
            controller.send(53, finalize()).await,
            Response::Managed(Decision {
                outcome: Outcome::Closed,
                control_epoch: 2,
                ..
            })
        ));
        assert_eq!(controller.send(54, read()).await, Response::SessionExpired);
        assert_eq!(guardian.send(55, read()).await, Response::SessionExpired);
        assert_eq!(duty.send(56, read()).await, Response::SessionExpired);
        let final_session = group.connect(1).await;
        assert!(matches!(
            final_session
                .send(57, Command::Lookup { operation: op(53) })
                .await,
            Response::Managed(Decision {
                outcome: Outcome::Closed,
                ..
            })
        ));
        assert!(matches!(
            final_session.send(64, lifecycle_status()).await,
            Response::ManagedStatus(status)
                if status.revision == 10 && status.pending.is_none() && status.tombstone.is_some()
        ));
        let Response::Account(body) = final_session.send(58, read()).await else {
            panic!("missing closed tombstone")
        };
        let account::Response::Account { record } = *body else {
            panic!("unexpected closed result")
        };
        assert_eq!(record.control_epoch, 2);
        assert_eq!(
            record.status,
            wrp_core::account_directory::AccountStatus::Closed
        );
        group.stop().await;
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn signer_and_enrollment_mismatches_fail_before_creating_a_database() {
    let fixture = Fixture::new(None);
    let path = fixture.config(0);
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut invalid = original.clone();
    invalid["directory_genesis"]["genesis"]["seats"][0]["account"] =
        serde_json::to_value(AccountId([0; 32])).unwrap();
    fs::write(&path, invalid.to_string()).unwrap();
    assert!(open_directory(&path).await.is_err());
    let mut invalid = original.clone();
    invalid["directory_genesis"]["genesis"]["kind"]["Accounts"]["document_keys"] =
        serde_json::json!([fixture.keys[1]]);
    fs::write(&path, invalid.to_string()).unwrap();
    assert!(open_directory(&path).await.is_err());
    let mut invalid = original;
    invalid["clients"][0]["actor"] = serde_json::to_value(actor(7)).unwrap();
    fs::write(&path, invalid.to_string()).unwrap();
    assert!(open_directory(&path).await.is_err());
    assert!(!fixture.dir.path().join("node-0.db").exists());
}
