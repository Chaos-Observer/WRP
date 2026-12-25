use super::fixture::{actor, op, Fixture, Group, DOMAIN};
use std::time::Duration;
use tokio::time::timeout;
use wrp_core::{
    authorization::{
        AuthorizationCommand, AuthorizationDomain, AuthorizationIntent, AuthorizationPolicy,
        CapabilityId, DataClass, GrantRequest, GrantScope, Principal, RoleDefinition, RoleId,
    },
    role_directory::{
        RoleCatalog, RoleCatalogProposal, RoleDirectoryCommand as Action, RoleDirectoryIntent,
        RoleDirectoryOutcome,
    },
};
use wrp_node::services::{
    directory::{Command, Response},
    role_directory as role,
};

fn member() -> RoleId {
    RoleId::new("member").unwrap()
}
fn catalog() -> RoleCatalog {
    let manage = CapabilityId::new("wrp.authz.manage").unwrap();
    let read = CapabilityId::new("wrp.world.read").unwrap();
    RoleCatalog::from_policy(
        AuthorizationPolicy {
            domain: AuthorizationDomain(DOMAIN.0),
            epoch: 1,
            owner: Principal::account(actor(1)),
            registered_capabilities: [manage.clone(), read.clone()].into(),
            owner_capabilities: [manage, read.clone()].into(),
            roles: [(
                member(),
                RoleDefinition {
                    role: member(),
                    capabilities: [read].into(),
                    maximum_data_class: DataClass::Community,
                    delegable: true,
                },
            )]
            .into(),
        },
        [actor(1), actor(2)].into(),
        2,
    )
    .unwrap()
}
fn request(request: role::Request) -> Command {
    Command::Role(Box::new(role::Envelope {
        profile: role::PROFILE.to_owned(),
        request,
    }))
}
fn apply(n: u8, command: Action) -> Command {
    request(role::Request::Apply {
        intent: Box::new(RoleDirectoryIntent {
            operation: op(n),
            expected_epoch: 1,
            effective_at_unix: 0,
            command,
        }),
    })
}
fn decision(reply: Response, outcome: RoleDirectoryOutcome, replayed: bool) {
    let Response::Role(body) = reply else {
        panic!("expected role decision: {reply:?}")
    };
    let role::Response::Decision(d) = *body else {
        panic!("unexpected role reply: {body:?}")
    };
    assert_eq!(d.outcome, outcome);
    assert_eq!(d.replayed, replayed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_quic_governs_catalog_and_assignments_with_live_epoch_fencing() {
    timeout(Duration::from_secs(60), async {
        let mut group = Group::start(Fixture::new(Some(catalog()))).await;
        let owner = group.connect(0).await;
        let governor = group.connect(1).await;
        let member_session = group.connect(2).await;
        let grants = || {
            request(role::Request::Grants {
                after: None,
                limit: 8,
            })
        };
        let roles = || {
            request(role::Request::Roles {
                after: None,
                include_retired: true,
                limit: 8,
            })
        };
        assert_eq!(
            member_session.send(55, grants()).await,
            Response::Role(Box::new(role::Response::Rejected {
                code: role::ErrorCode::NotGovernor
            }))
        );
        let grant = |time| {
            apply(
                1,
                Action::Grant {
                    authorization: AuthorizationIntent {
                        operation: op(1),
                        expected_revision: 0,
                        effective_at_unix: time,
                        command: AuthorizationCommand::Grant(GrantRequest {
                            grant_id: op(8),
                            subject: Principal::account(actor(3)),
                            role: member(),
                            scope: GrantScope::Domain,
                            purposes: Default::default(),
                            not_before_unix: 1,
                            expires_at_unix: 0,
                            maximum_budget: 0,
                        }),
                    },
                },
            )
        };
        assert_eq!(
            owner.send(1, grant(72)).await,
            Response::Role(Box::new(role::Response::Rejected {
                code: role::ErrorCode::InvalidOperation
            }))
        );
        decision(
            owner.send(1, grant(0)).await,
            RoleDirectoryOutcome::Granted,
            false,
        );
        decision(
            owner.send(1, grant(0)).await,
            RoleDirectoryOutcome::Granted,
            true,
        );
        let Response::Role(page) = governor.send(56, grants()).await else {
            panic!("no assignments")
        };
        let role::Response::Grants { records, .. } = *page else {
            panic!("invalid assignment page")
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].grant.grant_id, op(8));
        let proposal = apply(
            2,
            Action::Propose {
                proposal: RoleCatalogProposal {
                    proposal: op(9),
                    base_epoch: 1,
                    additions: vec![],
                    retire_roles: [member()].into(),
                },
            },
        );
        decision(
            owner.send(2, proposal).await,
            RoleDirectoryOutcome::Proposed,
            false,
        );
        let activate = || apply(4, Action::Activate { proposal: op(9) });
        assert_eq!(
            owner.send(4, activate()).await,
            Response::Role(Box::new(role::Response::Rejected {
                code: role::ErrorCode::ApprovalThreshold
            }))
        );
        decision(
            governor
                .send(3, apply(3, Action::Approve { proposal: op(9) }))
                .await,
            RoleDirectoryOutcome::Approved,
            false,
        );
        decision(
            owner.send(4, activate()).await,
            RoleDirectoryOutcome::Activated,
            false,
        );
        assert_eq!(governor.send(57, grants()).await, Response::SessionExpired);
        assert_eq!(
            member_session.send(58, roles()).await,
            Response::SessionExpired
        );
        assert_eq!(owner.send(1, grant(0)).await, Response::SessionExpired);
        let fresh = group.connect(0).await;
        decision(
            fresh.send(59, Command::Lookup { operation: op(4) }).await,
            RoleDirectoryOutcome::Activated,
            false,
        );
        let Response::Role(page) = fresh.send(60, roles()).await else {
            panic!("missing roles")
        };
        let role::Response::Roles { records, epoch, .. } = *page else {
            panic!("missing catalog")
        };
        assert_eq!(epoch, 2);
        assert_eq!(records.len(), 1);
        assert!(records[0].retired);
        let revoke = request(role::Request::Apply {
            intent: Box::new(RoleDirectoryIntent {
                operation: op(5),
                expected_epoch: 2,
                effective_at_unix: 0,
                command: Action::Revoke {
                    authorization: AuthorizationIntent {
                        operation: op(5),
                        expected_revision: 1,
                        effective_at_unix: 0,
                        command: AuthorizationCommand::Revoke { grant_id: op(8) },
                    },
                },
            }),
        });
        decision(
            fresh.send(5, revoke).await,
            RoleDirectoryOutcome::Revoked,
            false,
        );
        let Response::Role(page) = fresh.send(61, grants()).await else {
            panic!("missing assignments")
        };
        let role::Response::Grants { records, .. } = *page else {
            panic!("wrong assignment result")
        };
        assert_eq!(records[0].revoked_at_revision, Some(2));
        group.stop().await;
    })
    .await
    .unwrap()
}
