//! The two enrolled account groups are independent state machines. The
//! authenticated read barrier and device keystore are simulated in this test.
use wrp_core::{
    account::{AccountCommand, AccountId, AccountIntent, DeviceId, RecoveryPolicy},
    asset_instance::{AssetInstanceId, DomainId},
    vault::{RightsProof, VaultCommand, VaultIndex},
    Command, IdentityId, Intent, ItemName, OperationId,
};
use wrp_framework::lifecycle::{DomainScope, Position};
use wrp_node::clients::personal::*;
use wrp_protocol::{NodeId, WorldId};
use wrp_replication::{
    account_assets::{
        AccountAssets as App, Change, Entry, Genesis, Grant, Registration, Reply, State, ISSUE,
        READ,
    },
    application::Application,
};
use zeroize::Zeroizing;

const ACCOUNT: AccountId = AccountId([9; 32]);
const OWNER: IdentityId = IdentityId(ACCOUNT.0);
const DISPLAY: IdentityId = IdentityId([40; 32]);
const ADMIN: IdentityId = IdentityId([70; 32]);
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn pin(n: u8) -> NodeId {
    NodeId([n; 32])
}

#[derive(Clone)]
struct Service {
    scope: DomainScope,
    state: State,
    clock: u64,
}
impl Source for Service {
    fn current(&self, _: DomainScope) -> Option<Observation<'_>> {
        Some(Observation {
            authority: self.scope,
            state: &self.state,
            at: self.clock,
        })
    }
}
impl Service {
    fn new(id: u8) -> Self {
        let mut s = Self {
            scope: DomainScope {
                domain: [id; 32],
                configuration_epoch: 5,
                rules_version: 1,
                storage_version: 1,
            },
            state: State::default(),
            clock: 51,
        };
        let g = Genesis {
            world: s.world(),
            principals: (1..=5).map(|n| (pin(n), ACCOUNT)).collect(),
            accounts: vec![Registration {
                account: ACCOUNT,
                controller: pin(3),
                recovery: RecoveryPolicy {
                    threshold: 1,
                    members: [IdentityId(pin(4).0)].into(),
                },
            }],
            issuers: vec![ACCOUNT],
        };
        assert_eq!(App::apply(&mut s.state, Entry::Bootstrap(g)), Reply::Ready);
        s.enroll(1, 1);
        s
    }
    fn world(&self) -> WorldId {
        WorldId(self.scope.domain)
    }
    fn control(&mut self, n: u8, command: AccountCommand) {
        let e = Entry::Control {
            world: self.world(),
            account: ACCOUNT,
            peer: pin(3),
            intent: AccountIntent {
                operation: op(n),
                expected_epoch: 0,
                command,
            },
        };
        assert!(matches!(
            App::apply(&mut self.state, e),
            Reply::Controlled(_)
        ));
    }
    fn enroll(&mut self, n: u8, key: u8) {
        self.control(
            n,
            AccountCommand::AddDevice {
                device: DeviceId(pin(key).0),
                key: pin(key).0,
                capabilities: vec![READ.into(), ISSUE.into()],
                expires_at_unix: 100,
            },
        );
    }
    fn revoke(&mut self) {
        self.control(
            30,
            AccountCommand::RevokeDevice {
                device: DeviceId(pin(1).0),
            },
        );
    }
    fn subject(&self, key: u8) -> Subject {
        Subject {
            authority: self.scope,
            account: ACCOUNT,
            peer: pin(key),
            enrollment: self
                .state
                .access(ACCOUNT, pin(key), self.clock)
                .unwrap()
                .grant,
        }
    }
    fn client(&self, key: u8, handle: &Credential) -> ControlVerifier {
        let index = self.state.recorded_entries();
        ControlVerifier::new(
            self.subject(key),
            handle.clone(),
            Position {
                index,
                head: self.state.prefix_at(index).unwrap(),
            },
            self.clock,
        )
        .unwrap()
    }
    fn issue(&mut self, revision: u64, item: &str, quantity: u64) {
        let entry = Entry::Submit {
            world: self.world(),
            peer: pin(1),
            now_unix: self.clock,
            change: Change {
                account: ACCOUNT,
                grant: Grant {
                    device: DeviceId(pin(1).0),
                    epoch: 0,
                    enrollment: op(1),
                },
                intent: Intent {
                    operation: op(10 + revision as u8),
                    expected_revision: revision,
                    command: Command::Issue {
                        item: ItemName::new(item).unwrap(),
                        to: OWNER,
                        quantity,
                    },
                },
            },
        };
        let reply = App::apply(&mut self.state, entry);
        assert!(matches!(reply, Reply::Applied(_)), "{reply:?}");
    }
}
fn handle(n: u8) -> Credential {
    Credential::enrolled(pin(n), ADMIN).unwrap()
}
fn policy(s: Subject, purpose: Purpose) -> Policy {
    Policy {
        allowed: Disclosure {
            subject: s,
            recipient: DISPLAY,
            purpose,
        },
        version: 1,
        not_before: 1,
        expires: 95,
        minimum_position: 2,
    }
}
fn allow(policy: &Policy) -> Approval<'_> {
    Approval {
        policy,
        current_version: policy.version,
        recipient: policy.allowed.recipient,
    }
}

#[test]
fn two_independent_inventory_sources_never_merge_balances_or_accept_a_foreign_cursor() {
    let credential = handle(1);
    let mut a = Service::new(80);
    let mut b = Service::new(81);
    let mut first = a.client(1, &credential);
    let mut second = b.client(1, &credential);
    let pa = policy(a.subject(1), Purpose::Inventory);
    let pb = policy(b.subject(1), Purpose::Inventory);
    a.issue(0, "alloy", 10);
    a.issue(1, "stone", 7);
    b.issue(0, "alloy", 4);
    let raw = first.refresh_inventory(&a, allow(&pa), None, 1).unwrap();
    let view = first.present_inventory(&a, allow(&pa), &raw).unwrap();
    assert_eq!(view.source, a.scope);
    assert_eq!(view.items[0].1.available, 10);
    let cursor = view.next.unwrap();
    let next = first
        .refresh_inventory(&a, allow(&pa), Some(&cursor), 1)
        .unwrap();
    assert_eq!(
        first
            .present_inventory(&a, allow(&pa), &next)
            .unwrap()
            .items[0]
            .1
            .available,
        7
    );
    assert_eq!(
        second
            .refresh_inventory(&b, allow(&pb), Some(&cursor), 1)
            .err(),
        Some(Denied::Changed)
    );
    assert_eq!(
        second.present_inventory(&b, allow(&pb), &raw),
        Err(Denied::Changed)
    );
    assert_eq!(
        first.refresh_inventory(&b, allow(&pa), None, 1).err(),
        Some(Denied::Binding)
    );
    assert_eq!(
        second.refresh_inventory(&b, allow(&pa), None, 1).err(),
        Some(Denied::Policy)
    );
    assert_eq!(
        first.refresh_inventory(&a, allow(&pa), None, 0).err(),
        Some(Denied::Invalid)
    );
    a.issue(2, "wood", 1);
    assert_eq!(
        first.present_inventory(&a, allow(&pa), &raw),
        Err(Denied::Changed)
    );
    assert_eq!(
        first
            .refresh_inventory(&a, allow(&pa), Some(&cursor), 1)
            .err(),
        Some(Denied::Changed)
    );
    a.revoke();
    assert_eq!(first.fetch_control(&a).err(), Some(Denied::Control));
    let unrendered = second.refresh_inventory(&b, allow(&pb), None, 1).unwrap();
    let view = second
        .present_inventory(&b, allow(&pb), &unrendered)
        .unwrap();
    assert_eq!(view.source, b.scope);
    assert_eq!(view.items[0].1.available, 4);
    assert!(view.next.is_none());
}

#[test]
fn a_verified_floor_survives_denial_forks_recovery_and_same_key_reenrollment() {
    let mut a = Service::new(70);
    let handle = handle(1);
    let original = a.subject(1);
    let mut reader = a.client(1, &handle);
    let prior = a.clone();
    let mut fork = a.clone();
    a.issue(0, "alloy", 4);
    fork.issue(0, "wood", 8);
    let read = a.current(a.scope).unwrap();
    assert_eq!(reader.verify_control(read).unwrap().position().index, 3);
    assert_eq!(reader.fetch_control(&fork).err(), Some(Denied::History));
    assert_eq!(reader.fetch_control(&prior).err(), Some(Denied::History));
    let mut wrong = a.clone();
    wrong.scope.configuration_epoch += 1;
    assert_eq!(reader.fetch_control(&wrong).err(), Some(Denied::Binding));
    wrong.scope = a.scope;
    wrong.clock -= 1;
    assert_eq!(reader.fetch_control(&wrong).err(), Some(Denied::History));
    let before = a.clone();
    a.revoke();
    assert_eq!(reader.fetch_control(&a).err(), Some(Denied::Control));
    let (position, at) = reader.retained();
    assert_eq!(position.index, 4);
    a.state = App::decode_validate(&App::encode(&a.state).unwrap()).unwrap();
    let mut restarted = ControlVerifier::new(original, handle.clone(), position, at).unwrap();
    assert_eq!(
        restarted.fetch_control(&before).err(),
        Some(Denied::History)
    );
    a.enroll(31, 1);
    assert_eq!(restarted.fetch_control(&a).err(), Some(Denied::Control));
    let mut active = a.client(1, &handle);
    assert_eq!(
        active
            .fetch_control(&a)
            .unwrap()
            .subject()
            .enrollment
            .enrollment,
        op(31)
    );
    a.clock = 100;
    assert_eq!(active.fetch_control(&a).err(), Some(Denied::Control));
}

#[test]
fn current_policy_pins_recipient_purpose_history_enrollment_and_deadline() {
    let mut a = Service::new(80);
    let mut reader = a.client(1, &handle(1));
    let grant = policy(a.subject(1), Purpose::Inventory);
    let raw = reader
        .refresh_inventory(&a, allow(&grant), None, 4)
        .unwrap();
    let current = reader.fetch_control(&a).unwrap();
    assert!(grant.evaluate_policy(1, grant.allowed, &current));
    for changing in 0..7 {
        let mut other = grant;
        match changing {
            0 => other.allowed.recipient = ADMIN,
            1 => other.allowed.purpose = Purpose::ExportReferences([1; 32]),
            2 => other.allowed.subject.enrollment.enrollment = op(40),
            3 => other.allowed.subject.authority.rules_version += 1,
            4 => other.minimum_position += 1,
            5 => other.not_before = a.clock + 1,
            _ => other.expires = a.clock,
        }
        assert!(!other.evaluate_policy(1, grant.allowed, &current));
    }
    let changed = Approval {
        current_version: 2,
        ..allow(&grant)
    };
    assert_eq!(
        reader.present_inventory(&a, changed, &raw),
        Err(Denied::Policy)
    );
    a.clock = grant.expires;
    assert_eq!(
        reader.present_inventory(&a, allow(&grant), &raw),
        Err(Denied::Policy)
    );
}

#[test]
fn isolating_one_credential_blocks_all_its_local_consumers_without_revoking_remote_seats() {
    let handle = handle(1);
    let a = Service::new(81);
    let b = Service::new(82);
    let mut first = a.client(1, &handle);
    let mut second = b.client(1, &handle);
    let grant = policy(a.subject(1), Purpose::Inventory);
    let raw = first.refresh_inventory(&a, allow(&grant), None, 1).unwrap();
    let verified = second.fetch_control(&b).unwrap();
    assert!(!handle.isolate_local_credential(DISPLAY, pin(1), Isolation::DeviceLost));
    assert!(!handle.isolate_local_credential(ADMIN, pin(2), Isolation::DeviceLost));
    assert_eq!(handle.isolation(), None);
    for _ in 0..2 {
        assert!(handle.isolate_local_credential(ADMIN, pin(1), Isolation::DeviceLost));
    }
    assert!(!handle.isolate_local_credential(ADMIN, pin(1), Isolation::Retired));
    let p = policy(b.subject(1), Purpose::Inventory);
    assert_eq!(
        allow(&p).allow_disclosure(&verified, Purpose::Inventory),
        Err(Denied::Policy)
    );
    assert_eq!(
        first.present_inventory(&a, allow(&grant), &raw),
        Err(Denied::Control)
    );
    assert_eq!(second.fetch_control(&b).err(), Some(Denied::Control));
    assert!(a.state.access(ACCOUNT, pin(1), a.clock).is_some());
    assert!(b.state.access(ACCOUNT, pin(1), b.clock).is_some());
}

#[test]
fn protected_export_moves_only_approved_unresolved_references_between_devices() {
    let mut a = Service::new(70);
    a.enroll(2, 2);
    let mut sending = a.client(1, &handle(1));
    let mut receiving = a.client(2, &handle(2));
    let mut vault = VaultIndex::default();
    let refs = [80, 81].map(|n| Reference {
        domain: DomainId([n; 32]),
        instance: AssetInstanceId([50; 32]),
        generation: 1,
        minimum_revision: 4,
    });
    for (i, r) in refs.iter().enumerate() {
        vault
            .apply(
                OWNER,
                VaultCommand::Observe {
                    operation: op(5 + i as u8),
                    proof: RightsProof {
                        source_domain: r.domain,
                        instance: r.instance,
                        generation: 1,
                        beneficiary: OWNER,
                        receipt_digest: [60; 32],
                        source_revision: 4,
                        valid_until_unix: 60,
                    },
                },
            )
            .unwrap();
    }
    let grant = policy(a.subject(1), export_purpose(&refs).unwrap());
    let secret = |n| RecoveryKey::from_keystore(Zeroizing::new([n; 32])).unwrap();
    let key = secret(99);
    let blob = sending
        .export_vault(&a, allow(&grant), &vault, &refs, &key)
        .unwrap();
    assert_ne!(
        blob,
        sending
            .export_vault(&a, allow(&grant), &vault, &refs, &key)
            .unwrap()
    );
    assert!(!blob
        .windows(32)
        .any(|x| x == [50; 32] || x == [60; 32] || x == ACCOUNT.0));
    assert_eq!(
        sending.export_vault(&a, allow(&grant), &vault, &refs[..1], &key),
        Err(Denied::Policy)
    );
    assert_eq!(export_purpose(&[refs[0]; 2]), Err(Denied::Invalid));
    assert_eq!(export_purpose(&[refs[1], refs[0]]), Err(Denied::Invalid));
    let import = policy(a.subject(2), import_purpose(&blob).unwrap());
    assert_eq!(
        receiving.import_vault(&a, allow(&grant), &blob, &key),
        Err(Denied::Policy)
    );
    assert_eq!(
        receiving.import_vault(&a, allow(&import), &blob, &secret(100)),
        Err(Denied::Invalid)
    );
    let mut other = import;
    other.allowed.recipient = OWNER;
    assert_eq!(
        receiving.import_vault(&a, allow(&other), &blob, &key),
        Err(Denied::Invalid)
    );
    let mut changed = blob.clone();
    changed[40] ^= 1;
    assert_eq!(
        receiving.import_vault(&a, allow(&import), &changed, &key),
        Err(Denied::Policy)
    );
    let tampered = policy(a.subject(2), import_purpose(&changed).unwrap());
    assert_eq!(
        receiving.import_vault(&a, allow(&tampered), &changed, &key),
        Err(Denied::Invalid)
    );
    assert_eq!(
        import_purpose(&blob[..blob.len() - 1]),
        Err(Denied::Invalid)
    );
    vault
        .apply(
            OWNER,
            VaultCommand::Invalidate {
                operation: op(8),
                source_domain: refs[0].domain,
                instance: refs[0].instance,
                generation: 1,
            },
        )
        .unwrap();
    assert_eq!(
        sending.export_vault(&a, allow(&grant), &vault, &refs, &key),
        Err(Denied::Control)
    );
    let original = vault.clone();
    let unresolved = receiving
        .import_vault(&a, allow(&import), &blob, &key)
        .unwrap();
    assert_eq!(unresolved, refs);
    assert_eq!(original, vault);
    assert!(vault.usable(refs[0].domain, refs[0].instance, 51).is_none());
    a.control(
        9,
        AccountCommand::RevokeDevice {
            device: DeviceId(pin(2).0),
        },
    );
    assert_eq!(
        receiving.import_vault(&a, allow(&import), &blob, &key),
        Err(Denied::Control)
    );
}
