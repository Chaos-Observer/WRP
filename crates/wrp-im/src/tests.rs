use super::*;
use wrp_core::{
    account::{AccountCommand, AccountIntent, AccountState, RecoveryPolicy},
    IdentityId,
};

#[test]
fn public_binding_vectors_match_independent_implementations() {
    fn field<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        let text = value.as_str().unwrap();
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }
    fn bytes(value: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut encoded = String::new();
        for byte in value {
            write!(encoded, "{byte:02x}").unwrap()
        }
        encoded
    }
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../specs/im/binding-v1-vectors.json")).unwrap();
    assert_eq!(fixture["profile"], PROFILE);
    let cases = fixture["vectors"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for v in cases {
        let channel = Channel {
            domain: field(&v["domain"]),
            room: field(&v["room"]),
            controller: DeviceId(field(&v["controller"])),
            scope: serde_json::from_value(v["scope"].clone()).unwrap(),
        };
        let grant = DeviceGrant {
            account: AccountId(field(&v["account"])),
            device: DeviceId(field(&v["device"])),
            epoch: v["control_epoch"].as_str().unwrap().parse().unwrap(),
            enrollment: OperationId(field(&v["enrollment"])),
            verification_key: [1; 32],
        };
        assert_eq!(bytes(&channel.group_id()), v["group_id"]);
        assert_eq!(bytes(&grant.credential()), v["basic_credential"]);
        let epoch = serde_json::from_value(v["epoch"].clone()).unwrap();
        let op = OperationId(field(&v["operation"]));
        for (kind, from, name) in [
            (true, channel.controller, "commit_aad"),
            (false, grant.device(), "message_aad"),
        ] {
            let aad = wire::authenticated(channel, epoch, from, op, kind).unwrap();
            assert_eq!(bytes(&aad), v[name]);
        }
    }
}

const CONTROL: IdentityId = IdentityId([240; 32]);
const GRANT_UNTIL: u64 = 1_000_000;
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn id(n: u8) -> DeviceId {
    DeviceId([n; 32])
}
fn channel() -> Channel {
    Channel {
        domain: [8; 32],
        room: [5; 16],
        controller: id(1),
        scope: Scope::Room,
    }
}

fn account(n: u8) -> AccountState {
    AccountState::new(
        AccountId([n; 32]),
        [CONTROL].into(),
        RecoveryPolicy {
            threshold: 1,
            members: [IdentityId([241; 32])].into(),
        },
    )
    .unwrap()
}

fn action(state: &mut AccountState, n: u8, command: AccountCommand) {
    state
        .apply(
            CONTROL,
            AccountIntent {
                expected_epoch: state.control_epoch,
                operation: op(n),
                command,
            },
        )
        .unwrap();
}

fn grant(state: &mut AccountState, device: u8, n: u8, public: [u8; 32]) {
    action(
        state,
        n,
        AccountCommand::AddDevice {
            device: id(device),
            key: public,
            capabilities: vec![CAPABILITY.into()],
            expires_at_unix: GRANT_UNTIL,
        },
    );
}

fn device(state: &mut AccountState, device: u8) -> Device {
    let key = DeviceKey::generate().unwrap();
    grant(state, device, device, key.verification_key());
    key.activate(DeviceGrant::from_committed(state, id(device), 10).unwrap())
        .unwrap()
}

fn roster(epoch: u32, members: &[(&AccountState, DeviceId)]) -> Roster {
    Roster::from_committed(channel(), epoch, members, 10).unwrap()
}

fn pair() -> (AccountState, AccountState, Roster, Session, Session) {
    let (mut a, mut b) = (account(1), account(2));
    let alice = device(&mut a, 1);
    let mut bob = device(&mut b, 2);
    let current = roster(1, &[(&a, id(1)), (&b, id(2))]);
    let package = bob.key_package().unwrap();
    assert_eq!(bob.key_package().unwrap(), package);
    let mut founder = alice.create(&current, op(20), &[package]).unwrap();
    assert!(matches!(
        founder.prepare(&current, op(3), b"pending"),
        Err(Error::Pending)
    ));
    let change = founder.pending_change().unwrap().clone();
    let mut wrong = change.clone();
    wrong.operation = op(22);
    assert_eq!(founder.install(&current, &wrong), Err(Error::Pending));
    assert_eq!(founder.current_epoch(), 0);
    founder.install(&current, &change).unwrap();
    let joined = bob.join(&current, &change).unwrap();
    (a, b, current, founder, joined)
}

fn deliver(session: &mut Session, current: &Roster, n: u8, text: &[u8]) -> Ciphertext {
    let message = session.prepare(current, op(n), text).unwrap();
    let wire = serde_json::to_vec(&message).unwrap();
    let decoded: Ciphertext = serde_json::from_slice(&wire).unwrap();
    session.confirm(&decoded).unwrap();
    decoded
}

#[test]
fn conserve_one_original_then_authenticate_out_of_order_without_plaintext_routing() {
    let (_, _, roster, mut alice, mut bob) = pair();
    let text = "潮位记录 011 / synthetic body".as_bytes();
    let first = alice.prepare(&roster, op(31), text).unwrap();
    assert!(!first
        .message
        .as_bytes()
        .windows(text.len())
        .any(|s| s == text));
    assert_eq!(alice.retry(&roster).unwrap(), &first);
    assert!(matches!(
        alice.prepare(&roster, op(32), b"wait"),
        Err(Error::Pending)
    ));
    let mut off = first.clone();
    off.operation = op(37);
    assert_eq!(alice.confirm(&off), Err(Error::Pending));
    alice.confirm(&first).unwrap();
    assert!(matches!(
        alice.prepare(&roster, op(31), text),
        Err(Error::Duplicate)
    ));
    let second = deliver(&mut alice, &roster, 32, b"second");
    assert_eq!(bob.receive(&roster, &second).unwrap().as_slice(), b"second");
    assert!(bob.receive(&roster, &off).is_err());
    assert_eq!(bob.receive(&roster, &first).unwrap().as_slice(), text);
    assert!(matches!(
        bob.receive(&roster, &first),
        Err(Error::Duplicate)
    ));
    let answer = deliver(&mut bob, &roster, 31, b"reply");
    assert_eq!(
        alice.receive(&roster, &answer).unwrap().as_slice(),
        b"reply"
    );
}

#[test]
fn add_device_then_remove_it_and_keep_only_the_remaining_members_in_the_new_epoch() {
    let (a, mut b, initial, mut alice, mut bob) = pair();
    let mut tablet = device(&mut b, 3);
    let expanded = roster(2, &[(&a, id(1)), (&b, id(2)), (&b, id(3))]);
    let past = deliver(&mut bob, &initial, 1, b"past");
    assert!(matches!(
        bob.propose(&expanded, op(10), &[]),
        Err(Error::Authorization)
    ));
    let add = alice
        .propose(&expanded, op(10), &[tablet.key_package().unwrap()])
        .unwrap();
    alice.install(&expanded, &add).unwrap();
    let mut wrong = add.clone();
    wrong.transcript = [7; 32];
    assert!(bob.install(&expanded, &wrong).is_err());
    assert_eq!(bob.current_epoch(), 1);
    bob.install(&expanded, &add).unwrap();
    let mut tablet = tablet.join(&expanded, &add).unwrap();
    assert!(tablet.receive(&expanded, &past).is_err());
    let both = deliver(&mut alice, &expanded, 21, b"share");
    assert_eq!(
        tablet.receive(&expanded, &both).unwrap().as_slice(),
        b"share"
    );
    assert_eq!(bob.receive(&expanded, &both).unwrap().as_slice(), b"share");
    action(&mut b, 80, AccountCommand::RevokeDevice { device: id(3) });
    assert!(DeviceGrant::from_committed(&b, id(3), 11).is_err());
    let remaining = roster(3, &[(&a, id(1)), (&b, id(2))]);
    let remove = alice.propose(&remaining, op(11), &[]).unwrap();
    assert!(remove.welcome.is_none());
    alice.install(&remaining, &remove).unwrap();
    bob.install(&remaining, &remove).unwrap();
    assert!(tablet.install(&remaining, &remove).is_err());
    let fresh = deliver(&mut alice, &remaining, 22, b"after removal");
    assert!(tablet.receive(&expanded, &fresh).is_err());
    assert!(tablet
        .group
        .process_incoming_message(fresh.application().unwrap())
        .is_err());
    assert_eq!(
        bob.receive(&remaining, &fresh).unwrap().as_slice(),
        b"after removal"
    );
}

#[test]
fn second_enrollment_of_the_same_device_cannot_reactivate_its_old_session() {
    let (a, mut b, initial, mut alice, mut bob) = pair();
    let public = b.device(id(2)).unwrap().key;
    let packet = deliver(&mut alice, &initial, 14, b"sample");
    let _pending = bob.prepare(&initial, op(26), b"awaiting receipt").unwrap();
    action(&mut b, 60, AccountCommand::RevokeDevice { device: id(2) });
    assert_eq!(b.active_enrollment(id(2)), None);
    grant(&mut b, 2, 61, public);
    let now = roster(1, &[(&a, id(1)), (&b, id(2))]);
    assert_eq!(now.device(id(2)).unwrap().enrollment(), op(61));
    assert_ne!(initial, now);
    assert!(bob.receive(&now, &packet).is_err());
    assert!(bob.retry(&now).is_err());
    assert!(alice
        .prepare(&now, op(50), b"unchanged roster required")
        .is_err());
    assert!(
        Roster::from_committed(channel(), 1, &[(&a, id(1)), (&b, id(2))], GRANT_UNTIL).is_err()
    );
    b.validate().unwrap();
}

#[test]
fn admission_checks_exact_package_and_account_pairs() {
    let (mut a, mut b) = (account(1), account(2));
    let alice = device(&mut a, 1);
    let _bob = device(&mut b, 2);
    let mut tablet = device(&mut b, 3);
    let mut wrong = tablet.key_package().unwrap();
    wrong.device = id(2);
    let direct = Channel {
        scope: Scope::Direct,
        ..channel()
    };
    let current = Roster::from_committed(direct, 1, &[(&a, id(1)), (&b, id(2))], 1).unwrap();
    assert!(matches!(
        alice.create(&current, op(70), &[wrong]),
        Err(Error::Authorization)
    ));
    let missing = Channel {
        controller: id(2),
        ..direct
    };
    assert!(Roster::from_committed(missing, 1, &[(&b, id(2)), (&b, id(3))], 1).is_err());
    let key = DeviceKey::generate().unwrap();
    assert!(key.activate(current.device(id(2)).unwrap()).is_err());
}

#[test]
fn unsupported_envelopes_and_wrong_audience_do_not_advance_the_recipient() {
    let (_, _, r, mut a, mut b) = pair();
    let valid = deliver(&mut a, &r, 4, b"hello");
    let mut wrong = valid.clone();
    wrong.channel.room = [9; 16];
    assert!(b.receive(&r, &wrong).is_err());
    let mut wire = serde_json::to_value(&valid).unwrap();
    assert_eq!(wire["profile"], PROFILE);
    wire["profile"] = "social-raft-host/1".into();
    assert!(serde_json::from_value::<Ciphertext>(wire.clone()).is_err());
    wire["profile"] = PROFILE.into();
    wire["message"] = "".into();
    assert!(serde_json::from_value::<Ciphertext>(wire).is_err());
    assert!(Body::<MAX_CIPHERTEXT>::from_bytes(vec![1; MAX_CIPHERTEXT + 1]).is_err());
    assert!(a.prepare(&r, op(6), &[0; MAX_TEXT + 1]).is_err());
    assert!(a.prepare(&r, op(0), b"no id").is_err());
    assert_eq!(b.receive(&r, &valid).unwrap().as_slice(), b"hello");
}
