//! Encrypted delivery through the public application boundary and three QUIC stores.
use wrp_replication as runtime;
#[path = "support/quic.rs"]
mod quic;
use runtime::{application::Application, im::*};
use wrp_core::account::{AccountCommand, AccountIntent};
use wrp_core::{account::RecoveryPolicy, IdentityId};
use wrp_im::{
    AccountId, Channel, DeviceGrant, DeviceId, EpochChange, OperationId, Roster, CAPABILITY,
};
use wrp_im::{Device, DeviceKey, Scope, Session};
use wrp_protocol::NodeId;

type App = EncryptedMailbox;

fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn pin(n: u8) -> NodeId {
    NodeId([n; 32])
}
fn dev(n: u8) -> DeviceId {
    DeviceId([n; 32])
}
fn account(n: u8) -> AccountId {
    AccountId([n; 32])
}
fn channel() -> Channel {
    Channel {
        domain: [7; 32],
        room: [2; 16],
        controller: dev(1),
        scope: Scope::Room,
    }
}
fn genesis() -> Entry {
    Entry::Initialize(Genesis {
        channel: channel(),
        accounts: (1..=3)
            .map(|n| Registration {
                account: account(n),
                controller: pin(n + 10),
                recovery: RecoveryPolicy {
                    threshold: 1,
                    members: [IdentityId([n + 20; 32])].into(),
                },
            })
            .collect(),
        pins: (1..=3)
            .map(|n| Pin {
                peer: pin(n),
                account: account(n),
                device: dev(n),
            })
            .collect(),
    })
}
fn control(n: u8, k: u8, command: AccountCommand) -> Entry {
    Entry::Commit {
        peer: pin(n + 10),
        now: 10,
        change: Box::new(Change {
            operation: op(k),
            enrollment: None,
            action: Action::Control {
                account: account(n),
                intent: AccountIntent {
                    operation: op(k),
                    expected_epoch: 0,
                    command,
                },
            },
        }),
    }
}
fn request(n: u8, k: u8, action: Action) -> Entry {
    Entry::Commit {
        peer: pin(n),
        now: 10,
        change: Box::new(Change {
            operation: op(k),
            enrollment: Some(op(1)),
            action,
        }),
    }
}
fn members(devices: &[u8]) -> Vec<Member> {
    devices
        .iter()
        .map(|n| Member {
            device: dev(*n),
            enrollment: op(1),
        })
        .collect()
}
fn accept(state: &mut State, entry: Entry) {
    let index = state.sequence() as u32;
    let expected = if index == 0 {
        Reply::Initialized
    } else {
        Reply::Accepted {
            sequence: index,
            replayed: false,
        }
    };
    assert_eq!(App::apply(state, entry), expected);
}
fn deny(state: &mut State, entry: Entry) {
    let before = state.clone();
    assert!(matches!(App::apply(state, entry), Reply::Rejected(_)));
    assert_eq!(state, &before);
}
fn setup() -> (State, Vec<Device>) {
    let mut state = State::default();
    accept(&mut state, genesis());
    let mut devices = Vec::new();
    for n in 1..=3 {
        let key = DeviceKey::generate().unwrap();
        let add = control(
            n,
            1,
            AccountCommand::AddDevice {
                device: dev(n),
                key: key.verification_key(),
                capabilities: vec![CAPABILITY.into()],
                expires_at_unix: 1000,
            },
        );
        accept(&mut state, add);
        devices.push(
            key.activate(
                DeviceGrant::from_committed(
                    state.directory_account(account(n)).unwrap(),
                    dev(n),
                    10,
                )
                .unwrap(),
            )
            .unwrap(),
        );
    }
    (state, devices)
}
fn roster(state: &State, epoch: u32, devices: &[u8]) -> Roster {
    let approved: Vec<_> = devices
        .iter()
        .map(|n| (state.directory_account(account(*n)).unwrap(), dev(*n)))
        .collect();
    Roster::from_committed(channel(), epoch, &approved, 10).unwrap()
}
fn consent(n: u8, epoch: u8, devices: &[u8]) -> Entry {
    request(
        n,
        20 + epoch,
        Action::Consent {
            epoch: epoch.into(),
            members: members(devices),
        },
    )
}
fn install(k: u8, devices: &[u8], change: EpochChange) -> Entry {
    request(
        1,
        k,
        Action::Install {
            members: members(devices),
            change: Box::new(change),
        },
    )
}

fn started() -> (State, Roster, Session, Session, Session) {
    let (mut state, devices) = setup();
    let mut iter = devices.into_iter();
    let a = iter.next().unwrap();
    let mut b = iter.next().unwrap();
    let mut c = iter.next().unwrap();
    let all = &[1, 2, 3];
    let r = roster(&state, 1, all);
    let mut a = a
        .create(
            &r,
            op(50),
            &[b.key_package().unwrap(), c.key_package().unwrap()],
        )
        .unwrap();
    let change = a.pending_change().unwrap().clone();
    let initial = install(50, all, change.clone());
    accept(&mut state, consent(1, 1, all));
    accept(&mut state, consent(2, 1, all));
    deny(&mut state, initial.clone());
    accept(&mut state, consent(3, 1, all));
    accept(&mut state, initial);
    a.install(&r, &change).unwrap();
    let b = b.join(&r, state.epoch_for(pin(2), 10).unwrap()).unwrap();
    let c = c.join(&r, state.epoch_for(pin(3), 10).unwrap()).unwrap();
    (state, r, a, b, c)
}

const TEXT: &[u8] = b"synthetic tide marks in encrypted delivery";
fn roundtrip() -> Vec<Entry> {
    let (mut state, roster, mut a, mut b, _) = started();
    let packet = a.prepare(&roster, op(51), TEXT).unwrap();
    let send = request(1, 51, Action::Send(Box::new(packet.clone())));
    let mut fake = send.clone();
    if let Entry::Commit { peer, .. } = &mut fake {
        *peer = pin(3);
    }
    deny(&mut state, fake.clone());
    accept(&mut state, send.clone());
    let position = state.sequence() - 1;
    let expected = Reply::Accepted {
        sequence: position as u32,
        replayed: true,
    };
    let Entry::Commit { change, .. } = &send else {
        unreachable!()
    };
    assert_eq!(state.resolve(pin(1), 11, change).unwrap(), Some(expected));
    assert_eq!(state.resolve(pin(2), 11, change).unwrap(), None);
    assert_eq!(App::apply(&mut state, send.clone()), expected);
    assert_eq!(state.sequence(), position + 1);
    deny(&mut state, request(1, 51, Action::Withdraw));
    a.confirm(&packet).unwrap();
    let page = state.read(pin(2), 11, None, 4).unwrap();
    assert!(state.read(pin(1), 11, None, 4).unwrap().messages.is_empty());
    assert!(state.read(pin(3), 11, Some(&page.cursor), 4).is_err());
    assert!(state
        .read(pin(2), 11, Some(&page.cursor), 4)
        .unwrap()
        .messages
        .is_empty());
    assert_eq!(page.messages.len(), 1);
    assert_eq!(
        b.receive(&roster, &page.messages[0]).unwrap().as_slice(),
        TEXT
    );
    let bytes = App::encode(&state).unwrap();
    assert!(!bytes.windows(TEXT.len()).any(|b| b == TEXT));
    let restored = App::decode_validate(&bytes).unwrap();
    assert_eq!(restored, state);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(App::decode_validate(&trailing).is_err());
    let (_, mut entries): (String, Vec<Entry>) = postcard::from_bytes(&bytes).unwrap();
    entries.extend([send, fake]);
    entries
}

#[test]
fn ciphertext_only_exact_recovery_and_cursors_survive_canonical_restore() {
    roundtrip();
}

#[test]
fn withdrawal_revocation_and_epoch_change_require_fresh_consent() {
    let (mut state, old, mut a, mut b, mut c) = started();
    let old_cursor = state.read(pin(2), 10, None, 1).unwrap().cursor;
    accept(&mut state, request(3, 55, Action::Withdraw));
    let withheld = b.prepare(&old, op(72), TEXT).unwrap();
    deny(
        &mut state,
        request(2, 72, Action::Send(Box::new(withheld.clone()))),
    );
    assert!(state.read(pin(2), 10, None, 1).is_err());
    accept(
        &mut state,
        control(3, 2, AccountCommand::RevokeDevice { device: dev(3) }),
    );
    assert!(state.epoch_for(pin(3), 10).is_err());
    let next = roster(&state, 2, &[1, 2]);
    let update = a.propose(&next, op(51), &[]).unwrap();
    let install = install(51, &[1, 2], update.clone());
    deny(&mut state, install.clone());
    for n in 1..=2 {
        accept(&mut state, consent(n, 2, &[1, 2]));
    }
    accept(&mut state, install);
    a.install(&next, &update).unwrap();
    assert!(c.install(&next, &update).is_err());
    assert_eq!(state.transition_after(pin(2), 10, 1).unwrap(), &update);
    assert!(state.transition_after(pin(3), 10, 1).is_err());
    assert!(state.read(pin(2), 11, Some(&old_cursor), 4).is_err());
    assert!(state.read(pin(2), 1000, None, 1).is_err());
    assert!(state.read(pin(2), 11, None, 1).unwrap().messages.is_empty());
    assert!(b.retire_absent(&withheld, &old).is_err());
    b.install(&next, &update).unwrap();
    assert_eq!(b.pending_original(), Some(&withheld));
    assert_eq!(b.retry(&next), Err(wrp_im::Error::Epoch));
    let old_request = request(2, 72, Action::Send(Box::new(withheld.clone())));
    let Entry::Commit { change, .. } = &old_request else {
        unreachable!()
    };
    assert_eq!(state.resolve(pin(2), 11, change).unwrap(), None);
    b.retire_absent(&withheld, &next).unwrap();
    deny(&mut state, old_request);
    let fresh = b.prepare(&next, op(73), TEXT).unwrap();
    accept(
        &mut state,
        request(2, 73, Action::Send(Box::new(fresh.clone()))),
    );
    b.confirm(&fresh).unwrap();
    assert_eq!(a.receive(&next, &fresh).unwrap().as_slice(), TEXT);
    assert_eq!(
        App::decode_validate(&App::encode(&state).unwrap()).unwrap(),
        state
    );
}

#[test]
fn admission_binds_transport_and_account_roles_and_rejects_time_regression() {
    let (mut state, _, _, _, _) = started();
    let mut late = request(2, 30, Action::Withdraw);
    if let Entry::Commit { now, .. } = &mut late {
        *now = 9;
    }
    deny(&mut state, late);
    let mut forged = control(2, 2, AccountCommand::RevokeDevice { device: dev(2) });
    if let Entry::Commit { peer, .. } = &mut forged {
        *peer = pin(3);
    }
    deny(&mut state, forged);
    let Entry::Initialize(mut config) = genesis() else {
        unreachable!()
    };
    config.pins[1].peer = config.accounts[0].controller;
    deny(&mut State::default(), Entry::Initialize(config));
}

#[test]
fn full_mailboxes_preserve_receipts_withdrawals_and_administrative_revocation() {
    // Tall history (event budget) and large bodies (byte budget) are distinct cases.
    for size in [1, wrp_im::MAX_TEXT] {
        let (mut state, roster, mut a, _, _) = started();
        let data = vec![b'x'; size];
        let mut last = None;
        let mut blocked = false;
        for index in 1..=MAX_EVENTS {
            let operation = OperationId((index as u128).to_be_bytes());
            let packet = a.prepare(&roster, operation, &data).unwrap();
            let original = Change {
                operation,
                enrollment: Some(op(1)),
                action: Action::Send(Box::new(packet.clone())),
            };
            let entry = Entry::Commit {
                peer: pin(1),
                now: 10,
                change: Box::new(original.clone()),
            };
            let position = state.sequence() as u32;
            match App::apply(&mut state, entry.clone()) {
                Reply::Accepted {
                    sequence,
                    replayed: false,
                } => {
                    assert_eq!(sequence, position);
                    a.confirm(&packet).unwrap();
                    last = Some((entry, sequence));
                }
                Reply::Rejected(Rejection::Capacity) => {
                    assert_eq!(state.sequence() as u32, position);
                    assert_eq!(state.resolve(pin(1), 10, &original).unwrap(), None);
                    assert_eq!(a.retry(&roster).unwrap(), &packet);
                    blocked = true;
                    break;
                }
                _ => panic!("unexpected send outcome"),
            }
        }
        assert!(blocked);
        assert_eq!(
            state.sequence() == MAX_EVENTS - 2 * wrp_im::MAX_DEVICES,
            size == 1
        );
        let (entry, sequence) = last.unwrap();
        assert_eq!(
            App::apply(&mut state, entry),
            Reply::Accepted {
                sequence,
                replayed: true
            }
        );
        for n in 1..=3 {
            accept(&mut state, request(n, 60, Action::Withdraw));
            deny(&mut state, request(n, 61, Action::Withdraw));
            accept(
                &mut state,
                control(n, 2, AccountCommand::RevokeDevice { device: dev(n) }),
            );
            assert!(state.epoch_for(pin(n), 10).is_err());
        }
        let bytes = App::encode(&state).unwrap();
        assert!(bytes.len() <= MAX_STATE_BYTES);
        assert_eq!(App::decode_validate(&bytes).unwrap(), state);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn three_quic_stores_apply_the_same_ciphertext_and_restore_snapshot() {
    quic::exercise::<App>(roundtrip()).await;
}
