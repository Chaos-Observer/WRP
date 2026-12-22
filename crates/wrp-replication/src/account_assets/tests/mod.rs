use super::*;
use wrp_core::{
    account::{AccountCommand as Control, RecoveryProposal},
    Command, IdentityId, ItemName, Position,
};
use AccountAssets as App;
mod authorization;
mod ledger;

const WORLD: WorldId = WorldId([11; 32]);
const A: AccountId = AccountId([1; 32]);
const B: AccountId = AccountId([2; 32]);
const DENIED: Reply = Reply::Rejected(Error::Forbidden);
fn pin(n: u8) -> NodeId {
    NodeId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn item(name: &str) -> ItemName {
    ItemName::new(name).unwrap()
}
fn genesis() -> Genesis {
    Genesis {
        world: WORLD,
        principals: (1..=9)
            .map(|n| (pin(n), if [2, 4, 6].contains(&n) { B } else { A }))
            .collect(),
        accounts: [A, B]
            .into_iter()
            .map(|account| Registration {
                account,
                controller: pin(account.0[0] + 2),
                recovery: RecoveryPolicy {
                    threshold: 1,
                    members: [IdentityId(pin(account.0[0] + 4).0)].into(),
                },
            })
            .collect(),
        issuers: vec![A],
    }
}
fn control(account: AccountId, peer: u8, n: u8, epoch: u64, command: Control) -> Entry {
    Entry::Control {
        world: WORLD,
        account,
        peer: pin(peer),
        intent: AccountIntent {
            operation: op(n),
            expected_epoch: epoch,
            command,
        },
    }
}
fn add(account: AccountId, peer: u8, n: u8, epoch: u64, key: u8, caps: &[&str]) -> Entry {
    control(
        account,
        peer,
        n,
        epoch,
        Control::AddDevice {
            device: DeviceId(account.0),
            key: pin(key).0,
            capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
            expires_at_unix: 100,
        },
    )
}
fn revoke(n: u8) -> Entry {
    control(
        A,
        3,
        n,
        0,
        Control::RevokeDevice {
            device: DeviceId(A.0),
        },
    )
}
fn grant(account: AccountId, epoch: u64, n: u8) -> Grant {
    Grant {
        device: DeviceId(account.0),
        epoch,
        enrollment: op(n),
    }
}
fn change(n: u8, revision: u64, command: Command) -> Change {
    Change {
        account: A,
        grant: grant(A, 0, 1),
        intent: Intent {
            operation: op(n),
            expected_revision: revision,
            command,
        },
    }
}
fn issue(n: u8, rev: u64, name: &str) -> Change {
    change(
        n,
        rev,
        Command::Issue {
            item: item(name),
            to: IdentityId(A.0),
            quantity: 10,
        },
    )
}
fn transfer(n: u8, rev: u64, amount: u64) -> Change {
    change(
        n,
        rev,
        Command::Transfer {
            item: item("iron"),
            from: IdentityId(A.0),
            to: IdentityId(B.0),
            quantity: amount,
        },
    )
}
fn submit(peer: u8, change: Change) -> Entry {
    Entry::Submit {
        world: WORLD,
        peer: pin(peer),
        now_unix: 50,
        change,
    }
}
fn setup() -> Vec<Entry> {
    vec![
        Entry::Bootstrap(genesis()),
        add(A, 3, 1, 0, 1, &[READ, ISSUE, SPEND]),
        add(B, 4, 1, 0, 2, &[READ, ISSUE, SPEND]),
        submit(1, issue(1, 0, "iron")),
    ]
}
fn initial() -> State {
    let mut s = State::default();
    for entry in setup() {
        fresh(&mut s, entry);
    }
    s
}
fn fresh(state: &mut State, entry: Entry) {
    let before = state.log.len();
    let reply = App::apply(state, entry);
    assert_eq!(state.log.len(), before + 1, "{reply:?}");
}
fn rejected(state: &mut State, entry: Entry, expected: Reply) {
    let before = state.clone();
    assert_eq!(App::apply(state, entry), expected);
    assert_eq!(*state, before);
}
fn restored(state: &State) -> State {
    let bytes = App::encode_checkpoint(state).unwrap();
    let restored = App::decode_checkpoint(&bytes).unwrap();
    assert_eq!(state, &restored);
    restored
}
