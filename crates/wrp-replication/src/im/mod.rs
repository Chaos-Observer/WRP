//! One bounded encrypted conversation. The host authenticates the peer and
//! commits its clock. This state machine owns consent and opaque delivery only.
use crate::{application::Application, invalid, registry::Directory};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};
use wrp_core::account::{AccountCommand, AccountIntent};
use wrp_im::{
    AccountId, Channel, Ciphertext, DeviceGrant, DeviceId, EpochChange, OperationId, Roster,
    CAPABILITY, MAX_DEVICES,
};
use wrp_protocol::NodeId;

pub use crate::account_assets::Registration;
mod policy;
mod views;
pub use views::{Cursor, Page};

pub const MAX_EVENTS: usize = 512;
pub const MAX_STATE_BYTES: usize = 480 * 1024;
pub const MAX_ENTRY_BYTES: usize = 96 * 1024;
// Even a full archive must leave room for one stop per device plus revocation.
const STOP_SLOTS: usize = MAX_DEVICES * 2;
const STOP_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub peer: NodeId,
    pub account: AccountId,
    pub device: DeviceId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub channel: Channel,
    pub accounts: Vec<Registration>,
    pub pins: Vec<Pin>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub device: DeviceId,
    pub enrollment: OperationId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Control {
        account: AccountId,
        intent: AccountIntent,
    },
    Consent {
        epoch: u32,
        members: Vec<Member>,
    },
    Withdraw,
    Install {
        members: Vec<Member>,
        change: Box<EpochChange>,
    },
    Send(Box<Ciphertext>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub operation: OperationId,
    /// None only for an authorized account controller.
    pub enrollment: Option<OperationId>,
    pub action: Action,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Initialize(Genesis),
    Commit {
        peer: NodeId,
        now: u64,
        change: Box<Change>,
    },
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("encrypted mailbox entry")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Rejection {
    Invalid,
    Forbidden,
    Conflict,
    Epoch,
    Capacity,
    Clock,
}

type Result<T> = std::result::Result<T, Rejection>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Initialized,
    /// Mailbox acceptance only. No inference about reading or decryption.
    Accepted {
        sequence: u32,
        replayed: bool,
    },
    Rejected(Rejection),
    Noop,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    log: Vec<Entry>,
    history_bytes: usize,
    clock: u64,
    directory: Directory,
    decisions: BTreeMap<(NodeId, OperationId), usize>,
    consent: BTreeMap<DeviceId, Roster>,
    withdrawn: BTreeSet<DeviceId>,
    active: Option<Roster>,
    latest_epoch_index: Option<usize>,
    messages: Vec<usize>,
}

impl State {
    pub fn genesis(&self) -> Option<&Genesis> {
        match self.log.first() {
            Some(Entry::Initialize(genesis)) => Some(genesis),
            _ => None,
        }
    }
    pub fn directory_account(&self, id: AccountId) -> Option<&wrp_core::account::AccountState> {
        self.directory.account(id)
    }
    pub fn sequence(&self) -> usize {
        self.log.len()
    }

    fn admit(&mut self, entry: &Entry) -> Result<Reply> {
        match entry {
            Entry::Initialize(genesis) => {
                if let Some(first) = self.log.first() {
                    return if first == entry {
                        Ok(Reply::Initialized)
                    } else {
                        Err(Rejection::Conflict)
                    };
                }
                self.directory = genesis.directory()?;
                Ok(Reply::Initialized)
            }
            Entry::Commit { peer, now, change } => {
                if self.genesis().is_none() || change.operation.0 == [0; 16] {
                    return Err(Rejection::Invalid);
                }
                if *now < self.clock {
                    return Err(Rejection::Clock);
                }
                if let Some(previous) = self.resolve(*peer, *now, change)? {
                    return Ok(previous);
                }
                self.execute(*peer, *now, change)?;
                self.clock = *now;
                let position = self.log.len();
                self.decisions.insert((*peer, change.operation), position);
                Ok(Reply::Accepted {
                    sequence: position as u32,
                    replayed: false,
                })
            }
        }
    }

    fn append(&mut self, entry: Entry) -> Result<Reply> {
        let reply = self.admit(&entry)?;
        if matches!(reply, Reply::Accepted { replayed: true, .. })
            || reply == Reply::Initialized && !self.log.is_empty()
        {
            return Ok(reply);
        }
        let size = postcard::to_stdvec(&entry)
            .map_err(|_| Rejection::Invalid)?
            .len();
        let stop = matches!(&entry,Entry::Commit{change,..} if matches!(change.action,
            Action::Withdraw | Action::Control {intent:AccountIntent {command:AccountCommand::RevokeDevice {..},..},..}));
        let reserved = if stop { 0 } else { STOP_SLOTS };
        if size > MAX_ENTRY_BYTES
            || (stop && size > STOP_BYTES)
            || self.log.len() + 1 + reserved > MAX_EVENTS
            || self.history_bytes + size + reserved * STOP_BYTES + 128 > MAX_STATE_BYTES
        {
            return Err(Rejection::Capacity);
        }
        self.history_bytes += size;
        self.log.push(entry);
        Ok(reply)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EncryptedMailbox;

impl Application for EncryptedMailbox {
    type State = State;
    type Request = Entry;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x5752523e;
    const PROFILE: &'static str = "wrp-im-mls-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-im-mls-raft-quic-alpha/1";

    fn noop() -> Reply {
        Reply::Noop
    }
    fn apply(state: &mut State, entry: Entry) -> Reply {
        let mut candidate = state.clone();
        match candidate.append(entry) {
            Ok(reply) => {
                if candidate.log.len() > state.log.len() {
                    *state = candidate;
                }
                reply
            }
            Err(reason) => Reply::Rejected(reason),
        }
    }
    fn encode(state: &State) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(&(Self::PROFILE, &state.log))
            .map_err(|_| invalid("mailbox encoding"))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("mailbox budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<State> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("mailbox budget"));
        }
        let ((profile, events), tail) = postcard::take_from_bytes::<(&str, Vec<Entry>)>(bytes)
            .map_err(|_| invalid("mailbox encoding"))?;
        if profile != Self::PROFILE || !tail.is_empty() || events.len() > MAX_EVENTS {
            return Err(invalid("mailbox profile or length"));
        }
        let mut state = State::default();
        for (i, event) in events.into_iter().enumerate() {
            state
                .append(event)
                .map_err(|_| invalid("invalid encrypted mailbox entry"))?;
            if state.log.len() != i + 1 {
                return Err(invalid("duplicate encrypted mailbox entry"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical mailbox checkpoint"));
        }
        Ok(state)
    }
    fn extends_history(state: &State, previous: &State) -> bool {
        state.log.starts_with(&previous.log)
    }
}
