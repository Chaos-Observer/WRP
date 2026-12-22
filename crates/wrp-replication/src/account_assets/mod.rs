//! A bounded account and fungible asset domain for mutually trusted voters.
//! The host authenticates the peer and samples time. Only ordered application
//! decides which device may spend. Checkpoints contain accepted events alone.
use crate::{
    application::Application,
    assets::{AssetState, Error},
    invalid,
    registry::Directory,
};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    account::{AccountDecision, AccountId, AccountIntent, DeviceId, RecoveryPolicy},
    Decision, Intent, OperationId,
};
use wrp_protocol::{NodeId, WorldId};

mod admission;
#[cfg(test)]
mod tests;
mod views;
pub use views::{Access, Page, MAX_PAGE};

pub const READ: &str = "assets.read";
pub const SPEND: &str = "assets.spend";
pub const ISSUE: &str = "assets.issue";
pub const MAX_EVENTS: usize = 256;
pub const MAX_STATE_BYTES: usize = 256 * 1024;
const MAX_GENESIS_BYTES: usize = 16 * 1024;
const MAX_ENTRY_BYTES: usize = 2048;
// A revoke contains two fixed IDs for world/peer, an account, a device,
// an operation key and a bounded epoch. Leave room for every live device.
const REVOKE_BYTES: usize = 256;
const ENVELOPE_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountAssets;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub account: AccountId,
    pub controller: NodeId,
    pub recovery: RecoveryPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub world: WorldId,
    pub principals: Vec<(NodeId, AccountId)>,
    pub accounts: Vec<Registration>,
    pub issuers: Vec<AccountId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub device: DeviceId,
    pub epoch: u64,
    pub enrollment: OperationId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub account: AccountId,
    pub grant: Grant,
    pub intent: Intent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Bootstrap(Genesis),
    Control {
        world: WorldId,
        account: AccountId,
        peer: NodeId,
        intent: AccountIntent,
    },
    Submit {
        world: WorldId,
        peer: NodeId,
        now_unix: u64,
        change: Change,
    },
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account asset event")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Ready,
    Controlled(AccountDecision),
    Applied(Decision),
    Rejected(Error),
    Noop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    log: Vec<Entry>,
    directory: Directory,
    ledger: AssetState,
    last_accepted_unix: u64,
    history_bytes: usize,
}

impl State {
    pub fn genesis(&self) -> Option<&Genesis> {
        match self.log.first() {
            Some(Entry::Bootstrap(genesis)) => Some(genesis),
            _ => None,
        }
    }

    /// On rejection the candidate is discarded, including during checkpoint replay.
    fn append(&mut self, entry: Entry) -> Reply {
        let cap = if matches!(entry, Entry::Bootstrap(_)) {
            MAX_GENESIS_BYTES
        } else {
            MAX_ENTRY_BYTES
        };
        let Ok(bytes) = postcard::to_stdvec(&entry) else {
            return Reply::Rejected(Error::Capacity);
        };
        if bytes.len() > cap {
            return Reply::Rejected(Error::Capacity);
        }
        let reply = match self.transition(&entry) {
            Ok(reply) => reply,
            Err(error) => return Reply::Rejected(error),
        };
        let fresh = match &reply {
            Reply::Ready => true,
            Reply::Controlled(d) => !d.replayed,
            Reply::Applied(d) => !d.replayed,
            _ => false,
        };
        if fresh {
            let live = self.directory.active_devices();
            self.history_bytes += bytes.len();
            if self.log.len() + 1 + live > MAX_EVENTS
                || self.history_bytes + REVOKE_BYTES * live + ENVELOPE_BYTES > MAX_STATE_BYTES
            {
                return Reply::Rejected(Error::Capacity);
            }
            self.log.push(entry);
        }
        reply
    }
}

impl Application for AccountAssets {
    type State = State;
    type Request = Entry;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x5752523d;
    const PROFILE: &'static str = "wrp-account-assets-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-account-assets-raft-quic-alpha/1";

    fn noop() -> Reply {
        Reply::Noop
    }

    fn apply(state: &mut State, entry: Entry) -> Reply {
        let mut candidate = state.clone();
        let reply = candidate.append(entry);
        if !matches!(reply, Reply::Rejected(_)) && candidate.log.len() > state.log.len() {
            *state = candidate;
        }
        reply
    }

    fn encode(state: &State) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(&(Self::PROFILE, &state.log))
            .map_err(|_| invalid("account assets encoding"))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("account assets checkpoint budget"));
        }
        Ok(bytes)
    }

    fn decode_validate(bytes: &[u8]) -> io::Result<State> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("account assets checkpoint budget"));
        }
        let ((profile, events), tail) = postcard::take_from_bytes::<(&str, Vec<Entry>)>(bytes)
            .map_err(|_| invalid("account assets encoding"))?;
        if profile != Self::PROFILE || !tail.is_empty() || events.len() > MAX_EVENTS {
            return Err(invalid("account assets profile or length"));
        }
        let mut state = State::default();
        for (index, event) in events.into_iter().enumerate() {
            state.append(event);
            if state.log.len() != index + 1 {
                return Err(invalid("invalid or duplicate account assets event"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical account assets checkpoint"));
        }
        Ok(state)
    }

    fn extends_history(state: &State, previous: &State) -> bool {
        state.log.starts_with(&previous.log)
    }
}
