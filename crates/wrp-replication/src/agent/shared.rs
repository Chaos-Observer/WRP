//! Separate identity from legacy per-task limits. Only store confirmed input.
//! Rebuild every task and shared counter on checkpoint restore.
use crate::{application::Application, invalid};
use std::io;
use wrp_core::agent::{
    shared::{Entry, Reply, SharedTasks, MAX_ENTRIES},
    AgentError,
};

const MAX_INPUT_BYTES: usize = 1024;
const MAX_STATE_BYTES: usize = MAX_ENTRIES * MAX_INPUT_BYTES + 128;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct SharedAgents;

impl Application for SharedAgents {
    type Request = Entry;
    type Response = Reply;
    type State = SharedTasks;
    const PROFILE: &'static str = "wrp-agent-shared-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-agent-shared-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x5752523c;

    fn apply(state: &mut Self::State, request: Entry) -> Reply {
        if !postcard::to_stdvec(&request).is_ok_and(|bytes| bytes.len() <= MAX_INPUT_BYTES) {
            return Reply::Refused(AgentError::TaskLimit);
        }
        state.apply(request)
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Self::State) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(&(Self::PROFILE, state.history()))
            .map_err(|_| invalid("shared task encoding"))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("shared task size"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("shared task size"));
        }
        let ((profile, entries), tail) = postcard::take_from_bytes::<(&str, Vec<Entry>)>(bytes)
            .map_err(|_| invalid("shared task encoding"))?;
        if !tail.is_empty() || profile != Self::PROFILE || entries.len() > MAX_ENTRIES {
            return Err(invalid("shared task profile or length"));
        }
        let mut state = SharedTasks::default();
        for entry in entries {
            if !matches!(
                Self::apply(&mut state, entry),
                Reply::Opened
                    | Reply::Decided {
                        replayed: false,
                        ..
                    }
            ) {
                return Err(invalid("invalid shared task history"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical shared task history"));
        }
        Ok(state)
    }
    fn extends_history(state: &Self::State, previous: &Self::State) -> bool {
        state.history().starts_with(previous.history())
    }
}

#[cfg(test)]
mod tests;
