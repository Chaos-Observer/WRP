//! Bounded replay adapter for the workshop. The host authenticates input.
//! Persist only the ordered source entries. Rebuild every derived view.
use crate::{application::Application, invalid};
use std::io;
use wrp_world::workshop::{Entry, Refusal, Reply, Workshop, MAX_ENTRIES};

const ENTRY_BYTES: usize = 4096;
const STATE_BYTES: usize = ENTRY_BYTES * MAX_ENTRIES + 128;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct WorkshopApplication;

impl Application for WorkshopApplication {
    type Request = Entry;
    type Response = Reply;
    type State = Workshop;
    const PROFILE: &'static str = "wrp-workshop-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-workshop-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x5752523b;

    fn apply(state: &mut Workshop, entry: Entry) -> Reply {
        if !postcard::to_stdvec(&entry).is_ok_and(|data| data.len() <= ENTRY_BYTES) {
            return Reply::Refused(Refusal::Capacity);
        }
        state.apply(entry)
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Workshop) -> io::Result<Vec<u8>> {
        let data = postcard::to_stdvec(&(Self::PROFILE, state.history()))
            .map_err(|_| invalid("workshop state encoding"))?;
        if data.len() > STATE_BYTES {
            return Err(invalid("workshop byte limit"));
        }
        Ok(data)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Workshop> {
        if bytes.len() > STATE_BYTES {
            return Err(invalid("workshop byte limit"));
        }
        let ((profile, entries), tail) = postcard::take_from_bytes::<(&str, Vec<Entry>)>(bytes)
            .map_err(|_| invalid("workshop state encoding"))?;
        if !tail.is_empty() || profile != Self::PROFILE || entries.len() > MAX_ENTRIES {
            return Err(invalid("workshop profile or length"));
        }
        let mut state = Workshop::default();
        for entry in entries {
            if !matches!(
                Self::apply(&mut state, entry),
                Reply::Ready
                    | Reply::Decided {
                        replayed: false,
                        ..
                    }
            ) {
                return Err(invalid("invalid workshop history"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical workshop state"));
        }
        Ok(state)
    }
    fn extends_history(state: &Workshop, previous: &Workshop) -> bool {
        state.history().starts_with(previous.history())
    }
}

#[cfg(test)]
mod tests;
