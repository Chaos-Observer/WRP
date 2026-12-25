//! Replicated composite object profile. The original Instances profile
//! retains its exact bytes, membership and storage identity.
use crate::application::Application;
use std::io;
use wrp_core::asset_instance::components::{Entry, Objects, Reply, MAX_ENTRIES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Things;

impl Application for Things {
    type Request = Entry;
    type Response = Reply;
    type State = Objects;
    const PROFILE: &'static str = "wrp-things-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-things-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525242;

    fn apply(state: &mut Objects, entry: Entry) -> Reply {
        state.apply(entry)
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Objects) -> io::Result<Vec<u8>> {
        crate::journal::encode(Self::PROFILE, state.history(), MAX_ENTRIES)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Objects> {
        crate::journal::replay(
            bytes,
            Self::PROFILE,
            MAX_ENTRIES,
            |state, entry| {
                matches!(
                    Self::apply(state, entry),
                    Reply::Recorded {
                        replayed: false,
                        ..
                    }
                )
            },
            Objects::history,
        )
    }
    fn extends_history(state: &Objects, previous: &Objects) -> bool {
        state.history().starts_with(previous.history())
    }
}
