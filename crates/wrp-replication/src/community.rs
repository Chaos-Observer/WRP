//! Member-only publication and moderation with its own candidate profile.
//! No reuse of private social message storage or replica identity.
use crate::application::Application;
use std::io;
use wrp_social::community::{Community, Entry, Reply, MAX_ENTRIES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Boards;

impl Application for Boards {
    type Request = Entry;
    type Response = Reply;
    type State = Community;
    const PROFILE: &'static str = "wrp-boards-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-boards-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525243;

    fn apply(state: &mut Community, entry: Entry) -> Reply {
        state.apply(entry)
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Community) -> io::Result<Vec<u8>> {
        crate::journal::encode(Self::PROFILE, state.history(), MAX_ENTRIES)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Community> {
        crate::journal::replay(
            bytes,
            Self::PROFILE,
            MAX_ENTRIES,
            |state, entry| {
                matches!(
                    Self::apply(state, entry),
                    Reply::Accepted {
                        replayed: false,
                        ..
                    }
                )
            },
            Community::history,
        )
    }
    fn extends_history(state: &Community, previous: &Community) -> bool {
        state.history().starts_with(previous.history())
    }
}
