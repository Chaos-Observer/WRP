//! Single-case application for trusted, enrolled test voters. The ingress must
//! authenticate the agreed mandate and the actors. No native service grants
//! access to the private journal or interprets a proposal as an asset transfer.
use crate::application::Application;
use std::io;
use wrp_core::arbitration::{CaseFile, Entry, Reply, MAX_ENTRIES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Arbitration;

impl Application for Arbitration {
    type Request = Entry;
    type Response = Reply;
    type State = CaseFile;
    const PROFILE: &'static str = "wrp-arbitration-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-arbitration-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x5752523f;

    fn apply(state: &mut CaseFile, entry: Entry) -> Reply {
        state.apply(entry)
    }
    fn noop() -> Reply {
        Reply::Noop
    }

    fn encode(state: &Self::State) -> io::Result<Vec<u8>> {
        crate::journal::encode(Self::PROFILE, state.history(), MAX_ENTRIES)
    }

    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State> {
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
            Self::State::history,
        )
    }

    fn extends_history(state: &CaseFile, previous: &CaseFile) -> bool {
        state.history().starts_with(previous.history())
    }
}
