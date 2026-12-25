//! Region versioning on a separate application and database profile.
//! Trust authenticated admission and revalidate the synthetic manifest.
use crate::{application::Application, compute::package};
use std::io;
use wrp_world::publication::{Entry, RegionHistory, Reply, MAX_ENTRIES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Publications;

impl Application for Publications {
    type Request = Entry;
    type Response = Reply;
    type State = RegionHistory;
    const PROFILE: &'static str = "wrp-pelagos-publication-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-pelagos-publication-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525241;

    fn apply(state: &mut RegionHistory, entry: Entry) -> Reply {
        state.apply(entry, |seed, digest| {
            package(seed).is_ok_and(|(m, _)| m.digest() == Ok(digest))
        })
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

    fn extends_history(state: &RegionHistory, previous: &RegionHistory) -> bool {
        state.history().starts_with(previous.history())
    }
}
