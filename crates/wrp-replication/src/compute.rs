//! One bounded, authenticated job per group. Only host-admitted entries.
//! Worker output never changes a region or settles the upstream task.
use crate::{application::Application, invalid};
use std::io;
use wrp_core::compute::{Entry, Job, Reply, MAX_ENTRIES};

use wrp_protocol::content::Manifest;
use wrp_world::pelagos;

/// One fixed, data-only worker profile. Exact scene bytes and license are
/// part of this synthetic example. Each voter recomputes before accepting.
/// This is intentionally a verification example, not a speedup benchmark.
pub fn package(seed: u32) -> io::Result<(Manifest, Vec<u8>)> {
    let bytes = serde_json::to_vec(&pelagos::generate(seed)).map_err(invalid)?;
    let manifest = Manifest::scene(format!("pelagos-v1-{seed}"), "Apache-2.0".into(), &bytes)
        .map_err(invalid)?;
    Ok((manifest, bytes))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PelagosJobs;

impl Application for PelagosJobs {
    type Request = Entry;
    type Response = Reply;
    type State = Job;
    const PROFILE: &'static str = "wrp-pelagos-jobs-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-pelagos-jobs-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525240;

    fn apply(state: &mut Job, entry: Entry) -> Reply {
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

    fn extends_history(state: &Job, previous: &Job) -> bool {
        state.history().starts_with(previous.history())
    }
}
