//! Reference composition for one synthetic Pelagos generation. Typed host
//! adapters, not public RPCs. The caller must authenticate identities, time,
//! authorization records and fresh domain reads. No cross-domain transaction.
//! No generator executes arbitrary code, prompts, URLs or models.
mod custody;
mod plan;
mod release;

pub use custody::{fetch_block, Access, Custodian, Custody, Fetch, Lease, Retained, MAX_BYTES};
pub use plan::{Draft, Goal, Proposal, Work, CAPABILITY};
pub use release::{Admission, Approval, Candidate};

use ring::digest::{digest, SHA256};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Stale,
    NotReady,
    Conflict,
    Missing,
    Corrupt,
    Limit,
    Storage,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

// Local profile identifiers over fixed struct layouts, never a signature or
// permission. Public content uses wrp_protocol's canonical manifest digest.
fn reference(tag: &str, value: impl Serialize) -> Result<[u8; 32], Error> {
    let bytes = serde_json::to_vec(&(tag, value)).map_err(|_| Error::Invalid)?;
    digest(&SHA256, &bytes)
        .as_ref()
        .try_into()
        .map_err(|_| Error::Invalid)
}
