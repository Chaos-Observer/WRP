//! Locally trusted, account-scoped client adapters. The service supplies a
//! fresh, authenticated replica read. No requester may select a new trust root,
//! set the authority clock or pass a state object over the wire. New reads
//! never proceed from a cached position alone.
mod control;
mod inventory;
mod portable;
pub use control::*;
pub use inventory::*;
pub use portable::*;
