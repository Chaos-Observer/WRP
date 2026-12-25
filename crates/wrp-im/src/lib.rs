//! Device-local RFC 9420 sessions for the explicit WRP IM profile.
//! Group keys and cleartext never belong in the domain's replicated log.

mod admission;
mod backup;
mod client;
mod membership;
mod moderation;
mod wire;

pub use admission::{Channel, DeviceGrant, Roster, Scope};
pub use backup::DeviceKeyBackup;
pub use client::{Device, DeviceKey, Session};
pub use moderation::{
    Command as ModerationCommand, Decision as ModerationDecision, Error as ModerationError,
    Intent as ModerationIntent, ModerationState, Outcome as ModerationOutcome, Report,
    ReportCategory, ReportStatus,
};
pub use wire::{Body, Ciphertext, EpochChange, Package, Profile};
pub use wrp_core::{
    account::{AccountId, DeviceId},
    OperationId,
};

pub const PROFILE: &str = "wrp-im-mls/1";
pub const CAPABILITY: &str = "im.mls";
pub const MAX_DEVICES: usize = 16;
pub const MAX_MESSAGES: usize = 512;
pub const MAX_TEXT: usize = 4096;
pub const MAX_CIPHERTEXT: usize = 8192;
pub const MAX_CONTROL: usize = 65536;

/// Fixed categories only. Do not export plaintext or MLS internals in diagnostics.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    Authorization,
    Roster,
    InvalidMessage,
    Epoch,
    Pending,
    Duplicate,
    Capacity,
    Mls,
    Backup,
}

impl From<mls_rs::error::MlsError> for Error {
    fn from(_: mls_rs::error::MlsError) -> Self {
        Self::Mls
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests;
