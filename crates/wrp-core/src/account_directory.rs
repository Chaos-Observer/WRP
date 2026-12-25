//! Deterministic account-directory lifecycle.
//!
//! The directory owns the public account record and its lifecycle only. Device
//! keys, recovery approvals, authorization grants and durable signatures stay
//! in their respective domains. A caller must authenticate `actor` before
//! invoking [`AccountDirectory::apply`]. Closing an account creates a tombstone
//! and never reassigns its identifier.

pub mod lifecycle;

use crate::{account::AccountId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Bound};

pub const MAX_DIRECTORY_ACCOUNTS: usize = 16_384;
pub const MAX_DIRECTORY_OPERATIONS: usize = 65_536;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountStatus {
    Active,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRecord {
    pub account: AccountId,
    pub controller: IdentityId,
    pub display_name: String,
    pub status: AccountStatus,
    pub control_epoch: u64,
    pub created_revision: u64,
    pub updated_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DirectoryCommand {
    Create {
        account: AccountId,
        controller: IdentityId,
        display_name: String,
    },
    Update {
        account: AccountId,
        expected_control_epoch: u64,
        display_name: String,
    },
    /// Legacy direct-close form. Public `apply` rejects it; governed closure
    /// must pass through the account lifecycle state machine.
    Close {
        account: AccountId,
        expected_control_epoch: u64,
    },
    /// Accepted only by the high-risk lifecycle projection.
    AdvanceControl {
        account: AccountId,
        expected_control_epoch: u64,
        close: bool,
    },
}

impl DirectoryCommand {
    pub fn account(&self) -> AccountId {
        match self {
            Self::Create { account, .. }
            | Self::Update { account, .. }
            | Self::Close { account, .. }
            | Self::AdvanceControl { account, .. } => *account,
        }
    }

    pub fn expected_control_epoch(&self) -> u64 {
        match self {
            Self::Create { .. } => 0,
            Self::Update {
                expected_control_epoch,
                ..
            }
            | Self::Close {
                expected_control_epoch,
                ..
            }
            | Self::AdvanceControl {
                expected_control_epoch,
                ..
            } => *expected_control_epoch,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryIntent {
    pub operation: OperationId,
    pub expected_revision: u64,
    pub command: DirectoryCommand,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DirectoryOutcome {
    Created,
    Updated,
    Closed,
    ControlAdvanced,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryDecision {
    pub operation: OperationId,
    pub revision: u64,
    pub outcome: DirectoryOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DirectoryError {
    InvalidOperation,
    InvalidAccount,
    InvalidController,
    InvalidDisplayName,
    DuplicateAccount,
    AccountNotFound,
    AccountClosed,
    NotController,
    StaleRevision { expected: u64, actual: u64 },
    StaleControlEpoch { expected: u64, actual: u64 },
    OperationConflict,
    OperationHistoryLimit,
    AccountLimit,
    RevisionExhausted,
    EpochExhausted,
    InvariantViolation,
}

impl std::fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DirectoryError {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AppliedOperation {
    actor: IdentityId,
    intent: DirectoryIntent,
    decision: DirectoryDecision,
}

/// Account records and lifecycle transitions for one account-control domain.
/// It is deliberately independent from transport, signatures and storage.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AccountDirectory {
    revision: u64,
    accounts: BTreeMap<AccountId, AccountRecord>,
    operations: BTreeMap<OperationId, AppliedOperation>,
}

impl AccountDirectory {
    /// Install one record from an already validated directory genesis.
    /// Genesis provisioning creates no user-visible operation IDs.
    pub(crate) fn provision(
        &mut self,
        account: AccountId,
        controller: IdentityId,
        display_name: String,
    ) -> Result<(), DirectoryError> {
        if account.0 == [0; 32] {
            return Err(DirectoryError::InvalidAccount);
        }
        if controller.0 == [0; 32] {
            return Err(DirectoryError::InvalidController);
        }
        validate_display_name(&display_name)?;
        if self.accounts.contains_key(&account) {
            return Err(DirectoryError::DuplicateAccount);
        }
        if self.accounts.len() >= MAX_DIRECTORY_ACCOUNTS {
            return Err(DirectoryError::AccountLimit);
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(DirectoryError::RevisionExhausted)?;
        self.accounts.insert(
            account,
            AccountRecord {
                account,
                controller,
                display_name,
                status: AccountStatus::Active,
                control_epoch: 0,
                created_revision: revision,
                updated_revision: revision,
            },
        );
        self.revision = revision;
        self.validate_invariants()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Return a decision only for the original controller and account.
    pub fn lookup(
        &self,
        actor: IdentityId,
        account: AccountId,
        operation: OperationId,
    ) -> Option<&DirectoryDecision> {
        let row = self.operations.get(&operation)?;
        (row.actor == actor && row.intent.command.account() == account).then_some(&row.decision)
    }

    /// Stable lookup. A closed record remains visible as a tombstone.
    pub fn get(&self, account: AccountId) -> Option<&AccountRecord> {
        self.accounts.get(&account)
    }

    /// Stable account order for a bounded page. `start_after` is an account ID,
    /// never a mutable offset, so a caller can resume after reconnecting.
    pub fn page(&self, start_after: Option<AccountId>, limit: usize) -> Vec<&AccountRecord> {
        let limit = limit.min(256);
        match start_after {
            Some(id) => self
                .accounts
                .range((Bound::Excluded(id), Bound::Unbounded))
                .take(limit)
                .map(|(_, record)| record)
                .collect(),
            None => self
                .accounts
                .range(..)
                .take(limit)
                .map(|(_, record)| record)
                .collect(),
        }
    }

    /// Iterate over every record in stable AccountId order for checkpointing
    /// and durable export. Callers that serve a network page must continue to
    /// use [`Self::page`] so response budgets stay bounded.
    pub fn records(&self) -> impl Iterator<Item = &AccountRecord> {
        self.accounts.values()
    }

    pub fn apply(
        &mut self,
        actor: IdentityId,
        intent: DirectoryIntent,
    ) -> Result<DirectoryDecision, DirectoryError> {
        if matches!(
            &intent.command,
            DirectoryCommand::Close { .. } | DirectoryCommand::AdvanceControl { .. }
        ) {
            return Err(DirectoryError::InvalidOperation);
        }
        self.apply_inner(actor, intent)
    }

    /// Only the account lifecycle state machine may advance a control epoch.
    fn apply_lifecycle(
        &mut self,
        actor: IdentityId,
        intent: DirectoryIntent,
    ) -> Result<DirectoryDecision, DirectoryError> {
        if !matches!(&intent.command, DirectoryCommand::AdvanceControl { .. }) {
            return Err(DirectoryError::InvalidOperation);
        }
        self.apply_inner(actor, intent)
    }

    fn apply_inner(
        &mut self,
        actor: IdentityId,
        intent: DirectoryIntent,
    ) -> Result<DirectoryDecision, DirectoryError> {
        if intent.operation.0 == [0; 16] {
            return Err(DirectoryError::InvalidOperation);
        }
        if let Some(previous) = self.operations.get(&intent.operation) {
            if previous.actor == actor && previous.intent == intent {
                let mut decision = previous.decision.clone();
                decision.replayed = true;
                return Ok(decision);
            }
            return Err(DirectoryError::OperationConflict);
        }
        if intent.expected_revision != self.revision {
            return Err(DirectoryError::StaleRevision {
                expected: intent.expected_revision,
                actual: self.revision,
            });
        }
        if self.operations.len() >= MAX_DIRECTORY_OPERATIONS {
            return Err(DirectoryError::OperationHistoryLimit);
        }
        let mut candidate = self.clone();
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(DirectoryError::RevisionExhausted)?;
        let outcome = candidate.apply_candidate(actor, &intent.command, next_revision)?;
        candidate.revision = next_revision;
        let decision = DirectoryDecision {
            operation: intent.operation,
            revision: next_revision,
            outcome,
            replayed: false,
        };
        candidate.operations.insert(
            intent.operation,
            AppliedOperation {
                actor,
                intent,
                decision: decision.clone(),
            },
        );
        candidate.validate_invariants()?;
        *self = candidate;
        Ok(decision)
    }

    fn apply_candidate(
        &mut self,
        actor: IdentityId,
        command: &DirectoryCommand,
        revision: u64,
    ) -> Result<DirectoryOutcome, DirectoryError> {
        match command {
            DirectoryCommand::Create {
                account,
                controller,
                display_name,
            } => {
                if account.0 == [0; 32] {
                    return Err(DirectoryError::InvalidAccount);
                }
                if controller.0 == [0; 32] || actor != *controller {
                    return Err(DirectoryError::InvalidController);
                }
                validate_display_name(display_name)?;
                if self.accounts.contains_key(account) {
                    return Err(DirectoryError::DuplicateAccount);
                }
                if self.accounts.len() >= MAX_DIRECTORY_ACCOUNTS {
                    return Err(DirectoryError::AccountLimit);
                }
                self.accounts.insert(
                    *account,
                    AccountRecord {
                        account: *account,
                        controller: *controller,
                        display_name: display_name.clone(),
                        status: AccountStatus::Active,
                        control_epoch: 0,
                        created_revision: revision,
                        updated_revision: revision,
                    },
                );
                Ok(DirectoryOutcome::Created)
            }
            DirectoryCommand::Update {
                account,
                expected_control_epoch,
                display_name,
            } => {
                validate_display_name(display_name)?;
                let record = self
                    .accounts
                    .get_mut(account)
                    .ok_or(DirectoryError::AccountNotFound)?;
                require_controller(record, actor)?;
                if record.status == AccountStatus::Closed {
                    return Err(DirectoryError::AccountClosed);
                }
                if record.control_epoch != *expected_control_epoch {
                    return Err(DirectoryError::StaleControlEpoch {
                        expected: *expected_control_epoch,
                        actual: record.control_epoch,
                    });
                }
                record.display_name = display_name.clone();
                record.updated_revision = revision;
                Ok(DirectoryOutcome::Updated)
            }
            DirectoryCommand::Close {
                account,
                expected_control_epoch,
            }
            | DirectoryCommand::AdvanceControl {
                account,
                expected_control_epoch,
                ..
            } => {
                let record = self
                    .accounts
                    .get_mut(account)
                    .ok_or(DirectoryError::AccountNotFound)?;
                require_controller(record, actor)?;
                if record.status == AccountStatus::Closed {
                    return Err(DirectoryError::AccountClosed);
                }
                if record.control_epoch != *expected_control_epoch {
                    return Err(DirectoryError::StaleControlEpoch {
                        expected: *expected_control_epoch,
                        actual: record.control_epoch,
                    });
                }
                record.control_epoch = record
                    .control_epoch
                    .checked_add(1)
                    .ok_or(DirectoryError::EpochExhausted)?;
                let close = matches!(
                    command,
                    DirectoryCommand::Close { .. }
                        | DirectoryCommand::AdvanceControl { close: true, .. }
                );
                if close {
                    record.status = AccountStatus::Closed;
                    record.display_name = "Closed".to_owned();
                }
                record.updated_revision = revision;
                Ok(if close {
                    DirectoryOutcome::Closed
                } else {
                    DirectoryOutcome::ControlAdvanced
                })
            }
        }
    }

    fn validate_invariants(&self) -> Result<(), DirectoryError> {
        if self.accounts.len() > MAX_DIRECTORY_ACCOUNTS
            || self.operations.len() > MAX_DIRECTORY_OPERATIONS
            || self.accounts.iter().any(|(key, record)| {
                *key != record.account
                    || record.account.0 == [0; 32]
                    || record.controller.0 == [0; 32]
                    || record.display_name.is_empty()
                    || record.display_name.len() > MAX_DISPLAY_NAME_BYTES
                    || record.created_revision == 0
                    || record.updated_revision < record.created_revision
            })
        {
            return Err(DirectoryError::InvariantViolation);
        }
        Ok(())
    }
}

fn require_controller(record: &AccountRecord, actor: IdentityId) -> Result<(), DirectoryError> {
    if record.controller == actor {
        Ok(())
    } else {
        Err(DirectoryError::NotController)
    }
}

fn validate_display_name(value: &str) -> Result<(), DirectoryError> {
    if value.is_empty()
        || value.len() > MAX_DISPLAY_NAME_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        Err(DirectoryError::InvalidDisplayName)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_OPERATION_ID_BYTES;

    fn id(byte: u8) -> IdentityId {
        IdentityId([byte; 32])
    }
    fn account(byte: u8) -> AccountId {
        AccountId([byte; 32])
    }
    fn operation(byte: u8) -> OperationId {
        OperationId([byte; MAX_OPERATION_ID_BYTES])
    }
    fn create(op: u8, revision: u64, byte: u8) -> DirectoryIntent {
        DirectoryIntent {
            operation: operation(op),
            expected_revision: revision,
            command: DirectoryCommand::Create {
                account: account(byte),
                controller: id(byte),
                display_name: format!("Account {byte}"),
            },
        }
    }

    #[test]
    fn raw_directory_rejects_unapproved_close_and_control_advance() {
        let mut directory = AccountDirectory::default();
        directory.apply(id(7), create(1, 0, 7)).unwrap();
        let before = directory.clone();
        let close = DirectoryIntent {
            operation: operation(2),
            expected_revision: 1,
            command: DirectoryCommand::Close {
                account: account(7),
                expected_control_epoch: 0,
            },
        };
        assert_eq!(
            directory.apply(id(7), close),
            Err(DirectoryError::InvalidOperation)
        );
        let advance = DirectoryIntent {
            operation: operation(3),
            expected_revision: 1,
            command: DirectoryCommand::AdvanceControl {
                account: account(7),
                expected_control_epoch: 0,
                close: false,
            },
        };
        assert_eq!(
            directory.apply(id(7), advance),
            Err(DirectoryError::InvalidOperation)
        );
        assert_eq!(directory, before);
        let record = directory.get(account(7)).unwrap();
        assert_eq!(record.status, AccountStatus::Active);
        assert_eq!(record.control_epoch, 0);
        assert_eq!(directory.page(None, 10).len(), 1);
    }

    #[test]
    fn zero_operation_never_creates_a_record_or_history() {
        let mut directory = AccountDirectory::default();
        assert_eq!(
            directory.apply(id(7), create(0, 0, 7)),
            Err(DirectoryError::InvalidOperation)
        );
        assert_eq!(directory, AccountDirectory::default());
    }

    #[test]
    fn retries_are_idempotent_and_payload_changes_conflict() {
        let mut directory = AccountDirectory::default();
        let intent = create(1, 0, 4);
        let first = directory.apply(id(4), intent.clone()).unwrap();
        let replay = directory.apply(id(4), intent).unwrap();
        assert!(replay.replayed);
        assert_eq!(first.revision, replay.revision);
        let mut changed = create(1, 1, 4);
        changed.command = DirectoryCommand::Update {
            account: account(4),
            expected_control_epoch: 0,
            display_name: "changed".into(),
        };
        assert_eq!(
            directory.apply(id(4), changed),
            Err(DirectoryError::OperationConflict)
        );
    }

    #[test]
    fn stale_revision_and_non_controller_never_mutate_state() {
        let mut directory = AccountDirectory::default();
        directory.apply(id(2), create(1, 0, 2)).unwrap();
        let before = directory.clone();
        let intent = DirectoryIntent {
            operation: operation(2),
            expected_revision: 0,
            command: DirectoryCommand::Update {
                account: account(2),
                expected_control_epoch: 0,
                display_name: "bad".into(),
            },
        };
        assert_eq!(
            directory.apply(id(9), intent),
            Err(DirectoryError::StaleRevision {
                expected: 0,
                actual: 1
            })
        );
        assert_eq!(directory, before);
        let intent = DirectoryIntent {
            operation: operation(3),
            expected_revision: 1,
            command: DirectoryCommand::Update {
                account: account(2),
                expected_control_epoch: 0,
                display_name: "bad".into(),
            },
        };
        assert_eq!(
            directory.apply(id(9), intent),
            Err(DirectoryError::NotController)
        );
        assert_eq!(directory, before);
    }
}
