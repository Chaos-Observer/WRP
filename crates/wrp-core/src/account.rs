//! Deterministic account control state.
//!
//! This module owns the account control epoch, device enrollment and recovery
//! state machine. Signature verification and durable storage belong to the
//! caller. A node must verify the actor's authenticated signature before
//! calling [`AccountState::apply`], then atomically persist the state and the
//! returned decision.

use crate::{IdentityId, OperationId, MAX_OPERATION_ID_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ACCOUNT_DEVICES: usize = 256;
pub const MAX_RECOVERY_MEMBERS: usize = 64;
pub const MAX_DEVICE_CAPABILITIES: usize = 64;
pub const MAX_ACCOUNT_OPERATIONS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AccountId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub device: DeviceId,
    pub key: [u8; 32],
    pub capabilities: Vec<String>,
    pub expires_at_unix: u64,
    pub status: DeviceStatus,
    pub enrolled_epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicy {
    pub threshold: u8,
    pub members: BTreeSet<IdentityId>,
}

impl RecoveryPolicy {
    pub fn validate(&self) -> Result<(), AccountError> {
        if self.members.is_empty()
            || self.members.len() > MAX_RECOVERY_MEMBERS
            || self.threshold == 0
            || usize::from(self.threshold) > self.members.len()
            || self.members.contains(&IdentityId([0; 32]))
        {
            return Err(AccountError::InvalidRecoveryPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryProposal {
    pub proposal: OperationId,
    pub old_epoch: u64,
    pub new_controllers: BTreeSet<IdentityId>,
    pub new_recovery: RecoveryPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRecovery {
    pub proposal: RecoveryProposal,
    pub approvals: BTreeSet<IdentityId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountIntent {
    pub operation: OperationId,
    pub expected_epoch: u64,
    pub command: AccountCommand,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AccountCommand {
    AddDevice {
        device: DeviceId,
        key: [u8; 32],
        capabilities: Vec<String>,
        expires_at_unix: u64,
    },
    RevokeDevice {
        device: DeviceId,
    },
    ProposeRecovery {
        proposal: RecoveryProposal,
    },
    ApproveRecovery {
        proposal: OperationId,
    },
    CommitRecovery {
        proposal: OperationId,
    },
    CancelRecovery {
        proposal: OperationId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountOutcome {
    DeviceAdded,
    DeviceRevoked,
    RecoveryProposed,
    RecoveryApproved,
    RecoveryCommitted,
    RecoveryCancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDecision {
    pub operation: OperationId,
    pub epoch: u64,
    pub outcome: AccountOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountError {
    StaleEpoch { expected: u64, actual: u64 },
    OperationConflict,
    UnknownController,
    UnknownRecoveryMember,
    InvalidRecoveryPolicy,
    InvalidProposal,
    DeviceLimit,
    InvalidCapabilities,
    DeviceAlreadyActive,
    DeviceNotFound,
    RecoveryNotFound,
    RecoveryAlreadyApproved,
    RecoveryThresholdNotMet,
    EpochExhausted,
    StateLimit,
    DeviceUnauthorized,
    InvalidState,
    InvalidDevice,
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AccountError {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    pub account: AccountId,
    pub control_epoch: u64,
    pub controllers: BTreeSet<IdentityId>,
    pub recovery: RecoveryPolicy,
    pub devices: BTreeMap<DeviceId, DeviceRecord>,
    pub pending_recovery: Option<PendingRecovery>,
    origin_controllers: BTreeSet<IdentityId>,
    origin_recovery: RecoveryPolicy,
    history: Vec<(IdentityId, AccountIntent, AccountDecision)>,
    operations: BTreeMap<OperationId, (IdentityId, AccountIntent, AccountDecision)>,
}

impl AccountState {
    pub fn new(
        account: AccountId,
        controllers: BTreeSet<IdentityId>,
        recovery: RecoveryPolicy,
    ) -> Result<Self, AccountError> {
        if account.0 == [0; 32]
            || controllers.is_empty()
            || controllers.len() > MAX_RECOVERY_MEMBERS
            || controllers.contains(&IdentityId([0; 32]))
        {
            return Err(AccountError::UnknownController);
        }
        recovery.validate()?;
        Ok(Self {
            account,
            control_epoch: 0,
            origin_controllers: controllers.clone(),
            origin_recovery: recovery.clone(),
            controllers,
            recovery,
            devices: BTreeMap::new(),
            pending_recovery: None,
            operations: BTreeMap::new(),
            history: Vec::new(),
        })
    }

    pub fn device(&self, device: DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(&device)
    }

    /// Return the operation that installed the currently active device.
    /// Revoking and adding the same key again creates a distinct enrollment.
    /// Call `authorize_device` separately for capability, time and key checks.
    pub fn active_enrollment(&self, device: DeviceId) -> Option<OperationId> {
        let current = self.device(device)?;
        if current.status != DeviceStatus::Active || current.enrolled_epoch != self.control_epoch {
            return None;
        }
        self.history.iter().rev().find_map(|(_, intent, _)| {
            matches!(intent.command, AccountCommand::AddDevice { device: id, .. } if id == device)
                .then_some(intent.operation)
        })
    }

    /// The caller supplies committed time and verifies the request signature
    /// against `key`. This check only establishes current device authorization.
    pub fn authorize_device(
        &self,
        device: DeviceId,
        key: [u8; 32],
        epoch: u64,
        capability: &str,
        now_unix: u64,
    ) -> Result<(), AccountError> {
        if epoch != self.control_epoch {
            return Err(AccountError::StaleEpoch {
                expected: epoch,
                actual: self.control_epoch,
            });
        }
        let record = self
            .devices
            .get(&device)
            .ok_or(AccountError::DeviceNotFound)?;
        if record.status != DeviceStatus::Active
            || record.enrolled_epoch != epoch
            || record.key != key
            || record.expires_at_unix <= now_unix
            || !record
                .capabilities
                .iter()
                .any(|allowed| allowed == capability)
        {
            return Err(AccountError::DeviceUnauthorized);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), AccountError> {
        if self.history.len() > MAX_ACCOUNT_OPERATIONS {
            return Err(AccountError::StateLimit);
        }
        let mut restored = Self::new(
            self.account,
            self.origin_controllers.clone(),
            self.origin_recovery.clone(),
        )?;
        for (actor, intent, decision) in &self.history {
            if restored.apply(*actor, intent.clone())? != *decision {
                return Err(AccountError::InvalidState);
            }
        }
        if restored != *self {
            return Err(AccountError::InvalidState);
        }
        Ok(())
    }

    pub fn extends_history(&self, previous: &Self) -> bool {
        self.account == previous.account
            && self.origin_controllers == previous.origin_controllers
            && self.origin_recovery == previous.origin_recovery
            && self.history.starts_with(&previous.history)
            && self.control_epoch >= previous.control_epoch
            && previous
                .operations
                .iter()
                .all(|(operation, record)| self.operations.get(operation) == Some(record))
    }

    pub fn apply(
        &mut self,
        actor: IdentityId,
        intent: AccountIntent,
    ) -> Result<AccountDecision, AccountError> {
        if let Some((previous_actor, previous, decision)) = self.operations.get(&intent.operation) {
            if *previous_actor == actor && previous == &intent {
                let mut replayed = decision.clone();
                replayed.replayed = true;
                return Ok(replayed);
            }
            return Err(AccountError::OperationConflict);
        }
        if intent.expected_epoch != self.control_epoch {
            return Err(AccountError::StaleEpoch {
                expected: intent.expected_epoch,
                actual: self.control_epoch,
            });
        }
        if self.history.len() >= MAX_ACCOUNT_OPERATIONS {
            return Err(AccountError::StateLimit);
        }
        let mut candidate = self.clone();
        let outcome = candidate.apply_candidate(actor, &intent.command)?;
        let decision = AccountDecision {
            operation: intent.operation,
            epoch: candidate.control_epoch,
            outcome,
            replayed: false,
        };
        candidate
            .history
            .push((actor, intent.clone(), decision.clone()));
        candidate
            .operations
            .insert(intent.operation, (actor, intent, decision.clone()));
        *self = candidate;
        Ok(decision)
    }

    fn apply_candidate(
        &mut self,
        actor: IdentityId,
        command: &AccountCommand,
    ) -> Result<AccountOutcome, AccountError> {
        match command {
            AccountCommand::AddDevice {
                device,
                key,
                capabilities,
                expires_at_unix,
            } => {
                self.require_controller(actor)?;
                if device.0 == [0; 32] || *key == [0; 32] || *expires_at_unix == 0 {
                    return Err(AccountError::InvalidDevice);
                }
                if capabilities.is_empty()
                    || capabilities.len() > MAX_DEVICE_CAPABILITIES
                    || capabilities.iter().collect::<BTreeSet<_>>().len() != capabilities.len()
                    || capabilities.iter().any(|capability| {
                        capability.is_empty()
                            || capability.len() > 128
                            || capability.chars().any(char::is_control)
                    })
                {
                    return Err(AccountError::InvalidCapabilities);
                }
                if let Some(existing) = self.devices.get(device) {
                    if existing.status == DeviceStatus::Active {
                        return Err(AccountError::DeviceAlreadyActive);
                    }
                } else if self.devices.len() >= MAX_ACCOUNT_DEVICES {
                    return Err(AccountError::DeviceLimit);
                }
                self.devices.insert(
                    *device,
                    DeviceRecord {
                        device: *device,
                        key: *key,
                        capabilities: capabilities.clone(),
                        expires_at_unix: *expires_at_unix,
                        status: DeviceStatus::Active,
                        enrolled_epoch: self.control_epoch,
                    },
                );
                Ok(AccountOutcome::DeviceAdded)
            }
            AccountCommand::RevokeDevice { device } => {
                self.require_controller(actor)?;
                let record = self
                    .devices
                    .get_mut(device)
                    .ok_or(AccountError::DeviceNotFound)?;
                record.status = DeviceStatus::Revoked;
                Ok(AccountOutcome::DeviceRevoked)
            }
            AccountCommand::ProposeRecovery { proposal } => {
                if !self.controllers.contains(&actor) && !self.recovery.members.contains(&actor) {
                    return Err(AccountError::UnknownRecoveryMember);
                }
                if proposal.old_epoch != self.control_epoch
                    || proposal.new_controllers.is_empty()
                    || proposal.new_controllers.len() > MAX_RECOVERY_MEMBERS
                    || proposal.new_controllers.contains(&IdentityId([0; 32]))
                    || proposal.proposal == OperationId([0; MAX_OPERATION_ID_BYTES])
                {
                    return Err(AccountError::InvalidProposal);
                }
                proposal.new_recovery.validate()?;
                if self.pending_recovery.is_some() {
                    return Err(AccountError::InvalidProposal);
                }
                self.pending_recovery = Some(PendingRecovery {
                    proposal: proposal.clone(),
                    approvals: BTreeSet::new(),
                });
                Ok(AccountOutcome::RecoveryProposed)
            }
            AccountCommand::ApproveRecovery { proposal } => {
                if !self.recovery.members.contains(&actor) {
                    return Err(AccountError::UnknownRecoveryMember);
                }
                let pending = self
                    .pending_recovery
                    .as_mut()
                    .ok_or(AccountError::RecoveryNotFound)?;
                if pending.proposal.proposal != *proposal {
                    return Err(AccountError::RecoveryNotFound);
                }
                if !pending.approvals.insert(actor) {
                    return Err(AccountError::RecoveryAlreadyApproved);
                }
                Ok(AccountOutcome::RecoveryApproved)
            }
            AccountCommand::CommitRecovery { proposal } => {
                let pending = self
                    .pending_recovery
                    .as_ref()
                    .ok_or(AccountError::RecoveryNotFound)?;
                if pending.proposal.proposal != *proposal {
                    return Err(AccountError::RecoveryNotFound);
                }
                if pending.approvals.len() < usize::from(self.recovery.threshold) {
                    return Err(AccountError::RecoveryThresholdNotMet);
                }
                let pending = self.pending_recovery.take().expect("checked above");
                self.control_epoch = self
                    .control_epoch
                    .checked_add(1)
                    .ok_or(AccountError::EpochExhausted)?;
                self.controllers = pending.proposal.new_controllers;
                self.recovery = pending.proposal.new_recovery;
                for device in self.devices.values_mut() {
                    device.status = DeviceStatus::Revoked;
                }
                Ok(AccountOutcome::RecoveryCommitted)
            }
            AccountCommand::CancelRecovery { proposal } => {
                self.require_controller(actor)?;
                if self
                    .pending_recovery
                    .as_ref()
                    .is_none_or(|pending| pending.proposal.proposal != *proposal)
                {
                    return Err(AccountError::RecoveryNotFound);
                }
                self.pending_recovery = None;
                Ok(AccountOutcome::RecoveryCancelled)
            }
        }
    }

    fn require_controller(&self, actor: IdentityId) -> Result<(), AccountError> {
        if self.controllers.contains(&actor) {
            Ok(())
        } else {
            Err(AccountError::UnknownController)
        }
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
    fn device(byte: u8) -> DeviceId {
        DeviceId([byte; 32])
    }
    fn op(byte: u8) -> OperationId {
        OperationId([byte; MAX_OPERATION_ID_BYTES])
    }
    fn policy() -> RecoveryPolicy {
        RecoveryPolicy {
            threshold: 2,
            members: [id(2), id(3), id(4)].into_iter().collect(),
        }
    }
    fn state() -> AccountState {
        AccountState::new(account(9), [id(1)].into_iter().collect(), policy()).unwrap()
    }
    fn add_device(operation: u8, epoch: u64) -> AccountIntent {
        AccountIntent {
            operation: op(operation),
            expected_epoch: epoch,
            command: AccountCommand::AddDevice {
                device: device(7),
                key: [8; 32],
                capabilities: vec!["world.submit".into(), "asset.lookup".into()],
                expires_at_unix: 4_000,
            },
        }
    }

    #[test]
    fn device_enrollment_is_idempotent_and_revoke_is_explicit() {
        let mut state = state();
        let intent = add_device(1, 0);
        let first = state.apply(id(1), intent.clone()).unwrap();
        let replay = state.apply(id(1), intent).unwrap();
        assert_eq!(first.epoch, 0);
        assert!(replay.replayed);
        assert_eq!(
            state.device(device(7)).unwrap().status,
            DeviceStatus::Active
        );
        let revoked = state
            .apply(
                id(1),
                AccountIntent {
                    operation: op(2),
                    expected_epoch: 0,
                    command: AccountCommand::RevokeDevice { device: device(7) },
                },
            )
            .unwrap();
        assert_eq!(revoked.outcome, AccountOutcome::DeviceRevoked);
        assert_eq!(
            state.device(device(7)).unwrap().status,
            DeviceStatus::Revoked
        );
    }

    #[test]
    fn recovery_requires_distinct_threshold_approvals_and_increments_epoch() {
        let mut state = state();
        state.apply(id(1), add_device(1, 0)).unwrap();
        let proposal = RecoveryProposal {
            proposal: op(10),
            old_epoch: 0,
            new_controllers: [id(5)].into_iter().collect(),
            new_recovery: RecoveryPolicy {
                threshold: 1,
                members: [id(6)].into_iter().collect(),
            },
        };
        state
            .apply(
                id(2),
                AccountIntent {
                    operation: op(11),
                    expected_epoch: 0,
                    command: AccountCommand::ProposeRecovery {
                        proposal: proposal.clone(),
                    },
                },
            )
            .unwrap();
        assert_eq!(
            state.apply(
                id(2),
                AccountIntent {
                    operation: op(12),
                    expected_epoch: 0,
                    command: AccountCommand::CommitRecovery { proposal: op(10) },
                },
            ),
            Err(AccountError::RecoveryThresholdNotMet)
        );
        state
            .apply(
                id(3),
                AccountIntent {
                    operation: op(13),
                    expected_epoch: 0,
                    command: AccountCommand::ApproveRecovery { proposal: op(10) },
                },
            )
            .unwrap();
        state
            .apply(
                id(2),
                AccountIntent {
                    operation: op(14),
                    expected_epoch: 0,
                    command: AccountCommand::ApproveRecovery { proposal: op(10) },
                },
            )
            .unwrap();
        state
            .apply(
                id(5),
                AccountIntent {
                    operation: op(15),
                    expected_epoch: 0,
                    command: AccountCommand::CommitRecovery { proposal: op(10) },
                },
            )
            .unwrap();
        assert_eq!(state.control_epoch, 1);
        assert_eq!(state.controllers, [id(5)].into_iter().collect());
        assert_eq!(
            state.device(device(7)).unwrap().status,
            DeviceStatus::Revoked
        );
    }

    #[test]
    fn stale_epoch_and_changed_operation_payload_do_not_mutate_state() {
        let mut state = state();
        state.apply(id(1), add_device(1, 0)).unwrap();
        let before = state.clone();
        assert_eq!(
            state.apply(id(1), add_device(2, 1)),
            Err(AccountError::StaleEpoch {
                expected: 1,
                actual: 0
            })
        );
        let mut conflict = add_device(1, 0);
        if let AccountCommand::AddDevice { key, .. } = &mut conflict.command {
            *key = [99; 32];
        }
        assert_eq!(
            state.apply(id(1), conflict),
            Err(AccountError::OperationConflict)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn actor_binding_and_current_device_authorization_survive_recovery_checks() {
        let mut state = state();
        let request = add_device(1, 0);
        state.apply(id(1), request.clone()).unwrap();
        assert_eq!(
            state.apply(id(99), request),
            Err(AccountError::OperationConflict)
        );
        assert!(state
            .authorize_device(device(7), [8; 32], 0, "world.submit", 100)
            .is_ok());
        assert_eq!(
            state.authorize_device(device(7), [8; 32], 0, "world.admin", 100),
            Err(AccountError::DeviceUnauthorized)
        );
        assert_eq!(
            state.authorize_device(device(7), [8; 32], 0, "world.submit", 4_000),
            Err(AccountError::DeviceUnauthorized)
        );
        assert!(state.validate().is_ok());
        state.control_epoch = 1;
        assert_eq!(state.validate(), Err(AccountError::InvalidState));
    }
}
