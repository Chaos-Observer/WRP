//! High-risk account actions. The directory host supplies the authenticated
//! principal and an admission-time wall-clock sample. A duty attestation is
//! local to this domain.
use super::{
    AccountDirectory, AccountId, AccountStatus, DirectoryCommand, DirectoryDecision,
    DirectoryError, DirectoryIntent, IdentityId, OperationId, MAX_DIRECTORY_OPERATIONS,
};
use crate::{account::RecoveryPolicy, asset_instance::DomainId, authorization::Principal};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REFERENCES: usize = 64;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub account: AccountId,
    pub controller: IdentityId,
    pub recovery: RecoveryPolicy,
    pub minimum_grace_seconds: u64,
    pub duty_service: IdentityId,
    pub retention_policy: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Export {
    Requested,
    Declined,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Duties {
    /// Digest of the service's domain-local settlement record.
    pub settlement: [u8; 32],
    pub export: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    ProposeRecoveryPolicy {
        proposed: RecoveryPolicy,
    },
    RequestClosure {
        grace_seconds: u64,
        export: Export,
        known_domains: BTreeSet<DomainId>,
    },
    Approve {
        proposal: OperationId,
    },
    RecordDuties {
        proposal: OperationId,
        duties: Duties,
    },
    Cancel {
        proposal: OperationId,
    },
    CommitRecoveryPolicy {
        proposal: OperationId,
    },
    FinalizeClosure {
        proposal: OperationId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub operation: OperationId,
    pub account: AccountId,
    pub expected_control_epoch: u64,
    pub expected_revision: u64,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    PolicyProposed,
    ClosureRequested,
    Approved,
    DutiesRecorded,
    Cancelled,
    PolicyUpdated,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub operation: OperationId,
    pub account: AccountId,
    pub revision: u64,
    pub control_epoch: u64,
    pub outcome: Outcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Change {
    Recovery(RecoveryPolicy),
    Closure {
        not_before_unix: u64,
        export: Export,
        unresolved: BTreeSet<DomainId>,
        duties: Option<Duties>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub proposal: OperationId,
    pub approvals: BTreeSet<IdentityId>,
    pub change: Change,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    pub proposal: OperationId,
    pub final_control_epoch: u64,
    pub closed_at_unix: u64,
    pub retention_policy: [u8; 32],
    pub duties: Duties,
    /// External references keep this status even after local settlement.
    pub unresolved: BTreeSet<DomainId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub policy: Policy,
    pub revision: u64,
    pub last_time_unix: u64,
    pub pending: Option<Pending>,
    pub tombstone: Option<Tombstone>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    InvalidPolicy,
    InvalidOperation,
    NotAuthorized,
    MissingAccount,
    Closed,
    Conflict,
    StaleEpoch,
    StaleRevision,
    ClockRegression,
    Busy,
    WrongProposal,
    AlreadyApproved,
    Threshold,
    GracePeriod,
    Duties,
    Capacity,
}

type Result<T> = std::result::Result<T, Refusal>;

/// One log owner controls both projections. Callers only get immutable views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedAccounts {
    directory: AccountDirectory,
    accounts: BTreeMap<AccountId, Status>,
    operations: BTreeMap<OperationId, (Principal, Intent, Decision)>,
}

impl ManagedAccounts {
    pub fn new(policies: &[Policy], initial_name: &str) -> Result<Self> {
        if policies.is_empty() || policies.len() > super::MAX_DIRECTORY_ACCOUNTS {
            return Err(Refusal::InvalidPolicy);
        }
        let mut accounts = BTreeMap::new();
        for policy in policies {
            if policy.account.0 == [0; 32]
                || policy.controller.0 == [0; 32]
                || policy.recovery.validate().is_err()
                || policy.minimum_grace_seconds == 0
                || policy.duty_service.0 == [0; 32]
                || policy.recovery.members.contains(&policy.duty_service)
                || policy.recovery.members.contains(&policy.controller)
                || policy.retention_policy == [0; 32]
                || accounts.contains_key(&policy.account)
            {
                return Err(Refusal::InvalidPolicy);
            }
            accounts.insert(
                policy.account,
                Status {
                    policy: policy.clone(),
                    revision: 0,
                    last_time_unix: 0,
                    pending: None,
                    tombstone: None,
                },
            );
        }
        let mut directory = AccountDirectory::default();
        for policy in policies {
            directory
                .provision(policy.account, policy.controller, initial_name.to_owned())
                .map_err(|_| Refusal::InvalidPolicy)?;
        }
        Ok(Self {
            directory,
            accounts,
            operations: BTreeMap::new(),
        })
    }

    pub fn directory(&self) -> &AccountDirectory {
        &self.directory
    }

    /// Pin a connection to an account and its control epoch at admission.
    pub fn account_epoch(&self, actor: Principal, account: AccountId) -> Option<u64> {
        let status = self.accounts.get(&account)?;
        let record = self.directory.get(account)?;
        if actor != Principal::account(record.controller)
            && !(actor == Principal::account(actor.id)
                && status.policy.recovery.members.contains(&actor.id))
            && actor != Principal::service(status.policy.duty_service)
        {
            return None;
        }
        Some(record.control_epoch)
    }

    pub fn lookup(&self, actor: Principal, operation: OperationId) -> Option<&Decision> {
        let (original, _, decision) = self.operations.get(&operation)?;
        (actor == *original).then_some(decision)
    }

    /// A controller can inspect its own policy. Current guardians can inspect
    /// a pending proposal, and the duty service only an open closure.
    pub fn status(&self, actor: Principal, account: AccountId) -> Option<&Status> {
        let record = self.directory.get(account)?;
        let status = self.accounts.get(&account)?;
        let allowed = actor == Principal::account(record.controller)
            || (status.pending.is_some()
                && actor == Principal::account(actor.id)
                && status.policy.recovery.members.contains(&actor.id))
            || (actor == Principal::service(status.policy.duty_service)
                && matches!(status.pending.as_ref()?.change, Change::Closure { .. }));
        allowed.then_some(status)
    }

    /// Ordinary profile calls cannot bypass approval and the grace interval.
    pub fn profile(
        &mut self,
        actor: IdentityId,
        intent: DirectoryIntent,
    ) -> std::result::Result<DirectoryDecision, DirectoryError> {
        if self.operations.contains_key(&intent.operation) {
            return Err(DirectoryError::OperationConflict);
        }
        if matches!(
            intent.command,
            DirectoryCommand::Close { .. } | DirectoryCommand::AdvanceControl { .. }
        ) {
            return Err(DirectoryError::InvalidOperation);
        }
        let record = self
            .directory
            .get(intent.command.account())
            .ok_or(DirectoryError::AccountNotFound)?;
        if record.status == AccountStatus::Closed {
            return Err(DirectoryError::AccountClosed);
        }
        let status = self
            .accounts
            .get(&intent.command.account())
            .ok_or(DirectoryError::InvalidAccount)?;
        if status.policy.recovery.members.contains(&actor) || actor == status.policy.duty_service {
            return Err(DirectoryError::InvalidController);
        }
        if matches!(
            status.pending.as_ref().map(|p| &p.change),
            Some(Change::Closure { .. })
        ) && !self.directory.operations.contains_key(&intent.operation)
        {
            return Err(DirectoryError::InvalidOperation);
        }
        self.directory.apply(actor, intent)
    }

    pub fn apply(&mut self, actor: Principal, intent: Intent, now: u64) -> Result<Decision> {
        if let Some((original, command, decision)) = self.operations.get(&intent.operation) {
            if actor != *original || intent != *command {
                return Err(Refusal::Conflict);
            }
            return Ok(Decision {
                replayed: true,
                ..decision.clone()
            });
        }
        if intent.operation.0 == [0; 16]
            || self.directory.operations.contains_key(&intent.operation)
        {
            return Err(Refusal::InvalidOperation);
        }
        if self.operations.len() >= MAX_DIRECTORY_OPERATIONS {
            return Err(Refusal::Capacity);
        }
        let mut record = self
            .directory
            .get(intent.account)
            .ok_or(Refusal::MissingAccount)?
            .clone();
        if record.status != AccountStatus::Active {
            return Err(Refusal::Closed);
        }
        if record.control_epoch != intent.expected_control_epoch {
            return Err(Refusal::StaleEpoch);
        }
        let mut status = self
            .accounts
            .get(&intent.account)
            .ok_or(Refusal::MissingAccount)?
            .clone();
        if status.revision != intent.expected_revision {
            return Err(Refusal::StaleRevision);
        }
        if now == 0 || now < status.last_time_unix {
            return Err(Refusal::ClockRegression);
        }
        let outcome = status.transition(actor, record.controller, &intent, now)?;
        status.last_time_unix = now;
        status.revision = status.revision.checked_add(1).ok_or(Refusal::Capacity)?;
        if matches!(outcome, Outcome::Closed | Outcome::PolicyUpdated) {
            let change = DirectoryIntent {
                operation: intent.operation,
                expected_revision: self.directory.revision(),
                command: DirectoryCommand::AdvanceControl {
                    account: intent.account,
                    expected_control_epoch: record.control_epoch,
                    close: outcome == Outcome::Closed,
                },
            };
            self.directory
                .apply_lifecycle(record.controller, change)
                .map_err(|_| Refusal::Capacity)?;
            record = self
                .directory
                .get(intent.account)
                .cloned()
                .ok_or(Refusal::MissingAccount)?;
        }
        let decision = Decision {
            operation: intent.operation,
            account: intent.account,
            revision: status.revision,
            control_epoch: record.control_epoch,
            outcome,
            replayed: false,
        };
        self.accounts.insert(intent.account, status);
        self.operations
            .insert(intent.operation, (actor, intent, decision.clone()));
        Ok(decision)
    }
}

impl Status {
    fn transition(
        &mut self,
        actor: Principal,
        controller: IdentityId,
        intent: &Intent,
        now: u64,
    ) -> Result<Outcome> {
        if !matches!(
            intent.action,
            Action::Approve { .. } | Action::RecordDuties { .. }
        ) && actor != Principal::account(controller)
        {
            return Err(Refusal::NotAuthorized);
        }
        match &intent.action {
            Action::ProposeRecoveryPolicy { proposed } => {
                if self.pending.is_some() {
                    return Err(Refusal::Busy);
                }
                if proposed.validate().is_err()
                    || proposed == &self.policy.recovery
                    || proposed.members.contains(&controller)
                    || proposed.members.contains(&self.policy.duty_service)
                {
                    return Err(Refusal::InvalidPolicy);
                }
                self.pending = Some(Pending {
                    proposal: intent.operation,
                    approvals: BTreeSet::new(),
                    change: Change::Recovery(proposed.clone()),
                });
                Ok(Outcome::PolicyProposed)
            }
            Action::RequestClosure {
                grace_seconds,
                export,
                known_domains,
            } => {
                if self.pending.is_some() {
                    return Err(Refusal::Busy);
                }
                if *grace_seconds < self.policy.minimum_grace_seconds {
                    return Err(Refusal::GracePeriod);
                }
                if known_domains.len() > MAX_REFERENCES
                    || known_domains.contains(&DomainId([0; 32]))
                {
                    return Err(Refusal::InvalidOperation);
                }
                // Whole-second clocks round down. One extra boundary avoids
                // shortening the requested grace period by a fractional second.
                let not_before_unix = now
                    .checked_add(*grace_seconds)
                    .and_then(|v| v.checked_add(1))
                    .ok_or(Refusal::GracePeriod)?;
                self.pending = Some(Pending {
                    proposal: intent.operation,
                    approvals: BTreeSet::new(),
                    change: Change::Closure {
                        not_before_unix,
                        export: *export,
                        unresolved: known_domains.clone(),
                        duties: None,
                    },
                });
                Ok(Outcome::ClosureRequested)
            }
            Action::Approve { proposal } => {
                if actor != Principal::account(actor.id)
                    || !self.policy.recovery.members.contains(&actor.id)
                {
                    return Err(Refusal::NotAuthorized);
                }
                if !self.pending_mut(*proposal)?.approvals.insert(actor.id) {
                    return Err(Refusal::AlreadyApproved);
                }
                Ok(Outcome::Approved)
            }
            Action::RecordDuties { proposal, duties } => {
                if actor != Principal::service(self.policy.duty_service) {
                    return Err(Refusal::NotAuthorized);
                }
                let Change::Closure {
                    duties: stored,
                    export,
                    ..
                } = &mut self.pending_mut(*proposal)?.change
                else {
                    return Err(Refusal::WrongProposal);
                };
                if stored.is_some()
                    || duties.settlement == [0; 32]
                    || duties.export == Some([0; 32])
                    || duties.export.is_some() != (*export == Export::Requested)
                {
                    return Err(Refusal::Duties);
                }
                *stored = Some(duties.clone());
                Ok(Outcome::DutiesRecorded)
            }
            Action::Cancel { proposal } => {
                self.pending_mut(*proposal)?;
                self.pending = None;
                Ok(Outcome::Cancelled)
            }
            Action::CommitRecoveryPolicy { proposal } => {
                let pending = self.approved(*proposal)?;
                let Change::Recovery(next) = &pending.change else {
                    return Err(Refusal::WrongProposal);
                };
                self.policy.recovery = next.clone();
                self.pending = None;
                Ok(Outcome::PolicyUpdated)
            }
            Action::FinalizeClosure { proposal } => {
                let pending = self.approved(*proposal)?;
                let Change::Closure {
                    not_before_unix,
                    unresolved,
                    duties,
                    ..
                } = &pending.change
                else {
                    return Err(Refusal::WrongProposal);
                };
                if now < *not_before_unix {
                    return Err(Refusal::GracePeriod);
                }
                self.tombstone = Some(Tombstone {
                    proposal: *proposal,
                    final_control_epoch: intent
                        .expected_control_epoch
                        .checked_add(1)
                        .ok_or(Refusal::Capacity)?,
                    closed_at_unix: now,
                    retention_policy: self.policy.retention_policy,
                    duties: duties.clone().ok_or(Refusal::Duties)?,
                    unresolved: unresolved.clone(),
                });
                self.pending = None;
                Ok(Outcome::Closed)
            }
        }
    }

    fn pending_mut(&mut self, operation: OperationId) -> Result<&mut Pending> {
        self.pending
            .as_mut()
            .filter(|p| p.proposal == operation)
            .ok_or(Refusal::WrongProposal)
    }

    fn approved(&self, operation: OperationId) -> Result<&Pending> {
        let proposal = self
            .pending
            .as_ref()
            .filter(|p| p.proposal == operation)
            .ok_or(Refusal::WrongProposal)?;
        if proposal.approvals.len() < usize::from(self.policy.recovery.threshold) {
            return Err(Refusal::Threshold);
        }
        Ok(proposal)
    }
}
