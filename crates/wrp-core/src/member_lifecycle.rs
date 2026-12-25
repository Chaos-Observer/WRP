//! Governed member lifecycle and epoch fencing.
//!
//! Replication membership and account devices have different authorities. This
//! state machine supplies a small, transport-neutral lifecycle ledger for
//! suspend, reinstate, revoke and retire decisions. Signature verification and
//! durable quorum certificates are injected by the node before an approval is
//! recorded. No status change is implicit and a retired member never returns.

use crate::{IdentityId, OperationId, MAX_OPERATION_ID_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MEMBERS: usize = 256;
pub const MAX_PROPOSALS: usize = 4096;
pub const MAX_AUDIT_EVENTS: usize = 8192;
pub const MAX_REASON_BYTES: usize = 192;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MemberStatus {
    Active,
    Suspended,
    Revoked,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRecord {
    pub member: u64,
    pub status: MemberStatus,
    pub epoch: u64,
    pub changed_at_unix: u64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MemberAction {
    Suspend,
    Reinstate,
    Revoke,
    Retire,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleProposal {
    pub proposal: OperationId,
    pub base_epoch: u64,
    pub member: u64,
    pub action: MemberAction,
    pub effective_at_unix: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LifecycleCommand {
    Propose { proposal: LifecycleProposal },
    Approve { proposal: OperationId },
    Activate { proposal: OperationId },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleIntent {
    pub operation: OperationId,
    pub expected_epoch: u64,
    pub command: LifecycleCommand,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LifecycleOutcome {
    Proposed,
    Approved,
    Activated,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleDecision {
    pub operation: OperationId,
    pub epoch: u64,
    pub outcome: LifecycleOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleAudit {
    pub sequence: u64,
    pub operation: OperationId,
    pub actor: IdentityId,
    pub outcome: LifecycleOutcome,
    pub member: Option<u64>,
    pub epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProposal {
    proposal: LifecycleProposal,
    approvals: BTreeSet<IdentityId>,
    activated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    InvalidOperation,
    InvalidMember,
    InvalidReason,
    NotGovernor,
    StaleEpoch { expected: u64, actual: u64 },
    ProposalConflict,
    ProposalNotFound,
    ProposalAlreadyActivated,
    ApprovalThreshold,
    InvalidTransition,
    Capacity,
    EpochExhausted,
}

impl std::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for LifecycleError {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberLifecycle {
    pub domain: [u8; 32],
    pub epoch: u64,
    pub governors: BTreeSet<IdentityId>,
    pub approval_threshold: u16,
    pub members: BTreeMap<u64, MemberRecord>,
    proposals: BTreeMap<OperationId, StoredProposal>,
    operations: BTreeMap<OperationId, (IdentityId, LifecycleIntent, LifecycleDecision)>,
    pub audit: Vec<LifecycleAudit>,
}

impl MemberLifecycle {
    pub fn new(
        domain: [u8; 32],
        governors: BTreeSet<IdentityId>,
        approval_threshold: u16,
        members: BTreeSet<u64>,
    ) -> Result<Self, LifecycleError> {
        if domain == [0; 32]
            || governors.is_empty()
            || governors.contains(&IdentityId([0; 32]))
            || approval_threshold == 0
            || usize::from(approval_threshold) > governors.len()
            || members.is_empty()
            || members.len() > MAX_MEMBERS
            || members.contains(&0)
        {
            return Err(LifecycleError::InvalidMember);
        }
        Ok(Self {
            domain,
            epoch: 1,
            governors,
            approval_threshold,
            members: members
                .into_iter()
                .map(|member| {
                    (
                        member,
                        MemberRecord {
                            member,
                            status: MemberStatus::Active,
                            epoch: 1,
                            changed_at_unix: 1,
                            reason: "genesis".into(),
                        },
                    )
                })
                .collect(),
            proposals: BTreeMap::new(),
            operations: BTreeMap::new(),
            audit: Vec::new(),
        })
    }

    pub fn accepts(&self, member: u64, epoch: u64) -> bool {
        epoch == self.epoch
            && self.members.get(&member).is_some_and(|record| {
                record.status == MemberStatus::Active && record.epoch <= epoch
            })
    }

    pub fn apply(
        &mut self,
        actor: IdentityId,
        intent: LifecycleIntent,
    ) -> Result<LifecycleDecision, LifecycleError> {
        if let Some((old_actor, old_intent, old_decision)) = self.operations.get(&intent.operation)
        {
            if *old_actor == actor && old_intent == &intent {
                let mut replayed = old_decision.clone();
                replayed.replayed = true;
                return Ok(replayed);
            }
            return Err(LifecycleError::ProposalConflict);
        }
        if actor.0 == [0; 32] || intent.operation.0 == [0; MAX_OPERATION_ID_BYTES] {
            return Err(LifecycleError::InvalidOperation);
        }
        if intent.expected_epoch != self.epoch {
            return Err(LifecycleError::StaleEpoch {
                expected: intent.expected_epoch,
                actual: self.epoch,
            });
        }
        if self.operations.len() >= MAX_AUDIT_EVENTS || self.audit.len() >= MAX_AUDIT_EVENTS {
            return Err(LifecycleError::Capacity);
        }
        let (outcome, member) = match &intent.command {
            LifecycleCommand::Propose { proposal } => {
                self.propose(actor, proposal)?;
                (LifecycleOutcome::Proposed, Some(proposal.member))
            }
            LifecycleCommand::Approve { proposal } => {
                self.approve(actor, *proposal)?;
                (
                    LifecycleOutcome::Approved,
                    self.proposals.get(proposal).map(|p| p.proposal.member),
                )
            }
            LifecycleCommand::Activate { proposal } => {
                let member = self.activate(actor, *proposal)?;
                (LifecycleOutcome::Activated, Some(member))
            }
        };
        let decision = LifecycleDecision {
            operation: intent.operation,
            epoch: self.epoch,
            outcome,
            replayed: false,
        };
        self.operations
            .insert(intent.operation, (actor, intent, decision.clone()));
        self.audit.push(LifecycleAudit {
            sequence: self.audit.len() as u64 + 1,
            operation: decision.operation,
            actor,
            outcome,
            member,
            epoch: self.epoch,
        });
        Ok(decision)
    }

    fn propose(
        &mut self,
        actor: IdentityId,
        proposal: &LifecycleProposal,
    ) -> Result<(), LifecycleError> {
        self.require_governor(actor)?;
        if proposal.proposal.0 == [0; MAX_OPERATION_ID_BYTES]
            || proposal.base_epoch != self.epoch
            || proposal.member == 0
            || proposal.effective_at_unix == 0
            || proposal.reason.is_empty()
            || proposal.reason.len() > MAX_REASON_BYTES
            || proposal.reason.trim() != proposal.reason
            || proposal.reason.chars().any(char::is_control)
            || self.proposals.len() >= MAX_PROPOSALS
            || self.proposals.contains_key(&proposal.proposal)
            || !self.members.contains_key(&proposal.member)
        {
            return Err(LifecycleError::InvalidMember);
        }
        let current = self.members[&proposal.member].status;
        if !valid_transition(current, proposal.action) {
            return Err(LifecycleError::InvalidTransition);
        }
        self.proposals.insert(
            proposal.proposal,
            StoredProposal {
                proposal: proposal.clone(),
                approvals: [actor].into(),
                activated: false,
            },
        );
        Ok(())
    }

    fn approve(&mut self, actor: IdentityId, proposal: OperationId) -> Result<(), LifecycleError> {
        self.require_governor(actor)?;
        let stored = self
            .proposals
            .get_mut(&proposal)
            .ok_or(LifecycleError::ProposalNotFound)?;
        if stored.activated {
            return Err(LifecycleError::ProposalAlreadyActivated);
        }
        stored.approvals.insert(actor);
        Ok(())
    }

    fn activate(
        &mut self,
        actor: IdentityId,
        proposal: OperationId,
    ) -> Result<u64, LifecycleError> {
        self.require_governor(actor)?;
        let stored = self
            .proposals
            .get(&proposal)
            .cloned()
            .ok_or(LifecycleError::ProposalNotFound)?;
        if stored.activated {
            return Err(LifecycleError::ProposalAlreadyActivated);
        }
        if stored.approvals.len() < usize::from(self.approval_threshold) {
            return Err(LifecycleError::ApprovalThreshold);
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(LifecycleError::EpochExhausted)?;
        let record = self
            .members
            .get_mut(&stored.proposal.member)
            .ok_or(LifecycleError::InvalidMember)?;
        record.status = match stored.proposal.action {
            MemberAction::Suspend => MemberStatus::Suspended,
            MemberAction::Reinstate => MemberStatus::Active,
            MemberAction::Revoke => MemberStatus::Revoked,
            MemberAction::Retire => MemberStatus::Retired,
        };
        record.epoch = next_epoch;
        record.changed_at_unix = stored.proposal.effective_at_unix;
        record.reason = stored.proposal.reason.clone();
        self.epoch = next_epoch;
        self.proposals
            .get_mut(&proposal)
            .expect("proposal exists")
            .activated = true;
        Ok(record.member)
    }

    fn require_governor(&self, actor: IdentityId) -> Result<(), LifecycleError> {
        self.governors
            .contains(&actor)
            .then_some(())
            .ok_or(LifecycleError::NotGovernor)
    }
}

fn valid_transition(status: MemberStatus, action: MemberAction) -> bool {
    matches!(
        (status, action),
        (
            MemberStatus::Active,
            MemberAction::Suspend | MemberAction::Revoke | MemberAction::Retire
        ) | (
            MemberStatus::Suspended,
            MemberAction::Reinstate | MemberAction::Revoke | MemberAction::Retire
        ) | (MemberStatus::Revoked, MemberAction::Retire)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(v: u8) -> IdentityId {
        IdentityId([v; 32])
    }
    fn op(v: u8) -> OperationId {
        OperationId([v; MAX_OPERATION_ID_BYTES])
    }
    fn state() -> MemberLifecycle {
        MemberLifecycle::new([9; 32], [id(1), id(2), id(3)].into(), 2, [7, 8, 9].into()).unwrap()
    }
    fn intent(operation: u8, expected_epoch: u64, command: LifecycleCommand) -> LifecycleIntent {
        LifecycleIntent {
            operation: op(operation),
            expected_epoch,
            command,
        }
    }
    fn proposal(action: MemberAction) -> LifecycleProposal {
        LifecycleProposal {
            proposal: op(50),
            base_epoch: 1,
            member: 7,
            action,
            effective_at_unix: 10,
            reason: "maintenance".into(),
        }
    }

    #[test]
    fn threshold_activation_fences_member_and_replay_is_idempotent() {
        let mut state = state();
        state
            .apply(
                id(1),
                intent(
                    1,
                    1,
                    LifecycleCommand::Propose {
                        proposal: proposal(MemberAction::Suspend),
                    },
                ),
            )
            .unwrap();
        assert_eq!(
            state.apply(
                id(1),
                intent(2, 1, LifecycleCommand::Activate { proposal: op(50) })
            ),
            Err(LifecycleError::ApprovalThreshold)
        );
        state
            .apply(
                id(2),
                intent(3, 1, LifecycleCommand::Approve { proposal: op(50) }),
            )
            .unwrap();
        let decision = state
            .apply(
                id(1),
                intent(4, 1, LifecycleCommand::Activate { proposal: op(50) }),
            )
            .unwrap();
        assert_eq!(decision.epoch, 2);
        assert!(!state.accepts(7, 2));
        assert!(state.accepts(8, 2));
        assert!(
            state
                .apply(
                    id(1),
                    intent(4, 1, LifecycleCommand::Activate { proposal: op(50) })
                )
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn stale_or_invalid_transitions_never_mutate_state() {
        let mut state = state();
        let before = state.clone();
        assert_eq!(
            state.apply(
                id(9),
                intent(
                    1,
                    1,
                    LifecycleCommand::Propose {
                        proposal: proposal(MemberAction::Suspend)
                    }
                )
            ),
            Err(LifecycleError::NotGovernor)
        );
        assert_eq!(state, before);
        state
            .apply(
                id(1),
                intent(
                    1,
                    1,
                    LifecycleCommand::Propose {
                        proposal: proposal(MemberAction::Suspend),
                    },
                ),
            )
            .unwrap();
        state
            .apply(
                id(2),
                intent(2, 1, LifecycleCommand::Approve { proposal: op(50) }),
            )
            .unwrap();
        state
            .apply(
                id(1),
                intent(3, 1, LifecycleCommand::Activate { proposal: op(50) }),
            )
            .unwrap();
        let before = state.clone();
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    4,
                    2,
                    LifecycleCommand::Propose {
                        proposal: LifecycleProposal {
                            proposal: op(51),
                            base_epoch: 2,
                            member: 7,
                            action: MemberAction::Suspend,
                            effective_at_unix: 11,
                            reason: "repeat".into()
                        }
                    }
                )
            ),
            Err(LifecycleError::InvalidTransition)
        );
        assert_eq!(state, before);
    }
}
