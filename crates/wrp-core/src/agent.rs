//! Deterministic AI delegation and task lifecycle.
//!
//! An agent can submit an intent or a tool result through this module, but it
//! never receives a direct mutable reference to a world, asset or social
//! state. A host validates the delegation signature and then applies the
//! resulting task transition atomically with its replicated log entry.

use crate::{account::AccountId, IdentityId, OperationId, MAX_OPERATION_ID_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod shared;

pub const MAX_AGENT_CAPABILITIES: usize = 64;
pub const MAX_TASKS: usize = 65_536;
pub const MAX_TOOL_CALLS_PER_TASK: usize = 4_096;
pub const MAX_AGENT_OPERATIONS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AgentId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct TaskId(pub [u8; 32]);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCapability(pub String);

impl ToolCapability {
    fn validate(&self) -> Result<(), AgentError> {
        if self.0.is_empty() || self.0.len() > 128 || self.0.chars().any(char::is_control) {
            Err(AgentError::InvalidCapability)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub account: AccountId,
    pub grantor: IdentityId,
    pub agent: AgentId,
    pub capabilities: BTreeSet<ToolCapability>,
    pub expires_at_unix: u64,
    pub max_budget: u64,
    pub nonce: OperationId,
}

impl Delegation {
    pub fn validate(&self, now_unix: u64) -> Result<(), AgentError> {
        if self.capabilities.is_empty()
            || self.capabilities.len() > MAX_AGENT_CAPABILITIES
            || self
                .capabilities
                .iter()
                .any(|capability| capability.validate().is_err())
        {
            return Err(AgentError::InvalidCapability);
        }
        if self.agent.0 == [0; 32]
            || self.grantor.0 == [0; 32]
            || self.expires_at_unix <= now_unix
            || self.max_budget == 0
            || self.nonce.0 == [0; MAX_OPERATION_ID_BYTES]
        {
            return Err(AgentError::InvalidDelegation);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AgentTaskState {
    Pending,
    Running,
    AwaitingResult,
    Completed,
    Failed,
    Cancelled,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTask {
    pub task: TaskId,
    pub delegation: Delegation,
    pub capability: ToolCapability,
    pub input_digest: [u8; 32],
    pub state: AgentTaskState,
    pub budget_remaining: u64,
    pub next_call_sequence: u64,
    pub result_digest: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AgentCommand {
    CreateTask {
        task: TaskId,
        delegation: Delegation,
        capability: ToolCapability,
        input_digest: [u8; 32],
    },
    StartTask {
        task: TaskId,
    },
    ToolResult {
        task: TaskId,
        call_sequence: u64,
        cost: u64,
        result_digest: Option<[u8; 32]>,
        unknown: bool,
    },
    ResolveToolResult {
        task: TaskId,
        call_sequence: u64,
        result_digest: [u8; 32],
    },
    CompleteTask {
        task: TaskId,
        result_digest: [u8; 32],
    },
    CancelTask {
        task: TaskId,
    },
    RevokeDelegation {
        nonce: OperationId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AgentOutcome {
    TaskCreated,
    TaskStarted,
    ToolAccepted,
    ToolResolved,
    TaskCompleted,
    TaskCancelled,
    DelegationRevoked,
    TaskExpired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDecision {
    pub operation: OperationId,
    pub outcome: AgentOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AgentError {
    OperationConflict,
    InvalidCapability,
    InvalidDelegation,
    TaskExists,
    TaskNotFound,
    Forbidden,
    Expired,
    InvalidState,
    DuplicateCall,
    CallSequence,
    BudgetExceeded,
    TaskLimit,
    CallLimit,
    InvalidResult,
    InvalidStateHistory,
    TimeRegression,
}
impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AgentError {}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntime {
    committed_time_unix: u64,
    tasks: BTreeMap<TaskId, AgentTask>,
    revoked: BTreeSet<OperationId>,
    operations: BTreeMap<OperationId, (IdentityId, AgentCommand, AgentDecision)>,
    history: Vec<(IdentityId, AgentCommand, OperationId, u64, AgentDecision)>,
}

impl AgentRuntime {
    pub fn task(&self, task: TaskId) -> Option<&AgentTask> {
        self.tasks.get(&task)
    }
    pub fn tasks(&self) -> &BTreeMap<TaskId, AgentTask> {
        &self.tasks
    }
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.history.starts_with(&previous.history)
            && previous
                .operations
                .iter()
                .all(|(operation, record)| self.operations.get(operation) == Some(record))
            && previous.revoked.is_subset(&self.revoked)
            && previous.tasks.iter().all(|(id, old)| {
                self.tasks
                    .get(id)
                    .is_some_and(|new| new.task == old.task && new.delegation == old.delegation)
            })
    }
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.history.len() > MAX_AGENT_OPERATIONS {
            return Err(AgentError::TaskLimit);
        }
        let mut restored = Self::default();
        for (actor, command, operation, now, decision) in &self.history {
            if restored.apply(*actor, command.clone(), *operation, *now)? != *decision {
                return Err(AgentError::InvalidStateHistory);
            }
        }
        if restored != *self {
            return Err(AgentError::InvalidStateHistory);
        }
        Ok(())
    }
    pub fn apply(
        &mut self,
        actor: IdentityId,
        command: AgentCommand,
        operation: OperationId,
        now_unix: u64,
    ) -> Result<AgentDecision, AgentError> {
        if let Some((previous_actor, previous, decision)) = self.operations.get(&operation) {
            if *previous_actor == actor && previous == &command {
                let mut replay = decision.clone();
                replay.replayed = true;
                return Ok(replay);
            }
            return Err(AgentError::OperationConflict);
        }
        if self.history.len() >= MAX_AGENT_OPERATIONS {
            return Err(AgentError::TaskLimit);
        }
        if now_unix < self.committed_time_unix {
            return Err(AgentError::TimeRegression);
        }
        let mut candidate = self.clone();
        let outcome = candidate.apply_command(actor, &command, now_unix)?;
        candidate.committed_time_unix = now_unix;
        let decision = AgentDecision {
            operation,
            outcome,
            replayed: false,
        };
        candidate.history.push((
            actor,
            command.clone(),
            operation,
            now_unix,
            decision.clone(),
        ));
        candidate
            .operations
            .insert(operation, (actor, command, decision.clone()));
        *self = candidate;
        Ok(decision)
    }

    fn apply_command(
        &mut self,
        actor: IdentityId,
        command: &AgentCommand,
        now_unix: u64,
    ) -> Result<AgentOutcome, AgentError> {
        match command {
            AgentCommand::CreateTask {
                task,
                delegation,
                capability,
                input_digest,
            } => {
                delegation.validate(now_unix)?;
                if actor != delegation.grantor || self.revoked.contains(&delegation.nonce) {
                    return Err(AgentError::Forbidden);
                }
                if !delegation.capabilities.contains(capability) {
                    return Err(AgentError::Forbidden);
                }
                if self.tasks.values().any(|existing| {
                    existing.delegation.nonce == delegation.nonce
                        && existing.delegation != *delegation
                }) {
                    return Err(AgentError::InvalidDelegation);
                }
                if self.tasks.len() >= MAX_TASKS {
                    return Err(AgentError::TaskLimit);
                }
                if self.tasks.contains_key(task) {
                    return Err(AgentError::TaskExists);
                }
                self.tasks.insert(
                    *task,
                    AgentTask {
                        task: *task,
                        delegation: delegation.clone(),
                        capability: capability.clone(),
                        input_digest: *input_digest,
                        state: AgentTaskState::Pending,
                        budget_remaining: delegation.max_budget,
                        next_call_sequence: 0,
                        result_digest: None,
                    },
                );
                Ok(AgentOutcome::TaskCreated)
            }
            AgentCommand::StartTask { task } => {
                let current = self.tasks.get_mut(task).ok_or(AgentError::TaskNotFound)?;
                if actor != IdentityId(current.delegation.agent.0) {
                    return Err(AgentError::Forbidden);
                }
                if current.state != AgentTaskState::Pending {
                    return Err(AgentError::InvalidState);
                }
                if current.delegation.expires_at_unix <= now_unix
                    || self.revoked.contains(&current.delegation.nonce)
                {
                    current.state = if self.revoked.contains(&current.delegation.nonce) {
                        AgentTaskState::Revoked
                    } else {
                        AgentTaskState::Failed
                    };
                    return Ok(AgentOutcome::TaskExpired);
                }
                current.state = AgentTaskState::Running;
                Ok(AgentOutcome::TaskStarted)
            }
            AgentCommand::ToolResult {
                task,
                call_sequence,
                cost,
                result_digest,
                unknown,
            } => {
                let current = self.tasks.get_mut(task).ok_or(AgentError::TaskNotFound)?;
                if actor != IdentityId(current.delegation.agent.0) {
                    return Err(AgentError::Forbidden);
                }
                if current.state != AgentTaskState::Running {
                    return Err(AgentError::InvalidState);
                }
                if current.delegation.expires_at_unix <= now_unix
                    || self.revoked.contains(&current.delegation.nonce)
                {
                    current.state = if self.revoked.contains(&current.delegation.nonce) {
                        AgentTaskState::Revoked
                    } else {
                        AgentTaskState::Failed
                    };
                    return Ok(AgentOutcome::TaskExpired);
                }
                if *call_sequence != current.next_call_sequence {
                    return Err(AgentError::CallSequence);
                }
                if current.next_call_sequence as usize >= MAX_TOOL_CALLS_PER_TASK {
                    return Err(AgentError::CallLimit);
                }
                if *cost == 0 || *cost > current.budget_remaining {
                    return Err(AgentError::BudgetExceeded);
                }
                if *unknown == result_digest.is_some() {
                    return Err(AgentError::InvalidResult);
                }
                current.budget_remaining -= *cost;
                current.next_call_sequence += 1;
                if *unknown {
                    current.result_digest = None;
                    current.state = AgentTaskState::AwaitingResult;
                } else {
                    current.result_digest = *result_digest;
                }
                Ok(AgentOutcome::ToolAccepted)
            }
            AgentCommand::ResolveToolResult {
                task,
                call_sequence,
                result_digest,
            } => {
                let current = self.tasks.get_mut(task).ok_or(AgentError::TaskNotFound)?;
                if actor != IdentityId(current.delegation.agent.0) {
                    return Err(AgentError::Forbidden);
                }
                if current.state != AgentTaskState::AwaitingResult {
                    return Err(AgentError::InvalidState);
                }
                if current.delegation.expires_at_unix <= now_unix
                    || self.revoked.contains(&current.delegation.nonce)
                {
                    return Err(AgentError::Expired);
                }
                if call_sequence.checked_add(1) != Some(current.next_call_sequence) {
                    return Err(AgentError::CallSequence);
                }
                current.result_digest = Some(*result_digest);
                current.state = AgentTaskState::Running;
                Ok(AgentOutcome::ToolResolved)
            }
            AgentCommand::CompleteTask {
                task,
                result_digest,
            } => {
                let current = self.tasks.get_mut(task).ok_or(AgentError::TaskNotFound)?;
                if actor != IdentityId(current.delegation.agent.0) {
                    return Err(AgentError::Forbidden);
                }
                if current.state != AgentTaskState::Running {
                    return Err(AgentError::InvalidState);
                }
                if current.delegation.expires_at_unix <= now_unix
                    || self.revoked.contains(&current.delegation.nonce)
                {
                    current.state = AgentTaskState::Failed;
                    return Ok(AgentOutcome::TaskExpired);
                }
                current.result_digest = Some(*result_digest);
                current.state = AgentTaskState::Completed;
                Ok(AgentOutcome::TaskCompleted)
            }
            AgentCommand::CancelTask { task } => {
                let current = self.tasks.get_mut(task).ok_or(AgentError::TaskNotFound)?;
                if actor != current.delegation.grantor
                    && actor != IdentityId(current.delegation.agent.0)
                {
                    return Err(AgentError::Forbidden);
                }
                if matches!(
                    current.state,
                    AgentTaskState::Completed | AgentTaskState::Cancelled
                ) {
                    return Err(AgentError::InvalidState);
                }
                current.state = AgentTaskState::Cancelled;
                Ok(AgentOutcome::TaskCancelled)
            }
            AgentCommand::RevokeDelegation { nonce } => {
                let related: Vec<_> = self
                    .tasks
                    .values()
                    .filter(|task| task.delegation.nonce == *nonce)
                    .map(|task| (task.task, task.delegation.grantor))
                    .collect();
                if related.is_empty() {
                    return Err(AgentError::TaskNotFound);
                }
                if related.iter().any(|(_, grantor)| *grantor != actor) {
                    return Err(AgentError::Forbidden);
                }
                if !self.revoked.insert(*nonce) {
                    return Err(AgentError::InvalidState);
                }
                for (task_id, _) in related {
                    if let Some(task) = self.tasks.get_mut(&task_id) {
                        if !matches!(
                            task.state,
                            AgentTaskState::Completed | AgentTaskState::Cancelled
                        ) {
                            task.state = AgentTaskState::Revoked;
                        }
                    }
                }
                Ok(AgentOutcome::DelegationRevoked)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn agent(n: u8) -> AgentId {
        AgentId([n; 32])
    }
    fn task(n: u8) -> TaskId {
        TaskId([n; 32])
    }
    fn op(n: u8) -> OperationId {
        OperationId([n; MAX_OPERATION_ID_BYTES])
    }
    fn delegation() -> Delegation {
        Delegation {
            account: AccountId([9; 32]),
            grantor: id(1),
            agent: agent(2),
            capabilities: [ToolCapability("world.query".into())].into_iter().collect(),
            expires_at_unix: 100,
            max_budget: 10,
            nonce: op(8),
        }
    }

    #[test]
    fn delegation_limits_and_tool_calls_are_idempotent() {
        let mut runtime = AgentRuntime::default();
        let d = delegation();
        runtime
            .apply(
                id(1),
                AgentCommand::CreateTask {
                    task: task(1),
                    delegation: d,
                    capability: ToolCapability("world.query".into()),
                    input_digest: [3; 32],
                },
                op(1),
                10,
            )
            .unwrap();
        runtime
            .apply(id(2), AgentCommand::StartTask { task: task(1) }, op(2), 10)
            .unwrap();
        let command = AgentCommand::ToolResult {
            task: task(1),
            call_sequence: 0,
            cost: 4,
            result_digest: Some([4; 32]),
            unknown: false,
        };
        runtime.apply(id(2), command.clone(), op(3), 10).unwrap();
        assert!(runtime.apply(id(2), command, op(3), 10).unwrap().replayed);
        assert_eq!(runtime.task(task(1)).unwrap().budget_remaining, 6);
        assert_eq!(
            runtime.apply(
                id(2),
                AgentCommand::ToolResult {
                    task: task(1),
                    call_sequence: 2,
                    cost: 1,
                    result_digest: None,
                    unknown: true
                },
                op(4),
                10
            ),
            Err(AgentError::CallSequence)
        );
    }

    #[test]
    fn grantor_can_cancel_and_revoke_blocks_new_execution() {
        let mut runtime = AgentRuntime::default();
        let d = delegation();
        runtime
            .apply(
                id(1),
                AgentCommand::CreateTask {
                    task: task(1),
                    delegation: d.clone(),
                    capability: ToolCapability("world.query".into()),
                    input_digest: [0; 32],
                },
                op(1),
                10,
            )
            .unwrap();
        runtime
            .apply(
                id(1),
                AgentCommand::RevokeDelegation { nonce: d.nonce },
                op(2),
                10,
            )
            .unwrap();
        assert_eq!(
            runtime.apply(id(2), AgentCommand::StartTask { task: task(1) }, op(3), 10),
            Err(AgentError::InvalidState)
        );
        assert_eq!(
            runtime.task(task(1)).unwrap().state,
            AgentTaskState::Revoked
        );
    }

    #[test]
    fn unrelated_identity_cannot_revoke_a_delegation() {
        let mut runtime = AgentRuntime::default();
        let d = delegation();
        runtime
            .apply(
                id(1),
                AgentCommand::CreateTask {
                    task: task(1),
                    delegation: d.clone(),
                    capability: ToolCapability("world.query".into()),
                    input_digest: [0; 32],
                },
                op(1),
                10,
            )
            .unwrap();
        assert_eq!(
            runtime.apply(
                id(3),
                AgentCommand::RevokeDelegation { nonce: d.nonce },
                op(2),
                10
            ),
            Err(AgentError::Forbidden)
        );
        assert_eq!(
            runtime.task(task(1)).unwrap().state,
            AgentTaskState::Pending
        );
    }

    #[test]
    fn unknown_result_blocks_more_tools_and_completion_until_resolved() {
        let mut runtime = AgentRuntime::default();
        runtime
            .apply(
                id(1),
                AgentCommand::CreateTask {
                    task: task(1),
                    delegation: delegation(),
                    capability: ToolCapability("world.query".into()),
                    input_digest: [0; 32],
                },
                op(1),
                10,
            )
            .unwrap();
        runtime
            .apply(id(2), AgentCommand::StartTask { task: task(1) }, op(2), 10)
            .unwrap();
        runtime
            .apply(
                id(2),
                AgentCommand::ToolResult {
                    task: task(1),
                    call_sequence: 0,
                    cost: 3,
                    result_digest: None,
                    unknown: true,
                },
                op(3),
                10,
            )
            .unwrap();
        assert_eq!(
            runtime.task(task(1)).unwrap().state,
            AgentTaskState::AwaitingResult
        );
        assert_eq!(
            runtime.apply(
                id(2),
                AgentCommand::CompleteTask {
                    task: task(1),
                    result_digest: [1; 32]
                },
                op(4),
                10
            ),
            Err(AgentError::InvalidState)
        );
        assert_eq!(
            runtime.apply(
                id(2),
                AgentCommand::ResolveToolResult {
                    task: task(1),
                    call_sequence: 1,
                    result_digest: [1; 32]
                },
                op(5),
                10
            ),
            Err(AgentError::CallSequence)
        );
        runtime
            .apply(
                id(2),
                AgentCommand::ResolveToolResult {
                    task: task(1),
                    call_sequence: 0,
                    result_digest: [1; 32],
                },
                op(6),
                10,
            )
            .unwrap();
        assert_eq!(runtime.task(task(1)).unwrap().budget_remaining, 7);
        assert!(runtime.validate().is_ok());
    }

    #[test]
    fn delegation_nonce_is_immutable_and_committed_time_cannot_rewind() {
        let mut runtime = AgentRuntime::default();
        let create = |task_id, grant| AgentCommand::CreateTask {
            task: task(task_id),
            delegation: grant,
            capability: ToolCapability("world.query".into()),
            input_digest: [0; 32],
        };
        runtime
            .apply(id(1), create(1, delegation()), op(1), 20)
            .unwrap();
        let mut changed = delegation();
        changed.max_budget += 1;
        assert_eq!(
            runtime.apply(id(1), create(2, changed), op(2), 20),
            Err(AgentError::InvalidDelegation)
        );
        assert_eq!(
            runtime.apply(id(2), AgentCommand::StartTask { task: task(1) }, op(3), 19),
            Err(AgentError::TimeRegression)
        );
        assert_eq!(
            runtime.task(task(1)).unwrap().state,
            AgentTaskState::Pending
        );
    }
}
