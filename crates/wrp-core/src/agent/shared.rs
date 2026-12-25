//! A single admitted root grant. The host authenticates the issuer, callers,
//! executor, quote, time sample and domain before assembling any Entry.
//! No external work happens here, including during replay.
use super::{
    AgentCommand, AgentError, AgentId, AgentRuntime, AgentTaskState, Delegation, TaskId,
    ToolCapability,
};
use crate::{account::AccountId, asset_instance::DomainId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_ENTRIES: usize = 128;
pub const MAX_AGENTS: usize = 8;
type Key = (IdentityId, OperationId);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub domain: DomainId,
    pub account: AccountId,
    pub epoch: u64,
    pub root: OperationId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub scope: Scope,
    pub controller: IdentityId,
    pub executor: IdentityId,
    pub agents: Vec<AgentId>,
    pub capability: ToolCapability,
    pub not_before: u64,
    pub expires: u64,
    pub max_calls: u32,
    pub max_budget: u64,
    pub per_call: u64,
    pub require_approval: bool,
}

impl Grant {
    fn validate(&self) -> Result<(), AgentError> {
        self.capability.validate()?;
        if self.scope.domain.0 == [0; 32]
            || self.scope.account.0 == [0; 32]
            || self.scope.root.0 == [0; 16]
            || self.controller.0 == [0; 32]
            || self.executor.0 == [0; 32]
            || self.controller == self.executor
            || !(1..=MAX_AGENTS).contains(&self.agents.len())
            || self.agents.windows(2).any(|p| p[0] >= p[1])
            || self
                .agents
                .iter()
                .any(|a| a.0 == [0; 32] || a.0 == self.controller.0 || a.0 == self.executor.0)
            || self.not_before >= self.expires
            || self.max_calls == 0
            || self.per_call == 0
            || self.per_call > self.max_budget
        {
            return Err(AgentError::InvalidDelegation);
        }
        Ok(())
    }

    fn task_delegation(&self, agent: AgentId) -> Delegation {
        Delegation {
            account: self.scope.account,
            grantor: self.controller,
            agent,
            capabilities: [self.capability.clone()].into(),
            expires_at_unix: self.expires,
            max_budget: self.max_budget,
            nonce: self.scope.root,
        }
    }
}

/// The task fixes the agent. The root fixes the capability and target domain.
/// The digest must bind the exact normalized action and recipients.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub task: TaskId,
    pub sequence: u64,
    pub operation: OperationId,
    pub action_digest: [u8; 32],
    pub cost: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Create {
        agent: AgentId,
        task: TaskId,
        input_digest: [u8; 32],
    },
    Start {
        task: TaskId,
    },
    Approve(Call),
    Authorize {
        call: Call,
        approval: Option<OperationId>,
    },
    Settle {
        agent: AgentId,
        authorization: OperationId,
        result_digest: [u8; 32],
    },
    Cancel {
        task: TaskId,
    },
    Complete {
        task: TaskId,
        result_digest: [u8; 32],
    },
    Revoke,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub scope: Scope,
    pub operation: OperationId,
    pub command: Command,
}

/// Internal, admitted replication input only. Never deserialize from a model.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Open(Grant),
    Submit {
        actor: IdentityId,
        at: u64,
        intent: Intent,
    },
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared task entry")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    Created,
    Started,
    Approved,
    Authorized { budget_left: u64, calls_left: u32 },
    Exhausted,
    Settled,
    SettledAfterStop,
    Cancelled,
    Completed,
    Revoked,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Opened,
    Decided {
        position: u64,
        outcome: Outcome,
        replayed: bool,
    },
    Refused(AgentError),
    Noop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolRecord {
    pub call: Call,
    pub approval: Option<OperationId>,
    pub result_digest: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Root {
    grant: Grant,
    budget_left: u64,
    calls_left: u32,
    revoked: bool,
    last_time: u64,
    // These machines enforce task lifecycles. Their task-local counters never
    // grant authority without the root checks in this same transition.
    agents: BTreeMap<AgentId, AgentRuntime>,
    tasks: BTreeMap<TaskId, AgentId>,
    approvals: BTreeMap<OperationId, Call>,
    calls: BTreeMap<Key, ToolRecord>,
}

impl Root {
    fn new(grant: Grant) -> Result<Self, AgentError> {
        grant.validate()?;
        Ok(Self {
            budget_left: grant.max_budget,
            calls_left: grant.max_calls,
            revoked: false,
            last_time: 0,
            agents: grant
                .agents
                .iter()
                .map(|&a| (a, AgentRuntime::default()))
                .collect(),
            grant,
            tasks: BTreeMap::new(),
            approvals: BTreeMap::new(),
            calls: BTreeMap::new(),
        })
    }

    fn task_agent(&self, task: TaskId) -> Result<AgentId, AgentError> {
        self.tasks
            .get(&task)
            .copied()
            .ok_or(AgentError::TaskNotFound)
    }
    fn check_call(&self, call: Call) -> Result<AgentId, AgentError> {
        let agent = self.task_agent(call.task)?;
        let task = self.agents[&agent]
            .task(call.task)
            .ok_or(AgentError::TaskNotFound)?;
        if task.state != AgentTaskState::Running {
            return Err(AgentError::InvalidState);
        }
        if task.next_call_sequence != call.sequence {
            return Err(AgentError::CallSequence);
        }
        if call.cost == 0 || call.cost > self.grant.per_call {
            return Err(AgentError::BudgetExceeded);
        }
        if call.action_digest == [0; 32] || call.operation.0 == [0; 16] {
            return Err(AgentError::InvalidResult);
        }
        Ok(agent)
    }

    fn pending_slots(&self) -> usize {
        usize::from(!self.revoked)
            + self
                .calls
                .values()
                .filter(|r| r.result_digest.is_none())
                .count()
    }

    fn admit(&self, actor: IdentityId, at: u64, intent: &Intent) -> Result<(), AgentError> {
        if intent.scope != self.grant.scope || intent.operation.0 == [0; 16] || at == 0 {
            return Err(AgentError::InvalidDelegation);
        }
        if at < self.last_time {
            return Err(AgentError::TimeRegression);
        }
        let controller = actor == self.grant.controller;
        let allowed = match &intent.command {
            Command::Create { .. } | Command::Approve(_) | Command::Revoke => controller,
            Command::Settle { .. } => actor == self.grant.executor,
            Command::Authorize { call, .. } => {
                self.tasks.get(&call.task) == Some(&AgentId(actor.0))
            }
            Command::Cancel { task } if controller => self.tasks.contains_key(task),
            Command::Cancel { task } | Command::Complete { task, .. } | Command::Start { task } => {
                self.tasks.get(task) == Some(&AgentId(actor.0))
            }
        };
        if !allowed {
            return Err(AgentError::Forbidden);
        }
        if !matches!(intent.command, Command::Revoke | Command::Settle { .. }) {
            if self.revoked {
                return Err(AgentError::Forbidden);
            }
            if at < self.grant.not_before || at >= self.grant.expires {
                return Err(AgentError::Expired);
            }
        }
        Ok(())
    }

    fn decide(
        &mut self,
        actor: IdentityId,
        at: u64,
        intent: &Intent,
        internal: OperationId,
    ) -> Result<Outcome, AgentError> {
        match intent.command {
            Command::Create {
                agent,
                task,
                input_digest,
            } => {
                if task.0 == [0; 32] || input_digest == [0; 32] {
                    return Err(AgentError::InvalidResult);
                }
                if self.tasks.contains_key(&task) {
                    return Err(AgentError::TaskExists);
                }
                let machine = self.agents.get_mut(&agent).ok_or(AgentError::Forbidden)?;
                machine.apply(
                    actor,
                    AgentCommand::CreateTask {
                        task,
                        delegation: self.grant.task_delegation(agent),
                        capability: self.grant.capability.clone(),
                        input_digest,
                    },
                    internal,
                    at,
                )?;
                self.tasks.insert(task, agent);
                Ok(Outcome::Created)
            }
            Command::Start { task } => {
                self.agents
                    .get_mut(&AgentId(actor.0))
                    .ok_or(AgentError::Forbidden)?
                    .apply(actor, AgentCommand::StartTask { task }, internal, at)?;
                Ok(Outcome::Started)
            }
            Command::Approve(call) => {
                if !self.grant.require_approval {
                    return Err(AgentError::Forbidden);
                }
                self.check_call(call)?;
                self.approvals.insert(intent.operation, call);
                Ok(Outcome::Approved)
            }
            Command::Authorize { call, approval } => {
                let agent = self.check_call(call)?;
                if call.operation != intent.operation {
                    return Err(AgentError::OperationConflict);
                }
                match (self.grant.require_approval, approval) {
                    (true, Some(key)) if self.approvals.get(&key) == Some(&call) => {}
                    (false, None) => {}
                    _ => return Err(AgentError::Forbidden),
                }
                if self.calls_left == 0 || self.budget_left < call.cost {
                    return Ok(Outcome::Exhausted);
                }
                self.agents
                    .get_mut(&agent)
                    .ok_or(AgentError::Forbidden)?
                    .apply(
                        actor,
                        AgentCommand::ToolResult {
                            task: call.task,
                            call_sequence: call.sequence,
                            cost: call.cost,
                            result_digest: None,
                            unknown: true,
                        },
                        internal,
                        at,
                    )?;
                self.calls_left -= 1;
                self.budget_left -= call.cost;
                self.calls.insert(
                    (actor, intent.operation),
                    ToolRecord {
                        call,
                        approval,
                        result_digest: None,
                    },
                );
                Ok(Outcome::Authorized {
                    budget_left: self.budget_left,
                    calls_left: self.calls_left,
                })
            }
            Command::Settle {
                agent,
                authorization,
                result_digest,
            } => {
                if result_digest == [0; 32] {
                    return Err(AgentError::InvalidResult);
                }
                let agent_actor = IdentityId(agent.0);
                let record = self
                    .calls
                    .get_mut(&(agent_actor, authorization))
                    .ok_or(AgentError::InvalidResult)?;
                if record.result_digest.is_some() {
                    return Err(AgentError::DuplicateCall);
                }
                let task = record.call.task;
                let machine = self.agents.get_mut(&agent).ok_or(AgentError::Forbidden)?;
                let status = machine.task(task).ok_or(AgentError::TaskNotFound)?.state;
                record.result_digest = Some(result_digest);
                if self.revoked || at >= self.grant.expires || status == AgentTaskState::Cancelled {
                    return Ok(Outcome::SettledAfterStop);
                }
                // The outer record retains the authenticated executor. The
                // inner task machine accepts its result only after that check.
                machine.apply(
                    agent_actor,
                    AgentCommand::ResolveToolResult {
                        task,
                        call_sequence: record.call.sequence,
                        result_digest,
                    },
                    internal,
                    at,
                )?;
                Ok(Outcome::Settled)
            }
            Command::Complete {
                task,
                result_digest,
            } => {
                if result_digest == [0; 32] {
                    return Err(AgentError::InvalidResult);
                }
                self.agents
                    .get_mut(&AgentId(actor.0))
                    .ok_or(AgentError::Forbidden)?
                    .apply(
                        actor,
                        AgentCommand::CompleteTask {
                            task,
                            result_digest,
                        },
                        internal,
                        at,
                    )?;
                Ok(Outcome::Completed)
            }
            Command::Cancel { task } => {
                let agent = self.task_agent(task)?;
                self.agents
                    .get_mut(&agent)
                    .ok_or(AgentError::Forbidden)?
                    .apply(actor, AgentCommand::CancelTask { task }, internal, at)?;
                Ok(Outcome::Cancelled)
            }
            Command::Revoke => {
                if self.revoked {
                    return Err(AgentError::InvalidState);
                }
                self.revoked = true;
                for child in self.agents.values_mut().filter(|a| !a.tasks().is_empty()) {
                    child.apply(
                        actor,
                        AgentCommand::RevokeDelegation {
                            nonce: self.grant.scope.root,
                        },
                        internal,
                        at,
                    )?;
                }
                Ok(Outcome::Revoked)
            }
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SharedTasks {
    root: Option<Root>,
    history: Vec<Entry>,
    receipts: BTreeMap<Key, (usize, Outcome)>,
}

impl SharedTasks {
    /// Local inspection only. Query authorization is the host's responsibility.
    pub fn history(&self) -> &[Entry] {
        &self.history
    }
    /// Historical counters. Availability also depends on time and revocation.
    pub fn remaining(&self) -> Option<(u64, u32)> {
        self.root.as_ref().map(|r| (r.budget_left, r.calls_left))
    }
    pub fn revoked(&self) -> bool {
        self.root.as_ref().is_some_and(|r| r.revoked)
    }
    pub fn task_state(&self, task: TaskId) -> Option<AgentTaskState> {
        let root = self.root.as_ref()?;
        let state = root.agents.get(root.tasks.get(&task)?)?.task(task)?.state;
        Some(
            if root.last_time >= root.grant.expires
                && matches!(
                    state,
                    AgentTaskState::Pending
                        | AgentTaskState::Running
                        | AgentTaskState::AwaitingResult
                )
            {
                AgentTaskState::Failed
            } else {
                state
            },
        )
    }
    /// Test only against a verified fresh view of this root. The caller must
    /// still verify the target, action, executor, deadline and revocation at I/O.
    /// Lookup of past results is a separate, independently authorized operation.
    pub fn pending_dispatch(&self, agent: AgentId, authorization: OperationId, now: u64) -> bool {
        let Some(root) = self.root.as_ref() else {
            return false;
        };
        let Some(row) = self.tool_record(agent, authorization) else {
            return false;
        };
        !root.revoked
            && now >= root.last_time
            && now >= root.grant.not_before
            && now < root.grant.expires
            && row.result_digest.is_none()
            && self.task_state(row.call.task) == Some(AgentTaskState::AwaitingResult)
    }

    pub fn tool_record(&self, agent: AgentId, authorization: OperationId) -> Option<&ToolRecord> {
        self.root
            .as_ref()?
            .calls
            .get(&(IdentityId(agent.0), authorization))
    }
    pub fn lookup(&self, actor: IdentityId, intent: &Intent) -> Option<(u64, Outcome)> {
        let &(index, outcome) = self.receipts.get(&(actor, intent.operation))?;
        matches!(&self.history[index], Entry::Submit{intent:old,..} if old==intent)
            .then_some((index as u64 + 1, outcome))
    }

    fn transition(&mut self, entry: &Entry) -> Result<Reply, AgentError> {
        let (actor, at, intent) = match entry {
            Entry::Submit { actor, at, intent } => (actor, at, intent),
            Entry::Open(grant) => {
                if self.root.is_some() {
                    return Err(AgentError::InvalidState);
                }
                self.root = Some(Root::new(grant.clone())?);
                return Ok(Reply::Opened);
            }
        };
        let root = self.root.as_ref().ok_or(AgentError::InvalidState)?;
        root.admit(*actor, *at, intent)?;
        let key = (*actor, intent.operation);
        if self.receipts.contains_key(&key) {
            let (position, outcome) = self
                .lookup(*actor, intent)
                .ok_or(AgentError::OperationConflict)?;
            return Ok(Reply::Decided {
                position,
                outcome,
                replayed: true,
            });
        }
        let root = self.root.as_mut().ok_or(AgentError::InvalidState)?;
        let index = self.history.len();
        // Actor keys are not global. Give the underlying task machines a
        // strictly local operation number to avoid cross-actor key collisions.
        let internal = OperationId((index as u128 + 1).to_be_bytes());
        let outcome = root.decide(*actor, *at, intent, internal)?;
        root.last_time = *at;
        self.receipts.insert(key, (index, outcome));
        Ok(Reply::Decided {
            position: index as u64 + 1,
            outcome,
            replayed: false,
        })
    }

    /// The history, grant counters, task changes and tool authorization are
    /// accepted as a unit. Outstanding receipts and revocation have priority.
    pub fn apply(&mut self, entry: Entry) -> Reply {
        let mut next = self.clone();
        let reply = match next.transition(&entry) {
            Err(error) => return Reply::Refused(error),
            Ok(replay @ Reply::Decided { replayed: true, .. }) => return replay,
            Ok(reply) => reply,
        };
        let slots = next.root.as_ref().map_or(0, Root::pending_slots);
        if next.history.len() + 1 + slots > MAX_ENTRIES {
            return Reply::Refused(AgentError::TaskLimit);
        }
        next.history.push(entry);
        *self = next;
        reply
    }
}

#[cfg(test)]
mod tests;
