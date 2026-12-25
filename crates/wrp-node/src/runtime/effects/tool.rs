//! Bind one admitted shared-root Authorization to one local executor action.
//! Digests below are identifiers for this local journal format only, never
//! proof, an interoperable wire encoding, or an alternative to authentication.
use super::{executor, Access, EffectPolicy, Failure, NodeRuntime, Step};
use ring::digest::{digest, SHA256};
use std::time::Instant;
use wrp_core::{
    agent::{
        shared::{Command, Entry, Intent, Outcome, SharedTasks},
        AgentId,
    },
    operation::{Effect, OperationRef},
    IdentityId, OperationId,
};
use wrp_framework::{Instance, Role};
use wrp_replication::{agent::shared::SharedAgents, application::Application};
use wrp_store::effects::Observation;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(result, "{b:02x}").expect("writing into a string");
    }
    result
}

fn local_ref(value: impl serde::Serialize) -> Option<[u8; 32]> {
    let bytes = serde_json::to_vec(&value).ok()?;
    digest(&SHA256, &bytes).as_ref().try_into().ok()
}

/// Only a recorded Authorized decision in the shared-root application may
/// create this binding. Exhaustion and user approval alone are insufficient.
#[derive(Debug, PartialEq, Eq)]
pub struct ToolEffect {
    agent: AgentId,
    authorization: Intent,
    effect: Effect,
}

impl ToolEffect {
    pub fn from_authorization(
        tasks: &SharedTasks,
        agent: AgentId,
        intent: &Intent,
    ) -> Option<Self> {
        let Entry::Open(grant) = tasks.history().first()? else {
            return None;
        };
        let Command::Authorize { call, approval } = intent.command else {
            return None;
        };
        let (position, outcome) = tasks.lookup(IdentityId(agent.0), intent)?;
        if !matches!(outcome, Outcome::Authorized { .. }) || grant.scope != intent.scope {
            return None;
        }
        let row = tasks.tool_record(agent, intent.operation)?;
        if row.call != call || row.approval != approval || call.operation != intent.operation {
            return None;
        }
        let body = local_ref(("wrp-local-tool-body/1", agent, intent))?;
        let decision_ref =
            local_ref(("wrp-local-tool-decision/1", grant, position, outcome, body))?;
        let operation = OperationRef {
            profile: SharedAgents::PROFILE.into(),
            domain: hex(&grant.scope.domain.0),
            subject: hex(&agent.0),
            stream: format!(
                "{}/{}/{}",
                hex(&grant.scope.account.0),
                grant.scope.epoch,
                hex(&grant.scope.root.0)
            ),
            key: hex(&intent.operation.0),
            body_ref: hex(&body),
        };
        let effect = Effect {
            operation,
            ordinal: 0,
            executor: grant.executor,
            decision_ref,
            intent_ref: call.action_digest,
        };
        Some(Self {
            agent,
            authorization: intent.clone(),
            effect,
        })
    }

    pub fn effect(&self) -> &Effect {
        &self.effect
    }

    /// Supply the current verified task view and trusted time, also inside
    /// EffectPolicy::permits_effect immediately before adapter dispatch.
    pub fn pending(&self, tasks: &SharedTasks, now: u64) -> bool {
        tasks.pending_dispatch(self.agent, self.authorization.operation, now)
            && Self::from_authorization(tasks, self.agent, &self.authorization).as_ref()
                == Some(self)
    }
}

impl NodeRuntime {
    /// Check the Agent executor's actual task/domain gates before the IO gates.
    pub fn prepare_tool(
        &mut self,
        tool: &ToolEffect,
        tasks: &SharedTasks,
        now: u64,
        deadline: Instant,
        policy: &dyn EffectPolicy,
    ) -> Result<Step, Failure> {
        if !tool.pending(tasks, now) {
            return Err(Failure::Unauthorized);
        }
        self.check_external(
            Instance {
                role: Role::new("Agent", "executor"),
                domain: None,
            },
            "executeAuthorizedTool",
            policy,
        )?;
        self.prepare_effect(&tool.effect, Access::Execute, deadline, policy)
    }

    /// A settlement *proposal* for the task domain. The digest binds the
    /// outcome, including definite failure. It never declares the task a success.
    /// The domain must authenticate the enrolled executor and order this command.
    pub fn tool_settlement(
        &mut self,
        tool: &ToolEffect,
        operation: OperationId,
        policy: &dyn EffectPolicy,
    ) -> Result<Option<Intent>, Failure> {
        self.check_external(executor(), "lookupEffect", policy)?;
        if operation.0 == [0; 16] || !policy.permits_effect(&tool.effect, Access::Lookup) {
            return Err(Failure::Unauthorized);
        }
        let Observation::Resolved(receipt) = self.effect_store()?.lookup(&tool.effect)? else {
            return Ok(None);
        };
        Ok(Some(Intent {
            scope: tool.authorization.scope,
            operation,
            command: Command::Settle {
                agent: tool.agent,
                authorization: tool.authorization.operation,
                result_digest: receipt.result_ref,
            },
        }))
    }
}
