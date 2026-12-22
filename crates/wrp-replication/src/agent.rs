//! Typed replicated application for bounded AI task lifecycle.

use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    agent::{AgentCommand, AgentDecision, AgentError, AgentRuntime},
    IdentityId, OperationId,
};

pub mod shared;

pub const MAX_AGENT_STATE_BYTES: usize = 384 * 1024;
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Agents;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Apply {
        actor: IdentityId,
        operation: OperationId,
        now_unix: u64,
        command: AgentCommand,
    },
}
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("agent task transition")
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Applied(AgentDecision),
    Rejected(AgentError),
    Noop,
}
impl Application for Agents {
    type Request = Request;
    type Response = Response;
    type State = AgentRuntime;
    const PROFILE: &'static str = "wrp-agent-task-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-agent-task-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525236;
    fn apply(state: &mut AgentRuntime, request: Request) -> Response {
        let mut candidate = state.clone();
        let Request::Apply {
            actor,
            operation,
            now_unix,
            command,
        } = request;
        match candidate.apply(actor, command, operation, now_unix) {
            Err(error) => Response::Rejected(error),
            Ok(decision) => match Self::encode(&candidate) {
                Ok(_) => {
                    *state = candidate;
                    Response::Applied(decision)
                }
                Err(_) => Response::Rejected(AgentError::TaskLimit),
            },
        }
    }
    fn noop() -> Response {
        Response::Noop
    }
    fn encode(state: &AgentRuntime) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(state).map_err(|_| invalid("agent state encoding"))?;
        if bytes.len() > MAX_AGENT_STATE_BYTES {
            return Err(invalid("agent state budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<AgentRuntime> {
        if bytes.len() > MAX_AGENT_STATE_BYTES {
            return Err(invalid("agent state budget"));
        }
        let (state, rest): (AgentRuntime, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| invalid("agent state encoding"))?;
        if !rest.is_empty() || state.validate().is_err() || Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical agent state"));
        }
        Ok(state)
    }
    fn extends_history(state: &AgentRuntime, previous: &AgentRuntime) -> bool {
        state.extends_history(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use wrp_core::{
        account::AccountId,
        agent::{AgentId, Delegation, TaskId, ToolCapability},
        OperationId,
    };

    #[test]
    fn delegated_agent_task_state_restores_and_checks_replay() {
        let grantor = IdentityId([1; 32]);
        let capability = ToolCapability("world.query".into());
        let delegation = Delegation {
            account: AccountId([9; 32]),
            grantor,
            agent: AgentId([2; 32]),
            capabilities: BTreeSet::from([capability.clone()]),
            expires_at_unix: 100,
            max_budget: 3,
            nonce: OperationId([8; 16]),
        };
        let mut state = AgentRuntime::default();
        let request = Request::Apply {
            actor: grantor,
            operation: OperationId([1; 16]),
            now_unix: 10,
            command: AgentCommand::CreateTask {
                task: TaskId([3; 32]),
                delegation,
                capability,
                input_digest: [4; 32],
            },
        };
        assert!(matches!(
            Agents::apply(&mut state, request.clone()),
            Response::Applied(_)
        ));
        assert!(matches!(
            Agents::apply(&mut state, request),
            Response::Applied(AgentDecision { replayed: true, .. })
        ));
        let bytes = Agents::encode(&state).unwrap();
        assert_eq!(Agents::decode_validate(&bytes).unwrap(), state);
    }
}
