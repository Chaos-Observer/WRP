//! Deterministic execution-sandbox contract for Agent and Compute.
//!
//! This module decides whether an execution request is admissible and whether
//! a reported usage/result fits the granted bounds. It never starts a process,
//! opens a socket or reads a host filesystem. A node adapter must enforce the
//! returned policy with an OS/container sandbox and must persist the lease and
//! settlement atomically with its replicated decision.

use crate::{IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_TOOLS: usize = 64;
pub const MAX_TOOL_NAME_BYTES: usize = 96;
pub const MAX_TOOL_CAPABILITIES: usize = 32;
pub const MAX_CAPABILITY_BYTES: usize = 96;
pub const MAX_LEASE_SECONDS: u64 = 86_400;
pub const MAX_MEMORY_BYTES: u64 = 1 << 40;
pub const MAX_IO_BYTES: u64 = 1 << 40;
pub const MAX_NETWORK_BYTES: u64 = 1 << 40;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkPolicy {
    Deny,
    RelayOnly,
    Allowlisted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FilesystemPolicy {
    ReadOnlyContent,
    Ephemeral,
    PersistentWorkspace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceQuota {
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub wall_time_seconds: u64,
    pub io_bytes: u64,
    pub network_bytes: u64,
}

impl ResourceQuota {
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.cpu_millis == 0
            || self.memory_bytes == 0
            || self.memory_bytes > MAX_MEMORY_BYTES
            || !(1..=MAX_LEASE_SECONDS).contains(&self.wall_time_seconds)
            || self.io_bytes > MAX_IO_BYTES
            || self.network_bytes > MAX_NETWORK_BYTES
        {
            return Err(SandboxError::InvalidQuota);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub name: String,
    /// Digest of the exact tool package or executable accepted by the node.
    pub package_digest: [u8; 32],
    pub capabilities: Vec<String>,
}

impl ToolSpec {
    fn validate(&self) -> Result<(), SandboxError> {
        if self.name.is_empty()
            || self.name.len() > MAX_TOOL_NAME_BYTES
            || self.name.trim() != self.name
            || self.name.chars().any(char::is_control)
            || self.package_digest == [0; 32]
            || self.capabilities.is_empty()
            || self.capabilities.len() > MAX_TOOL_CAPABILITIES
            || self.capabilities.windows(2).any(|pair| pair[0] >= pair[1])
            || self.capabilities.iter().any(|capability| {
                capability.is_empty()
                    || capability.len() > MAX_CAPABILITY_BYTES
                    || capability.trim() != capability
                    || capability.chars().any(char::is_control)
            })
        {
            return Err(SandboxError::InvalidTool);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPolicy {
    pub policy_id: OperationId,
    pub model_digest: [u8; 32],
    pub tools: Vec<ToolSpec>,
    pub quota: ResourceQuota,
    pub network: NetworkPolicy,
    pub filesystem: FilesystemPolicy,
    pub deterministic: bool,
}

impl SandboxPolicy {
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.policy_id.0 == [0; 16]
            || self.model_digest == [0; 32]
            || self.tools.is_empty()
            || self.tools.len() > MAX_TOOLS
            || self
                .tools
                .windows(2)
                .any(|pair| pair[0].name >= pair[1].name)
        {
            return Err(SandboxError::InvalidPolicy);
        }
        let mut names = BTreeMap::new();
        for tool in &self.tools {
            tool.validate()?;
            if names.insert(tool.name.as_str(), ()).is_some() {
                return Err(SandboxError::DuplicateTool);
            }
        }
        self.quota.validate()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub operation: OperationId,
    pub actor: IdentityId,
    pub policy_id: OperationId,
    pub model_digest: [u8; 32],
    pub tool_package_digest: [u8; 32],
    pub input_digest: [u8; 32],
    pub requested_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxLease {
    pub operation: OperationId,
    pub actor: IdentityId,
    pub policy_id: OperationId,
    pub expires_at_unix: u64,
    pub quota: ResourceQuota,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxUsage {
    pub cpu_millis: u32,
    pub memory_bytes_peak: u64,
    pub wall_time_seconds: u64,
    pub io_bytes: u64,
    pub network_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxResult {
    pub operation: OperationId,
    pub result_digest: [u8; 32],
    pub usage: SandboxUsage,
    pub settled_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SandboxError {
    InvalidPolicy,
    InvalidTool,
    DuplicateTool,
    InvalidQuota,
    InvalidRequest,
    PolicyMismatch,
    ModelMismatch,
    ToolNotAllowlisted,
    InputMissing,
    ActorMissing,
    TimeWindow,
    OperationConflict,
    Expired,
    UsageExceeded,
}

impl SandboxPolicy {
    /// Admit a request against a previously validated policy. The caller must
    /// authenticate `actor` and must use a monotone trusted clock.
    pub fn admit(&self, request: ExecutionRequest) -> Result<SandboxLease, SandboxError> {
        self.validate()?;
        if request.operation.0 == [0; 16] {
            return Err(SandboxError::InvalidRequest);
        }
        if request.actor.0 == [0; 32] {
            return Err(SandboxError::ActorMissing);
        }
        if request.policy_id != self.policy_id {
            return Err(SandboxError::PolicyMismatch);
        }
        if request.model_digest != self.model_digest {
            return Err(SandboxError::ModelMismatch);
        }
        if request.input_digest == [0; 32] {
            return Err(SandboxError::InputMissing);
        }
        if !self
            .tools
            .iter()
            .any(|tool| tool.package_digest == request.tool_package_digest)
        {
            return Err(SandboxError::ToolNotAllowlisted);
        }
        if request.requested_at_unix == 0
            || request.expires_at_unix <= request.requested_at_unix
            || request.expires_at_unix - request.requested_at_unix > self.quota.wall_time_seconds
        {
            return Err(SandboxError::TimeWindow);
        }
        Ok(SandboxLease {
            operation: request.operation,
            actor: request.actor,
            policy_id: self.policy_id,
            expires_at_unix: request.expires_at_unix,
            quota: self.quota,
        })
    }
}

impl SandboxLease {
    pub fn settle(&self, result: SandboxResult) -> Result<SandboxResult, SandboxError> {
        if result.operation != self.operation || result.result_digest == [0; 32] {
            return Err(SandboxError::OperationConflict);
        }
        if result.settled_at_unix == 0 || result.settled_at_unix > self.expires_at_unix {
            return Err(SandboxError::Expired);
        }
        let usage = result.usage;
        if usage.cpu_millis > self.quota.cpu_millis
            || usage.memory_bytes_peak > self.quota.memory_bytes
            || usage.wall_time_seconds > self.quota.wall_time_seconds
            || usage.io_bytes > self.quota.io_bytes
            || usage.network_bytes > self.quota.network_bytes
        {
            return Err(SandboxError::UsageExceeded);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> SandboxPolicy {
        SandboxPolicy {
            policy_id: OperationId([1; 16]),
            model_digest: [2; 32],
            tools: vec![ToolSpec {
                name: "planner".into(),
                package_digest: [3; 32],
                capabilities: vec!["world.read".into(), "world.write".into()],
            }],
            quota: ResourceQuota {
                cpu_millis: 500,
                memory_bytes: 1 << 20,
                wall_time_seconds: 30,
                io_bytes: 4096,
                network_bytes: 0,
            },
            network: NetworkPolicy::Deny,
            filesystem: FilesystemPolicy::Ephemeral,
            deterministic: true,
        }
    }

    fn request() -> ExecutionRequest {
        ExecutionRequest {
            operation: OperationId([4; 16]),
            actor: IdentityId([5; 32]),
            policy_id: OperationId([1; 16]),
            model_digest: [2; 32],
            tool_package_digest: [3; 32],
            input_digest: [6; 32],
            requested_at_unix: 100,
            expires_at_unix: 120,
        }
    }

    #[test]
    fn allowlist_model_pin_and_window_are_bound() {
        let lease = policy().admit(request()).unwrap();
        assert_eq!(lease.policy_id, OperationId([1; 16]));
        let mut bad = request();
        bad.model_digest = [9; 32];
        assert_eq!(policy().admit(bad), Err(SandboxError::ModelMismatch));
        let mut unknown = request();
        unknown.tool_package_digest = [9; 32];
        assert_eq!(
            policy().admit(unknown),
            Err(SandboxError::ToolNotAllowlisted)
        );
        let mut late = request();
        late.expires_at_unix = 200;
        assert_eq!(policy().admit(late), Err(SandboxError::TimeWindow));
    }

    #[test]
    fn settlement_is_bounded_and_tamper_safe() {
        let lease = policy().admit(request()).unwrap();
        let result = SandboxResult {
            operation: lease.operation,
            result_digest: [7; 32],
            usage: SandboxUsage {
                cpu_millis: 100,
                memory_bytes_peak: 1024,
                wall_time_seconds: 3,
                io_bytes: 20,
                network_bytes: 0,
            },
            settled_at_unix: 110,
        };
        assert_eq!(lease.settle(result), Ok(result));
        let mut over = result;
        over.usage.memory_bytes_peak = (1 << 20) + 1;
        assert_eq!(lease.settle(over), Err(SandboxError::UsageExceeded));
        let mut wrong = result;
        wrong.operation = OperationId([8; 16]);
        assert_eq!(lease.settle(wrong), Err(SandboxError::OperationConflict));
    }

    #[test]
    fn invalid_ordered_tools_and_capabilities_fail_closed() {
        let mut value = policy();
        value.tools[0].capabilities.reverse();
        assert_eq!(value.validate(), Err(SandboxError::InvalidTool));
        let mut duplicate = policy();
        duplicate.tools.push(duplicate.tools[0].clone());
        assert_eq!(duplicate.validate(), Err(SandboxError::InvalidPolicy));
    }
}
