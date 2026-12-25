//! Per-invocation checks for the cooperative host. The service supplies a trusted
//! policy derived from authenticated context. No wire request deserializes into
//! these types. The result is a routing observation and never a receipt.
use super::{NodeRuntime, Phase, Signals};
use std::collections::BTreeSet;
use wrp_framework::{Binding, Boundary, GateMode, Instance, Mode, OperationGate};

/// A local service must reconstruct these inputs for every attempt. Explicit
/// retained reads are opt-in. Strict reads never silently downgrade.
pub struct CallCheck<'a> {
    pub consumer: &'a Instance,
    pub operation: &'a str,
    pub signals: Option<Signals>,
    pub allow_retained_read: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallPath {
    Local,
    ClientRequest,
    ExternalIntent,
    FreshRead,
    RetainedRead,
    DurableQueue,
    DecisionPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallRefusal {
    Inactive,
    UnknownOperation,
    ScopeMismatch,
    Policy,
    MissingCapability,
    UnverifiedTarget,
    Unavailable,
    ReadBarrier,
    WriteFenced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DependencyCheck {
    /// The service checked authenticated identity, scope, API, authorization,
    /// required freshness and availability for this particular invocation.
    Verified,
    Unverified,
    Unavailable,
}

/// A trusted in-process handler, never a request-controlled feature switch.
/// The caller binds the authenticated request, approved target configuration
/// and relevant proofs to this policy implementation, for a single call only.
pub trait CallPolicy {
    /// Include handler access, caller scope, resources and effect restrictions.
    fn permitted(&self, call: &CallCheck<'_>) -> bool;

    /// Decide from trusted policy and data classification. Unknown fails closed.
    fn applies(&self, call: &CallCheck<'_>, dependency: &Binding) -> Option<bool>;

    /// Check the exact named target or the authorized per-call selection.
    /// No fallback to a different authority on rejection or unavailability.
    fn verify(&self, call: &CallCheck<'_>, gate: &OperationGate) -> DependencyCheck;
}

impl NodeRuntime {
    /// Read-only, advisory preflight for an installed role. The real operation
    /// must repeat any state-dependent checks at the decision or effect boundary.
    pub fn check_call(
        &self,
        call: &CallCheck<'_>,
        policy: &dyn CallPolicy,
    ) -> Result<CallPath, CallRefusal> {
        if self.phase != Phase::Serving || !self.available_roles().contains(call.consumer) {
            return Err(CallRefusal::Inactive);
        }
        let role = &call.consumer.role;
        let action = self
            .catalog
            .modules()
            .find(|m| m.id == role.module)
            .and_then(|m| {
                m.operations_for(&role.role)
                    .find(|op| op.name == call.operation)
            })
            .ok_or(CallRefusal::UnknownOperation)?;
        let domain = call.consumer.domain.as_deref();
        match (domain, call.signals) {
            (Some(alias), Some(observed)) if self.domains[alias].scope == observed.scope => {}
            (None, None) => {}
            _ => return Err(CallRefusal::ScopeMismatch),
        }
        if !policy.permitted(call) {
            return Err(CallRefusal::Policy);
        }
        // Check the domain path before asking for service or proof observations.
        let path = match (domain, call.signals, action.mode, action.boundary) {
            (Some(alias), Some(obs), Mode::Command, Boundary::Domain) => {
                let readiness = self.health(alias, obs);
                if readiness.decision_path_ready {
                    CallPath::DecisionPath
                } else if readiness.can_accept {
                    CallPath::DurableQueue
                } else {
                    return Err(CallRefusal::WriteFenced);
                }
            }
            (
                Some(alias),
                Some(obs),
                Mode::Query | Mode::Subscription,
                Boundary::Domain | Boundary::Session,
            ) => {
                let readiness = self.health(alias, obs);
                if readiness.fresh_read {
                    CallPath::FreshRead
                } else if action.mode == Mode::Query
                    && call.allow_retained_read
                    && readiness.retained_read
                {
                    CallPath::RetainedRead
                } else {
                    return Err(CallRefusal::ReadBarrier);
                }
            }
            (None, None, _, Boundary::Domain) => CallPath::ClientRequest,
            (_, _, _, Boundary::External) => CallPath::ExternalIntent,
            _ => CallPath::Local,
        };
        let mut enabled = BTreeSet::new();
        for binding in self.plan.bindings().iter().filter(|binding| {
            &binding.consumer == call.consumer
                && binding.calls.as_ref().is_some_and(|usage| {
                    usage.conditional.iter().any(|name| name == call.operation)
                })
        }) {
            if policy.applies(call, binding).ok_or(CallRefusal::Policy)? {
                enabled.insert(binding.dependency.clone());
            }
        }
        let gates = self
            .catalog
            .operation_gates(&self.plan, call.consumer, call.operation, &enabled)
            .map_err(|_| CallRefusal::MissingCapability)?;
        for gate in &gates {
            debug_assert!(gate.mode == GateMode::Required || enabled.contains(&gate.dependency));
            match policy.verify(call, gate) {
                DependencyCheck::Verified => {}
                DependencyCheck::Unverified => return Err(CallRefusal::UnverifiedTarget),
                DependencyCheck::Unavailable => return Err(CallRefusal::Unavailable),
            }
        }
        Ok(path)
    }
}
