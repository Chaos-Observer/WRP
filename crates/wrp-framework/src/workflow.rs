//! Resolve interaction examples against the exact role placements in the
//! approved catalog. A participant is local to one example. A profile or a
//! domain alias reused by two participants does not merge their authorities.
//! These examples are explanatory and never execute a chain of remote calls.
use crate::{
    check_id, profile::nullable_id, unique, AssemblyPlan, Boundary, Catalog, Error, Instance, Mode,
    OperationGate, Result, Role, RoleScope,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Specification {
    id: String,
    modules: Vec<String>,
    domain_slots: Vec<DomainSlot>,
    steps: Vec<Step>,
    safety: String,
    failure_probe: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    description: String,
    examples: Vec<Example>,
}

#[derive(Deserialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Example {
    participant: String,
    #[serde(deserialize_with = "nullable_id")]
    profile: Option<String>,
    #[serde(deserialize_with = "nullable_id")]
    domain: Option<String>,
    module: String,
    role: String,
    operation: String,
}

#[derive(Debug, Serialize)]
pub struct Workflow {
    pub id: String,
    pub modules: Vec<String>,
    pub domain_slots: Vec<DomainSlot>,
    pub steps: Vec<WorkflowStep>,
    pub safety: String,
    pub failure_probe: String,
}

/// A participant can reuse a profile without reusing its peer's history.
/// Authority names are local to this workflow. They are not network identities.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainSlot {
    pub participant: String,
    pub domain: String,
    pub authority: String,
}

#[derive(Clone, Copy, Debug)]
pub struct DomainAssignment<'a> {
    pub participant: &'a str,
    pub domain: &'a str,
    pub scope: crate::lifecycle::DomainScope,
}

impl Workflow {
    /// Compare operator-resolved scopes. Equal labels must describe a single
    /// configuration, distinct labels must not share even the raw domain ID.
    /// This cannot establish peer identity, freshness, admission or quorum.
    pub fn verify_domains(&self, assignments: &[DomainAssignment<'_>]) -> Result<()> {
        if assignments.len() != self.domain_slots.len() {
            return Err(Error::DomainBinding);
        }
        let mut seen = BTreeSet::new();
        let mut scopes = BTreeMap::new();
        let mut names = BTreeMap::new();
        for input in assignments {
            let Some(slot) = self
                .domain_slots
                .iter()
                .find(|s| s.participant == input.participant && s.domain == input.domain)
            else {
                return Err(Error::DomainBinding);
            };
            if !input.scope.is_bound()
                || !seen.insert((input.participant, input.domain))
                || scopes
                    .insert(&slot.authority, input.scope)
                    .is_some_and(|prior| prior != input.scope)
                || names
                    .insert(input.scope.domain, &slot.authority)
                    .is_some_and(|prior| prior != &slot.authority)
            {
                return Err(Error::DomainBinding);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct WorkflowStep {
    pub description: String,
    pub calls: Vec<WorkflowCall>,
}

#[derive(Debug, Serialize)]
pub struct WorkflowCall {
    pub participant: String,
    /// None only for offline reference material. This is not a node profile.
    pub profile: Option<String>,
    pub consumer: Instance,
    pub operation: String,
    pub mode: Mode,
    pub boundary: Boundary,
    pub service_conditions: Vec<OperationGate>,
}

impl Example {
    fn resolve(
        self,
        catalog: &Catalog,
        plans: &BTreeMap<String, AssemblyPlan>,
    ) -> Result<WorkflowCall> {
        check_id(&self.participant)?;
        let consumer = Instance {
            role: Role::new(&self.module, &self.role),
            domain: self.domain,
        };
        let (op, conditions) = if let Some(profile) = &self.profile {
            let plan = plans.get(profile).ok_or(Error::UnknownTemplate)?;
            let (op, gates) = catalog.inspect_operation(plan, &consumer, &self.operation)?;
            if op.mode == Mode::Command
                && op.boundary == Boundary::Domain
                && consumer
                    .domain
                    .as_ref()
                    .and_then(|name| plan.domains().get(name))
                    .is_some_and(|seat| seat == "learner")
            {
                return Err(Error::ReplicationSeat);
            }
            (op, gates)
        } else {
            if consumer.domain.is_some()
                || catalog.role_interface(&consumer.role)?.0 != RoleScope::Reference
            {
                return Err(Error::RoleSelection);
            }
            let op = catalog.modules[&self.module]
                .operations_for(&self.role)
                .find(|op| op.name == self.operation)
                .ok_or(Error::UnknownOperation)?;
            (op, Vec::new())
        };
        Ok(WorkflowCall {
            participant: self.participant,
            profile: self.profile,
            consumer,
            operation: self.operation,
            mode: op.mode,
            boundary: op.boundary,
            service_conditions: conditions,
        })
    }
}

pub(crate) fn resolve(
    catalog: &Catalog,
    plans: &BTreeMap<String, AssemblyPlan>,
    specs: Vec<Specification>,
) -> Result<BTreeMap<String, Workflow>> {
    if specs.is_empty() {
        return Err(Error::InvalidCatalog);
    }
    let mut result = BTreeMap::new();
    let mut remaining_calls = 2048usize;
    let mut remaining_gates = 4096usize;
    for spec in specs {
        check_id(&spec.id)?;
        unique(&spec.modules)?;
        if spec.steps.is_empty()
            || spec.modules.len() < 2
            || spec.safety.trim().is_empty()
            || spec.failure_probe.trim().is_empty()
        {
            return Err(Error::InvalidCatalog);
        }
        let mut slots = BTreeSet::new();
        let mut authorities = BTreeSet::new();
        for slot in &spec.domain_slots {
            check_id(&slot.authority)?;
            if !slots.insert((slot.participant.clone(), slot.domain.clone()))
                || !authorities.insert((&slot.participant, &slot.authority))
            {
                return Err(Error::DomainBinding);
            }
        }
        let mut referenced = BTreeSet::new();
        let mut participants = BTreeMap::new();
        let mut used = BTreeSet::new();
        let mut steps = Vec::new();
        for step in spec.steps {
            if step.description.trim().is_empty() || step.examples.is_empty() {
                return Err(Error::InvalidCatalog);
            }
            remaining_calls = remaining_calls
                .checked_sub(step.examples.len())
                .ok_or(Error::Limit)?;
            unique(&step.examples)?;
            let mut calls = Vec::new();
            for example in step.examples {
                if participants
                    .insert(example.participant.clone(), example.profile.clone())
                    .is_some_and(|previous| previous != example.profile)
                {
                    return Err(Error::RoleSelection);
                }
                if let Some(alias) = &example.domain {
                    referenced.insert((example.participant.clone(), alias.clone()));
                }
                used.insert(example.module.clone());
                let call = example.resolve(catalog, plans)?;
                remaining_gates = remaining_gates
                    .checked_sub(call.service_conditions.len())
                    .ok_or(Error::Limit)?;
                calls.push(call);
            }
            steps.push(WorkflowStep {
                description: step.description,
                calls,
            });
        }
        if referenced != slots {
            return Err(Error::DomainBinding);
        }
        if used != spec.modules.iter().cloned().collect() {
            return Err(Error::InvalidCatalog);
        }
        let item = Workflow {
            id: spec.id,
            modules: spec.modules,
            domain_slots: spec.domain_slots,
            steps,
            safety: spec.safety,
            failure_probe: spec.failure_probe,
        };
        if result.insert(item.id.clone(), item).is_some() {
            return Err(Error::Duplicate);
        }
    }
    Ok(result)
}
