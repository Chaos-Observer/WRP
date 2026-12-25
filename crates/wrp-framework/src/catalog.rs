use crate::{
    check_id,
    profile::{Effective, Template},
    unique, AssemblyPlan, CallRequirements, Error, Result, Role, MAX_PROFILE_BYTES,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleScope {
    Node,
    Domain,
    Client,
    Reference,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    Local,
    DomainApi,
    PeerProtocol,
    None,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    Local,
    SameDomain,
    RemoteDomain,
    SelectedDomain,
    Reference,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    Required,
    Optional,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RoleContract {
    pub id: String,
    pub scope: RoleScope,
    pub exposure: Exposure,
    pub responsibility: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub id: String,
    pub module: String,
    pub placement: Placement,
    pub requirement: Requirement,
    pub consumer_roles: Vec<String>,
    pub provider_roles: Vec<String>,
    pub binding_role: Option<String>,
    pub calls: Option<CallRequirements>,
    pub reason: String,
}

/// Projection of the functional contract. Editorial and verification fields stay
/// with the full schema validator. Only trusted catalogs define capabilities.
#[derive(Debug, Deserialize)]
pub struct ModuleDescriptor {
    pub id: String,
    pub kind: String,
    pub purpose: String,
    pub roles: Vec<String>,
    pub operations: Vec<crate::Operation>,
    pub role_contracts: Vec<RoleContract>,
    pub dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Document {
    schema: String,
    design_status: String,
    modules: Vec<ModuleDescriptor>,
    deployment_profiles: Vec<Template>,
    workflows: Vec<crate::workflow::Specification>,
}

/// A catalog is supplied by the application, never by an incoming request.
#[derive(Debug)]
pub struct Catalog {
    pub(crate) modules: BTreeMap<String, ModuleDescriptor>,
    templates: BTreeMap<String, Template>,
    workflows: BTreeMap<String, crate::Workflow>,
    pub(crate) origin: Arc<()>,
}

impl Catalog {
    pub fn from_json(input: &[u8]) -> Result<Self> {
        if input.len() > 1_048_576 {
            return Err(Error::Limit);
        }
        let doc: Document = serde_json::from_slice(input).map_err(|_| Error::InvalidCatalog)?;
        if doc.schema != "wrp-module-contracts/2-candidate"
            || doc.design_status != "candidate"
            || doc.modules.is_empty()
            || doc.deployment_profiles.is_empty()
        {
            return Err(Error::InvalidCatalog);
        }
        if doc.modules.len() > 128
            || doc.deployment_profiles.len() > 128
            || doc
                .modules
                .iter()
                .map(|m| m.dependencies.len())
                .sum::<usize>()
                > 512
        {
            return Err(Error::Limit);
        }
        let mut model = Self {
            modules: BTreeMap::new(),
            templates: BTreeMap::new(),
            workflows: BTreeMap::new(),
            origin: Arc::new(()),
        };
        for mut module in doc.modules {
            check_id(&module.id)?;
            for dependency in &mut module.dependencies {
                if let Some(calls) = &mut dependency.calls {
                    calls.required.sort();
                    calls.conditional.sort();
                }
            }
            if model.modules.insert(module.id.clone(), module).is_some() {
                return Err(Error::Duplicate);
            }
        }
        for module in model.modules.values() {
            model.check_module(module)?;
        }
        for template in doc.deployment_profiles {
            template.validate(&model)?;
            if model
                .templates
                .insert(template.id.clone(), template)
                .is_some()
            {
                return Err(Error::Duplicate);
            }
        }
        let plans = model
            .profile_names()
            .map(|name| Ok((name.to_owned(), model.plan(name)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        model.workflows = crate::workflow::resolve(&model, &plans, doc.workflows)?;
        Ok(model)
    }

    pub fn modules(&self) -> impl Iterator<Item = &ModuleDescriptor> {
        self.modules.values()
    }

    /// Reviewed interaction examples, kept separate from deployable roles.
    pub fn workflows(&self) -> impl Iterator<Item = &crate::Workflow> {
        self.workflows.values()
    }

    pub fn profile_names(&self) -> impl Iterator<Item = &str> {
        self.templates.keys().map(String::as_str)
    }

    pub fn plan(&self, name: &str) -> Result<AssemblyPlan> {
        let template = self.templates.get(name).ok_or(Error::UnknownTemplate)?;
        self.compile(template)
    }

    /// A private, additive template may extend an approved built-in template.
    /// Its own identifier must be distinct. It cannot change the catalog.
    pub fn plan_custom(&self, input: &[u8]) -> Result<AssemblyPlan> {
        if input.len() > MAX_PROFILE_BYTES {
            return Err(Error::Limit);
        }
        let template: Template =
            serde_json::from_slice(input).map_err(|_| Error::InvalidTemplate)?;
        template.validate(self)?;
        if self.templates.contains_key(&template.id) {
            return Err(Error::Duplicate);
        }
        self.compile(&template)
    }

    fn compile(&self, template: &Template) -> Result<AssemblyPlan> {
        let mut lineage = vec![template];
        let mut current = template;
        while let Some(parent) = &current.extends {
            current = self.templates.get(parent).ok_or(Error::UnknownTemplate)?;
            if lineage.iter().any(|t| t.id == current.id) {
                return Err(Error::InheritanceCycle);
            }
            lineage.push(current);
        }
        let mut profile = Effective::default();
        for entry in lineage.into_iter().rev() {
            profile.merge(entry)?;
        }
        AssemblyPlan::build(self, &template.id, &profile)
    }

    /// Read the scope and exposure without granting the role or installing it.
    pub fn role_interface(&self, role: &Role) -> Result<(RoleScope, Exposure)> {
        let definition = self.role(role)?;
        Ok((definition.scope, definition.exposure))
    }

    pub(crate) fn role(&self, role: &Role) -> Result<&RoleContract> {
        self.modules
            .get(&role.module)
            .ok_or(Error::UnknownModule)?
            .role_contracts
            .iter()
            .find(|r| r.id == role.role)
            .ok_or(Error::UnknownRole)
    }

    /// Describe all service conditions for a selected role and operation.
    /// Inspection preserves even missing optional targets. It never turns
    /// conditional requirements off on behalf of a caller.
    pub fn inspect_operation<'a>(
        &'a self,
        plan: &AssemblyPlan,
        consumer: &crate::Instance,
        operation: &str,
    ) -> Result<(&'a crate::Operation, Vec<crate::OperationGate>)> {
        if !Arc::ptr_eq(&self.origin, &plan.origin) {
            return Err(Error::CatalogMismatch);
        }
        let module = self
            .modules
            .get(&consumer.role.module)
            .ok_or(Error::UnknownModule)?;
        let descriptor = module
            .operations
            .iter()
            .find(|item| item.name == operation && item.handler_roles.contains(&consumer.role.role))
            .ok_or(Error::UnknownOperation)?;
        if !plan.stages().iter().flatten().any(|item| item == consumer) {
            return Err(Error::RoleSelection);
        }
        let mut gates = Vec::new();
        for binding in plan.bindings().iter().filter(|b| &b.consumer == consumer) {
            let Some(calls) = &binding.calls else {
                continue;
            };
            let mode = if calls.required.iter().any(|name| name == operation) {
                crate::GateMode::Required
            } else if calls.conditional.iter().any(|name| name == operation) {
                crate::GateMode::Conditional
            } else {
                continue;
            };
            gates.push(crate::OperationGate {
                operation: operation.into(),
                dependency: binding.dependency.clone(),
                provider_module: binding.provider_module.clone(),
                provider_roles: binding.provider_roles.clone(),
                mode,
                activation: if mode == crate::GateMode::Conditional {
                    calls.activation.clone()
                } else {
                    None
                },
                target: binding.target.clone(),
            });
        }
        Ok((descriptor, gates))
    }

    /// Resolve static dependencies for one reviewed role operation. The host
    /// still verifies identity, policy, selected targets, freshness and proofs.
    pub fn operation_gates(
        &self,
        plan: &AssemblyPlan,
        consumer: &crate::Instance,
        operation: &str,
        enabled: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<crate::OperationGate>> {
        let (_, mut gates) = self.inspect_operation(plan, consumer, operation)?;
        if enabled.iter().any(|id| {
            !gates
                .iter()
                .any(|gate| gate.mode == crate::GateMode::Conditional && &gate.dependency == id)
        }) {
            return Err(Error::UnconfiguredCapability);
        }
        gates.retain(|g| g.mode == crate::GateMode::Required || enabled.contains(&g.dependency));
        if gates
            .iter()
            .any(|g| matches!(g.target, crate::Target::Unavailable))
        {
            return Err(Error::UnconfiguredCapability);
        }
        Ok(gates)
    }

    fn check_module(&self, module: &ModuleDescriptor) -> Result<()> {
        let roles = &module.role_contracts;
        if module.purpose.trim().is_empty()
            || roles.iter().any(|r| r.responsibility.trim().is_empty())
            || roles.is_empty()
            || roles.len() != module.roles.len()
            || roles.len() > 64
        {
            return Err(Error::InvalidCatalog);
        }
        unique(&module.roles)?;
        unique(&roles.iter().map(|r| &r.id).collect::<Vec<_>>())?;
        for role in roles {
            check_id(&role.id)?;
            if !module.roles.contains(&role.id)
                || (role.scope == RoleScope::Reference) != (module.id == "Examples")
                || (role.scope == RoleScope::Reference) != (role.exposure == Exposure::None)
                || (matches!(
                    module.id.as_str(),
                    "Runtime" | "Store" | "State" | "Protocol" | "Security" | "IO" | "Ops"
                ) && role.exposure != Exposure::Local)
                || ((module.id == "Replication" || (module.id == "Domain" && role.id == "replica"))
                    && (role.scope != RoleScope::Domain || role.exposure != Exposure::PeerProtocol))
                || (role.scope == RoleScope::Client && role.exposure != Exposure::Local)
            {
                return Err(Error::InvalidCatalog);
            }
        }
        module.validate_operations()?;
        unique(
            &module
                .dependencies
                .iter()
                .map(|d| &d.id)
                .collect::<Vec<_>>(),
        )?;
        for dep in &module.dependencies {
            check_id(&dep.id)?;
            if let Some(purpose) = &dep.binding_role {
                check_id(purpose)?;
            }
            if dep.reason.trim().is_empty()
                || dep.consumer_roles.is_empty()
                || dep.provider_roles.is_empty()
                || (dep.placement == Placement::RemoteDomain) != dep.binding_role.is_some()
                || (dep.placement == Placement::Reference && module.id != "Examples")
                || matches!(
                    dep.placement,
                    Placement::RemoteDomain | Placement::SelectedDomain
                ) != dep.calls.is_some()
            {
                return Err(Error::InvalidCatalog);
            }
            unique(&dep.consumer_roles)?;
            unique(&dep.provider_roles)?;
            for id in &dep.consumer_roles {
                let role = self.role(&Role::new(&module.id, id))?;
                if dep.placement == Placement::SameDomain && role.scope != RoleScope::Domain {
                    return Err(Error::InvalidCatalog);
                }
            }
            if let Some(calls) = &dep.calls {
                unique(&calls.required)?;
                unique(&calls.conditional)?;
                if calls.required.is_empty() && calls.conditional.is_empty()
                    || calls
                        .required
                        .iter()
                        .any(|name| calls.conditional.contains(name))
                    || calls.conditional.is_empty() == calls.activation.is_some()
                    || calls
                        .activation
                        .as_ref()
                        .is_some_and(|text| text.trim().is_empty() || text.chars().count() > 4096)
                {
                    return Err(Error::InvalidCatalog);
                }
                let mut covered = std::collections::BTreeSet::new();
                for name in calls.required.iter().chain(&calls.conditional) {
                    let op = module
                        .operations
                        .iter()
                        .find(|op| op.name == *name)
                        .ok_or(Error::UnknownOperation)?;
                    if op.mode == crate::Mode::Pure {
                        return Err(Error::InvalidCatalog);
                    }
                    for consumer in dep
                        .consumer_roles
                        .iter()
                        .filter(|role| op.handler_roles.contains(role))
                    {
                        covered.insert(consumer);
                    }
                    if !op
                        .handler_roles
                        .iter()
                        .any(|role| dep.consumer_roles.contains(role))
                    {
                        return Err(Error::InvalidCatalog);
                    }
                }
                if covered.len() != dep.consumer_roles.len() {
                    return Err(Error::InvalidCatalog);
                }
            }
            for id in &dep.provider_roles {
                let role = self.role(&Role::new(&dep.module, id))?;
                let valid = match dep.placement {
                    Placement::Local => matches!(role.scope, RoleScope::Node | RoleScope::Client),
                    Placement::SameDomain => role.scope == RoleScope::Domain,
                    Placement::RemoteDomain | Placement::SelectedDomain => {
                        role.exposure == Exposure::DomainApi
                    }
                    Placement::Reference => true,
                };
                if !valid {
                    return Err(Error::InvalidCatalog);
                }
            }
        }
        Ok(())
    }
}
