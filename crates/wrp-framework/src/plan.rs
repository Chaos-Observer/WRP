use crate::{
    catalog::Dependency, profile::Effective, CallRequirements, Catalog, Error, Placement,
    Requirement, Result, Role, RoleScope,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// An identity within a single node's plan. A domain alias is not a network address.
#[derive(Clone, Debug, Serialize, PartialEq, Eq, Ord, PartialOrd)]
pub struct Instance {
    #[serde(flatten)]
    pub role: Role,
    pub domain: Option<String>,
}

impl Instance {
    pub fn label(&self) -> String {
        format!(
            "{}/{}/{}",
            self.domain.as_deref().unwrap_or("node"),
            self.role.module,
            self.role.role
        )
    }

    fn dependencies<'a>(&'a self, catalog: &'a Catalog) -> impl Iterator<Item = &'a Dependency> {
        catalog.modules[&self.role.module]
            .dependencies
            .iter()
            .filter(move |dep| dep.consumer_roles.contains(&self.role.role))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Local {
        provider: Instance,
    },
    SameDomain {
        provider: Instance,
    },
    RemoteDomain {
        alias: String,
        provider: Role,
    },
    /// The host must verify the selected target for the concrete call.
    SelectedDomain,
    /// A missing optional provider disables only the feature that needs it.
    Unavailable,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Binding {
    pub consumer: Instance,
    pub dependency: String,
    pub placement: Placement,
    pub requirement: Requirement,
    pub provider_module: String,
    pub provider_roles: Vec<String>,
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<CallRequirements>,
    pub target: Target,
}

/// Static construction order only. Domain recovery and authorization are separate.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AssemblyPlan {
    #[serde(skip)]
    pub(crate) origin: Arc<()>,
    profile: String,
    stages: Vec<Vec<Instance>>,
    bindings: Vec<Binding>,
    optional_modules: BTreeSet<String>,
    domains: BTreeMap<String, String>,
}

fn instances(catalog: &Catalog, profile: &Effective) -> Result<BTreeSet<Instance>> {
    let mut result = BTreeSet::new();
    let selected: BTreeSet<_> = profile.roles.iter().map(|r| r.module.clone()).collect();
    if selected != profile.local {
        return Err(Error::RoleSelection);
    }
    let mut bound = BTreeSet::new();
    for (id, domain) in &profile.domains {
        if profile.remote.contains_key(id)
            || !domain
                .module_roles
                .contains(&Role::new("Domain", "replica"))
            || !domain
                .module_roles
                .contains(&Role::new("State", "domain_instance"))
            || !domain
                .module_roles
                .contains(&Role::new("Store", "domain_instance"))
        {
            return Err(Error::DomainBinding);
        }
        let mut seats = domain
            .module_roles
            .iter()
            .filter(|r| r.module == "Replication");
        let seat = seats.next().ok_or(Error::ReplicationSeat)?;
        if seats.next().is_some()
            || !matches!(
                (domain.role.as_str(), seat.role.as_str()),
                ("replica", "voter") | ("learner", "learner")
            )
        {
            return Err(Error::ReplicationSeat);
        }
        for role in &domain.module_roles {
            if !profile.roles.contains(role) {
                return Err(Error::DomainBinding);
            }
            result.insert(Instance {
                role: role.clone(),
                domain: Some(id.clone()),
            });
            bound.insert(role);
        }
    }
    for role in &profile.roles {
        match catalog.role(role)?.scope {
            RoleScope::Domain if !bound.contains(role) => return Err(Error::DomainBinding),
            RoleScope::Domain => (),
            RoleScope::Reference => return Err(Error::RoleSelection),
            _ => {
                result.insert(Instance {
                    role: role.clone(),
                    domain: None,
                });
            }
        }
    }
    if result.len() > 512 {
        return Err(Error::Limit);
    }
    Ok(result)
}

fn candidates(dep: &Dependency, domain: &Option<String>) -> Vec<Instance> {
    let mut items: Vec<_> = dep
        .provider_roles
        .iter()
        .map(|role| Instance {
            role: Role::new(&dep.module, role),
            domain: domain.clone(),
        })
        .collect();
    items.sort();
    items
}

fn local_order(catalog: &Catalog, all: &BTreeSet<Instance>) -> Result<Vec<Vec<Instance>>> {
    let host = Instance {
        role: Role::new("Runtime", "node_host"),
        domain: None,
    };
    if !all.contains(&host) {
        return Err(Error::MissingHost);
    }
    let mut waiting = BTreeMap::new();
    for item in all {
        let mut prerequisites = Vec::new();
        for dep in item.dependencies(catalog).filter(|dep| {
            dep.placement == Placement::Local && dep.requirement == Requirement::Required
        }) {
            let choices: Vec<_> = candidates(dep, &None)
                .into_iter()
                .filter(|r| all.contains(r))
                .collect();
            if choices.is_empty() {
                return Err(Error::UnsatisfiedLocal);
            }
            prerequisites.push(choices);
        }
        if item != &host {
            waiting.insert(item, prerequisites);
        } else if !prerequisites.is_empty() {
            return Err(Error::LocalCycle);
        }
    }
    let mut ready = BTreeSet::from([host.clone()]);
    let mut stages = vec![vec![host]];
    while !waiting.is_empty() {
        let mut batch = Vec::new();
        waiting.retain(|&item, needs| {
            if needs
                .iter()
                .all(|choices| choices.iter().any(|role| ready.contains(role)))
            {
                batch.push(item.clone());
                false
            } else {
                true
            }
        });
        if batch.is_empty() {
            return Err(Error::LocalCycle);
        }
        batch.sort_by_cached_key(Instance::label);
        ready.extend(batch.iter().cloned());
        stages.push(batch);
    }
    Ok(stages)
}

type RemoteSlot = (String, Option<String>);
type Routes<'a> = BTreeMap<RemoteSlot, &'a crate::profile::Remote>;

fn remote_routes(profile: &Effective) -> Result<Routes<'_>> {
    let mut routes = BTreeMap::new();
    for remote in profile.remote.values() {
        if remote
            .for_domain
            .as_ref()
            .is_some_and(|id| !profile.domains.contains_key(id))
        {
            return Err(Error::RemoteBinding);
        }
        let key = (remote.binding_role.clone(), remote.for_domain.clone());
        if routes.insert(key, remote).is_some() {
            return Err(Error::AmbiguousRemote);
        }
    }
    Ok(routes)
}

fn resolve(
    consumer: &Instance,
    dep: &Dependency,
    routes: &Routes<'_>,
    ready: &BTreeSet<Instance>,
    all: &BTreeSet<Instance>,
) -> Result<Target> {
    let optional = dep.requirement == Requirement::Optional;
    let absent = |error| {
        if optional {
            Ok(Target::Unavailable)
        } else {
            Err(error)
        }
    };
    match dep.placement {
        Placement::Local => {
            let providers = if optional { all } else { ready };
            match candidates(dep, &None)
                .into_iter()
                .find(|p| providers.contains(p))
            {
                Some(provider) => Ok(Target::Local { provider }),
                None => absent(Error::UnsatisfiedLocal),
            }
        }
        Placement::SameDomain => {
            match candidates(dep, &consumer.domain)
                .into_iter()
                .find(|p| all.contains(p))
            {
                Some(provider) => Ok(Target::SameDomain { provider }),
                None => absent(Error::UnsatisfiedDomain),
            }
        }
        Placement::RemoteDomain => {
            let purpose = dep.binding_role.clone().ok_or(Error::InvalidCatalog)?;
            let Some(remote) = routes
                .get(&(purpose.clone(), consumer.domain.clone()))
                .or_else(|| routes.get(&(purpose, None)))
            else {
                return absent(Error::UnsatisfiedRemote);
            };
            // An explicitly selected authority with the wrong API fails closed.
            let provider = remote
                .module_roles
                .iter()
                .filter(|r| r.module == dep.module && dep.provider_roles.contains(&r.role))
                .min()
                .ok_or(Error::UnsatisfiedRemote)?;
            Ok(Target::RemoteDomain {
                alias: remote.id.clone(),
                provider: provider.clone(),
            })
        }
        Placement::SelectedDomain => Ok(Target::SelectedDomain),
        Placement::Reference => Err(Error::RoleSelection),
    }
}

impl AssemblyPlan {
    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn stages(&self) -> &[Vec<Instance>] {
        &self.stages
    }

    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    pub fn optional_modules(&self) -> &BTreeSet<String> {
        &self.optional_modules
    }

    pub fn domains(&self) -> &BTreeMap<String, String> {
        &self.domains
    }

    pub(crate) fn build(catalog: &Catalog, name: &str, profile: &Effective) -> Result<Self> {
        let all = instances(catalog, profile)?;
        let routes = remote_routes(profile)?;
        let stages = local_order(catalog, &all)?;
        let mut ready = BTreeSet::new();
        let mut bindings = Vec::new();
        let mut purposes = BTreeSet::new();
        for stage in &stages {
            for consumer in stage {
                for dep in consumer.dependencies(catalog) {
                    if let Some(purpose) = &dep.binding_role {
                        purposes.insert((purpose.clone(), consumer.domain.clone()));
                        purposes.insert((purpose.clone(), None));
                    }
                    let target = resolve(consumer, dep, &routes, &ready, &all)?;
                    let mut provider_roles = dep.provider_roles.clone();
                    provider_roles.sort();
                    // A shared dependency may name operations for multiple roles.
                    // Expose only obligations relevant to this selected instance.
                    let calls = dep.calls.clone().map(|mut usage| {
                        let handled = |name: &String| {
                            catalog.modules[&consumer.role.module]
                                .operations_for(&consumer.role.role)
                                .any(|op| &op.name == name)
                        };
                        usage.required.retain(handled);
                        usage.conditional.retain(handled);
                        if usage.conditional.is_empty() {
                            usage.activation = None;
                        }
                        usage
                    });
                    bindings.push(Binding {
                        consumer: consumer.clone(),
                        dependency: dep.id.clone(),
                        placement: dep.placement,
                        requirement: dep.requirement,
                        provider_module: dep.module.clone(),
                        provider_roles,
                        purpose: dep.binding_role.clone(),
                        calls,
                        target,
                    });
                }
            }
            ready.extend(stage.iter().cloned());
        }
        if !routes.keys().all(|key| purposes.contains(key)) {
            return Err(Error::RemoteBinding);
        }
        bindings.sort_by(|a, b| (&a.consumer, &a.dependency).cmp(&(&b.consumer, &b.dependency)));
        Ok(Self {
            origin: catalog.origin.clone(),
            profile: name.into(),
            stages,
            bindings,
            optional_modules: profile.optional.clone(),
            domains: profile
                .domains
                .iter()
                .map(|(name, d)| (name.clone(), d.role.clone()))
                .collect(),
        })
    }

    /// Drain each affected domain before releasing local providers.
    pub fn shutdown_order(&self) -> impl Iterator<Item = &[Instance]> {
        self.stages.iter().rev().map(Vec::as_slice)
    }
}
