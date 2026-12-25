//! Node-local lifecycle for trusted adapters. Each domain has its own restore
//! barrier. The host never interprets a health observation as a domain decision.
use super::assembly;

mod calls;
pub use calls::{CallCheck, CallPath, CallPolicy, CallRefusal, DependencyCheck};
use std::collections::{BTreeMap, BTreeSet};
use wrp_framework::{
    lifecycle::{Budget, DomainBinding, DomainScope, ModuleLifecycle, Position, HOST_INTERFACE},
    AssemblyPlan, Catalog, Instance, Requirement, Target,
};

pub type Adapter = Box<dyn ModuleLifecycle>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    Composition(wrp_framework::Error),
    InvalidDomain,
    StorageConflict,
    InterfaceVersion,
    Installation,
    Budget,
    Preflight,
    Stage,
    Start,
    Drain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Validated,
    Recovering,
    Serving,
    Draining,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Waiting,
    Recovered(Position),
    Quarantined,
}

/// Current observations supplied by the trusted service, never request fields.
/// The caller must obtain a new observation for each operation and independently
/// perform membership, authorization, persistence and decision checks.
#[derive(Clone, Copy, Debug)]
pub struct Signals {
    pub scope: DomainScope,
    pub read_authorized: bool,
    pub fresh_read_barrier: bool,
    pub write_authorized: bool,
    pub storage_writable: bool,
    pub required_services_available: bool,
    pub active_voter: bool,
    pub decision_conditions_met: bool,
    pub durable_pending_capacity: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleHealth {
    pub recovered_at: Option<Position>,
    pub retained_read: bool,
    pub fresh_read: bool,
    pub can_accept: bool,
    pub decision_path_ready: bool,
}

/// Cooperative in-process host. The runtime host itself is built in. Every
/// other selected instance must have one explicitly supplied implementation.
pub struct NodeRuntime {
    catalog: Catalog,
    plan: AssemblyPlan,
    domains: BTreeMap<String, DomainBinding>,
    recovery: BTreeMap<String, Recovery>,
    roles: BTreeMap<Instance, Adapter>,
    order: Vec<Instance>,
    phase: Phase,
    // Outstanding work can check whether this exact serving interval ended.
    serving: Option<std::sync::Arc<()>>,
}

fn namespace(value: &str) -> bool {
    value.len() <= 64
        && value.starts_with(|ch: char| ch.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

impl NodeRuntime {
    /// Derive a plan from the node's own approved catalog. Do not accept a
    /// caller-constructed plan as evidence that the profile was validated.
    pub fn prepare(
        profile: &str,
        domains: Vec<DomainBinding>,
        adapters: Vec<Adapter>,
        limit: Budget,
    ) -> Result<Self, HostError> {
        let catalog = assembly::catalog().map_err(HostError::Composition)?;
        let plan = catalog.plan(profile).map_err(HostError::Composition)?;
        Self::validate(catalog, plan, domains, adapters, limit)
    }

    pub fn prepare_custom(
        template: &[u8],
        domains: Vec<DomainBinding>,
        adapters: Vec<Adapter>,
        limit: Budget,
    ) -> Result<Self, HostError> {
        let catalog = assembly::catalog().map_err(HostError::Composition)?;
        let plan = catalog
            .plan_custom(template)
            .map_err(HostError::Composition)?;
        Self::validate(catalog, plan, domains, adapters, limit)
    }

    fn validate(
        catalog: Catalog,
        plan: AssemblyPlan,
        domains: Vec<DomainBinding>,
        adapters: Vec<Adapter>,
        limit: Budget,
    ) -> Result<Self, HostError> {
        let mut configured = BTreeMap::new();
        let mut identities = BTreeSet::new();
        let mut namespaces = BTreeSet::new();
        for domain in domains {
            if !domain.scope.is_bound()
                || domain.floor.head == [0; 32]
                || !plan.domains().contains_key(&domain.alias)
                || !identities.insert(domain.scope.domain)
                || configured.contains_key(&domain.alias)
            {
                return Err(HostError::InvalidDomain);
            }
            if !namespace(&domain.namespace) || !namespaces.insert(domain.namespace.clone()) {
                return Err(HostError::StorageConflict);
            }
            configured.insert(domain.alias.clone(), domain);
        }
        if configured.len() != plan.domains().len() {
            return Err(HostError::InvalidDomain);
        }
        let mut roles = BTreeMap::new();
        let mut total = Budget::default();
        for adapter in adapters {
            let descriptor = adapter.installation();
            if descriptor.host_interface != HOST_INTERFACE {
                return Err(HostError::InterfaceVersion);
            }
            total = total
                .checked_add(descriptor.requested)
                .ok_or(HostError::Budget)?;
            if !total.fits(limit) {
                return Err(HostError::Budget);
            }
            if roles.insert(descriptor.instance, adapter).is_some() {
                return Err(HostError::Installation);
            }
        }
        let order: Vec<_> = plan.stages().iter().skip(1).flatten().cloned().collect();
        if order.len() != roles.len() || !order.iter().all(|id| roles.contains_key(id)) {
            return Err(HostError::Installation);
        }
        for id in &order {
            let domain = id.domain.as_ref().and_then(|alias| configured.get(alias));
            roles[id]
                .validate(domain)
                .map_err(|_| HostError::Preflight)?;
        }
        let recovery = configured
            .keys()
            .map(|name| (name.clone(), Recovery::Waiting))
            .collect();
        Ok(Self {
            catalog,
            plan,
            domains: configured,
            roles,
            recovery,
            order,
            phase: Phase::Validated,
            serving: None,
        })
    }

    pub(super) fn serving_interval(&self) -> Option<std::sync::Weak<()>> {
        self.serving.as_ref().map(std::sync::Arc::downgrade)
    }

    pub(super) fn adapter_mut<T: ModuleLifecycle>(&mut self, id: &Instance) -> Option<&mut T> {
        let adapter: &mut dyn std::any::Any = self.roles.get_mut(id)?.as_mut();
        adapter.downcast_mut()
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn recovery(&self, alias: &str) -> Option<Recovery> {
        self.recovery.get(alias).copied()
    }

    /// Local construction is all-or-nothing. Restoration failures are instead
    /// quarantined per domain. Serving never implies write readiness.
    pub fn start(&mut self) -> Result<(), HostError> {
        if self.phase != Phase::Validated {
            return Err(HostError::Stage);
        }
        self.phase = Phase::Recovering;
        for (index, id) in self.order.iter().enumerate() {
            if self
                .roles
                .get_mut(id)
                .expect("validated adapter")
                .start()
                .is_err()
            {
                for item in self.order[..=index].iter().rev() {
                    self.roles.get_mut(item).expect("validated adapter").stop();
                }
                self.phase = Phase::Stopped;
                return Err(HostError::Start);
            }
        }
        for (alias, domain) in &self.domains {
            let mut recovered = Recovery::Waiting;
            for item in self
                .order
                .iter()
                .filter(|id| id.domain.as_ref() == Some(alias))
            {
                let report = self
                    .roles
                    .get_mut(item)
                    .expect("validated adapter")
                    .restore(domain);
                match report {
                    Ok(r)
                        if r.matches(domain)
                            && (recovered == Recovery::Waiting
                                || recovered == Recovery::Recovered(r.position)) =>
                    {
                        recovered = Recovery::Recovered(r.position);
                    }
                    _ => {
                        recovered = Recovery::Quarantined;
                        break;
                    }
                }
            }
            self.recovery.insert(alias.clone(), recovered);
        }
        self.serving = Some(std::sync::Arc::new(()));
        self.phase = Phase::Serving;
        Ok(())
    }

    /// Local prerequisites are in earlier stages. Optional failures never
    /// remove a required provider. A quarantined domain cannot be borrowed.
    pub fn available_roles(&self) -> BTreeSet<&Instance> {
        let mut available = BTreeSet::new();
        if self.phase != Phase::Serving {
            return available;
        }
        for item in &self.order {
            let recovered = item
                .domain
                .as_ref()
                .is_none_or(|id| matches!(self.recovery(id), Some(Recovery::Recovered(_))));
            let dependencies = self
                .plan
                .bindings()
                .iter()
                .filter(|b| &b.consumer == item && b.requirement == Requirement::Required)
                .all(|b| match &b.target {
                    Target::Local { provider } => {
                        provider.role.module == "Runtime" || available.contains(provider)
                    }
                    _ => true,
                });
            if recovered && dependencies && self.roles[item].healthy() {
                available.insert(item);
            }
        }
        // A partial set of domain roles cannot serve from the shared prefix.
        let failed: BTreeSet<_> = self
            .order
            .iter()
            .filter(|i| !available.contains(*i))
            .filter_map(|i| i.domain.as_ref())
            .collect();
        available.retain(|item| item.domain.as_ref().is_none_or(|id| !failed.contains(id)));
        available
    }

    pub fn health(&self, domain: &str, signals: Signals) -> ModuleHealth {
        let Some(Recovery::Recovered(position)) = self.recovery(domain) else {
            return ModuleHealth::default();
        };
        if self.domains[domain].scope != signals.scope
            || !self
                .available_roles()
                .iter()
                .any(|id| id.domain.as_deref() == Some(domain))
        {
            return ModuleHealth::default();
        }
        let can_write = self.plan.domains()[domain] == "replica"
            && signals.active_voter
            && signals.write_authorized
            && signals.storage_writable
            && signals.required_services_available;
        ModuleHealth {
            recovered_at: Some(position),
            retained_read: signals.read_authorized,
            fresh_read: signals.read_authorized
                && signals.fresh_read_barrier
                && signals.required_services_available,
            can_accept: can_write
                && (signals.decision_conditions_met || signals.durable_pending_capacity),
            decision_path_ready: can_write && signals.decision_conditions_met,
        }
    }

    /// Freeze admission first. A failed drain leaves all adapters alive and
    /// retryable, with ingress closed. Release only after every drain succeeds.
    pub fn drain_and_stop(&mut self) -> Result<(), HostError> {
        match self.phase {
            Phase::Stopped => return Ok(()),
            Phase::Serving | Phase::Draining => {
                self.serving = None;
                self.phase = Phase::Draining;
            }
            _ => return Err(HostError::Stage),
        }
        for id in self.order.iter().rev() {
            self.roles
                .get_mut(id)
                .expect("validated adapter")
                .drain()
                .map_err(|_| HostError::Drain)?;
        }
        for id in self.order.iter().rev() {
            self.roles.get_mut(id).expect("validated adapter").stop();
        }
        self.phase = Phase::Stopped;
        Ok(())
    }
}
