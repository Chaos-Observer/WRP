//! Cooperative, local IO boundary. A reviewed handler binds each original
//! decision to one executor and one private journal. Never run effects while
//! replaying a replicated state machine, even when a reply is missing.
use super::host::{CallCheck, CallPath, CallPolicy, CallRefusal, NodeRuntime, Phase};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Weak,
    },
    time::Instant,
};
use wrp_core::{
    operation::{Effect, EffectReceipt},
    IdentityId,
};
use wrp_framework::{
    lifecycle::{
        AdapterFailure, AdapterResult, Budget, DomainBinding, Installation, ModuleLifecycle,
        RecoveryReport, HOST_INTERFACE,
    },
    Instance, Role,
};
use wrp_store::effects::{
    Claim, EffectJournal, Error as StorageError, Observation, Owner, Progress,
};

mod tool;
pub use tool::ToolEffect;

fn executor() -> Instance {
    Instance {
        role: Role::new("IO", "effect_executor"),
        domain: None,
    }
}

/// Built-in lifecycle for the real effect store. Creation is a separate
/// operator enrollment step. Start, restart and recovery only resume.
pub struct EffectAdapter {
    path: PathBuf,
    owner: Owner,
    floor: Progress,
    budget: Budget,
    store: Option<EffectJournal>,
    outstanding: Arc<AtomicU64>,
}

impl EffectAdapter {
    pub fn new(path: PathBuf, owner: Owner, floor: Progress, budget: Budget) -> Self {
        Self {
            path,
            owner,
            floor,
            budget,
            store: None,
            outstanding: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl ModuleLifecycle for EffectAdapter {
    fn installation(&self) -> Installation {
        Installation {
            instance: executor(),
            host_interface: HOST_INTERFACE,
            requested: self.budget,
        }
    }
    fn validate(&self, domain: Option<&DomainBinding>) -> AdapterResult<()> {
        if domain.is_some()
            || !self.path.is_absolute()
            || !self.path.is_file()
            || self.budget.tasks == 0
            || self.budget.queued_items == 0
            || self.budget.memory_bytes == 0
        {
            return Err(AdapterFailure);
        }
        Ok(())
    }
    fn start(&mut self) -> AdapterResult<()> {
        let store = EffectJournal::resume(&self.path, self.owner, self.floor)
            .map_err(|_| AdapterFailure)?;
        self.store = Some(store);
        Ok(())
    }
    fn restore(&mut self, _: &DomainBinding) -> AdapterResult<RecoveryReport> {
        Err(AdapterFailure)
    }
    fn healthy(&self) -> bool {
        self.store.is_some()
    }
    fn drain(&mut self) -> AdapterResult<()> {
        // Claims are already durable. Pending work can only be queried.
        self.floor = self
            .store
            .as_mut()
            .ok_or(AdapterFailure)?
            .progress()
            .map_err(|_| AdapterFailure)?;
        Ok(())
    }
    fn stop(&mut self) {
        self.store = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Execute,
    Lookup,
}

/// A trusted implementation must check a fresh authenticated decision, the
/// effect ordinal and exact payload, actor, budget, executor, revocation and
/// any device interlocks. Read permission has its own policy after revocation.
/// Check again at the actual adapter boundary. Never trust model output here.
pub trait EffectPolicy: CallPolicy {
    fn permits_effect(&self, effect: &Effect, access: Access) -> bool;
}

/// The adapter enforces the deadline, authenticates the original executor
/// response and returns the bound request plus receipt. Timeouts, cancellations
/// and missing remote records return None. lookup must never dispatch.
pub trait Executor {
    fn identity(&self) -> IdentityId;
    fn execute(&mut self, effect: &Effect, deadline: Instant) -> Option<(Effect, EffectReceipt)>;
    fn lookup(&mut self, effect: &Effect, deadline: Instant) -> Option<(Effect, EffectReceipt)>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Call(CallRefusal),
    Store(StorageError),
    Deadline,
    Unauthorized,
    Inactive,
    Unverified,
    Backpressure,
}

impl From<StorageError> for Failure {
    fn from(error: StorageError) -> Self {
        Self::Store(error)
    }
}

/// Reserve both a queued item and a worker slot *before* claiming a new
/// effect. Full capacity must not turn an unattempted action into unknown.
struct Slot(Arc<AtomicU64>);
impl Slot {
    fn acquire(adapter: &EffectAdapter) -> Result<Self, Failure> {
        let limit = adapter.budget.queued_items.min(adapter.budget.tasks);
        let mut used = adapter.outstanding.load(Ordering::Acquire);
        loop {
            if used >= limit {
                return Err(Failure::Backpressure);
            }
            match adapter.outstanding.compare_exchange_weak(
                used,
                used + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => used = observed,
            }
        }
        Ok(Self(adapter.outstanding.clone()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A ticket is non-cloneable. Dropping it leaves the original claim unknown.
/// It can be sent to a bounded worker without lending out a database handle.
pub struct Ticket {
    interval: Weak<()>,
    _slot: Slot,
    owner: Owner,
    access: Access,
    effect: Effect,
    deadline: Instant,
}

pub enum Step {
    Observed(Observation),
    Work(Box<Ticket>),
}

/// An authenticated response may arrive during shutdown. A subsequent host
/// can record it only in the same pinned journal against the exact claim.
pub struct Completion {
    owner: Owner,
    effect: Effect,
    receipt: EffectReceipt,
}

impl Ticket {
    pub fn run(
        self,
        policy: &dyn EffectPolicy,
        adapter: &mut dyn Executor,
    ) -> Result<Option<Completion>, Failure> {
        if self.interval.strong_count() == 0 {
            return Err(Failure::Inactive);
        }
        if Instant::now() >= self.deadline {
            return Err(Failure::Deadline);
        }
        if self.owner.executor != adapter.identity()
            || !policy.permits_effect(&self.effect, self.access)
        {
            return Err(Failure::Unauthorized);
        }
        // The policy may have blocked on fresh authority. Do not hold a live
        // interval guard while waiting for it. Already started I/O can outlive
        // drain. The adapter must fence its own device at the point of effect.
        if self.interval.strong_count() == 0 {
            return Err(Failure::Inactive);
        }
        if Instant::now() >= self.deadline {
            return Err(Failure::Deadline);
        }
        let response = match self.access {
            Access::Execute => adapter.execute(&self.effect, self.deadline),
            Access::Lookup => adapter.lookup(&self.effect, self.deadline),
        };
        let Some((effect, receipt)) = response else {
            return Ok(None);
        };
        if effect != self.effect
            || receipt.result_ref == [0; 32]
            || self.owner.executor != adapter.identity()
        {
            return Err(Failure::Unverified);
        }
        Ok(Some(Completion {
            owner: self.owner,
            effect,
            receipt,
        }))
    }
}

impl NodeRuntime {
    fn check_external(
        &self,
        role: Instance,
        name: &str,
        policy: &dyn EffectPolicy,
    ) -> Result<(), Failure> {
        let call = CallCheck {
            consumer: &role,
            operation: name,
            signals: None,
            allow_retained_read: false,
        };
        if self.check_call(&call, policy).map_err(Failure::Call)? != CallPath::ExternalIntent {
            return Err(Failure::Unauthorized);
        }
        Ok(())
    }

    fn effect_store(&mut self) -> Result<&mut EffectJournal, Failure> {
        self.adapter_mut::<EffectAdapter>(&executor())
            .and_then(|slot| slot.store.as_mut())
            .ok_or(Failure::Inactive)
    }

    /// Local trusted IO API, not a client endpoint. The policy must authorize
    /// the original source module. Agent handlers use prepare_tool below.
    pub fn prepare_effect(
        &mut self,
        effect: &Effect,
        access: Access,
        deadline: Instant,
        policy: &dyn EffectPolicy,
    ) -> Result<Step, Failure> {
        let interval = self.serving_interval().ok_or(Failure::Inactive)?;
        if Instant::now() >= deadline {
            return Err(Failure::Deadline);
        }
        let operation = match access {
            Access::Execute => "executeEffect",
            Access::Lookup => "lookupEffect",
        };
        self.check_external(executor(), operation, policy)?;
        if !effect.bounded() || !policy.permits_effect(effect, access) {
            return Err(Failure::Unauthorized);
        }
        if Instant::now() >= deadline {
            return Err(Failure::Deadline);
        }
        let prior = self.effect_store()?.lookup(effect)?;
        match (access, prior) {
            (Access::Lookup, Observation::Unknown) | (Access::Execute, Observation::Missing) => {}
            (Access::Execute, Observation::Resolved(_)) => {
                self.check_external(executor(), "lookupEffect", policy)?;
                if !policy.permits_effect(effect, Access::Lookup) {
                    return Err(Failure::Unauthorized);
                }
                return Ok(Step::Observed(prior));
            }
            _ => return Ok(Step::Observed(prior)),
        }
        let slot = Slot::acquire(
            self.adapter_mut::<EffectAdapter>(&executor())
                .ok_or(Failure::Inactive)?,
        )?;
        let journal = self.effect_store()?;
        let owner = journal.owner();
        if access == Access::Execute {
            match journal.claim(effect)? {
                Claim::NewlyClaimed => {}
                Claim::AlreadyUnknown => return Ok(Step::Observed(Observation::Unknown)),
                Claim::Resolved(receipt) => {
                    self.check_external(executor(), "lookupEffect", policy)?;
                    if !policy.permits_effect(effect, Access::Lookup) {
                        return Err(Failure::Unauthorized);
                    }
                    return Ok(Step::Observed(Observation::Resolved(receipt)));
                }
            }
        }
        Ok(Step::Work(Box::new(Ticket {
            _slot: slot,
            interval,
            owner,
            access,
            effect: effect.clone(),
            deadline,
        })))
    }

    /// Internal archival only. This does not grant a consumer read access,
    /// settle an agent call, or convert an executor response into a domain decision.
    pub fn record_effect(&mut self, completed: &Completion) -> Result<bool, Failure> {
        if self.phase() != Phase::Serving {
            return Err(Failure::Inactive);
        }
        let journal = self.effect_store()?;
        if completed.owner != journal.owner() {
            return Err(Failure::Unverified);
        }
        Ok(journal.resolve(&completed.effect, completed.receipt)?)
    }
}
