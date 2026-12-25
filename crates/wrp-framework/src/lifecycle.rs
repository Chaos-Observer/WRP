//! In-process contracts for reviewed, cooperative adapters. These are Rust
//! interfaces, not a stable plugin ABI, wire format, scheduler or sandbox.
use crate::Instance;

/// Bumped independently of the wire profile and each domain's rules.
pub const HOST_INTERFACE: u32 = 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub memory_bytes: u64,
    pub queued_items: u64,
    pub tasks: u64,
}

impl Budget {
    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            memory_bytes: self.memory_bytes.checked_add(other.memory_bytes)?,
            queued_items: self.queued_items.checked_add(other.queued_items)?,
            tasks: self.tasks.checked_add(other.tasks)?,
        })
    }

    pub fn fits(self, limit: Self) -> bool {
        self.memory_bytes <= limit.memory_bytes
            && self.queued_items <= limit.queued_items
            && self.tasks <= limit.tasks
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    pub instance: Instance,
    pub host_interface: u32,
    pub requested: Budget,
}

/// Logical storage owner. The adapter must still lock its actual durable store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainBinding {
    pub alias: String,
    pub namespace: String,
    pub scope: DomainScope,
    pub floor: Position,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainScope {
    pub domain: [u8; 32],
    pub configuration_epoch: u64,
    pub rules_version: u32,
    pub storage_version: u32,
}

impl DomainScope {
    /// The host profile reserves zero for unspecified governance or format.
    /// This is independent of a person's control epoch, which can start at zero.
    pub fn is_bound(&self) -> bool {
        self.domain != [0; 32]
            && self.configuration_epoch > 0
            && self.rules_version > 0
            && self.storage_version > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub index: u64,
    pub head: [u8; 32],
}

/// A trusted adapter's statement about a *verified* local prefix. An adapter
/// must verify continuity against the configured floor before reporting a
/// later position. The host can compare reports, but cannot create proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub scope: DomainScope,
    pub position: Position,
    pub deduplication_retained: bool,
    pub pending_work_retained: bool,
    pub policy_retained: bool,
}

impl RecoveryReport {
    pub fn matches(&self, domain: &DomainBinding) -> bool {
        self.scope.is_bound()
            && self.scope == domain.scope
            && domain.floor.head != [0; 32]
            && self.position.head != [0; 32]
            && (self.position == domain.floor || self.position.index > domain.floor.index)
            && self.deduplication_retained
            && self.pending_work_retained
            && self.policy_retained
    }
}

/// Only local diagnostics cross this interface. Keep raw failures and credentials private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterFailure;

pub type AdapterResult<T> = Result<T, AdapterFailure>;

/// Lifecycle hooks must be bounded and cooperative. Do not expose business
/// ingress from start or restore. Check per-request authorization separately.
pub trait ModuleLifecycle: Send + std::any::Any {
    fn installation(&self) -> Installation;
    /// Read-only. Check implementation-specific versions, permissions and resources.
    fn validate(&self, domain: Option<&DomainBinding>) -> AdapterResult<()>;
    /// Construct local handles and recover any non-domain journal.
    fn start(&mut self) -> AdapterResult<()>;
    /// Every role in the same domain must agree on the recovered prefix.
    fn restore(&mut self, domain: &DomainBinding) -> AdapterResult<RecoveryReport>;
    fn healthy(&self) -> bool;
    /// Retry-safe. Return success only when obligations survive process exit.
    fn drain(&mut self) -> AdapterResult<()>;
    /// Idempotent, also callable after a partial start, before admission.
    fn stop(&mut self);
}
