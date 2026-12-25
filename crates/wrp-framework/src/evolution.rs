//! Fail-closed, single-module upgrade preflight. These are trusted local
//! observations and comparison rules, never credentials or a wire protocol.
//! A domain performs final authorization and a durable compare-and-switch at
//! its own boundary. The framework neither installs artifacts nor moves logs.
use crate::{
    check_id,
    lifecycle::{DomainScope, Position, HOST_INTERFACE},
    Role,
};
use std::collections::BTreeSet;

pub type Reference = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Capability {
    pub id: String,
    pub version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub scope: DomainScope,
    pub artifact: Reference,
    /// Monotone domain deployment generation. Reusing an older compatible
    /// binary still requires a new generation and a new approved transition.
    pub generation: u64,
    pub host_interface: u32,
    pub module_interface: u32,
    pub wire: u32,
    pub required: BTreeSet<Capability>,
}

/// Reviewed capabilities of the host, selected adapter and enrolled peers.
/// Peer sets are the intersections for the parties required by this domain's
/// rollout policy. One passing peer or a directory advertisement is insufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Support {
    pub module_interfaces: BTreeSet<u32>,
    pub wire: BTreeSet<u32>,
    pub peer_wire: BTreeSet<u32>,
    pub rules: BTreeSet<u32>,
    pub storage: BTreeSet<u32>,
    pub local: BTreeSet<Capability>,
    pub peers: BTreeSet<Capability>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub proposal: Reference,
    pub role: Role,
    /// Operator-pinned local storage owner. Never a filesystem path.
    pub namespace: String,
    pub from: Release,
    pub to: Release,
    /// Both readers must recover the exact same final pre-switch prefix.
    pub boundary: Position,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Malformed,
    WrongDomain,
    Rollback,
    Interface,
    Wire,
    Rules,
    Storage,
    Capability,
    UntrustedArtifact,
    Governance,
    Window,
    Boundary,
    LostState,
    ChangedRehearsal,
    AlreadyActivated,
}

fn valid_caps(caps: &BTreeSet<Capability>) -> bool {
    caps.len() <= 256
        && caps
            .iter()
            .all(|c| check_id(&c.id).is_ok() && c.version != 0)
}

/// A bounded, offline comparison. The old reader remains available until
/// all obligations have been verified at the cutover boundary.
pub fn assess(change: &Change, support: &Support) -> Result<(), Rejection> {
    use Rejection::*;
    let old = &change.from;
    let new = &change.to;
    if change.proposal == [0; 32]
        || change.boundary.head == [0; 32]
        || check_id(&change.role.module).is_err()
        || check_id(&change.role.role).is_err()
        || check_id(&change.namespace).is_err()
        || !old.scope.is_bound()
        || !valid_caps(&support.local)
        || !valid_caps(&support.peers)
    {
        return Err(Malformed);
    }
    if old.scope.domain != new.scope.domain
        || old.scope.configuration_epoch != new.scope.configuration_epoch
    {
        return Err(WrongDomain);
    }
    if old.generation.checked_add(1) != Some(new.generation)
        || new.scope.rules_version < old.scope.rules_version
        || new.scope.storage_version < old.scope.storage_version
    {
        return Err(Rollback);
    }
    if !old.required.is_subset(&new.required) {
        return Err(Capability);
    }
    for release in [old, new] {
        if release.artifact == [0; 32] || !valid_caps(&release.required) {
            return Err(Malformed);
        }
        if release.host_interface != HOST_INTERFACE
            || release.module_interface == 0
            || !support
                .module_interfaces
                .contains(&release.module_interface)
        {
            return Err(Interface);
        }
        if release.wire == 0
            || !support.wire.contains(&release.wire)
            || !support.peer_wire.contains(&release.wire)
        {
            return Err(Wire);
        }
        if release.scope.rules_version == 0 || !support.rules.contains(&release.scope.rules_version)
        {
            return Err(Rules);
        }
        if release.scope.storage_version == 0
            || !support.storage.contains(&release.scope.storage_version)
        {
            return Err(Storage);
        }
        if !release.required.is_subset(&support.local)
            || !release.required.is_subset(&support.peers)
        {
            return Err(Capability);
        }
    }
    Ok(())
}

/// Semantic commitments computed by trusted readers over the same logical
/// data, not hashes of two different storage encodings. Even an empty set
/// must have an explicit representation. Zero means missing evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Safeguards {
    pub business: Reference,
    pub deduplication: Reference,
    pub revocations: Reference,
    pub budgets: Reference,
    pub pending: Reference,
    pub effects: Reference,
    pub outbox: Reference,
    pub membership: Reference,
}

impl Safeguards {
    fn complete(self) -> bool {
        [
            self.business,
            self.deduplication,
            self.revocations,
            self.budgets,
            self.pending,
            self.effects,
            self.outbox,
            self.membership,
        ]
        .into_iter()
        .all(|v| v != [0; 32])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub role: Role,
    pub namespace: String,
    pub release: Release,
    pub position: Position,
    pub retained: Safeguards,
}

/// The verifier must independently verify the exact governance decision,
/// time, domain, configuration, artifact, reader and writer support. These
/// methods receive the whole change so trust cannot be inferred from a name.
pub trait Verifier {
    fn approved(&self, approval: &Approval, now: u64) -> bool;
    fn artifact_verified(&self, change: &Change, release: &Release) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub change: Change,
    pub decision: Reference,
    pub valid_from: u64,
    pub expires: u64,
}

fn verify(
    approval: &Approval,
    support: &Support,
    now: u64,
    verifier: &dyn Verifier,
) -> Result<(), Rejection> {
    let change = &approval.change;
    assess(change, support)?;
    if now < approval.valid_from || now >= approval.expires {
        return Err(Rejection::Window);
    }
    if approval.decision == [0; 32] || !verifier.approved(approval, now) {
        return Err(Rejection::Governance);
    }
    for release in [&change.from, &change.to] {
        if !verifier.artifact_verified(change, release) {
            return Err(Rejection::UntrustedArtifact);
        }
    }
    Ok(())
}

fn compare(change: &Change, before: &Image, after: &Image) -> Result<(), Rejection> {
    if before.role != change.role
        || after.role != change.role
        || before.namespace != change.namespace
        || after.namespace != change.namespace
        || before.release != change.from
        || after.release != change.to
    {
        return Err(Rejection::WrongDomain);
    }
    if before.position != change.boundary || after.position != change.boundary {
        return Err(Rejection::Boundary);
    }
    if !before.retained.complete() || before.retained != after.retained {
        return Err(Rejection::LostState);
    }
    Ok(())
}

pub struct Staged {
    approval: Approval,
    staged_at: u64,
}

impl Staged {
    pub fn stage(
        approval: Approval,
        installed: &Release,
        support: &Support,
        now: u64,
        verifier: &dyn Verifier,
    ) -> Result<Self, Rejection> {
        if approval.change.from != *installed {
            return Err(Rejection::WrongDomain);
        }
        verify(&approval, support, now, verifier)?;
        Ok(Self {
            approval,
            staged_at: now,
        })
    }

    /// Shadow readers are isolated from live writes, notifications and I/O.
    pub fn rehearse(self, before: &Image, after: &Image) -> Result<Rehearsed, Rejection> {
        compare(&self.approval.change, before, after)?;
        Ok(Rehearsed {
            stage: self,
            expected: before.retained,
        })
    }
}

pub struct Rehearsed {
    stage: Staged,
    expected: Safeguards,
}

/// Record to persist atomically with the new active generation. A record is
/// not approval. A recovered duplicate must exactly match the original.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    pub approval: Approval,
    pub retained: Safeguards,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Switch(Box<Activation>),
    AlreadyActive,
}

impl Rehearsed {
    /// Recheck the actual frozen source and candidate, current approval and
    /// peer capabilities. An existing record is only a lookup. It must not
    /// authorize another transition, even after a response is lost.
    pub fn activation(
        &self,
        before: &Image,
        after: &Image,
        previous: Option<&Activation>,
        support: &Support,
        now: u64,
        verifier: &dyn Verifier,
    ) -> Result<Action, Rejection> {
        let approval = &self.stage.approval;
        compare(&approval.change, before, after)?;
        if before.retained != self.expected {
            return Err(Rejection::ChangedRehearsal);
        }
        let record = Activation {
            approval: approval.clone(),
            retained: self.expected,
        };
        if let Some(saved) = previous {
            return if *saved == record {
                Ok(Action::AlreadyActive)
            } else {
                Err(Rejection::AlreadyActivated)
            };
        }
        if now < self.stage.staged_at {
            return Err(Rejection::Window);
        }
        verify(approval, support, now, verifier)?;
        Ok(Action::Switch(Box::new(record)))
    }
}
