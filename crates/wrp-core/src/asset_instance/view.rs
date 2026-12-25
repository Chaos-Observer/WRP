//! Owner-only projection. A private vault hint, current source read, local
//! disclosure rules and current control must agree. Neither the snapshot nor
//! the rendered view is a credential or a transferable object.
use super::{AssetInstanceId, AssetInstanceState, AssetLocation, DomainId, IdentityId};
use crate::vault::{RightsProof, VaultIndex};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectRef {
    pub domain: DomainId,
    pub instance: AssetInstanceId,
    pub generation: u64,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Visibility {
    pub placement: bool,
    pub metadata: bool,
}

/// Obtained after independent authentication of the source proof, policy
/// epoch, requesting device, source read barrier and beneficiary. Never
/// construct this context from a user-supplied rights proof.
pub struct Read<'a> {
    pub actor: IdentityId,
    pub domain: DomainId,
    pub now: u64,
    pub authorized_until: u64,
    pub policy_epoch: u64,
    pub source_head: u64,
    pub source: &'a AssetInstanceState,
    pub vault: &'a VaultIndex,
    pub verified: &'a RightsProof,
    pub fields: Visibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Placement {
    Personal,
    Equipped,
    Nested,
}

/// No owner id, container id, slot, receipt or controller capability.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Presentation {
    pub class: String,
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<Placement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<[u8; 32]>,
}

/// Kept local. Missing, stale, revoked and forbidden are deliberately
/// indistinguishable. Refresh the read context for every presentation.
#[derive(PartialEq, Eq)]
pub struct Snapshot {
    actor: IdentityId,
    reference: ObjectRef,
    head: u64,
    policy_epoch: u64,
    proof: [u8; 32],
    observed_at: u64,
    view: Presentation,
}
pub fn fetch_object(read: &Read<'_>, key: ObjectRef) -> Option<Snapshot> {
    let p = read.verified;
    if key.domain != read.domain
        || p.source_domain != read.domain
        || p.instance != key.instance
        || p.generation != key.generation
        || p.beneficiary != read.actor
        || read.actor.0 == [0; 32]
        || read.now == 0
        || read.now >= read.authorized_until
        || read.policy_epoch == 0
        || p.source_revision == 0
        || p.source_revision > read.source_head
        || read.source_head != read.source.revision()
        || read.vault.usable(key.domain, key.instance, read.now) != Some(p)
        || !read.source.actor_controls(key.instance, read.actor).ok()?
    {
        return None;
    }
    let item = read.source.get(key.instance)?;
    if item.revision != key.revision {
        return None;
    }
    let placement = match item.location {
        AssetLocation::Owned { .. } => Placement::Personal,
        AssetLocation::Equipped { .. } => Placement::Equipped,
        AssetLocation::Container { .. } => Placement::Nested,
        AssetLocation::World { .. } | AssetLocation::Escrow { .. } => return None,
    };
    Some(Snapshot {
        actor: read.actor,
        reference: key,
        head: read.source_head,
        policy_epoch: read.policy_epoch,
        proof: p.receipt_digest,
        observed_at: read.now,
        view: Presentation {
            class: item.class.clone(),
            revision: item.revision,
            placement: read.fields.placement.then_some(placement),
            metadata: read.fields.metadata.then_some(item.metadata_digest),
        },
    })
}

impl Snapshot {
    pub fn present_object(&self, current: &Read<'_>, expected_type: &str) -> Option<Presentation> {
        if self.view.class != expected_type || current.now < self.observed_at {
            return None;
        }
        let mut fresh = fetch_object(current, self.reference)?;
        fresh.observed_at = self.observed_at;
        (self == &fresh).then_some(fresh.view)
    }
}

#[cfg(test)]
mod tests;
