//! A personal, non-authoritative index of rights issued by other domains.
//!
//! A vault stores references to source-domain decisions. It never mints,
//! spends, transfers, or turns an entry into permission. A consuming domain
//! must verify the source proof and its own current policy before acting.

use crate::{asset_instance::AssetInstanceId, asset_instance::DomainId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_VAULT_ENTRIES: usize = 16_384;
pub const MAX_VAULT_EVENTS: usize = 65_536;
pub const MAX_RECEIPT_DIGEST_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum VaultStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightsProof {
    pub source_domain: DomainId,
    pub instance: AssetInstanceId,
    pub generation: u64,
    pub beneficiary: IdentityId,
    pub receipt_digest: [u8; 32],
    pub source_revision: u64,
    /// Zero means no expiry. The caller supplies the observation time.
    pub valid_until_unix: u64,
}

impl RightsProof {
    fn validate(&self, actor: IdentityId) -> Result<(), VaultError> {
        if self.source_domain.0 == [0; 32]
            || self.instance.0 == [0; 32]
            || actor.0 == [0; 32]
            || self.source_revision == 0
            || self.beneficiary != actor
            || self.receipt_digest == [0; 32]
            || self.generation == 0
        {
            return Err(VaultError::InvalidProof);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEntry {
    pub proof: RightsProof,
    pub status: VaultStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VaultCommand {
    Observe {
        operation: OperationId,
        proof: RightsProof,
    },
    Invalidate {
        operation: OperationId,
        source_domain: DomainId,
        instance: AssetInstanceId,
        generation: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VaultOutcome {
    Observed,
    Invalidated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VaultDecision {
    pub operation: OperationId,
    pub revision: u64,
    pub outcome: VaultOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VaultError {
    InvalidProof,
    OperationConflict,
    EntryNotFound,
    StaleGeneration,
    ProofConflict,
    Capacity,
    RevisionExhausted,
    HistoryLimit,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for VaultError {}

type Key = (DomainId, AssetInstanceId);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultIndex {
    revision: u64,
    entries: BTreeMap<Key, VaultEntry>,
    high_water: BTreeMap<Key, u64>,
    history: Vec<(IdentityId, VaultCommand, VaultDecision)>,
    operations: BTreeMap<OperationId, (IdentityId, VaultCommand, VaultDecision)>,
}

impl VaultIndex {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The first accepted observation binds this index to one beneficiary.
    /// Validate recovered history before relying on any derived lookup.
    pub fn owner(&self) -> Option<IdentityId> {
        self.history.first().map(|(actor, ..)| *actor)
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        if self.history.len() > MAX_VAULT_EVENTS || self.entries.len() > MAX_VAULT_ENTRIES {
            return Err(VaultError::Capacity);
        }
        let mut rebuilt = Self::default();
        for (actor, command, receipt) in &self.history {
            if rebuilt.apply(*actor, command.clone())? != *receipt {
                return Err(VaultError::InvalidProof);
            }
        }
        if &rebuilt != self {
            return Err(VaultError::InvalidProof);
        }
        Ok(())
    }

    pub fn get(&self, source_domain: DomainId, instance: AssetInstanceId) -> Option<&VaultEntry> {
        self.entries.get(&(source_domain, instance))
    }

    pub fn usable(
        &self,
        source_domain: DomainId,
        instance: AssetInstanceId,
        now_unix: u64,
    ) -> Option<&RightsProof> {
        let entry = self.get(source_domain, instance)?;
        if entry.status != VaultStatus::Active
            || (entry.proof.valid_until_unix != 0 && now_unix > entry.proof.valid_until_unix)
        {
            return None;
        }
        Some(&entry.proof)
    }

    /// Apply a local index mutation. This method never validates source
    /// consensus. A consuming domain must verify the proof before accepting it.
    pub fn apply(
        &mut self,
        actor: IdentityId,
        command: VaultCommand,
    ) -> Result<VaultDecision, VaultError> {
        if actor.0 == [0; 32] || self.owner().is_some_and(|id| id != actor) {
            return Err(VaultError::InvalidProof);
        }
        let (operation, key) = match &command {
            VaultCommand::Observe { operation, proof } => {
                proof.validate(actor)?;
                (*operation, (proof.source_domain, proof.instance))
            }
            VaultCommand::Invalidate {
                operation,
                source_domain,
                instance,
                generation,
            } => {
                if *operation == OperationId([0; 16])
                    || source_domain.0 == [0; 32]
                    || instance.0 == [0; 32]
                    || *generation == 0
                {
                    return Err(VaultError::InvalidProof);
                }
                (*operation, (*source_domain, *instance))
            }
        };
        if operation == OperationId([0; 16]) {
            return Err(VaultError::InvalidProof);
        }
        if let Some((old_actor, old, decision)) = self.operations.get(&operation) {
            if *old_actor == actor && old == &command {
                return Ok(VaultDecision {
                    replayed: true,
                    ..*decision
                });
            }
            return Err(VaultError::OperationConflict);
        }
        let generation = match &command {
            VaultCommand::Observe { proof, .. } => proof.generation,
            VaultCommand::Invalidate { generation, .. } => *generation,
        };
        if self.high_water.get(&key).copied().unwrap_or(0) > generation {
            return Err(VaultError::StaleGeneration);
        }
        if let Some(current) = self.entries.get(&key) {
            if current.proof.beneficiary != actor {
                return Err(VaultError::InvalidProof);
            }
            if let VaultCommand::Observe { proof, .. } = &command {
                if proof.generation > current.proof.generation
                    && proof.source_revision <= current.proof.source_revision
                {
                    return Err(VaultError::StaleGeneration);
                }
            }
            if matches!(command, VaultCommand::Invalidate { .. })
                && current.proof.generation != generation
            {
                return Err(VaultError::StaleGeneration);
            }
            if current.proof.generation == generation {
                match &command {
                    VaultCommand::Observe { proof, .. }
                        if current.proof == *proof && current.status == VaultStatus::Active => {}
                    VaultCommand::Invalidate { .. } if current.status == VaultStatus::Active => {}
                    _ => return Err(VaultError::ProofConflict),
                }
            }
        } else if matches!(command, VaultCommand::Invalidate { .. }) {
            return Err(VaultError::EntryNotFound);
        }
        if matches!(command, VaultCommand::Observe { .. })
            && !self.entries.contains_key(&key)
            && self.entries.len() >= MAX_VAULT_ENTRIES
        {
            return Err(VaultError::Capacity);
        }
        if self.history.len() >= MAX_VAULT_EVENTS {
            return Err(VaultError::HistoryLimit);
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(VaultError::RevisionExhausted)?;
        match &command {
            VaultCommand::Observe { proof, .. } => {
                self.entries.insert(
                    key,
                    VaultEntry {
                        proof: proof.clone(),
                        status: VaultStatus::Active,
                    },
                );
            }
            VaultCommand::Invalidate { .. } => {
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.status = VaultStatus::Revoked;
                }
            }
        }
        self.high_water.insert(key, generation);
        let decision = VaultDecision {
            operation,
            revision,
            outcome: if matches!(command, VaultCommand::Observe { .. }) {
                VaultOutcome::Observed
            } else {
                VaultOutcome::Invalidated
            },
            replayed: false,
        };
        self.history.push((actor, command.clone(), decision));
        self.operations
            .insert(operation, (actor, command, decision));
        self.revision = revision;
        Ok(decision)
    }
}

#[cfg(test)]
mod tests;
