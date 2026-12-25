//! Deterministic state machine for unique asset instances.
//!
//! Fungible balances are handled by [`crate::WorldState`]. This module covers
//! the other half of the asset model: one durable instance has one identity,
//! one location and one owner at a time. A host still has to authenticate the
//! actor and persist the state and decision atomically.

pub mod components;
pub mod view;

use crate::{IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_INSTANCE_HISTORY: usize = 65_536;
pub const MAX_SLOT_BYTES: usize = 64;
pub const MAX_CONTAINER_CAPACITY: u32 = 4_096;
pub const MAX_CONTAINER_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AssetInstanceId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct DomainId(pub [u8; 32]);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AssetLocation {
    Owned { owner: IdentityId },
    World { world: DomainId, region: DomainId },
    Container { container: AssetInstanceId },
    Equipped { holder: IdentityId, slot: String },
    Escrow { domain: DomainId },
}

impl AssetLocation {
    fn validate(&self) -> Result<(), AssetError> {
        if let Self::Equipped { slot, .. } = self {
            if slot.is_empty() || slot.len() > MAX_SLOT_BYTES || slot.chars().any(char::is_control)
            {
                return Err(AssetError::InvalidLocation);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetInstance {
    pub instance: AssetInstanceId,
    pub class: String,
    pub revision: u64,
    pub location: AssetLocation,
    pub metadata_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AssetAction {
    Mint {
        instance: AssetInstanceId,
        class: String,
        location: AssetLocation,
        metadata_digest: [u8; 32],
    },
    Transfer {
        instance: AssetInstanceId,
        to: AssetLocation,
    },
    PutInContainer {
        instance: AssetInstanceId,
        container: AssetInstanceId,
    },
    ConfigureContainer {
        instance: AssetInstanceId,
        capacity: u32,
    },
    RemoveFromContainer {
        instance: AssetInstanceId,
        to: AssetLocation,
    },
    Burn {
        instance: AssetInstanceId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetIntent {
    pub operation: OperationId,
    pub expected_revision: u64,
    pub action: AssetAction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssetOutcome {
    Minted,
    Transferred,
    Nested,
    Removed,
    Burned,
    ContainerConfigured,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetDecision {
    pub operation: OperationId,
    pub revision: u64,
    pub outcome: AssetOutcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssetError {
    StaleRevision { expected: u64, actual: u64 },
    OperationConflict,
    InstanceExists,
    InstanceNotFound,
    AlreadyBurned,
    Forbidden,
    InvalidClass,
    InvalidLocation,
    ContainerCycle,
    ContainerNotEmpty,
    InvariantViolation,
    ContainerNotConfigured,
    ContainerFull,
    InvalidCapacity,
    ContainerDepth,
    SlotOccupied,
    RevisionExhausted,
    HistoryLimit,
}

impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AssetError {}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetInstanceState {
    revision: u64,
    instances: BTreeMap<AssetInstanceId, AssetInstance>,
    containers: BTreeMap<AssetInstanceId, u32>,
    burned: BTreeSet<AssetInstanceId>,
    history: Vec<(IdentityId, AssetIntent, AssetDecision)>,
    operations: BTreeMap<OperationId, (IdentityId, AssetIntent, AssetDecision)>,
}

impl AssetInstanceState {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn get(&self, id: AssetInstanceId) -> Option<&AssetInstance> {
        self.instances.get(&id)
    }
    pub fn len(&self) -> usize {
        self.instances.len()
    }
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.revision >= previous.revision
            && self.history.starts_with(&previous.history)
            && previous
                .operations
                .iter()
                .all(|(operation, record)| self.operations.get(operation) == Some(record))
    }
    pub fn validate(&self) -> Result<(), AssetError> {
        if self.history.len() > MAX_INSTANCE_HISTORY {
            return Err(AssetError::HistoryLimit);
        }
        let mut restored = Self::default();
        for (actor, intent, decision) in &self.history {
            if restored.apply(*actor, intent.clone())? != *decision {
                return Err(AssetError::InvariantViolation);
            }
        }
        if restored != *self {
            return Err(AssetError::InvariantViolation);
        }
        self.validate_shape()
    }

    fn validate_shape(&self) -> Result<(), AssetError> {
        if self.instances.iter().any(|(id, instance)| {
            *id != instance.instance
                || instance.revision > self.revision
                || instance.class.is_empty()
                || instance.class.len() > 128
                || instance.class.chars().any(char::is_control)
                || instance.location.validate().is_err()
        }) {
            return Err(AssetError::InvariantViolation);
        }
        for (id, instance) in &self.instances {
            if let AssetLocation::Container { container } = instance.location {
                if !self.instances.contains_key(&container)
                    || self.ensure_no_cycle(*id, container).is_err()
                {
                    return Err(AssetError::InvariantViolation);
                }
            }
        }
        for (container, capacity) in &self.containers {
            if !self.instances.contains_key(container)
                || *capacity == 0
                || *capacity > MAX_CONTAINER_CAPACITY
            {
                return Err(AssetError::InvariantViolation);
            }
            if self.instances.values().filter(|item| matches!(item.location, AssetLocation::Container { container: parent } if parent == *container)).count() > *capacity as usize {
                return Err(AssetError::ContainerFull);
            }
        }
        let mut slots = BTreeSet::new();
        for instance in self.instances.values() {
            if matches!(instance.location, AssetLocation::Equipped { .. })
                && !slots.insert(instance.location.clone())
            {
                return Err(AssetError::SlotOccupied);
            }
            if let AssetLocation::Container { container } = instance.location {
                if !self.containers.contains_key(&container) {
                    return Err(AssetError::ContainerNotConfigured);
                }
            }
        }
        if self.operations.iter().any(|(operation, (_, _, decision))| {
            decision.operation != *operation || decision.revision > self.revision
        }) {
            return Err(AssetError::InvariantViolation);
        }
        Ok(())
    }

    fn actor_controls(
        &self,
        instance: AssetInstanceId,
        actor: IdentityId,
    ) -> Result<bool, AssetError> {
        let mut cursor = instance;
        for _ in 0..=self.instances.len() {
            let record = self
                .instances
                .get(&cursor)
                .ok_or(AssetError::InstanceNotFound)?;
            match &record.location {
                AssetLocation::Owned { owner } | AssetLocation::Equipped { holder: owner, .. } => {
                    return Ok(*owner == actor)
                }
                AssetLocation::Container { container } => cursor = *container,
                AssetLocation::World { .. } | AssetLocation::Escrow { .. } => return Ok(false),
            }
        }
        Err(AssetError::ContainerCycle)
    }

    pub fn apply(
        &mut self,
        actor: IdentityId,
        intent: AssetIntent,
    ) -> Result<AssetDecision, AssetError> {
        if let Some((previous_actor, previous, decision)) = self.operations.get(&intent.operation) {
            if *previous_actor == actor && previous == &intent {
                let mut replay = decision.clone();
                replay.replayed = true;
                return Ok(replay);
            }
            return Err(AssetError::OperationConflict);
        }
        if intent.expected_revision != self.revision {
            return Err(AssetError::StaleRevision {
                expected: intent.expected_revision,
                actual: self.revision,
            });
        }
        if self.operations.len() >= MAX_INSTANCE_HISTORY {
            return Err(AssetError::HistoryLimit);
        }
        let mut candidate = self.clone();
        let outcome = candidate.apply_action(actor, &intent.action)?;
        candidate.revision = candidate
            .revision
            .checked_add(1)
            .ok_or(AssetError::RevisionExhausted)?;
        candidate.validate_shape()?;
        let decision = AssetDecision {
            operation: intent.operation,
            revision: candidate.revision,
            outcome,
            replayed: false,
        };
        candidate
            .history
            .push((actor, intent.clone(), decision.clone()));
        candidate
            .operations
            .insert(intent.operation, (actor, intent, decision.clone()));
        *self = candidate;
        Ok(decision)
    }

    fn apply_action(
        &mut self,
        actor: IdentityId,
        action: &AssetAction,
    ) -> Result<AssetOutcome, AssetError> {
        match action {
            AssetAction::Mint {
                instance,
                class,
                location,
                metadata_digest,
            } => {
                if self.burned.contains(instance) {
                    return Err(AssetError::AlreadyBurned);
                }
                if self.instances.contains_key(instance) {
                    return Err(AssetError::InstanceExists);
                }
                if class.is_empty() || class.len() > 128 || class.chars().any(char::is_control) {
                    return Err(AssetError::InvalidClass);
                }
                location.validate()?;
                self.ensure_slot_free(*instance, location)?;
                if !matches!(location, AssetLocation::Owned { owner } | AssetLocation::Equipped { holder: owner, .. } if *owner == actor)
                {
                    return Err(AssetError::Forbidden);
                }
                self.instances.insert(
                    *instance,
                    AssetInstance {
                        instance: *instance,
                        class: class.clone(),
                        revision: 0,
                        location: location.clone(),
                        metadata_digest: *metadata_digest,
                    },
                );
                Ok(AssetOutcome::Minted)
            }
            AssetAction::Transfer { instance, to }
            | AssetAction::RemoveFromContainer { instance, to } => {
                to.validate()?;
                self.ensure_slot_free(*instance, to)?;
                if matches!(to, AssetLocation::Container { .. }) {
                    return Err(AssetError::InvalidLocation);
                }
                self.instances
                    .get(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                if !self.actor_controls(*instance, actor)? {
                    return Err(AssetError::Forbidden);
                }
                let item = self
                    .instances
                    .get_mut(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                item.location = to.clone();
                item.revision = item
                    .revision
                    .checked_add(1)
                    .ok_or(AssetError::RevisionExhausted)?;
                Ok(
                    if matches!(action, AssetAction::RemoveFromContainer { .. }) {
                        AssetOutcome::Removed
                    } else {
                        AssetOutcome::Transferred
                    },
                )
            }
            AssetAction::PutInContainer {
                instance,
                container,
            } => {
                self.instances
                    .get(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                self.instances
                    .get(container)
                    .ok_or(AssetError::InstanceNotFound)?;
                if !self.actor_controls(*instance, actor)?
                    || !self.actor_controls(*container, actor)?
                {
                    return Err(AssetError::Forbidden);
                }
                self.ensure_no_cycle(*instance, *container)?;
                let capacity = self
                    .containers
                    .get(container)
                    .ok_or(AssetError::ContainerNotConfigured)?;
                let occupied = self.instances.values().filter(|item| matches!(item.location, AssetLocation::Container { container: parent } if parent == *container)).count();
                let already_inside = self.instances.get(instance).is_some_and(|item| matches!(item.location, AssetLocation::Container { container: parent } if parent == *container));
                if !already_inside && occupied >= *capacity as usize {
                    return Err(AssetError::ContainerFull);
                }
                let item = self
                    .instances
                    .get_mut(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                item.location = AssetLocation::Container {
                    container: *container,
                };
                item.revision = item
                    .revision
                    .checked_add(1)
                    .ok_or(AssetError::RevisionExhausted)?;
                Ok(AssetOutcome::Nested)
            }
            AssetAction::ConfigureContainer { instance, capacity } => {
                if !self.actor_controls(*instance, actor)? {
                    return Err(AssetError::Forbidden);
                }
                if *capacity == 0 || *capacity > MAX_CONTAINER_CAPACITY {
                    return Err(AssetError::InvalidCapacity);
                }
                let occupied = self.instances.values().filter(|item| matches!(item.location, AssetLocation::Container { container } if container == *instance)).count();
                if occupied > *capacity as usize {
                    return Err(AssetError::ContainerFull);
                }
                self.containers.insert(*instance, *capacity);
                let item = self
                    .instances
                    .get_mut(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                item.revision = item
                    .revision
                    .checked_add(1)
                    .ok_or(AssetError::RevisionExhausted)?;
                Ok(AssetOutcome::ContainerConfigured)
            }
            AssetAction::Burn { instance } => {
                self.instances
                    .get(instance)
                    .ok_or(AssetError::InstanceNotFound)?;
                if !self.actor_controls(*instance, actor)? {
                    return Err(AssetError::Forbidden);
                }
                if self.instances.values().any(|item| matches!(item.location, AssetLocation::Container { container } if container == *instance)) {
                    return Err(AssetError::ContainerNotEmpty);
                }
                self.instances.remove(instance);
                self.containers.remove(instance);
                self.burned.insert(*instance);
                Ok(AssetOutcome::Burned)
            }
        }
    }

    fn ensure_no_cycle(
        &self,
        instance: AssetInstanceId,
        container: AssetInstanceId,
    ) -> Result<(), AssetError> {
        let mut cursor = container;
        for depth in 0..self.instances.len().saturating_add(1) {
            if depth >= MAX_CONTAINER_DEPTH {
                return Err(AssetError::ContainerDepth);
            }
            if cursor == instance {
                return Err(AssetError::ContainerCycle);
            }
            let Some(parent) = self.instances.get(&cursor) else {
                return Ok(());
            };
            let AssetLocation::Container { container: next } = parent.location else {
                return Ok(());
            };
            cursor = next;
        }
        Err(AssetError::ContainerCycle)
    }

    fn ensure_slot_free(
        &self,
        instance: AssetInstanceId,
        location: &AssetLocation,
    ) -> Result<(), AssetError> {
        if matches!(location, AssetLocation::Equipped { .. })
            && self
                .instances
                .iter()
                .any(|(id, other)| *id != instance && other.location == *location)
        {
            return Err(AssetError::SlotOccupied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_OPERATION_ID_BYTES;
    fn id(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn instance(n: u8) -> AssetInstanceId {
        AssetInstanceId([n; 32])
    }
    fn domain(n: u8) -> DomainId {
        DomainId([n; 32])
    }
    fn op(n: u8) -> OperationId {
        OperationId([n; MAX_OPERATION_ID_BYTES])
    }
    fn owned(n: u8) -> AssetLocation {
        AssetLocation::Owned { owner: id(n) }
    }
    fn intent(n: u8, revision: u64, action: AssetAction) -> AssetIntent {
        AssetIntent {
            operation: op(n),
            expected_revision: revision,
            action,
        }
    }

    #[test]
    fn unique_instance_transfer_is_atomic_and_idempotent() {
        let mut state = AssetInstanceState::default();
        let mint = intent(
            1,
            0,
            AssetAction::Mint {
                instance: instance(1),
                class: "sword".into(),
                location: owned(1),
                metadata_digest: [7; 32],
            },
        );
        state.apply(id(1), mint.clone()).unwrap();
        assert!(state.apply(id(1), mint).unwrap().replayed);
        let moved = state
            .apply(
                id(1),
                intent(
                    2,
                    1,
                    AssetAction::Transfer {
                        instance: instance(1),
                        to: owned(2),
                    },
                ),
            )
            .unwrap();
        assert_eq!(moved.revision, 2);
        assert_eq!(state.get(instance(1)).unwrap().location, owned(2));
    }

    #[test]
    fn container_cycles_and_unauthorized_writes_are_rejected_without_mutation() {
        let mut state = AssetInstanceState::default();
        for (n, class) in [(1, "crate"), (2, "gem")] {
            state
                .apply(
                    id(1),
                    intent(
                        n,
                        u64::from(n - 1),
                        AssetAction::Mint {
                            instance: instance(n),
                            class: class.into(),
                            location: owned(1),
                            metadata_digest: [n; 32],
                        },
                    ),
                )
                .unwrap();
        }
        let before = state.clone();
        assert_eq!(
            state.apply(
                id(2),
                intent(
                    3,
                    2,
                    AssetAction::Transfer {
                        instance: instance(1),
                        to: owned(2)
                    }
                )
            ),
            Err(AssetError::Forbidden)
        );
        assert_eq!(state, before);
        state
            .apply(
                id(1),
                intent(
                    3,
                    2,
                    AssetAction::ConfigureContainer {
                        instance: instance(1),
                        capacity: 2,
                    },
                ),
            )
            .unwrap();
        state
            .apply(
                id(1),
                intent(
                    4,
                    3,
                    AssetAction::PutInContainer {
                        instance: instance(2),
                        container: instance(1),
                    },
                ),
            )
            .unwrap();
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    5,
                    4,
                    AssetAction::PutInContainer {
                        instance: instance(1),
                        container: instance(2)
                    }
                )
            ),
            Err(AssetError::ContainerCycle)
        );
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    6,
                    4,
                    AssetAction::Burn {
                        instance: instance(1)
                    }
                )
            ),
            Err(AssetError::ContainerNotEmpty)
        );
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    7,
                    4,
                    AssetAction::Transfer {
                        instance: instance(2),
                        to: AssetLocation::Container {
                            container: instance(1)
                        }
                    }
                )
            ),
            Err(AssetError::InvalidLocation)
        );
    }

    #[test]
    fn world_location_and_burn_preserve_unique_identity() {
        let mut state = AssetInstanceState::default();
        state
            .apply(
                id(1),
                intent(
                    1,
                    0,
                    AssetAction::Mint {
                        instance: instance(1),
                        class: "beacon".into(),
                        location: owned(1),
                        metadata_digest: [0; 32],
                    },
                ),
            )
            .unwrap();
        state
            .apply(
                id(1),
                intent(
                    2,
                    1,
                    AssetAction::Transfer {
                        instance: instance(1),
                        to: AssetLocation::World {
                            world: domain(1),
                            region: domain(2),
                        },
                    },
                ),
            )
            .unwrap();
        assert_eq!(state.len(), 1);
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    3,
                    2,
                    AssetAction::Burn {
                        instance: instance(1)
                    }
                )
            ),
            Err(AssetError::Forbidden)
        );
        assert_eq!(state.len(), 1);
    }

    #[test]
    fn restored_state_rejects_dangling_and_cyclic_container_links() {
        let mut state = AssetInstanceState::default();
        state.instances.insert(
            instance(1),
            AssetInstance {
                instance: instance(1),
                class: "crate".into(),
                revision: 0,
                location: AssetLocation::Container {
                    container: instance(9),
                },
                metadata_digest: [0; 32],
            },
        );
        assert_eq!(state.validate(), Err(AssetError::InvariantViolation));
        state.instances.insert(
            instance(1),
            AssetInstance {
                instance: instance(1),
                class: "crate".into(),
                revision: 0,
                location: AssetLocation::Container {
                    container: instance(2),
                },
                metadata_digest: [0; 32],
            },
        );
        state.instances.insert(
            instance(2),
            AssetInstance {
                instance: instance(2),
                class: "box".into(),
                revision: 0,
                location: AssetLocation::Container {
                    container: instance(1),
                },
                metadata_digest: [0; 32],
            },
        );
        assert_eq!(state.validate(), Err(AssetError::InvariantViolation));
    }

    #[test]
    fn replay_is_actor_bound_and_burned_identity_cannot_be_reissued() {
        let mut state = AssetInstanceState::default();
        let mint = intent(
            1,
            0,
            AssetAction::Mint {
                instance: instance(1),
                class: "token".into(),
                location: owned(1),
                metadata_digest: [0; 32],
            },
        );
        state.apply(id(1), mint.clone()).unwrap();
        assert_eq!(
            state.apply(id(2), mint.clone()),
            Err(AssetError::OperationConflict)
        );
        state
            .apply(
                id(1),
                intent(
                    2,
                    1,
                    AssetAction::Burn {
                        instance: instance(1),
                    },
                ),
            )
            .unwrap();
        let mut reissue = mint;
        reissue.operation = op(3);
        reissue.expected_revision = 2;
        assert_eq!(state.apply(id(1), reissue), Err(AssetError::AlreadyBurned));
        assert!(state.validate().is_ok());
    }

    #[test]
    fn container_capacity_and_equipment_slots_are_enforced_atomically() {
        let mut state = AssetInstanceState::default();
        for n in 1..=3 {
            state
                .apply(
                    id(1),
                    intent(
                        n,
                        u64::from(n - 1),
                        AssetAction::Mint {
                            instance: instance(n),
                            class: "item".into(),
                            location: owned(1),
                            metadata_digest: [n; 32],
                        },
                    ),
                )
                .unwrap();
        }
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    4,
                    3,
                    AssetAction::PutInContainer {
                        instance: instance(2),
                        container: instance(1)
                    }
                )
            ),
            Err(AssetError::ContainerNotConfigured)
        );
        state
            .apply(
                id(1),
                intent(
                    4,
                    3,
                    AssetAction::ConfigureContainer {
                        instance: instance(1),
                        capacity: 1,
                    },
                ),
            )
            .unwrap();
        state
            .apply(
                id(1),
                intent(
                    5,
                    4,
                    AssetAction::PutInContainer {
                        instance: instance(2),
                        container: instance(1),
                    },
                ),
            )
            .unwrap();
        let before = state.clone();
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    6,
                    5,
                    AssetAction::PutInContainer {
                        instance: instance(3),
                        container: instance(1)
                    }
                )
            ),
            Err(AssetError::ContainerFull)
        );
        assert_eq!(state, before);
        let slot = AssetLocation::Equipped {
            holder: id(1),
            slot: "right-hand".into(),
        };
        state
            .apply(
                id(1),
                intent(
                    7,
                    5,
                    AssetAction::RemoveFromContainer {
                        instance: instance(2),
                        to: slot.clone(),
                    },
                ),
            )
            .unwrap();
        assert_eq!(
            state.apply(
                id(1),
                intent(
                    8,
                    6,
                    AssetAction::Transfer {
                        instance: instance(3),
                        to: slot
                    }
                )
            ),
            Err(AssetError::SlotOccupied)
        );
        assert!(state.validate().is_ok());
    }
}
