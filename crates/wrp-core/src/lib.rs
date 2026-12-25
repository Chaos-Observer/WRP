//! Small deterministic domain core. Storage, wire encoding, cryptography and
//! quorum proofs are injected by higher layers and are deliberately separate.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub mod account;
pub mod account_directory;
pub mod agent;
pub mod arbitration;
pub mod asset_instance;
pub mod authorization;
pub mod compute;
pub mod control_migration;
pub mod member_lifecycle;
pub mod operation;
pub mod role_directory;
pub mod sandbox;
pub mod transfer;
pub mod vault;

pub const MAX_IDENTITIES: usize = 4_096;
pub const MAX_ITEMS_PER_IDENTITY: usize = 16_384;
pub const MAX_RECORDED_OPERATIONS: usize = 65_536;
pub const MAX_OPERATION_ID_BYTES: usize = 16;
pub const MAX_ITEM_NAME_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct IdentityId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct OperationId(pub [u8; MAX_OPERATION_ID_BYTES]);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ItemName(String);

impl TryFrom<String> for ItemName {
    type Error = ApplyError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl ItemName {
    pub fn new(value: impl Into<String>) -> Result<Self, ApplyError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_ITEM_NAME_BYTES || value.trim() != value {
            return Err(ApplyError::InvalidItemName);
        }
        if value.chars().any(char::is_control) {
            return Err(ApplyError::InvalidItemName);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Issue {
        item: ItemName,
        to: IdentityId,
        quantity: u64,
    },
    Transfer {
        item: ItemName,
        from: IdentityId,
        to: IdentityId,
        quantity: u64,
    },
    Reserve {
        item: ItemName,
        owner: IdentityId,
        quantity: u64,
    },
    Release {
        item: ItemName,
        owner: IdentityId,
        quantity: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub operation: OperationId,
    pub expected_revision: u64,
    pub command: Command,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    Issued,
    Transferred,
    Reserved,
    Released,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub operation: OperationId,
    pub revision: u64,
    pub outcome: Outcome,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyError {
    StaleRevision { expected: u64, actual: u64 },
    OperationIdConflict,
    ZeroQuantity,
    InvalidItemName,
    InsufficientAvailable,
    QuantityOverflow,
    StateLimit,
    OperationHistoryLimit,
    RevisionExhausted,
    InvariantViolation,
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ApplyError {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub available: u64,
    pub reserved: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AppliedOperation {
    intent: Intent,
    decision: Decision,
}

/// A deterministic in-memory state machine for asset ownership and reservations.
/// A production node must persist the state, operation record and decision
/// atomically and must verify authorization before calling [`WorldState::apply`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorldState {
    revision: u64,
    positions: BTreeMap<(ItemName, IdentityId), Position>,
    members: BTreeSet<IdentityId>,
    operations: BTreeMap<OperationId, AppliedOperation>,
}

impl WorldState {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn position(&self, item: &ItemName, identity: IdentityId) -> Position {
        self.positions
            .get(&(item.clone(), identity))
            .copied()
            .unwrap_or_default()
    }

    /// Stable item order for an owner's nonempty positions. Authentication,
    /// read barriers and page budgets belong to the calling application.
    pub fn positions_for(&self, owner: IdentityId) -> impl Iterator<Item = (&ItemName, Position)> {
        self.positions
            .iter()
            .filter_map(move |((item, actor), balance)| {
                (*actor == owner && *balance != Position::default()).then_some((item, *balance))
            })
    }

    pub fn total_supply(&self, item: &ItemName) -> Result<u64, ApplyError> {
        self.positions
            .iter()
            .filter(|((name, _), _)| name == item)
            .try_fold(0_u64, |total, (_, position)| {
                total
                    .checked_add(position.available)
                    .and_then(|sum| sum.checked_add(position.reserved))
                    .ok_or(ApplyError::QuantityOverflow)
            })
    }

    /// Compare with the entire accepted request. The caller must check its
    /// authenticated actor before exposing the presence of an operation.
    pub fn lookup_intent(&self, intent: &Intent) -> Result<Option<Decision>, ApplyError> {
        let Some(previous) = self.operations.get(&intent.operation) else {
            return Ok(None);
        };
        if previous.intent != *intent {
            return Err(ApplyError::OperationIdConflict);
        }
        let mut decision = previous.decision.clone();
        decision.replayed = true;
        Ok(Some(decision))
    }

    /// Applies an intent atomically in memory. Durable nodes must place the state, operation record, and decision in one storage transaction.
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, ApplyError> {
        let mut candidate = self.clone();
        let decision = candidate.apply_candidate(intent)?;
        *self = candidate;
        Ok(decision)
    }

    fn apply_candidate(&mut self, intent: Intent) -> Result<Decision, ApplyError> {
        if let Some(previous) = self.lookup_intent(&intent)? {
            return Ok(previous);
        }
        if intent.expected_revision != self.revision {
            return Err(ApplyError::StaleRevision {
                expected: intent.expected_revision,
                actual: self.revision,
            });
        }
        if self.operations.len() >= MAX_RECORDED_OPERATIONS {
            return Err(ApplyError::OperationHistoryLimit);
        }

        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(ApplyError::RevisionExhausted)?;
        let outcome = match &intent.command {
            Command::Issue { item, to, quantity } => {
                nonzero(*quantity)?;
                self.check_identity(*to)?;
                self.total_supply(item)?
                    .checked_add(*quantity)
                    .ok_or(ApplyError::QuantityOverflow)?;
                let current = self.position(item, *to);
                let available = current
                    .available
                    .checked_add(*quantity)
                    .ok_or(ApplyError::QuantityOverflow)?;
                self.write_position(
                    item.clone(),
                    *to,
                    Position {
                        available,
                        ..current
                    },
                )?;
                Outcome::Issued
            }
            Command::Transfer {
                item,
                from,
                to,
                quantity,
            } => {
                nonzero(*quantity)?;
                if from == to {
                    return Err(ApplyError::InvariantViolation);
                }
                self.check_identity(*from)?;
                self.check_identity(*to)?;
                let source = self.position(item, *from);
                let target = self.position(item, *to);
                if source.available < *quantity {
                    return Err(ApplyError::InsufficientAvailable);
                }
                let target_available = target
                    .available
                    .checked_add(*quantity)
                    .ok_or(ApplyError::QuantityOverflow)?;
                self.write_position(
                    item.clone(),
                    *from,
                    Position {
                        available: source.available - quantity,
                        ..source
                    },
                )?;
                self.write_position(
                    item.clone(),
                    *to,
                    Position {
                        available: target_available,
                        ..target
                    },
                )?;
                Outcome::Transferred
            }
            Command::Reserve {
                item,
                owner,
                quantity,
            } => {
                nonzero(*quantity)?;
                self.check_identity(*owner)?;
                let current = self.position(item, *owner);
                if current.available < *quantity {
                    return Err(ApplyError::InsufficientAvailable);
                }
                let reserved = current
                    .reserved
                    .checked_add(*quantity)
                    .ok_or(ApplyError::QuantityOverflow)?;
                self.write_position(
                    item.clone(),
                    *owner,
                    Position {
                        available: current.available - quantity,
                        reserved,
                    },
                )?;
                Outcome::Reserved
            }
            Command::Release {
                item,
                owner,
                quantity,
            } => {
                nonzero(*quantity)?;
                self.check_identity(*owner)?;
                let current = self.position(item, *owner);
                if current.reserved < *quantity {
                    return Err(ApplyError::InsufficientAvailable);
                }
                let available = current
                    .available
                    .checked_add(*quantity)
                    .ok_or(ApplyError::QuantityOverflow)?;
                self.write_position(
                    item.clone(),
                    *owner,
                    Position {
                        available,
                        reserved: current.reserved - quantity,
                    },
                )?;
                Outcome::Released
            }
        };

        self.revision = next_revision;
        let decision = Decision {
            operation: intent.operation,
            revision: next_revision,
            outcome,
            replayed: false,
        };
        self.operations.insert(
            intent.operation,
            AppliedOperation {
                intent,
                decision: decision.clone(),
            },
        );
        self.validate_invariants()?;
        Ok(decision)
    }

    fn check_identity(&self, identity: IdentityId) -> Result<(), ApplyError> {
        if self.members.contains(&identity) || self.members.len() < MAX_IDENTITIES {
            Ok(())
        } else {
            Err(ApplyError::StateLimit)
        }
    }

    fn write_position(
        &mut self,
        item: ItemName,
        identity: IdentityId,
        position: Position,
    ) -> Result<(), ApplyError> {
        let key = (item, identity);
        if !self.positions.contains_key(&key) {
            if !self.members.contains(&identity) && self.members.len() >= MAX_IDENTITIES {
                return Err(ApplyError::StateLimit);
            }
            let identity_items = self
                .positions
                .keys()
                .filter(|(_, owner)| owner == &identity)
                .count();
            if identity_items >= MAX_ITEMS_PER_IDENTITY
                || self.positions.len() >= MAX_ITEMS_PER_IDENTITY * MAX_IDENTITIES
            {
                return Err(ApplyError::StateLimit);
            }
        }
        if position.available == 0 && position.reserved == 0 {
            self.positions.remove(&key);
        } else {
            self.positions.insert(key.clone(), position);
        }
        self.members.insert(identity);
        Ok(())
    }

    fn validate_invariants(&self) -> Result<(), ApplyError> {
        if self.positions.len() > MAX_ITEMS_PER_IDENTITY * MAX_IDENTITIES {
            return Err(ApplyError::StateLimit);
        }
        if self.members.len() > MAX_IDENTITIES
            || self
                .positions
                .keys()
                .any(|(_, identity)| !self.members.contains(identity))
        {
            return Err(ApplyError::InvariantViolation);
        }
        if self
            .positions
            .iter()
            .any(|(_, p)| p.available.checked_add(p.reserved).is_none())
        {
            return Err(ApplyError::InvariantViolation);
        }
        Ok(())
    }
}

fn nonzero(quantity: u64) -> Result<(), ApplyError> {
    if quantity == 0 {
        Err(ApplyError::ZeroQuantity)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(byte: u8) -> IdentityId {
        IdentityId([byte; 32])
    }
    fn operation(byte: u8) -> OperationId {
        OperationId([byte; MAX_OPERATION_ID_BYTES])
    }
    fn item() -> ItemName {
        ItemName::new("alloy").unwrap()
    }
    fn intent(op: u8, revision: u64, command: Command) -> Intent {
        Intent {
            operation: operation(op),
            expected_revision: revision,
            command,
        }
    }

    #[test]
    fn racing_writers_cannot_transfer_the_same_last_item_twice() {
        let mut state = WorldState::default();
        state
            .apply(intent(
                1,
                0,
                Command::Issue {
                    item: item(),
                    to: identity(1),
                    quantity: 1,
                },
            ))
            .unwrap();
        let first = state
            .apply(intent(
                2,
                1,
                Command::Transfer {
                    item: item(),
                    from: identity(1),
                    to: identity(2),
                    quantity: 1,
                },
            ))
            .unwrap();
        assert_eq!(first.revision, 2);
        assert_eq!(
            state.apply(intent(
                3,
                1,
                Command::Transfer {
                    item: item(),
                    from: identity(1),
                    to: identity(3),
                    quantity: 1
                }
            )),
            Err(ApplyError::StaleRevision {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(state.position(&item(), identity(2)).available, 1);
        assert_eq!(state.position(&item(), identity(3)).available, 0);
        assert_eq!(state.total_supply(&item()).unwrap(), 1);
    }

    #[test]
    fn operation_retry_returns_original_decision_and_changed_payload_conflicts() {
        let mut state = WorldState::default();
        let request = intent(
            1,
            0,
            Command::Issue {
                item: item(),
                to: identity(1),
                quantity: 3,
            },
        );
        let first = state.apply(request.clone()).unwrap();
        let replay = state.apply(request).unwrap();
        assert_eq!(first.revision, replay.revision);
        assert!(replay.replayed);
        assert_eq!(state.revision(), 1);
        assert_eq!(
            state.apply(intent(
                1,
                1,
                Command::Issue {
                    item: item(),
                    to: identity(1),
                    quantity: 4
                }
            )),
            Err(ApplyError::OperationIdConflict)
        );
    }

    #[test]
    fn reserve_release_and_transfer_preserve_total_supply() {
        let mut state = WorldState::default();
        state
            .apply(intent(
                1,
                0,
                Command::Issue {
                    item: item(),
                    to: identity(1),
                    quantity: 9,
                },
            ))
            .unwrap();
        state
            .apply(intent(
                2,
                1,
                Command::Reserve {
                    item: item(),
                    owner: identity(1),
                    quantity: 4,
                },
            ))
            .unwrap();
        assert_eq!(
            state.position(&item(), identity(1)),
            Position {
                available: 5,
                reserved: 4
            }
        );
        state
            .apply(intent(
                3,
                2,
                Command::Release {
                    item: item(),
                    owner: identity(1),
                    quantity: 2,
                },
            ))
            .unwrap();
        state
            .apply(intent(
                4,
                3,
                Command::Transfer {
                    item: item(),
                    from: identity(1),
                    to: identity(2),
                    quantity: 3,
                },
            ))
            .unwrap();
        assert_eq!(state.total_supply(&item()).unwrap(), 9);
    }

    #[test]
    fn reject_invalid_amounts_names_and_stale_writes_without_mutation() {
        assert_eq!(ItemName::new("  alloy"), Err(ApplyError::InvalidItemName));
        assert_eq!(ItemName::new("x\n"), Err(ApplyError::InvalidItemName));
        let mut state = WorldState::default();
        assert_eq!(
            state.apply(intent(
                1,
                0,
                Command::Issue {
                    item: item(),
                    to: identity(1),
                    quantity: 0
                }
            )),
            Err(ApplyError::ZeroQuantity)
        );
        assert_eq!(state.revision(), 0);
    }

    #[test]
    fn invariant_failure_discards_every_candidate_write() {
        let mut state = WorldState::default();
        state.positions.insert(
            (item(), identity(9)),
            Position {
                available: u64::MAX,
                reserved: 1,
            },
        );
        let before = state.clone();
        let result = state.apply(intent(
            1,
            0,
            Command::Issue {
                item: ItemName::new("new-item").unwrap(),
                to: identity(1),
                quantity: 1,
            },
        ));
        assert_eq!(result, Err(ApplyError::InvariantViolation));
        assert_eq!(state, before);
    }

    #[test]
    fn transfer_cannot_overfill_identity_limit_between_two_new_members() {
        let mut state = WorldState::default();
        state.members.extend((0..MAX_IDENTITIES - 1).map(|value| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(value as u64).to_be_bytes());
            IdentityId(bytes)
        }));
        let source = {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&10_000_u64.to_be_bytes());
            IdentityId(bytes)
        };
        let destination = {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&10_001_u64.to_be_bytes());
            IdentityId(bytes)
        };
        state.positions.insert(
            (item(), source),
            Position {
                available: 1,
                reserved: 0,
            },
        );
        let before = state.clone();
        let result = state.apply(intent(
            1,
            0,
            Command::Transfer {
                item: item(),
                from: source,
                to: destination,
                quantity: 1,
            },
        ));
        assert_eq!(result, Err(ApplyError::StateLimit));
        assert_eq!(state, before);
    }

    #[test]
    fn identity_limit_is_checked_for_each_write_in_a_transfer() {
        let mut state = WorldState::default();
        state.members.extend((0..MAX_IDENTITIES - 1).map(|value| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(value as u64).to_be_bytes());
            IdentityId(bytes)
        }));
        let source = {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&10_000_u64.to_be_bytes());
            IdentityId(bytes)
        };
        let destination = {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&10_001_u64.to_be_bytes());
            IdentityId(bytes)
        };
        state.members.insert(source);
        state.positions.insert(
            (item(), source),
            Position {
                available: 1,
                reserved: 0,
            },
        );
        let before = state.clone();
        assert_eq!(
            state.apply(intent(
                1,
                0,
                Command::Transfer {
                    item: item(),
                    from: source,
                    to: destination,
                    quantity: 1,
                },
            )),
            Err(ApplyError::StateLimit)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn per_identity_item_limit_is_enforced() {
        let mut state = WorldState::default();
        let owner = identity(200);
        state.members.insert(owner);
        for value in 0..MAX_ITEMS_PER_IDENTITY {
            let name = ItemName::new(format!("item-{value:05}")).unwrap();
            state.positions.insert(
                (name, owner),
                Position {
                    available: 1,
                    reserved: 0,
                },
            );
        }
        let before = state.clone();
        assert_eq!(
            state.apply(intent(
                1,
                0,
                Command::Issue {
                    item: ItemName::new("zz-last").unwrap(),
                    to: owner,
                    quantity: 1,
                },
            )),
            Err(ApplyError::StateLimit)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn issuance_cannot_overflow_aggregate_supply_across_holders() {
        let mut state = WorldState::default();
        state.members.extend([identity(1), identity(2)]);
        state.positions.insert(
            (item(), identity(1)),
            Position {
                available: u64::MAX,
                reserved: 0,
            },
        );
        let before = state.clone();
        assert_eq!(
            state.apply(intent(
                1,
                0,
                Command::Issue {
                    item: item(),
                    to: identity(2),
                    quantity: 1,
                },
            )),
            Err(ApplyError::QuantityOverflow)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn retry_cannot_change_revision_precondition() {
        let mut state = WorldState::default();
        let mut request = intent(
            1,
            0,
            Command::Issue {
                item: item(),
                to: identity(1),
                quantity: 1,
            },
        );
        state.apply(request.clone()).unwrap();
        let before = state.clone();
        request.expected_revision = 1;
        assert_eq!(state.apply(request), Err(ApplyError::OperationIdConflict));
        assert_eq!(state, before);
    }
}
