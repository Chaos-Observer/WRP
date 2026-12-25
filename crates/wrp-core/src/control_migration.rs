//! Bilateral account-control migration between two WRP domains.
//!
//! Account identity and long-lived assets remain global references while
//! control authority moves through an explicit four-phase handshake. The
//! state machine is transport-neutral. Each domain must authenticate the
//! checkpoint evidence and persist its local receipt before exposing the next
//! phase to a peer.

use crate::{account::AccountId, asset_instance::DomainId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MIGRATIONS: usize = 4096;
pub const MAX_EVENTS: usize = 16384;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub migration: OperationId,
    pub account: AccountId,
    pub source: DomainId,
    pub target: DomainId,
    pub generation: u64,
    pub controllers: BTreeSet<IdentityId>,
    pub checkpoint: [u8; 32],
    pub terms: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Phase {
    Locked,
    Accepted,
    Relinquished,
    Active,
    Cancelled,
    /// Internal target tombstone after a verified source cancellation.
    /// This phase is never exported in a v1 signed receipt.
    Released,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub contract: Contract,
    pub phase: Phase,
    pub domain: DomainId,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Lock(Contract),
    Accept(Receipt),
    Relinquish(Receipt),
    Activate(Receipt),
    Cancel {
        migration: OperationId,
    },
    /// Discard a pending acceptance, or fence a delayed Lock before it arrives.
    Release(Receipt),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    InvalidContract,
    WrongDomain,
    WrongPhase,
    Conflict,
    Missing,
    Busy,
    Capacity,
    History,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlMigration {
    pub domain: DomainId,
    revision: u64,
    records: BTreeMap<OperationId, Receipt>,
    history: Vec<(Command, Receipt)>,
}

impl ControlMigration {
    pub fn new(domain: DomainId) -> Self {
        Self {
            domain,
            revision: 0,
            records: BTreeMap::new(),
            history: Vec::new(),
        }
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn get(&self, migration: OperationId) -> Option<&Receipt> {
        self.records.get(&migration)
    }

    pub fn apply(&mut self, command: Command) -> Result<Receipt, Error> {
        if let Some((old, receipt)) = self.history.iter().find(|(old, _)| old == &command) {
            let _ = old;
            return Ok(receipt.clone());
        }
        let (contract, phase, previous) = match &command {
            Command::Lock(contract) => (contract.clone(), Phase::Locked, None),
            Command::Accept(receipt) => {
                Self::check(receipt, Phase::Locked, receipt.contract.source)?;
                (receipt.contract.clone(), Phase::Accepted, None)
            }
            // Relinquish is committed by the source after it has observed the
            // target's Accepted receipt.  The receipt is remote evidence, so
            // the source's local predecessor remains Locked.
            Command::Relinquish(receipt) => {
                Self::check(receipt, Phase::Accepted, receipt.contract.target)?;
                (
                    receipt.contract.clone(),
                    Phase::Relinquished,
                    Some(Phase::Locked),
                )
            }
            Command::Activate(receipt) => {
                Self::check(receipt, Phase::Relinquished, receipt.contract.source)?;
                (
                    receipt.contract.clone(),
                    Phase::Active,
                    Some(Phase::Accepted),
                )
            }
            Command::Release(receipt) => {
                Self::check(receipt, Phase::Cancelled, receipt.contract.source)?;
                // A cancellation can arrive before the delayed Locked proof.
                // Keep a tombstone either way. Never roll back an Active record.
                let predecessor = self
                    .get(receipt.contract.migration)
                    .map(|_| Phase::Accepted);
                (receipt.contract.clone(), Phase::Released, predecessor)
            }
            Command::Cancel { migration } => {
                let current = self.records.get(migration).ok_or(Error::Missing)?;
                if current.phase != Phase::Locked {
                    return Err(Error::WrongPhase);
                }
                (
                    current.contract.clone(),
                    Phase::Cancelled,
                    Some(Phase::Locked),
                )
            }
        };
        self.validate_contract(&contract)?;
        let domain = match phase {
            Phase::Locked | Phase::Cancelled | Phase::Relinquished => contract.source,
            Phase::Accepted | Phase::Active | Phase::Released => contract.target,
        };
        if self.domain != domain {
            return Err(Error::WrongDomain);
        }
        match self.records.get(&contract.migration) {
            Some(current) => {
                if current.contract != contract {
                    return Err(Error::Conflict);
                }
                if Some(current.phase) != previous {
                    return Err(Error::WrongPhase);
                }
            }
            None if previous.is_some() => return Err(Error::Missing),
            None => {
                if self.records.len() >= MAX_MIGRATIONS {
                    return Err(Error::Capacity);
                }
                for current in self
                    .records
                    .values()
                    .filter(|row| row.contract.account == contract.account)
                {
                    if phase == Phase::Released
                        || matches!(current.phase, Phase::Cancelled | Phase::Released)
                    {
                        continue;
                    }
                    if current.contract.generation >= contract.generation {
                        return Err(Error::Busy);
                    }
                    // A domain that has relinquished control cannot start a
                    // newer migration. Only the domain holding the current
                    // Active phase may hand control onward.
                    if current.phase != Phase::Active {
                        return Err(Error::Busy);
                    }
                }
            }
        }
        if self.history.len() >= MAX_EVENTS {
            return Err(Error::Capacity);
        }
        self.revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        let receipt = Receipt {
            contract,
            phase,
            domain: self.domain,
            revision: self.revision,
        };
        self.records
            .insert(receipt.contract.migration, receipt.clone());
        self.history.push((command, receipt.clone()));
        Ok(receipt)
    }

    fn validate_contract(&self, contract: &Contract) -> Result<(), Error> {
        if contract.migration.0 == [0; 16]
            || contract.account.0 == [0; 32]
            || contract.source.0 == [0; 32]
            || contract.target.0 == [0; 32]
            || contract.source == contract.target
            || contract.generation == 0
            || contract.generation == u64::MAX
            || contract.controllers.is_empty()
            || contract.controllers.iter().any(|id| id.0 == [0; 32])
            || contract.checkpoint == [0; 32]
            || contract.terms == [0; 32]
        {
            return Err(Error::InvalidContract);
        }
        Ok(())
    }
    fn check(receipt: &Receipt, expected: Phase, domain: DomainId) -> Result<(), Error> {
        if receipt.domain != domain || receipt.phase != expected || receipt.revision == 0 {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.domain.0 == [0; 32]
            || self.history.len() > MAX_EVENTS
            || self.records.len() > MAX_MIGRATIONS
        {
            return Err(Error::Capacity);
        }
        let mut rebuilt = Self::new(self.domain);
        for (command, receipt) in &self.history {
            if rebuilt.apply(command.clone())? != *receipt {
                return Err(Error::History);
            }
        }
        if rebuilt != *self {
            return Err(Error::History);
        }
        Ok(())
    }

    /// Return whether `self` is a valid history extension of `previous`.
    /// Replication adapters use this before installing a checkpoint so a
    /// migration journal cannot silently fork or roll back.
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.domain == previous.domain
            && self.history.len() >= previous.history.len()
            && self.history[..previous.history.len()] == previous.history[..]
            && self.revision >= previous.revision
            && self.validate().is_ok()
    }
}

impl Default for ControlMigration {
    fn default() -> Self {
        Self::new(DomainId([0; 32]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn domain(v: u8) -> DomainId {
        DomainId([v; 32])
    }
    fn account(v: u8) -> AccountId {
        AccountId([v; 32])
    }
    fn id(v: u8) -> IdentityId {
        IdentityId([v; 32])
    }
    fn op(v: u8) -> OperationId {
        OperationId([v; 16])
    }
    fn contract() -> Contract {
        Contract {
            migration: op(1),
            account: account(7),
            source: domain(2),
            target: domain(3),
            generation: 1,
            controllers: [id(4)].into(),
            checkpoint: [5; 32],
            terms: [6; 32],
        }
    }
    #[test]
    fn bilateral_handshake_has_one_active_side_and_replays_exactly() {
        let c = contract();
        let mut source = ControlMigration::new(c.source);
        let mut target = ControlMigration::new(c.target);
        let locked = source.apply(Command::Lock(c.clone())).unwrap();
        let accepted = target.apply(Command::Accept(locked.clone())).unwrap();
        let relinquished = source.apply(Command::Relinquish(accepted.clone())).unwrap();
        let active = target
            .apply(Command::Activate(relinquished.clone()))
            .unwrap();
        assert_eq!(active.phase, Phase::Active);
        assert_eq!(source.get(c.migration).unwrap().phase, Phase::Relinquished);
        assert_eq!(source.apply(Command::Lock(c)).unwrap().phase, Phase::Locked);
        source.validate().unwrap();
        target.validate().unwrap();
    }
    #[test]
    fn stale_or_cross_domain_receipts_never_mutate_state() {
        let c = contract();
        let mut source = ControlMigration::new(c.source);
        let mut target = ControlMigration::new(c.target);
        let locked = source.apply(Command::Lock(c.clone())).unwrap();
        let before = target.clone();
        assert_eq!(
            target.apply(Command::Activate(locked)),
            Err(Error::WrongPhase)
        );
        assert_eq!(target, before);
        let accepted = target
            .apply(Command::Accept(source.get(c.migration).unwrap().clone()))
            .unwrap();
        let before = source.clone();
        assert_eq!(
            source.apply(Command::Relinquish(accepted.clone())),
            Ok(Receipt {
                phase: Phase::Relinquished,
                domain: source.domain,
                revision: 2,
                contract: c.clone()
            })
        );
        assert_ne!(source, before);
        let mut changed = accepted;
        changed.contract.terms = [99; 32];
        assert_eq!(
            target.apply(Command::Relinquish(changed)),
            Err(Error::WrongDomain)
        );
    }

    #[test]
    fn release_fences_a_delayed_lock_and_never_undoes_activation() {
        let c = contract();
        let mut source = ControlMigration::new(c.source);
        let mut target = ControlMigration::new(c.target);
        let locked = source.apply(Command::Lock(c.clone())).unwrap();
        let cancelled = source
            .apply(Command::Cancel {
                migration: c.migration,
            })
            .unwrap();
        let release = Command::Release(cancelled.clone());
        let released = target.apply(release.clone()).unwrap();
        assert_eq!(released.phase, Phase::Released);
        let before = target.clone();
        assert_eq!(target.apply(release.clone()).unwrap(), released);
        assert_eq!(
            target.apply(Command::Accept(locked.clone())),
            Err(Error::WrongPhase)
        );
        assert_eq!(target, before);
        target.validate().unwrap();

        let mut source = ControlMigration::new(c.source);
        let mut target = ControlMigration::new(c.target);
        let locked = source.apply(Command::Lock(c)).unwrap();
        let accepted = target.apply(Command::Accept(locked)).unwrap();
        let relinquished = source.apply(Command::Relinquish(accepted)).unwrap();
        target.apply(Command::Activate(relinquished)).unwrap();
        let before = target.clone();
        assert_eq!(target.apply(release), Err(Error::WrongPhase));
        assert_eq!(target, before);
    }

    #[test]
    fn cancel_is_only_available_before_relinquish_and_generation_is_fenced() {
        let c = contract();
        let mut source = ControlMigration::new(c.source);
        let mut target = ControlMigration::new(c.target);
        source.apply(Command::Lock(c.clone())).unwrap();
        let cancelled = source
            .apply(Command::Cancel {
                migration: c.migration,
            })
            .unwrap();
        assert_eq!(cancelled.phase, Phase::Cancelled);
        assert_eq!(
            source
                .apply(Command::Cancel {
                    migration: c.migration
                })
                .unwrap(),
            cancelled
        );

        let c = contract();
        let mut source = ControlMigration::new(c.source);
        let locked = source.apply(Command::Lock(c.clone())).unwrap();
        let accepted = target.apply(Command::Accept(locked)).unwrap();
        let relinquished = source.apply(Command::Relinquish(accepted)).unwrap();
        assert_eq!(
            source.apply(Command::Cancel {
                migration: c.migration
            }),
            Err(Error::WrongPhase)
        );
        let active = target.apply(Command::Activate(relinquished)).unwrap();
        let mut newer = c.clone();
        newer.migration = op(2);
        newer.generation = 2;
        assert_eq!(source.apply(Command::Lock(newer.clone())), Err(Error::Busy));
        newer.source = domain(3);
        newer.target = domain(4);
        assert!(target.apply(Command::Lock(newer)).is_ok());
        assert_eq!(active.phase, Phase::Active);

        let mut invalid = contract();
        invalid.migration = op(3);
        invalid.generation = 0;
        assert_eq!(
            ControlMigration::new(invalid.source).apply(Command::Lock(invalid)),
            Err(Error::InvalidContract)
        );
    }
}
