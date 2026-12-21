//! Candidate source-final transfer coordinator. This module performs no I/O.
//!
//! Evidence in this module is an authenticated-host INPUT, not a cryptographic
//! proof. A host must verify domain/configuration/history and atomically bind
//! these transitions to inventory/capacity before exposing a transfer service.
//! A bare Receipt deserialized from an untrusted client MUST NOT be accepted.

use crate::{
    asset_instance::{AssetInstanceId, DomainId},
    IdentityId, OperationId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_TRANSFERS: usize = 1024;
pub const MAX_TRANSFER_EVENTS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub transfer: OperationId,
    pub source: DomainId,
    pub target: DomainId,
    pub asset: AssetInstanceId,
    pub generation: u64,
    pub beneficiary: IdentityId,
    /// Binds definition, subtree, rule and permission mappings selected by peers.
    pub terms: [u8; 32],
    pub source_configuration: [u8; 32],
    pub target_configuration: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Phase {
    Locked,
    Prepared,
    Exported,
    Aborted,
    Active,
    Released,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub contract: Contract,
    pub domain: DomainId,
    pub phase: Phase,
    /// Local coordinator revision, never a quorum proof or Raft log position.
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Lock(Contract),
    Prepare(Receipt),
    Export(Receipt),
    Abort { transfer: OperationId },
    Activate(Receipt),
    Release(Receipt),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    InvalidContract,
    WrongDomain,
    WrongPhase,
    Conflict,
    Missing,
    AssetBusy,
    Capacity,
    InvalidHistory,
    InvalidProof,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transfers {
    domain: Option<DomainId>,
    revision: u64,
    records: BTreeMap<OperationId, Receipt>,
    history: Vec<(Command, Receipt)>,
}

impl Transfers {
    pub fn new(domain: DomainId) -> Self {
        Self {
            domain: Some(domain),
            ..Self::default()
        }
    }
    pub fn domain(&self) -> Option<DomainId> {
        self.domain
    }
    pub fn get(&self, transfer: OperationId) -> Option<&Receipt> {
        self.records.get(&transfer)
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Each pending record needs exactly one local terminal transition.
    pub fn pending_finalizations(&self) -> usize {
        self.records
            .values()
            .filter(|r| matches!(r.phase, Phase::Locked | Phase::Prepared))
            .count()
    }

    pub fn apply(&mut self, command: Command) -> Result<Receipt, Error> {
        // Exact replay returns the original stage receipt even after finality.
        // It never regresses the current record or reallocates target capacity.
        if let Some((_, receipt)) = self.history.iter().find(|(old, _)| old == &command) {
            return Ok(receipt.clone());
        }
        let domain = self.domain.ok_or(Error::WrongDomain)?;
        let (contract, phase, previous) = match &command {
            Command::Lock(contract) => (contract.clone(), Phase::Locked, None),
            Command::Prepare(receipt) => {
                Self::check_input(receipt, Phase::Locked, receipt.contract.source)?;
                (receipt.contract.clone(), Phase::Prepared, None)
            }
            Command::Export(receipt) => {
                Self::check_input(receipt, Phase::Prepared, receipt.contract.target)?;
                (
                    receipt.contract.clone(),
                    Phase::Exported,
                    Some(Phase::Locked),
                )
            }
            Command::Abort { transfer } => {
                let current = self.records.get(transfer).ok_or(Error::Missing)?;
                (
                    current.contract.clone(),
                    Phase::Aborted,
                    Some(Phase::Locked),
                )
            }
            Command::Activate(receipt) => {
                Self::check_input(receipt, Phase::Exported, receipt.contract.source)?;
                (
                    receipt.contract.clone(),
                    Phase::Active,
                    Some(Phase::Prepared),
                )
            }
            Command::Release(receipt) => {
                Self::check_input(receipt, Phase::Aborted, receipt.contract.source)?;
                (
                    receipt.contract.clone(),
                    Phase::Released,
                    Some(Phase::Prepared),
                )
            }
        };
        if contract.source == contract.target || contract.generation == u64::MAX {
            return Err(Error::InvalidContract);
        }
        let expected_domain = match phase {
            Phase::Locked | Phase::Exported | Phase::Aborted => contract.source,
            Phase::Prepared | Phase::Active | Phase::Released => contract.target,
        };
        if domain != expected_domain {
            return Err(Error::WrongDomain);
        }
        match self.records.get(&contract.transfer) {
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
                if self.records.len() >= MAX_TRANSFERS {
                    return Err(Error::Capacity);
                }
                // No second active/prepared transfer for the same asset scope.
                // Terminal generation high-water marks remain for all tombstones.
                for current in self.records.values().filter(|r| {
                    r.contract.asset == contract.asset && r.contract.source == contract.source
                }) {
                    if !matches!(current.phase, Phase::Aborted | Phase::Released)
                        && current.contract.generation >= contract.generation
                    {
                        return Err(Error::AssetBusy);
                    }
                    if matches!(
                        current.phase,
                        Phase::Locked | Phase::Prepared | Phase::Active
                    ) {
                        return Err(Error::AssetBusy);
                    }
                    if current.contract.generation > contract.generation {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        if self.history.len() >= MAX_TRANSFER_EVENTS {
            return Err(Error::Capacity);
        }
        let revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        let receipt = Receipt {
            contract,
            domain,
            phase,
            revision,
        };
        self.records
            .insert(receipt.contract.transfer, receipt.clone());
        self.history.push((command, receipt.clone()));
        self.revision = revision;
        Ok(receipt)
    }

    fn check_input(receipt: &Receipt, phase: Phase, domain: DomainId) -> Result<(), Error> {
        if receipt.domain != domain {
            return Err(Error::WrongDomain);
        }
        if receipt.phase != phase || receipt.revision == 0 {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.history.len() > MAX_TRANSFER_EVENTS || self.records.len() > MAX_TRANSFERS {
            return Err(Error::Capacity);
        }
        let mut rebuilt = Self {
            domain: self.domain,
            ..Self::default()
        };
        for (command, receipt) in &self.history {
            if rebuilt.apply(command.clone())? != *receipt {
                return Err(Error::InvalidHistory);
            }
        }
        if rebuilt != *self {
            return Err(Error::InvalidHistory);
        }
        Ok(())
    }

    pub fn extends_history(&self, previous: &Self) -> bool {
        self.domain == previous.domain && self.history.starts_with(&previous.history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contract() -> Contract {
        Contract {
            transfer: OperationId([1; 16]),
            source: DomainId([2; 32]),
            target: DomainId([3; 32]),
            asset: AssetInstanceId([4; 32]),
            generation: 0,
            beneficiary: IdentityId([5; 32]),
            terms: [6; 32],
            source_configuration: [7; 32],
            target_configuration: [8; 32],
        }
    }
    #[test]
    fn exported_or_aborted_is_unique_and_prepared_never_self_expires() {
        for export_first in [false, true] {
            let c = contract();
            let mut source = Transfers::new(c.source);
            let mut target = Transfers::new(c.target);
            let locked = source.apply(Command::Lock(c.clone())).unwrap();
            let prepared = target.apply(Command::Prepare(locked.clone())).unwrap();
            let before = target.clone();
            // There is deliberately no local-expiry release command.
            assert_eq!(
                target.apply(Command::Abort {
                    transfer: c.transfer
                }),
                Err(Error::WrongDomain)
            );
            assert_eq!(before, target);
            if export_first {
                let exported = source.apply(Command::Export(prepared)).unwrap();
                let before = source.clone();
                assert_eq!(
                    source.apply(Command::Abort {
                        transfer: c.transfer
                    }),
                    Err(Error::WrongPhase)
                );
                assert_eq!(before, source);
                target.apply(Command::Activate(exported.clone())).unwrap();
                assert_eq!(
                    target.apply(Command::Activate(exported)).unwrap().phase,
                    Phase::Active
                );
            } else {
                let aborted = source
                    .apply(Command::Abort {
                        transfer: c.transfer,
                    })
                    .unwrap();
                let before = source.clone();
                assert_eq!(
                    source.apply(Command::Export(prepared)),
                    Err(Error::WrongPhase)
                );
                assert_eq!(before, source);
                target.apply(Command::Release(aborted)).unwrap();
            }
            // A late lock replay yields the original receipt without regressing state.
            let before = target.clone();
            assert_eq!(
                target.apply(Command::Prepare(locked)).unwrap().phase,
                Phase::Prepared
            );
            assert_eq!(before, target);
            source.validate().unwrap();
            target.validate().unwrap();
        }
    }

    #[test]
    fn contracts_wrong_domain_early_activation_and_changed_evidence_are_rejected() {
        let c = contract();
        let mut source = Transfers::new(c.source);
        let mut target = Transfers::new(c.target);
        let locked = source.apply(Command::Lock(c.clone())).unwrap();
        assert_eq!(
            target.apply(Command::Activate(locked.clone())),
            Err(Error::WrongPhase)
        );
        assert_eq!(
            source.apply(Command::Prepare(locked.clone())),
            Err(Error::WrongDomain)
        );
        let prepared = target.apply(Command::Prepare(locked)).unwrap();
        let mut changed = prepared.clone();
        changed.contract.terms = [99; 32];
        let before = source.clone();
        assert_eq!(source.apply(Command::Export(changed)), Err(Error::Conflict));
        assert_eq!(before, source);
        let mut changed = prepared;
        changed.domain = c.source;
        assert_eq!(
            source.apply(Command::Export(changed)),
            Err(Error::WrongDomain)
        );
        let mut collision = c.clone();
        collision.transfer = OperationId([9; 16]);
        assert_eq!(
            source.apply(Command::Lock(collision)),
            Err(Error::AssetBusy)
        );
        let mut collision = c;
        collision.beneficiary = IdentityId([99; 32]);
        assert_eq!(source.apply(Command::Lock(collision)), Err(Error::Conflict));
    }

    #[test]
    fn history_rebuild_rejects_rollback_tamper_and_all_stage_snapshots_are_valid() {
        let c = contract();
        let mut source = Transfers::new(c.source);
        let empty = source.clone();
        let lock = source.apply(Command::Lock(c.clone())).unwrap();
        let mut target = Transfers::new(c.target);
        let prepared = target.apply(Command::Prepare(lock)).unwrap();
        let locked = source.clone();
        source.apply(Command::Export(prepared)).unwrap();
        assert!(source.extends_history(&locked));
        assert!(source.extends_history(&empty));
        assert!(!locked.extends_history(&source));
        let mut broken = source.clone();
        broken.revision += 1;
        assert_eq!(broken.validate(), Err(Error::InvalidHistory));
        for state in [empty, locked, source, target] {
            state.validate().unwrap();
        }
    }

    #[test]
    fn delayed_lock_after_abort_can_prepare_but_only_abort_releases_it() {
        let c = contract();
        let mut source = Transfers::new(c.source);
        let mut target = Transfers::new(c.target);
        let lock = source.apply(Command::Lock(c.clone())).unwrap();
        let aborted = source
            .apply(Command::Abort {
                transfer: c.transfer,
            })
            .unwrap();
        // The network may deliver the old lock after the source cancelled.
        let prepared = target.apply(Command::Prepare(lock)).unwrap();
        assert_eq!(
            source.apply(Command::Export(prepared)),
            Err(Error::WrongPhase)
        );
        assert_eq!(
            target.apply(Command::Activate(aborted.clone())),
            Err(Error::WrongPhase)
        );
        target.apply(Command::Release(aborted)).unwrap();
        assert_eq!(target.get(c.transfer).unwrap().phase, Phase::Released);
        source.validate().unwrap();
        target.validate().unwrap();
    }

    #[test]
    fn aborted_generation_can_retry_with_new_key_and_export_tombstone_blocks_old_generation() {
        let c = contract();
        let mut source = Transfers::new(c.source);
        source.apply(Command::Lock(c.clone())).unwrap();
        source
            .apply(Command::Abort {
                transfer: c.transfer,
            })
            .unwrap();
        let mut retry = c.clone();
        retry.transfer = OperationId([10; 16]);
        let lock = source.apply(Command::Lock(retry.clone())).unwrap();
        let mut target = Transfers::new(c.target);
        let prepared = target.apply(Command::Prepare(lock)).unwrap();
        source.apply(Command::Export(prepared)).unwrap();
        let mut stale = retry;
        stale.transfer = OperationId([11; 16]);
        assert_eq!(source.apply(Command::Lock(stale)), Err(Error::AssetBusy));
        assert_eq!(source.get(c.transfer).unwrap().phase, Phase::Aborted);
        source.validate().unwrap();
    }

    #[test]
    fn all_delivery_sequences_preserve_single_terminal_and_single_usable_side() {
        fn walk(source: Transfers, target: Transfers, c: &Contract, depth: usize, count: &mut u64) {
            *count += 1;
            source.validate().unwrap();
            target.validate().unwrap();
            let s = source.get(c.transfer);
            let t = target.get(c.transfer);
            let source_usable = s.is_none_or(|r| r.phase == Phase::Aborted);
            let target_usable = t.is_some_and(|r| r.phase == Phase::Active);
            assert!(!(source_usable && target_usable));
            if depth == 0 {
                return;
            }
            let mut actions = vec![
                (true, Command::Lock(c.clone())),
                (
                    true,
                    Command::Abort {
                        transfer: c.transfer,
                    },
                ),
            ];
            if let Some(receipt) = s {
                if receipt.phase == Phase::Locked {
                    actions.push((false, Command::Prepare(receipt.clone())));
                }
                if receipt.phase == Phase::Exported {
                    actions.push((false, Command::Activate(receipt.clone())));
                }
                if receipt.phase == Phase::Aborted {
                    actions.push((false, Command::Release(receipt.clone())));
                }
            }
            if let Some(receipt) = t {
                if receipt.phase == Phase::Prepared {
                    actions.push((true, Command::Export(receipt.clone())));
                }
            }
            for (to_source, action) in actions {
                let mut a = source.clone();
                let mut b = target.clone();
                let result = if to_source {
                    a.apply(action)
                } else {
                    b.apply(action)
                };
                if result.is_ok() {
                    walk(a, b, c, depth - 1, count);
                }
            }
        }
        let c = contract();
        let mut count = 0;
        walk(
            Transfers::new(c.source),
            Transfers::new(c.target),
            &c,
            8,
            &mut count,
        );
        assert!(count > 100);
    }
}
