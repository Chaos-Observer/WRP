//! One job per admitted decision. The host checks actor, domain, user
//! authorization, fresh time and worker enrollment before proposing entries.
//! Only a bounded, side-effect-free computation can be retried on lease loss.
use crate::{asset_instance::DomainId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};

pub const MAX_ATTEMPTS: usize = 8;
pub const MAX_ENTRIES: usize = MAX_ATTEMPTS + 2;
pub const MAX_LEASE_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobKey {
    pub domain: DomainId,
    pub job: OperationId,
    /// Binds the complete upstream decision, including account, delegation,
    /// action body, task, executor and operation. It is not proof by itself.
    pub decision: [u8; 32],
}

/// Fixed-price attempts on two pre-enrolled workers. A claim consumes its
/// entire allowance even if the worker vanishes. No implicit refunds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub owner: IdentityId,
    pub coordinator: IdentityId,
    pub workers: [IdentityId; 2],
    pub seed: u32,
    pub budget: u64,
    pub per_attempt: u64,
    pub lease_secs: u64,
    pub deadline: u64,
}

impl Offer {
    pub fn valid_at(&self, now: u64) -> bool {
        self.owner.0 != [0; 32]
            && self.coordinator.0 != [0; 32]
            && self.owner != self.coordinator
            && self.workers[0] < self.workers[1]
            && self
                .workers
                .iter()
                .all(|w| w.0 != [0; 32] && *w != self.owner && *w != self.coordinator)
            && self.per_attempt > 0
            && self.per_attempt <= self.budget
            && (1..=MAX_LEASE_SECS).contains(&self.lease_secs)
            && now > 0
            && now < self.deadline
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Submit(Offer),
    Claim {
        expected: u64,
    },
    Report {
        attempt: OperationId,
        manifest: [u8; 32],
    },
    Cancel {
        expected: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub key: JobKey,
    pub actor: IdentityId,
    pub operation: OperationId,
    /// Monotone, authority-supplied admission time in seconds.
    pub at: u64,
    pub command: Command,
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("compute entry")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub worker: IdentityId,
    pub operation: OperationId,
    pub until: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Stage {
    Available,
    Leased(Attempt),
    Accepted {
        attempt: Attempt,
        manifest: [u8; 32],
    },
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub revision: u64,
    pub stage: Stage,
    pub spent: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    Invalid,
    WrongJob,
    Conflict,
    Stale,
    Unauthorized,
    Leased,
    Closed,
    Expired,
    Exhausted,
    WrongAttempt,
    InvalidResult,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Recorded { receipt: Receipt, replayed: bool },
    Refused(Refusal),
    Noop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Job {
    entries: Vec<Entry>,
    receipts: Vec<Receipt>,
}

impl Job {
    pub fn history(&self) -> &[Entry] {
        &self.entries
    }

    pub fn offer(&self) -> Option<(JobKey, Offer)> {
        let first = self.entries.first()?;
        let Command::Submit(offer) = first.command else {
            return None;
        };
        Some((first.key, offer))
    }

    /// The caller must enforce the read barrier and disclosure policy.
    pub fn current(&self) -> Option<Receipt> {
        self.receipts.last().copied()
    }

    /// Duplicate submission returns the old receipt. To actually start work
    /// check the current grant and this current view, never an old receipt.
    pub fn active_attempt(&self, actor: IdentityId, op: OperationId, now: u64) -> Option<Offer> {
        let Stage::Leased(a) = self.current()?.stage else {
            return None;
        };
        if (actor, op) != (a.worker, a.operation) || now < self.entries.last()?.at || now >= a.until
        {
            return None;
        }
        Some(self.offer()?.1)
    }

    /// Verification is part of the application profile and must be deterministic.
    /// No worker can select the verifier, send its own clock or authorize retries.
    pub fn apply(&mut self, entry: Entry, verify: impl FnOnce(u32, [u8; 32]) -> bool) -> Reply {
        use Refusal::*;
        if entry.key.domain.0 == [0; 32]
            || entry.key.job.0 == [0; 16]
            || entry.key.decision == [0; 32]
            || entry.operation.0 == [0; 16]
            || entry.actor.0 == [0; 32]
            || entry.at == 0
        {
            return Reply::Refused(Invalid);
        }
        if let Some((key, _)) = self.offer() {
            if entry.key != key {
                return Reply::Refused(WrongJob);
            }
            if let Some(i) = self
                .entries
                .iter()
                .position(|old| (old.actor, old.operation) == (entry.actor, entry.operation))
            {
                return if self.entries[i].command == entry.command {
                    Reply::Recorded {
                        receipt: self.receipts[i],
                        replayed: true,
                    }
                } else {
                    Reply::Refused(Conflict)
                };
            }
        }
        let receipt = match self.next(entry, verify) {
            Ok(receipt) => receipt,
            Err(e) => return Reply::Refused(e),
        };
        self.entries.push(entry);
        self.receipts.push(receipt);
        Reply::Recorded {
            receipt,
            replayed: false,
        }
    }

    fn next(
        &self,
        entry: Entry,
        verify: impl FnOnce(u32, [u8; 32]) -> bool,
    ) -> Result<Receipt, Refusal> {
        use Refusal::*;
        let Some((_, offer)) = self.offer() else {
            let Command::Submit(offer) = entry.command else {
                return Err(WrongJob);
            };
            if entry.actor != offer.coordinator {
                return Err(Unauthorized);
            }
            if entry.operation != entry.key.job || !offer.valid_at(entry.at) {
                return Err(Invalid);
            }
            return Ok(Receipt {
                revision: 1,
                stage: Stage::Available,
                spent: 0,
            });
        };
        let old = self.current().ok_or(Invalid)?;
        if entry.at < self.entries.last().ok_or(Invalid)?.at {
            return Err(Stale);
        }
        if matches!(old.stage, Stage::Accepted { .. } | Stage::Cancelled) {
            return Err(Closed);
        }
        let mut spent = old.spent;
        let stage = match entry.command {
            Command::Submit(_) => return Err(Conflict),
            Command::Claim { expected } => {
                if !offer.workers.contains(&entry.actor) {
                    return Err(Unauthorized);
                }
                if entry.at >= offer.deadline {
                    return Err(Expired);
                }
                if expected != old.revision {
                    return Err(Stale);
                }
                if matches!(old.stage,Stage::Leased(a) if entry.at < a.until) {
                    return Err(Leased);
                }
                // Reserve the last history slot for a result or cancellation.
                if self.entries.len() >= MAX_ENTRIES - 1 {
                    return Err(Exhausted);
                }
                spent = spent
                    .checked_add(offer.per_attempt)
                    .filter(|n| *n <= offer.budget)
                    .ok_or(Exhausted)?;
                Stage::Leased(Attempt {
                    worker: entry.actor,
                    operation: entry.operation,
                    until: entry
                        .at
                        .saturating_add(offer.lease_secs)
                        .min(offer.deadline),
                })
            }
            Command::Report { attempt, manifest } => {
                let Stage::Leased(a) = old.stage else {
                    return Err(WrongAttempt);
                };
                if a.operation != attempt || a.worker != entry.actor {
                    return Err(WrongAttempt);
                }
                if entry.at >= a.until {
                    return Err(Expired);
                }
                if manifest == [0; 32] || !verify(offer.seed, manifest) {
                    return Err(InvalidResult);
                }
                Stage::Accepted {
                    attempt: a,
                    manifest,
                }
            }
            Command::Cancel { expected } => {
                if entry.actor != offer.owner && entry.actor != offer.coordinator {
                    return Err(Unauthorized);
                }
                if expected != old.revision {
                    return Err(Stale);
                }
                Stage::Cancelled
            }
        };
        Ok(Receipt {
            revision: old.revision + 1,
            stage,
            spent,
        })
    }
}
