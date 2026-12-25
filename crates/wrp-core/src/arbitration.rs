//! Optional, bounded single-case arbitration. The host verifies the mandate,
//! actors, disclosure authority and original decision before submitting entries.
//! Only opaque evidence references enter the log. This is never an asset ledger.
use crate::{asset_instance::DomainId, IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ENTRIES: usize = 96;
const EVIDENCE_PER_PARTY_PER_ROUND: usize = 8;
const PANEL: usize = 3;
const THRESHOLD: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub case: OperationId,
    pub review_domain: DomainId,
    pub target_domain: DomainId,
    pub procedure: [u8; 32],
    pub original_decision: [u8; 32],
}

/// Trusted genesis only. The procedure reference binds all agreed terms,
/// including remedy units, the disclosure policy and the two independent panels.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mandate {
    pub scope: Scope,
    pub parties: [IdentityId; 2],
    pub first_panel: [IdentityId; PANEL],
    pub appeal_panel: [IdentityId; PANEL],
    pub max_units: u64,
}

impl Mandate {
    fn valid(&self) -> bool {
        let all: BTreeSet<_> = self
            .parties
            .iter()
            .chain(&self.first_panel)
            .chain(&self.appeal_panel)
            .copied()
            .collect();
        all.len() == 2 + 2 * PANEL
            && !all.contains(&IdentityId([0; 32]))
            && self.scope.case.0 != [0; 16]
            && self.scope.review_domain.0 != [0; 32]
            && self.scope.target_domain.0 != [0; 32]
            && self.scope.procedure != [0; 32]
            && self.scope.original_decision != [0; 32]
            && self.max_units > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Disclosure {
    PartiesAndPanel,
    SubmitterAndPanel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Remedy {
    Dismiss,
    Compensation { beneficiary: IdentityId, units: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Action {
    Consent,
    SubmitEvidence {
        reference: [u8; 32],
        disclosure: Disclosure,
    },
    Recuse,
    Vote(Remedy),
    Accept,
    Appeal,
    ProposeRepair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub scope: Scope,
    pub actor: IdentityId,
    pub operation: OperationId,
    pub expected_revision: u64,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Entry {
    Register(Mandate),
    Submit(Intent),
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("arbitration entry")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Stage {
    AwaitingConsent,
    Review,
    Provisional(Remedy),
    Final(Remedy),
}

/// The target must authenticate the final receipt and independently enforce
/// its spending policy. The same disputed decision cannot be paid twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepairProposal {
    pub scope: Scope,
    pub revision: u64,
    pub beneficiary: IdentityId,
    pub units: u64,
}

/// Stable target-side deduplication key for this single-remedy profile.
/// Different case numbers or a different review domain do not mint new rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepairKey {
    pub target_domain: DomainId,
    pub original_decision: [u8; 32],
}

impl RepairProposal {
    /// Structural checks only. Supply the locally accepted mandate, the target
    /// itself and an authenticated final receipt. The target must persist this
    /// key atomically with its own decision and compare duplicate bodies.
    pub fn check_target(
        &self,
        target: DomainId,
        approved: &Mandate,
        verified: &Receipt,
    ) -> Result<RepairKey, Refusal> {
        if !approved.valid() || self.scope != approved.scope || target != self.scope.target_domain {
            return Err(Refusal::Jurisdiction);
        }
        if self.units == 0
            || self.units > approved.max_units
            || !approved.parties.contains(&self.beneficiary)
        {
            return Err(Refusal::OutsideRemedy);
        }
        let remedy = Remedy::Compensation {
            beneficiary: self.beneficiary,
            units: self.units,
        };
        if verified.stage != Stage::Final(remedy)
            || self.revision == 0
            || self.revision > MAX_ENTRIES as u64
            || verified.revision != self.revision
            || verified.proposal != Some(*self)
        {
            return Err(Refusal::Conflict);
        }
        Ok(RepairKey {
            target_domain: target,
            original_decision: self.scope.original_decision,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub revision: u64,
    pub stage: Stage,
    pub appeal: bool,
    pub proposal: Option<RepairProposal>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    Jurisdiction,
    Conflict,
    Unauthorized,
    Stale,
    WrongStage,
    InvalidEvidence,
    OutsideRemedy,
    Capacity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Recorded {
        receipt: Box<Receipt>,
        replayed: bool,
    },
    Refused(Refusal),
    Noop,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Evidence {
    reference: [u8; 32],
    author: IdentityId,
    disclosure: Disclosure,
    appeal: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Review {
    mandate: Mandate,
    stage: Stage,
    appeal: bool,
    consent: BTreeSet<IdentityId>,
    evidence: Vec<Evidence>,
    recused: BTreeSet<IdentityId>,
    votes: BTreeMap<IdentityId, Remedy>,
    accepted: BTreeSet<IdentityId>,
    proposal: Option<RepairProposal>,
}

impl Review {
    fn new(mandate: Mandate) -> Self {
        Self {
            mandate,
            stage: Stage::AwaitingConsent,
            appeal: false,
            consent: BTreeSet::new(),
            evidence: Vec::new(),
            recused: BTreeSet::new(),
            votes: BTreeMap::new(),
            accepted: BTreeSet::new(),
            proposal: None,
        }
    }

    fn eligible(&self, actor: IdentityId) -> bool {
        let panel = if self.appeal {
            &self.mandate.appeal_panel
        } else {
            &self.mandate.first_panel
        };
        panel.contains(&actor) && !self.recused.contains(&actor)
    }

    fn apply(&mut self, intent: Intent, next: u64) -> Result<(), Refusal> {
        use Refusal::*;
        let actor = intent.actor;
        let party = self.mandate.parties.contains(&actor);
        match (self.stage, intent.action) {
            (Stage::AwaitingConsent, Action::Consent) => {
                if !party {
                    return Err(Unauthorized);
                }
                if !self.consent.insert(actor) {
                    return Err(Conflict);
                }
                if self.consent.len() == self.mandate.parties.len() {
                    self.stage = Stage::Review;
                }
            }
            (
                Stage::Review,
                Action::SubmitEvidence {
                    reference,
                    disclosure,
                },
            ) => {
                if !party {
                    return Err(Unauthorized);
                }
                if !self.votes.is_empty() {
                    return Err(WrongStage);
                }
                if reference == [0; 32] || self.evidence.iter().any(|e| e.reference == reference) {
                    return Err(InvalidEvidence);
                }
                if self
                    .evidence
                    .iter()
                    .filter(|e| e.author == actor && e.appeal == self.appeal)
                    .count()
                    >= EVIDENCE_PER_PARTY_PER_ROUND
                {
                    return Err(Capacity);
                }
                self.evidence.push(Evidence {
                    reference,
                    disclosure,
                    author: actor,
                    appeal: self.appeal,
                });
            }
            (Stage::Review, Action::Recuse) => {
                if !self.eligible(actor) {
                    return Err(Unauthorized);
                }
                self.recused.insert(actor);
                self.votes.remove(&actor);
            }
            (Stage::Review, Action::Vote(remedy)) => {
                if !self.eligible(actor) {
                    return Err(Unauthorized);
                }
                if self.evidence.is_empty() {
                    return Err(InvalidEvidence);
                }
                if self.votes.contains_key(&actor) {
                    return Err(Conflict);
                }
                if let Remedy::Compensation { beneficiary, units } = remedy {
                    if !self.mandate.parties.contains(&beneficiary)
                        || units == 0
                        || units > self.mandate.max_units
                    {
                        return Err(OutsideRemedy);
                    }
                }
                self.votes.insert(actor, remedy);
                // Recusal never changes the denominator or lowers the threshold.
                if self
                    .votes
                    .values()
                    .filter(|&&choice| choice == remedy)
                    .count()
                    >= THRESHOLD
                {
                    self.stage = if self.appeal {
                        Stage::Final(remedy)
                    } else {
                        Stage::Provisional(remedy)
                    };
                }
            }
            (Stage::Provisional(remedy), Action::Accept) => {
                if !party {
                    return Err(Unauthorized);
                }
                if !self.accepted.insert(actor) {
                    return Err(Conflict);
                }
                if self.accepted.len() == self.mandate.parties.len() {
                    self.stage = Stage::Final(remedy);
                }
            }
            (Stage::Provisional(_), Action::Appeal) => {
                if !party || self.accepted.contains(&actor) {
                    return Err(Unauthorized);
                }
                self.appeal = true;
                self.votes.clear();
                self.accepted.clear();
                self.stage = Stage::Review;
            }
            (Stage::Final(Remedy::Compensation { beneficiary, units }), Action::ProposeRepair) => {
                if actor != beneficiary {
                    return Err(Unauthorized);
                }
                if self.proposal.is_some() {
                    return Err(Conflict);
                }
                self.proposal = Some(RepairProposal {
                    scope: self.mandate.scope,
                    revision: next,
                    beneficiary,
                    units,
                });
            }
            _ => return Err(WrongStage),
        }
        Ok(())
    }
}

/// One case per explicitly configured application instance. Accepted commands
/// alone enter the bounded history. A rejected attempt never changes a case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaseFile {
    review: Option<Review>,
    history: Vec<Entry>,
    receipts: BTreeMap<(IdentityId, OperationId), (Intent, Receipt)>,
}

impl CaseFile {
    /// Trusted storage adapter only. Use visible_evidence for client disclosure.
    pub fn history(&self) -> &[Entry] {
        &self.history
    }

    pub fn visible_evidence(&self, actor: IdentityId) -> Result<Vec<[u8; 32]>, Refusal> {
        let state = self.review.as_ref().ok_or(Refusal::Jurisdiction)?;
        let panel = state.eligible(actor);
        if !panel && !state.mandate.parties.contains(&actor) {
            return Err(Refusal::Unauthorized);
        }
        Ok(state
            .evidence
            .iter()
            .filter(|item| {
                panel || item.author == actor || item.disclosure == Disclosure::PartiesAndPanel
            })
            .map(|e| e.reference)
            .collect())
    }

    pub fn apply(&mut self, entry: Entry) -> Reply {
        match self.record(entry) {
            Ok((receipt, replayed)) => Reply::Recorded {
                receipt: Box::new(receipt),
                replayed,
            },
            Err(reason) => Reply::Refused(reason),
        }
    }

    fn record(&mut self, entry: Entry) -> Result<(Receipt, bool), Refusal> {
        let next = self.history.len() as u64 + 1;
        let state = match entry {
            Entry::Register(mandate) => {
                if !mandate.valid() {
                    return Err(Refusal::Jurisdiction);
                }
                if let Some(state) = &self.review {
                    if state.mandate != mandate {
                        return Err(Refusal::Jurisdiction);
                    }
                    return Ok((
                        Receipt {
                            revision: 1,
                            stage: Stage::AwaitingConsent,
                            appeal: false,
                            proposal: None,
                        },
                        true,
                    ));
                }
                self.review.insert(Review::new(mandate))
            }
            Entry::Submit(intent) => {
                let state = self.review.as_mut().ok_or(Refusal::Jurisdiction)?;
                if state.mandate.scope != intent.scope || intent.operation.0 == [0; 16] {
                    return Err(Refusal::Jurisdiction);
                }
                if let Some((original, receipt)) =
                    self.receipts.get(&(intent.actor, intent.operation))
                {
                    return if original == &intent {
                        Ok((*receipt, true))
                    } else {
                        Err(Refusal::Conflict)
                    };
                }
                if intent.expected_revision != next - 1 {
                    return Err(Refusal::Stale);
                }
                if self.history.len() >= MAX_ENTRIES {
                    return Err(Refusal::Capacity);
                }
                state.apply(intent, next)?;
                state
            }
        };
        let receipt = Receipt {
            revision: next,
            stage: state.stage,
            appeal: state.appeal,
            proposal: state.proposal,
        };
        self.history.push(entry);
        if let Entry::Submit(intent) = entry {
            self.receipts
                .insert((intent.actor, intent.operation), (intent, receipt));
        }
        Ok((receipt, false))
    }
}
