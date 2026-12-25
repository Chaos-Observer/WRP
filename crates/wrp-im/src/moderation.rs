//! Bounded abuse-report and moderation lifecycle for IM and community hosts.
//!
//! Reports carry a digest of private evidence instead of cleartext. The
//! authenticated host decides who may submit, acknowledge and resolve a report
//! and persists every decision in its domain log.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wrp_core::{account::AccountId, IdentityId, OperationId};

pub const MAX_REPORTS: usize = 16_384;
pub const MAX_REASON_BYTES: usize = 192;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReportCategory {
    Spam,
    Harassment,
    Safety,
    Impersonation,
    Copyright,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReportStatus {
    Open,
    Acknowledged,
    Resolved,
    Dismissed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub report: OperationId,
    pub reporter: AccountId,
    pub target: AccountId,
    pub evidence_digest: [u8; 32],
    pub category: ReportCategory,
    pub submitted_at_unix: u64,
    pub summary: String,
    pub status: ReportStatus,
    pub moderator: Option<IdentityId>,
    pub resolution: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Submit {
        report: Report,
    },
    Acknowledge {
        report: OperationId,
    },
    Resolve {
        report: OperationId,
        resolution: String,
    },
    Dismiss {
        report: OperationId,
        reason: String,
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
    Submitted,
    Acknowledged,
    Resolved,
    Dismissed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub operation: OperationId,
    pub revision: u64,
    pub outcome: Outcome,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    InvalidOperation,
    InvalidReport,
    NotModerator,
    NotReporter,
    Missing,
    InvalidTransition,
    StaleRevision,
    Conflict,
    Capacity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Applied {
    actor: IdentityId,
    intent: Intent,
    decision: Decision,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationState {
    revision: u64,
    moderators: Vec<IdentityId>,
    reports: BTreeMap<OperationId, Report>,
    operations: BTreeMap<OperationId, Applied>,
}

impl ModerationState {
    pub fn new(moderators: Vec<IdentityId>) -> Result<Self, Error> {
        if moderators.is_empty()
            || moderators.iter().any(|id| id.0 == [0; 32])
            || moderators.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::NotModerator);
        }
        Ok(Self {
            revision: 0,
            moderators,
            reports: BTreeMap::new(),
            operations: BTreeMap::new(),
        })
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn report(&self, id: OperationId) -> Option<&Report> {
        self.reports.get(&id)
    }
    pub fn is_moderator(&self, actor: IdentityId) -> bool {
        self.moderators.binary_search(&actor).is_ok()
    }
    pub fn apply(&mut self, actor: IdentityId, intent: Intent) -> Result<Decision, Error> {
        if let Some(old) = self.operations.get(&intent.operation) {
            if old.actor == actor && old.intent == intent {
                let mut replayed = old.decision;
                replayed.replayed = true;
                return Ok(replayed);
            }
            return Err(Error::Conflict);
        }
        if actor.0 == [0; 32] || intent.operation.0 == [0; 16] {
            return Err(Error::InvalidOperation);
        }
        if intent.expected_revision != self.revision {
            return Err(Error::StaleRevision);
        }
        if self.operations.len() >= MAX_REPORTS * 4
            || (self.reports.len() >= MAX_REPORTS
                && !matches!(intent.command, Command::Submit { .. }))
        {
            return Err(Error::Capacity);
        }
        let outcome = match &intent.command {
            Command::Submit { report } => {
                if actor != IdentityId(report.reporter.0)
                    || self.reports.contains_key(&report.report)
                {
                    return Err(Error::NotReporter);
                }
                validate_report(report)?;
                self.reports.insert(report.report, report.clone());
                Outcome::Submitted
            }
            Command::Acknowledge { report } => {
                self.moderate(actor, *report, None, ReportStatus::Acknowledged)?;
                Outcome::Acknowledged
            }
            Command::Resolve { report, resolution } => {
                self.moderate(actor, *report, Some(resolution), ReportStatus::Resolved)?;
                Outcome::Resolved
            }
            Command::Dismiss { report, reason } => {
                self.moderate(actor, *report, Some(reason), ReportStatus::Dismissed)?;
                Outcome::Dismissed
            }
        };
        self.revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        let decision = Decision {
            operation: intent.operation,
            revision: self.revision,
            outcome,
            replayed: false,
        };
        self.operations.insert(
            intent.operation,
            Applied {
                actor,
                intent,
                decision,
            },
        );
        Ok(decision)
    }
    fn moderate(
        &mut self,
        actor: IdentityId,
        report: OperationId,
        resolution: Option<&String>,
        status: ReportStatus,
    ) -> Result<(), Error> {
        if !self.is_moderator(actor) {
            return Err(Error::NotModerator);
        }
        let row = self.reports.get_mut(&report).ok_or(Error::Missing)?;
        if !matches!(
            (row.status, status),
            (ReportStatus::Open, ReportStatus::Acknowledged)
                | (ReportStatus::Acknowledged, ReportStatus::Resolved)
                | (ReportStatus::Acknowledged, ReportStatus::Dismissed)
        ) {
            return Err(Error::InvalidTransition);
        }
        if let Some(value) = resolution {
            validate_text(value)?;
            row.resolution = Some(value.clone());
        }
        row.status = status;
        row.moderator = Some(actor);
        Ok(())
    }
}

fn validate_text(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || value.len() > MAX_REASON_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        Err(Error::InvalidReport)
    } else {
        Ok(())
    }
}
fn validate_report(report: &Report) -> Result<(), Error> {
    if report.report.0 == [0; 16]
        || report.reporter.0 == [0; 32]
        || report.target.0 == [0; 32]
        || report.reporter == report.target
        || report.evidence_digest == [0; 32]
        || report.submitted_at_unix == 0
        || report.status != ReportStatus::Open
        || report.moderator.is_some()
        || report.resolution.is_some()
    {
        return Err(Error::InvalidReport);
    }
    validate_text(&report.summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn account(v: u8) -> AccountId {
        AccountId([v; 32])
    }
    fn id(v: u8) -> IdentityId {
        IdentityId([v; 32])
    }
    fn op(v: u8) -> OperationId {
        OperationId([v; 16])
    }
    fn report() -> Report {
        Report {
            report: op(1),
            reporter: account(1),
            target: account(2),
            evidence_digest: [3; 32],
            category: ReportCategory::Harassment,
            submitted_at_unix: 10,
            summary: "abuse".into(),
            status: ReportStatus::Open,
            moderator: None,
            resolution: None,
        }
    }
    fn intent(n: u8, revision: u64, command: Command) -> Intent {
        Intent {
            operation: op(n),
            expected_revision: revision,
            command,
        }
    }
    #[test]
    fn report_lifecycle_is_actor_bound_and_idempotent() {
        let mut state = ModerationState::new(vec![id(9)]).unwrap();
        let submit = intent(10, 0, Command::Submit { report: report() });
        let first = state.apply(id(1), submit.clone()).unwrap();
        assert!(state.apply(id(1), submit).unwrap().replayed);
        assert_eq!(first.outcome, Outcome::Submitted);
        state
            .apply(id(9), intent(11, 1, Command::Acknowledge { report: op(1) }))
            .unwrap();
        state
            .apply(
                id(9),
                intent(
                    12,
                    2,
                    Command::Resolve {
                        report: op(1),
                        resolution: "actioned".into(),
                    },
                ),
            )
            .unwrap();
        assert_eq!(state.report(op(1)).unwrap().status, ReportStatus::Resolved);
    }
    #[test]
    fn unauthorized_or_stale_moderation_does_not_mutate_state() {
        let mut state = ModerationState::new(vec![id(9)]).unwrap();
        state
            .apply(id(1), intent(10, 0, Command::Submit { report: report() }))
            .unwrap();
        let before = state.clone();
        assert_eq!(
            state.apply(id(8), intent(11, 1, Command::Acknowledge { report: op(1) })),
            Err(Error::NotModerator)
        );
        assert_eq!(state, before);
        assert_eq!(
            state.apply(id(9), intent(12, 0, Command::Acknowledge { report: op(1) })),
            Err(Error::StaleRevision)
        );
        assert_eq!(state, before);
    }
}
