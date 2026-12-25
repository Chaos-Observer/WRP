//! Candidate logical operation references. Profiles select the exact opaque
//! identifiers. Do not build authority, wire encodings or signatures from JSON.
use crate::IdentityId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRef {
    pub profile: String,
    pub domain: String,
    pub subject: String,
    pub stream: String,
    pub key: String,
    pub body_ref: String,
}

impl OperationRef {
    /// Address used to find conflicts as well as replays. Matching an address
    /// alone does not imply identical bodies, authorization or a decision.
    pub fn address(&self) -> [&str; 5] {
        [
            &self.profile,
            &self.domain,
            &self.subject,
            &self.stream,
            &self.key,
        ]
    }

    pub fn bounded(&self) -> bool {
        self.address()
            .into_iter()
            .chain([self.body_ref.as_str()])
            .all(|s| !s.is_empty() && s.len() <= 4096 && s.chars().count() <= 1024)
    }
}

/// One predetermined effect of a committed decision. The ordinal is assigned
/// by the original decision, never chosen by a retrying client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    pub operation: OperationRef,
    pub ordinal: u32,
    pub executor: IdentityId,
    pub decision_ref: [u8; 32],
    pub intent_ref: [u8; 32],
}

impl Effect {
    pub fn bounded(&self) -> bool {
        self.operation.bounded()
            && self.executor.0 != [0; 32]
            && self.decision_ref != [0; 32]
            && self.intent_ref != [0; 32]
    }
}

/// A definite negative answer requires affirmative evidence. Timeout,
/// cancellation and 'not found' must never be mapped to Failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectOutcome {
    Succeeded,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectReceipt {
    pub outcome: EffectOutcome,
    /// Reference to verified executor material binding the complete effect,
    /// outcome and result. The reference alone is not proof.
    pub result_ref: [u8; 32],
}
