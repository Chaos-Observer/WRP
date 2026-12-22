//! Bounded asset application for trusted static-voter experiments.
//! A future user service must authenticate actors and restrict Initialize to
//! governance. This module exposes no user listener or cross-domain transfer.
use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};
use wrp_core::{
    ApplyError, Command, Decision, IdentityId, Intent, ItemName, OperationId, Position, WorldState,
};

pub const MAX_ASSET_STATE_BYTES: usize = 384 * 1024;
pub const MAX_ASSET_OPERATIONS: usize = 4096;
pub const MAX_ISSUERS: usize = 64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Assets;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Proposal {
    /// Internal governance action. No public service may expose this as a user command.
    Initialize {
        issuers: Vec<IdentityId>,
    },
    Submit {
        actor: IdentityId,
        intent: Intent,
    },
}
impl std::fmt::Display for Proposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Initialize { .. } => "asset initialize",
            Self::Submit { .. } => "asset submit",
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Error {
    NotInitialized,
    AlreadyInitialized,
    InvalidIssuers,
    Forbidden,
    KeyConflict,
    Stale { expected: u64, actual: u64 },
    ZeroQuantity,
    InvalidItemName,
    InsufficientAvailable,
    QuantityOverflow,
    Capacity,
    RevisionExhausted,
    InvariantViolation,
}
impl From<ApplyError> for Error {
    fn from(value: ApplyError) -> Self {
        match value {
            ApplyError::StaleRevision { expected, actual } => Self::Stale { expected, actual },
            ApplyError::OperationIdConflict => Self::KeyConflict,
            ApplyError::ZeroQuantity => Self::ZeroQuantity,
            ApplyError::InvalidItemName => Self::InvalidItemName,
            ApplyError::InsufficientAvailable => Self::InsufficientAvailable,
            ApplyError::QuantityOverflow => Self::QuantityOverflow,
            ApplyError::StateLimit | ApplyError::OperationHistoryLimit => Self::Capacity,
            ApplyError::RevisionExhausted => Self::RevisionExhausted,
            ApplyError::InvariantViolation => Self::InvariantViolation,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Initialized { replayed: bool },
    Applied(Decision),
    Rejected(Error),
    Noop,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    actor: IdentityId,
    intent: Intent,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AssetState {
    issuers: Option<Vec<IdentityId>>,
    ledger: WorldState,
    history: Vec<Record>,
    accepted: BTreeMap<OperationId, (IdentityId, Decision)>,
}
impl AssetState {
    pub fn revision(&self) -> u64 {
        self.ledger.revision()
    }
    pub fn issuers(&self) -> Option<&[IdentityId]> {
        self.issuers.as_deref()
    }
    pub fn position(&self, item: &ItemName, actor: IdentityId) -> Position {
        self.ledger.position(item, actor)
    }
    pub(crate) fn positions_for(
        &self,
        owner: IdentityId,
    ) -> impl Iterator<Item = (&ItemName, Position)> {
        self.ledger.positions_for(owner)
    }
    pub fn total_supply(&self, item: &ItemName) -> Result<u64, Error> {
        self.ledger.total_supply(item).map_err(Into::into)
    }
    /// Host must authenticate the actor before invoking this actor-scoped lookup.
    pub fn lookup(&self, actor: IdentityId, operation: OperationId) -> Option<Decision> {
        self.accepted
            .get(&operation)
            .filter(|(owner, _)| *owner == actor)
            .map(|(_, decision)| decision.clone())
    }
    /// A read barrier is required at the service boundary. Hide other actors'
    /// keys even when the caller guesses an exact intent or changes its fields.
    pub fn lookup_intent(
        &self,
        actor: IdentityId,
        intent: &Intent,
    ) -> Result<Option<Decision>, Error> {
        if self
            .accepted
            .get(&intent.operation)
            .is_none_or(|(owner, _)| *owner != actor)
        {
            return Ok(None);
        }
        self.ledger.lookup_intent(intent).map_err(Into::into)
    }

    fn initialize(&mut self, mut issuers: Vec<IdentityId>) -> Result<bool, Error> {
        if issuers.is_empty() || issuers.len() > MAX_ISSUERS {
            return Err(Error::InvalidIssuers);
        }
        issuers.sort();
        if issuers.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::InvalidIssuers);
        }
        if let Some(previous) = &self.issuers {
            return if *previous == issuers {
                Ok(true)
            } else {
                Err(Error::AlreadyInitialized)
            };
        }
        self.issuers = Some(issuers);
        Ok(false)
    }
    fn submit(&mut self, actor: IdentityId, intent: Intent) -> Result<Decision, Error> {
        let issuers = self.issuers.as_ref().ok_or(Error::NotInitialized)?;
        let authorized = match &intent.command {
            Command::Issue { .. } => issuers.binary_search(&actor).is_ok(),
            Command::Transfer { from, .. } => *from == actor,
            Command::Reserve { owner, .. } | Command::Release { owner, .. } => *owner == actor,
        };
        if !authorized {
            return Err(Error::Forbidden);
        }
        // Keys are globally unique within this alpha asset domain. Cross-actor
        // reuse must never return another actor's accepted decision.
        if self
            .accepted
            .get(&intent.operation)
            .is_some_and(|(owner, _)| *owner != actor)
        {
            return Err(Error::KeyConflict);
        }
        let replay = self.accepted.contains_key(&intent.operation);
        if !replay && self.history.len() >= MAX_ASSET_OPERATIONS {
            return Err(Error::Capacity);
        }
        let decision = self.ledger.apply(intent.clone()).map_err(Error::from)?;
        if !decision.replayed {
            self.accepted
                .insert(intent.operation, (actor, decision.clone()));
            self.history.push(Record { actor, intent });
        }
        Ok(decision)
    }
}
impl Application for Assets {
    type State = AssetState;
    type Request = Proposal;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x57525234;
    const PROFILE: &'static str = "wrp-assets-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-assets-raft-quic-alpha/1";
    fn apply(state: &mut AssetState, request: Proposal) -> Reply {
        let mut candidate = state.clone();
        let response = match request {
            Proposal::Initialize { issuers } => candidate
                .initialize(issuers)
                .map(|replayed| Reply::Initialized { replayed }),
            Proposal::Submit { actor, intent } => {
                candidate.submit(actor, intent).map(Reply::Applied)
            }
        };
        match response {
            Err(error) => Reply::Rejected(error),
            Ok(response) => {
                if Self::encode(&candidate).is_err() {
                    return Reply::Rejected(Error::Capacity);
                }
                *state = candidate;
                response
            }
        }
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &AssetState) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(&(Self::PROFILE, &state.issuers, &state.history))
            .map_err(|_| invalid("asset encoding"))?;
        if bytes.len() > MAX_ASSET_STATE_BYTES {
            return Err(invalid("asset checkpoint budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<AssetState> {
        if bytes.len() > MAX_ASSET_STATE_BYTES {
            return Err(invalid("asset checkpoint budget"));
        }
        type Checkpoint = (String, Option<Vec<IdentityId>>, Vec<Record>);
        let ((profile, issuers, history), rest) = postcard::take_from_bytes::<Checkpoint>(bytes)
            .map_err(|_| invalid("asset encoding"))?;
        if !rest.is_empty() || profile != Self::PROFILE || history.len() > MAX_ASSET_OPERATIONS {
            return Err(invalid("asset profile or history bounds"));
        }
        let mut state = AssetState::default();
        if let Some(issuers) = issuers {
            state
                .initialize(issuers)
                .map_err(|_| invalid("asset issuer configuration"))?;
        }
        for record in history {
            let decision = state
                .submit(record.actor, record.intent)
                .map_err(|_| invalid("asset history"))?;
            if decision.replayed {
                return Err(invalid("duplicate asset history"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical asset checkpoint"));
        }
        Ok(state)
    }
    fn extends_history(state: &AssetState, previous: &AssetState) -> bool {
        (previous.issuers.is_none() || previous.issuers == state.issuers)
            && state.history.starts_with(&previous.history)
    }
}

#[cfg(test)]
mod tests;
