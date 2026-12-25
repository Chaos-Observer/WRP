//! The outer profile binds a client to its chosen directory group. The
//! inner envelope stays identical to the transport-neutral service profile.
use super::{account, role, PROFILE};
use serde::{Deserialize, Serialize};
use wrp_core::{
    account::AccountId,
    account_directory::lifecycle::{Intent as LifecycleIntent, Status as LifecycleStatus},
    OperationId,
};
use wrp_protocol::{Frame, MessageKind, WorldId};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub profile: String,
    pub enrollment_policy: [u8; 32],
    pub command: Command,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Probe,
    Account(Box<account::Envelope>),
    Role(Box<role::Envelope>),
    Manage(Box<LifecycleIntent>),
    LifecycleStatus {
        account: AccountId,
    },
    /// Only the original principal can recover a historical decision.
    Lookup {
        operation: OperationId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Leader(Box<Leader>),
    Account(Box<account::Response>),
    Role(Box<role::Response>),
    Managed(wrp_core::account_directory::lifecycle::Decision),
    ManagedStatus(Box<LifecycleStatus>),
    ManageRejected(wrp_core::account_directory::lifecycle::Refusal),
    NotFound,
    Invalid,
    SessionExpired,
    TooLarge,
    Capacity,
    /// Never implies that a request did not commit.
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Leader {
    pub profile: String,
    pub enrollment_policy: [u8; 32],
    pub domain: WorldId,
    pub principal: wrp_core::authorization::Principal,
    pub account: Option<wrp_core::account::AccountId>,
    pub epoch: u64,
    pub checkpoint: [u8; 32],
    pub document_key: Option<[u8; 32]>,
}

impl Response {
    pub(crate) fn encode(&self) -> crate::Result<(MessageKind, Vec<u8>)> {
        let kind = match self {
            Self::Account(reply) if !matches!(**reply, account::Response::Rejected { .. }) => {
                MessageKind::Decision
            }
            Self::Role(reply) if !matches!(**reply, role::Response::Rejected { .. }) => {
                MessageKind::Decision
            }
            Self::Leader(_) | Self::NotFound | Self::Managed(_) | Self::ManagedStatus(_) => {
                MessageKind::Decision
            }
            _ => MessageKind::Error,
        };
        let limit = if matches!(self, Self::Account(_)) {
            account::MAX_OUTPUT
        } else {
            role::MAX_OUTPUT
        };
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > limit {
            return Ok((MessageKind::Error, serde_json::to_vec(&Self::TooLarge)?));
        }
        Ok((kind, bytes))
    }
}

pub(super) fn decode(frame: &Frame, world: WorldId, policy: [u8; 32]) -> Option<Command> {
    if frame.header.kind != MessageKind::Intent
        || frame.header.request.0 == [0; 16]
        || frame.header.world != world
        || frame.payload.len() > role::MAX_INPUT + 512
    {
        return None;
    }
    let input: Input = serde_json::from_slice(&frame.payload).ok()?;
    if input.profile != PROFILE
        || input.enrollment_policy != policy
        || serde_json::from_slice::<serde_json::Value>(&frame.payload).ok()?
            != serde_json::to_value(&input).ok()?
    {
        return None;
    }
    match &input.command {
        Command::Account(body) => {
            if body.profile != account::PROFILE
                || serde_json::to_vec(body).ok()?.len() > account::MAX_INPUT
            {
                return None;
            }
            match &body.request {
                account::Request::Apply { intent } if intent.operation != frame.header.request => {
                    return None
                }
                account::Request::Page { .. } => return None,
                _ => {}
            }
        }
        Command::Role(body) => {
            if body.profile != role::PROFILE
                || serde_json::to_vec(body).ok()?.len() > role::MAX_INPUT
            {
                return None;
            }
            if let role::Request::Apply { intent } = &body.request {
                if intent.operation != frame.header.request || intent.effective_at_unix != 0 {
                    return None;
                }
            }
        }
        Command::Lookup { operation } if operation.0 == [0; 16] => return None,
        Command::Manage(intent) if intent.operation != frame.header.request => return None,
        Command::LifecycleStatus { account } if account.0 == [0; 32] => return None,
        Command::Manage(_)
        | Command::LifecycleStatus { .. }
        | Command::Probe
        | Command::Lookup { .. } => {}
    }
    Some(input.command)
}
