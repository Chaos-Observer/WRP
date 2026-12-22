//! Bounded JSON surface. No operator bootstrap, peer, ledger owner or server
//! time is accepted from public requests. Large amounts are decimal strings.
use crate::{
    asset_service::{decimal, Action, BalanceView, DecisionView, ErrorView},
    Result,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use wrp_core::{
    account::{AccountCommand, AccountDecision, AccountId, AccountIntent},
    IdentityId, Intent, ItemName, OperationId,
};
use wrp_protocol::{MessageKind, WorldId};
use wrp_replication::account_assets::{Access, Change, Grant, MAX_EVENTS, MAX_PAGE};

pub const PROFILE: &str = "account-assets-raft-host/1";
pub const MAX_INPUT: usize = 8192;
pub const MAX_OUTPUT: usize = 16384;

pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit {
        return Err("account assets message budget".into());
    }
    let value: T = serde_json::from_slice(bytes)?;
    // Typed decoding catches duplicated fields. Compare shape to reject
    // positional struct arrays, duplicate set members and noncanonical sets.
    if serde_json::from_slice::<serde_json::Value>(bytes)? != serde_json::to_value(&value)? {
        return Err("invalid account assets message shape".into());
    }
    Ok(value)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub profile: String,
    pub enrollment_policy: [u8; 32],
    pub command: Command,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub world: WorldId,
    pub account: AccountId,
    pub policy: [u8; 32],
    pub revision: String,
    pub after: ItemName,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub world: WorldId,
    pub account: AccountId,
    pub grant: Grant,
    pub operation: OperationId,
    pub expected_revision: String,
    pub action: Action,
}
impl Submission {
    pub(crate) fn change(&self) -> Result<Change> {
        if self.world.0 == [0; 32]
            || self.account.0 == [0; 32]
            || self.grant.device.0 == [0; 32]
            || self.grant.epoch > MAX_EVENTS as u64
            || self.grant.enrollment.0 == [0; 16]
            || self.operation.0 == [0; 16]
        {
            return Err("invalid account asset binding".into());
        }
        Ok(Change {
            account: self.account,
            grant: self.grant,
            intent: Intent {
                operation: self.operation,
                expected_revision: decimal(&self.expected_revision)?,
                command: self.action.clone().command(IdentityId(self.account.0))?,
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Probe,
    Access,
    Control {
        account: AccountId,
        intent: AccountIntent,
    },
    Balance {
        item: ItemName,
    },
    Inventory {
        limit: u8,
        cursor: Option<Cursor>,
    },
    Submit(Submission),
    Lookup(Submission),
}

impl Command {
    /// Only writes bind the frame to their operation. Reads use a new nonce.
    pub(crate) fn binding(
        &self,
        world: WorldId,
        account: AccountId,
        policy: [u8; 32],
    ) -> Result<Option<OperationId>> {
        match self {
            Self::Control {
                account: target,
                intent,
            } => {
                if *target != account
                    || intent.operation.0 == [0; 16]
                    || intent.expected_epoch > MAX_EVENTS as u64
                    || matches!(&intent.command,AccountCommand::AddDevice{expires_at_unix,..} if *expires_at_unix>253_402_300_799)
                    || matches!(&intent.command,AccountCommand::ProposeRecovery{proposal} if proposal.old_epoch!=intent.expected_epoch)
                {
                    return Err("invalid account control binding".into());
                }
                Ok(Some(intent.operation))
            }
            Self::Submit(s) | Self::Lookup(s) => {
                if s.account != account || s.world != world {
                    return Err("submission scope mismatch".into());
                }
                s.change()?;
                Ok(matches!(self, Self::Submit(_)).then_some(s.operation))
            }
            Self::Inventory { limit, cursor } => {
                if !(1..=MAX_PAGE).contains(limit) {
                    return Err("inventory page budget".into());
                }
                if let Some(c) = cursor {
                    if c.world != world || c.account != account || c.policy != policy {
                        return Err("inventory cursor scope mismatch".into());
                    }
                    decimal(&c.revision)?;
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holding {
    pub item: ItemName,
    pub available: String,
    pub reserved: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Leader {
        profile: String,
        world: WorldId,
        account: AccountId,
        policy: [u8; 32],
    },
    Access(Access),
    Balance(BalanceView),
    Inventory {
        account: AccountId,
        revision: String,
        items: Vec<Holding>,
        next: Option<Cursor>,
    },
    Controlled(AccountDecision),
    Confirmed {
        original: Box<Submission>,
        decision: DecisionView,
    },
    Unconfirmed,
    Rejected(ErrorView),
    Invalid,
    Unavailable,
}

impl Response {
    pub(crate) fn kind(&self) -> MessageKind {
        match self {
            Self::Rejected(_) | Self::Invalid | Self::Unavailable => MessageKind::Error,
            _ => MessageKind::Decision,
        }
    }
}
