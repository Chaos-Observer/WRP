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

impl Input {
    /// The caller verifies the transport identity and frame header first.
    /// No client-provided field can replace the authenticated account.
    pub(crate) fn into_command(
        self,
        world: WorldId,
        account: AccountId,
        policy: [u8; 32],
        request: OperationId,
    ) -> Result<Command> {
        if self.profile != PROFILE
            || self.enrollment_policy != policy
            || request.0 == [0; 16]
            || self
                .command
                .binding(world, account, policy)?
                .is_some_and(|op| op != request)
        {
            return Err("account assets scope mismatch".into());
        }
        Ok(self.command)
    }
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
    /// A valid request can still be refused by the ledger. A positive
    /// receipt for a zero quantity or a nonexistent account is impossible.
    pub(crate) fn can_be_confirmed(&self) -> bool {
        match &self.action {
            Action::Transfer { quantity, to, .. } | Action::Issue { quantity, to, .. } => {
                quantity != "0" && to.0 != [0; 32]
            }
            Action::Reserve { quantity, .. } | Action::Release { quantity, .. } => quantity != "0",
        }
    }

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

fn valid_control(intent: &AccountIntent) -> bool {
    use std::collections::BTreeSet;
    use wrp_core::account::MAX_RECOVERY_MEMBERS;
    use wrp_replication::account_assets::{ISSUE, READ, SPEND};

    if intent.operation.0 == [0; 16] || intent.expected_epoch > MAX_EVENTS as u64 {
        return false;
    }
    match &intent.command {
        AccountCommand::AddDevice {
            device,
            key,
            capabilities,
            expires_at_unix,
        } => {
            device.0 != [0; 32]
                && *key != [0; 32]
                && (1..=253_402_300_799).contains(expires_at_unix)
                && (1..=3).contains(&capabilities.len())
                && capabilities.iter().collect::<BTreeSet<_>>().len() == capabilities.len()
                && capabilities
                    .iter()
                    .all(|cap| matches!(cap.as_str(), READ | SPEND | ISSUE))
        }
        AccountCommand::RevokeDevice { device } => device.0 != [0; 32],
        AccountCommand::ProposeRecovery { proposal } => {
            proposal.old_epoch == intent.expected_epoch
                && proposal.proposal.0 != [0; 16]
                && (1..=MAX_RECOVERY_MEMBERS).contains(&proposal.new_controllers.len())
                && !proposal.new_controllers.contains(&IdentityId([0; 32]))
                && proposal.new_recovery.validate().is_ok()
                && proposal
                    .new_controllers
                    .is_disjoint(&proposal.new_recovery.members)
        }
        AccountCommand::ApproveRecovery { proposal }
        | AccountCommand::CommitRecovery { proposal }
        | AccountCommand::CancelRecovery { proposal } => proposal.0 != [0; 16],
    }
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
                if *target != account || !valid_control(intent) {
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
