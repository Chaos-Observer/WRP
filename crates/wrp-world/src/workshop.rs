//! Single-domain workshop. Inputs are authenticated and ordered by the host.
//! No I/O, external calls, wall clock, or independently writable projections.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::{
    account::{
        AccountCommand, AccountId, AccountIntent, AccountState, DeviceId, DeviceStatus,
        RecoveryPolicy,
    },
    agent::AgentId,
    asset_instance::{
        AssetAction, AssetInstance, AssetInstanceId, AssetInstanceState, AssetIntent,
        AssetLocation, DomainId,
    },
    IdentityId, OperationId,
};

pub const CAPABILITY: &str = "workshop.delegate";
pub const MAX_ENTRIES: usize = 128;
pub const MAX_ACCOUNTS: usize = 8;
pub const MAX_MATERIALS: usize = 32;
pub const MAX_AGENTS: usize = 8;

type Key = (AccountId, OperationId);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Founder {
    pub account: AccountId,
    pub controller: IdentityId,
    pub recovery: IdentityId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub domain: DomainId,
    pub recipe_digest: [u8; 32],
    pub accounts: Vec<Founder>,
    /// One blank per preassigned output ID. Only the host can establish supply.
    pub materials: Vec<AssetInstanceId>,
}

/// Trusted internal entry. Never accept a caller-provided peer or time sample.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Open(Genesis),
    Submit {
        peer: IdentityId,
        at: u64,
        intent: Intent,
    },
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("workshop entry")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub domain: DomainId,
    pub account: AccountId,
    pub operation: OperationId,
    pub action: Action,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Enroll {
        device: DeviceId,
        epoch: u64,
        key: [u8; 32],
        expires: u64,
    },
    RevokeDevice {
        device: DeviceId,
        epoch: u64,
    },
    Delegate {
        device: DeviceId,
        epoch: u64,
        enrollment: OperationId,
        agents: Vec<AgentId>,
        uses: u16,
        expires: u64,
    },
    RevokeGrant {
        grant: OperationId,
    },
    Craft {
        grant: OperationId,
        material: AssetInstanceId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    Enrolled,
    DeviceRevoked,
    Delegated,
    GrantRevoked,
    Crafted { item: AssetInstanceId, event: u64 },
    // Ordered business refusals bind the key even if the client loses its reply.
    NoMaterial,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    Invalid,
    Unauthorized,
    WrongDomain,
    TimeRegression,
    Conflict,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Ready,
    Decided {
        position: u64,
        outcome: Outcome,
        replayed: bool,
    },
    Refused(Refusal),
    Noop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub domain: DomainId,
    pub sequence: u64,
    pub account: AccountId,
    pub actor: AgentId,
    pub operation: OperationId,
    pub grant: OperationId,
    pub item: AssetInstanceId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Grant {
    issuer: IdentityId,
    device: DeviceId,
    enrollment: OperationId,
    epoch: u64,
    agents: BTreeSet<AgentId>,
    remaining: u16,
    expires: u64,
    revoked: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Workshop {
    domain: Option<DomainId>,
    recipe: [u8; 32],
    accounts: BTreeMap<AccountId, AccountState>,
    enrollments: BTreeMap<(AccountId, DeviceId), OperationId>,
    grants: BTreeMap<Key, Grant>,
    materials: BTreeSet<AssetInstanceId>,
    inventory: AssetInstanceState,
    history: Vec<Entry>,
    receipts: BTreeMap<Key, (usize, Outcome)>,
    events: Vec<Event>,
    last_time: u64,
}

impl Workshop {
    /// Local state only. External reads require authorization and a read barrier.
    pub fn history(&self) -> &[Entry] {
        &self.history
    }

    pub fn item(&self, id: AssetInstanceId) -> Option<&AssetInstance> {
        self.inventory.get(id)
    }

    /// A historical counter. Expiry and revocation still take precedence.
    pub fn remaining(&self, account: AccountId, grant: OperationId) -> Option<u16> {
        self.grants.get(&(account, grant)).map(|g| g.remaining)
    }

    /// Stable cursor within this workshop's history. Consumers keep their own offset.
    pub fn events_after(&self, cursor: u64) -> Option<&[Event]> {
        self.events.get(usize::try_from(cursor).ok()?..)
    }

    pub fn lookup(&self, account: AccountId, op: OperationId) -> Option<(u64, Outcome)> {
        self.receipts
            .get(&(account, op))
            .map(|(index, value)| (*index as u64 + 1, *value))
    }

    fn controls(&self, account: AccountId, reader: IdentityId) -> bool {
        self.accounts
            .get(&account)
            .is_some_and(|a| a.controllers.contains(&reader))
    }

    /// The caller must take a quorum read barrier and supply the authenticated
    /// reader and current time. A controller can reconcile a revoked agent.
    /// Always authorize before looking up an operation or exposing its existence.
    pub fn receipt_for(
        &self,
        reader: IdentityId,
        at: u64,
        original_actor: IdentityId,
        intent: &Intent,
    ) -> Result<Option<(u64, Outcome)>, Refusal> {
        if self.domain != Some(intent.domain) {
            return Err(Refusal::WrongDomain);
        }
        if !self.controls(intent.account, reader) {
            if reader != original_actor {
                return Err(Refusal::Unauthorized);
            }
            self.verify_actor(intent, reader, at)?;
        }
        Ok(self
            .lookup(intent.account, intent.operation)
            .filter(|(position, _)| {
                matches!(&self.history[*position as usize - 1],
                Entry::Submit { peer, intent: old, .. } if *peer == original_actor && old == intent)
            }))
    }

    /// Read a bounded projection at an already authorized host read barrier.
    /// A positive cursor must name an event in this account's own stream.
    pub fn events_for(
        &self,
        reader: IdentityId,
        account: AccountId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Event>, Refusal> {
        if !self.controls(account, reader) {
            return Err(Refusal::Unauthorized);
        }
        let tail = self.events_after(after).ok_or(Refusal::Invalid)?;
        if !(1..=MAX_MATERIALS).contains(&limit)
            || (after != 0 && self.events[after as usize - 1].account != account)
        {
            return Err(Refusal::Invalid);
        }
        Ok(tail
            .iter()
            .filter(|e| e.account == account)
            .take(limit)
            .copied()
            .collect())
    }

    fn open(&mut self, genesis: &Genesis) -> Result<(), Refusal> {
        if self.domain.is_some()
            || genesis.domain.0 == [0; 32]
            || genesis.recipe_digest == [0; 32]
            || !(1..=MAX_ACCOUNTS).contains(&genesis.accounts.len())
            || !(1..=MAX_MATERIALS).contains(&genesis.materials.len())
        {
            return Err(Refusal::Invalid);
        }
        for founder in &genesis.accounts {
            let policy = RecoveryPolicy {
                threshold: 1,
                members: [founder.recovery].into(),
            };
            let account = AccountState::new(founder.account, [founder.controller].into(), policy)
                .map_err(|_| Refusal::Invalid)?;
            if self.accounts.insert(founder.account, account).is_some() {
                return Err(Refusal::Invalid);
            }
        }
        for item in &genesis.materials {
            if item.0 == [0; 32] || !self.materials.insert(*item) {
                return Err(Refusal::Invalid);
            }
        }
        self.domain = Some(genesis.domain);
        self.recipe = genesis.recipe_digest;
        Ok(())
    }

    fn verify_actor(&self, intent: &Intent, peer: IdentityId, at: u64) -> Result<(), Refusal> {
        if self.domain != Some(intent.domain) {
            return Err(Refusal::WrongDomain);
        }
        if intent.operation.0 == [0; 16] || peer.0 == [0; 32] || at == 0 {
            return Err(Refusal::Invalid);
        }
        if at < self.last_time {
            return Err(Refusal::TimeRegression);
        }
        let account = self
            .accounts
            .get(&intent.account)
            .ok_or(Refusal::Unauthorized)?;
        let active = |device, key, epoch, enrollment| {
            self.enrollments.get(&(intent.account, device)) == Some(&enrollment)
                && account
                    .authorize_device(device, key, epoch, CAPABILITY, at)
                    .is_ok()
        };
        let allowed = match &intent.action {
            Action::Enroll { .. } | Action::RevokeDevice { .. } | Action::RevokeGrant { .. } => {
                account.controllers.contains(&peer)
            }
            Action::Delegate {
                device,
                epoch,
                enrollment,
                ..
            } => active(*device, peer.0, *epoch, *enrollment),
            Action::Craft { grant, .. } => {
                self.grants.get(&(intent.account, *grant)).is_some_and(|g| {
                    !g.revoked
                        && at < g.expires
                        && g.agents.contains(&AgentId(peer.0))
                        && active(g.device, g.issuer.0, g.epoch, g.enrollment)
                })
            }
        };
        if !allowed {
            return Err(Refusal::Unauthorized);
        }
        Ok(())
    }

    fn decide(&mut self, intent: &Intent, peer: IdentityId, at: u64) -> Result<Outcome, Refusal> {
        let account = self
            .accounts
            .get_mut(&intent.account)
            .ok_or(Refusal::Unauthorized)?;
        let key = (intent.account, intent.operation);
        match &intent.action {
            Action::Enroll {
                device,
                epoch,
                key,
                expires,
            } => {
                if *expires <= at {
                    return Err(Refusal::Invalid);
                }
                account
                    .apply(
                        peer,
                        AccountIntent {
                            operation: intent.operation,
                            expected_epoch: *epoch,
                            command: AccountCommand::AddDevice {
                                device: *device,
                                key: *key,
                                capabilities: vec![CAPABILITY.into()],
                                expires_at_unix: *expires,
                            },
                        },
                    )
                    .map_err(|_| Refusal::Invalid)?;
                self.enrollments
                    .insert((intent.account, *device), intent.operation);
                Ok(Outcome::Enrolled)
            }
            Action::RevokeDevice { device, epoch } => {
                if !account
                    .device(*device)
                    .is_some_and(|d| d.status == DeviceStatus::Active)
                {
                    return Err(Refusal::Invalid);
                }
                account
                    .apply(
                        peer,
                        AccountIntent {
                            operation: intent.operation,
                            expected_epoch: *epoch,
                            command: AccountCommand::RevokeDevice { device: *device },
                        },
                    )
                    .map_err(|_| Refusal::Invalid)?;
                self.enrollments.remove(&(intent.account, *device));
                Ok(Outcome::DeviceRevoked)
            }
            Action::Delegate {
                device,
                epoch,
                enrollment,
                agents,
                uses,
                expires,
            } => {
                if *uses == 0
                    || *expires <= at
                    || account
                        .device(*device)
                        .is_none_or(|d| *expires > d.expires_at_unix)
                    || !(1..=MAX_AGENTS).contains(&agents.len())
                    || agents.contains(&AgentId([0; 32]))
                    || agents.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(Refusal::Invalid);
                }
                self.grants.insert(
                    key,
                    Grant {
                        issuer: peer,
                        device: *device,
                        enrollment: *enrollment,
                        epoch: *epoch,
                        agents: agents.iter().copied().collect(),
                        remaining: *uses,
                        expires: *expires,
                        revoked: false,
                    },
                );
                Ok(Outcome::Delegated)
            }
            Action::RevokeGrant { grant } => {
                let target = self
                    .grants
                    .get_mut(&(intent.account, *grant))
                    .ok_or(Refusal::Invalid)?;
                if target.revoked {
                    return Err(Refusal::Invalid);
                }
                target.revoked = true;
                Ok(Outcome::GrantRevoked)
            }
            Action::Craft { grant, material } => {
                let permission = self
                    .grants
                    .get_mut(&(intent.account, *grant))
                    .ok_or(Refusal::Unauthorized)?;
                if permission.remaining == 0 {
                    return Ok(Outcome::Exhausted);
                }
                if !self.materials.remove(material) {
                    return Ok(Outcome::NoMaterial);
                }
                // One private inventory per workshop. Allocate monotonically in
                // its own operation namespace, never reuse a client's raw key.
                let revision = self.inventory.revision();
                let operation = OperationId((u128::from(revision) + 1).to_be_bytes());
                let owner = IdentityId(intent.account.0);
                self.inventory
                    .apply(
                        owner,
                        AssetIntent {
                            operation,
                            expected_revision: revision,
                            action: AssetAction::Mint {
                                instance: *material,
                                class: "survey-tool/1".into(),
                                location: AssetLocation::Owned { owner },
                                metadata_digest: self.recipe,
                            },
                        },
                    )
                    .map_err(|_| Refusal::Invalid)?;
                permission.remaining -= 1;
                let sequence = self.events.len() as u64 + 1;
                self.events.push(Event {
                    domain: intent.domain,
                    sequence,
                    account: intent.account,
                    actor: AgentId(peer.0),
                    operation: intent.operation,
                    grant: *grant,
                    item: *material,
                });
                Ok(Outcome::Crafted {
                    item: *material,
                    event: sequence,
                })
            }
        }
    }

    fn transition(&mut self, entry: &Entry) -> Result<Reply, Refusal> {
        let (peer, at, intent) = match entry {
            Entry::Open(genesis) => {
                self.open(genesis)?;
                return Ok(Reply::Ready);
            }
            Entry::Submit { peer, at, intent } => (peer, at, intent),
        };
        self.verify_actor(intent, *peer, *at)?;
        let key = (intent.account, intent.operation);
        if let Some(&(index, outcome)) = self.receipts.get(&key) {
            if !matches!(&self.history[index],Entry::Submit{peer:old,intent:prior,..} if old==peer && prior==intent)
            {
                return Err(Refusal::Conflict);
            }
            return Ok(Reply::Decided {
                position: index as u64 + 1,
                outcome,
                replayed: true,
            });
        }
        let index = self.history.len();
        let outcome = self.decide(intent, *peer, *at)?;
        self.receipts.insert(key, (index, outcome));
        self.last_time = *at;
        Ok(Reply::Decided {
            position: index as u64 + 1,
            outcome,
            replayed: false,
        })
    }

    /// Install a complete candidate or change nothing. Even a full workshop
    /// must have room to revoke every live device and every outstanding grant.
    pub fn apply(&mut self, entry: Entry) -> Reply {
        let mut next = self.clone();
        let reply = match next.transition(&entry) {
            Ok(replay @ Reply::Decided { replayed: true, .. }) => return replay,
            Err(reason) => return Reply::Refused(reason),
            Ok(reply) => reply,
        };
        let reserved = next.enrollments.len() + next.grants.values().filter(|g| !g.revoked).count();
        if next.history.len() + 1 + reserved > MAX_ENTRIES {
            return Reply::Refused(Refusal::Capacity);
        }
        next.history.push(entry);
        *self = next;
        reply
    }
}

#[cfg(test)]
mod tests;
