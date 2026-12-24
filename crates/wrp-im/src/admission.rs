use super::{AccountId, DeviceId, Error, OperationId, Result, CAPABILITY, MAX_DEVICES, PROFILE};
use mls_rs::identity::{basic::BasicCredential, SigningIdentity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::account::AccountState;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Scope {
    Direct,
    Room,
}

/// The issuer chooses a fresh room identifier, including for direct conversations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub domain: [u8; 32],
    pub room: [u8; 16],
    pub scope: Scope,
    pub controller: DeviceId,
}

impl Channel {
    pub fn group_id(&self) -> Vec<u8> {
        let mut id = PROFILE.as_bytes().to_vec();
        id.push(match self.scope {
            Scope::Direct => 1,
            Scope::Room => 2,
        });
        id.extend(self.domain);
        id.extend(self.room);
        id.extend(self.controller.0);
        id
    }
}

/// A public binding, never a private key. Only a trusted account snapshot can
/// supply this record. A roster supplied by the delivery service is insufficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceGrant {
    pub(crate) account: AccountId,
    pub(crate) device: DeviceId,
    pub(crate) epoch: u64,
    pub(crate) enrollment: OperationId,
    pub(crate) verification_key: [u8; 32],
}

impl DeviceGrant {
    pub fn from_committed(account: &AccountState, device: DeviceId, now: u64) -> Result<Self> {
        let key = account.device(device).ok_or(Error::Authorization)?.key;
        account
            .authorize_device(device, key, account.control_epoch, CAPABILITY, now)
            .map_err(|_| Error::Authorization)?;
        let enrollment = account
            .active_enrollment(device)
            .ok_or(Error::Authorization)?;
        if key == [0; 32]
            || device.0 == [0; 32]
            || account.account.0 == [0; 32]
            || enrollment.0 == [0; 16]
        {
            return Err(Error::Authorization);
        }
        Ok(Self {
            account: account.account,
            device,
            epoch: account.control_epoch,
            enrollment,
            verification_key: key,
        })
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }
    pub fn account(&self) -> AccountId {
        self.account
    }
    pub fn enrollment(&self) -> OperationId {
        self.enrollment
    }
    pub fn credential(&self) -> Vec<u8> {
        let mut bytes = PROFILE.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend(self.account.0);
        bytes.extend(self.device.0);
        bytes.extend(self.epoch.to_be_bytes());
        bytes.extend(self.enrollment.0);
        bytes
    }

    pub(crate) fn identity(&self) -> SigningIdentity {
        SigningIdentity::new(
            BasicCredential::new(self.credential()).into_credential(),
            self.verification_key.to_vec().into(),
        )
    }
}

/// Construct from current, locally approved, committed devices; refresh before
/// every send, receive and retry. The caller owns the consensus read and clock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Roster {
    pub(crate) channel: Channel,
    pub(crate) epoch: u32,
    pub(crate) members: BTreeMap<DeviceId, DeviceGrant>,
}

impl Roster {
    pub fn from_committed(
        channel: Channel,
        epoch: u32,
        approved: &[(&AccountState, DeviceId)],
        now: u64,
    ) -> Result<Self> {
        if channel.domain == [0; 32]
            || channel.room == [0; 16]
            || epoch == 0
            || !(2..=MAX_DEVICES).contains(&approved.len())
        {
            return Err(Error::Roster);
        }
        let mut members = BTreeMap::new();
        let mut identities = BTreeSet::new();
        let mut accounts = BTreeSet::new();
        for (account, device) in approved {
            let grant = DeviceGrant::from_committed(account, *device, now)?;
            if !identities.insert(grant.verification_key)
                || members.insert(*device, grant).is_some()
            {
                return Err(Error::Roster);
            }
            accounts.insert(grant.account);
        }
        if !members.contains_key(&channel.controller)
            || (channel.scope == Scope::Direct && accounts.len() != 2)
        {
            return Err(Error::Roster);
        }
        Ok(Self {
            channel,
            epoch,
            members,
        })
    }
    pub fn channel(&self) -> Channel {
        self.channel
    }
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
    pub fn len(&self) -> usize {
        self.members.len()
    }
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
    pub fn device(&self, id: DeviceId) -> Result<DeviceGrant> {
        self.members.get(&id).copied().ok_or(Error::Authorization)
    }

    pub fn members(&self) -> impl Iterator<Item = DeviceGrant> + '_ {
        self.members.values().copied()
    }

    pub fn successor(&self, next: &Self) -> Result<()> {
        let id = self.channel.controller;
        if self.channel != next.channel
            || self.epoch.checked_add(1) != Some(next.epoch)
            || self.device(id)? != next.device(id)?
        {
            return Err(Error::Epoch);
        }
        // Replacing an existing device requires removing the old enrollment first.
        // A direct conversation must not silently acquire a different participant.
        for (device, old) in &self.members {
            if next.members.get(device).is_some_and(|new| new != old)
                || next.members.values().any(|new| {
                    new.device != *device && new.verification_key == old.verification_key
                })
            {
                return Err(Error::Roster);
            }
        }
        if self.channel.scope == Scope::Direct
            && next
                .members
                .values()
                .any(|n| !self.members.values().any(|old| old.account == n.account))
        {
            return Err(Error::Roster);
        }
        Ok(())
    }
}
