//! Co-located account control and survey admission for trusted static voters.
//! Peers and clock samples come only from a trusted host, never from client JSON.
use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};
use wrp_core::{
    account::{
        AccountCommand, AccountId, AccountIntent, AccountState, DeviceId, DeviceStatus,
        RecoveryPolicy,
    },
    IdentityId, OperationId,
};
use wrp_protocol::{NodeId, WorldId};
use wrp_world::pelagos::{Action, Decision, Intent, Survey};

const MAX_ACCOUNTS: usize = 16;
const MAX_EVENTS: usize = 128;
const MAX_EVENT_BYTES: usize = 2048;
const MAX_STATE_BYTES: usize = MAX_EVENTS * MAX_EVENT_BYTES + 128;
pub const CAPABILITY: &str = "pelagos.submit";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountRegion;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub account: AccountId,
    pub device: DeviceId,
    pub epoch: u64,
    pub enrollment: OperationId,
    pub operation: OperationId,
    pub seed: u32,
    pub site: u8,
    pub action: Action,
    pub expected_revision: u8,
}
/// Internal Raft entries. Bootstrap and register are restricted to operators.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Entry {
    Bootstrap {
        world: WorldId,
        seed: u32,
    },
    Register {
        account: AccountId,
        controller: NodeId,
        recovery: RecoveryPolicy,
    },
    Control {
        account: AccountId,
        peer: NodeId,
        intent: AccountIntent,
    },
    Submit {
        world: WorldId,
        peer: NodeId,
        now_unix: u64,
        change: Change,
    },
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account region entry")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Reply {
    Ready,
    Controlled(wrp_core::account::AccountDecision),
    Applied(Decision),
    Denied,
    Capacity,
    Rejected(wrp_world::pelagos::Error),
    Noop,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    log: Vec<Entry>,
    region: Option<(WorldId, Survey)>,
    accounts: BTreeMap<AccountId, AccountState>,
    last_accepted_unix: u64,
}
impl State {
    pub fn survey(&self) -> Option<&Survey> {
        self.region.as_ref().map(|(_, s)| s)
    }
    /// Only the fixed genesis prefix may be resumed after an interrupted start.
    pub fn genesis_progress(&self, entries: &[Entry]) -> Option<usize> {
        let matched = self.log.len().min(entries.len());
        (self.log[..matched] == entries[..matched]).then_some(matched)
    }

    fn latest_enrollment(&self, id: AccountId, target: DeviceId) -> Option<OperationId> {
        self.log.iter().rev().find_map(|entry| {
            let Entry::Control {
                account, intent, ..
            } = entry
            else {
                return None;
            };
            let AccountCommand::AddDevice { device, .. } = intent.command else {
                return None;
            };
            (*account == id && device == target).then_some(intent.operation)
        })
    }

    /// Identify an active survey device without exposing the account directory.
    /// Ambiguous key reuse fails closed instead of guessing a device.
    pub fn survey_access(
        &self,
        account: AccountId,
        peer: NodeId,
        now: u64,
    ) -> Option<(DeviceId, u64, OperationId)> {
        if now == 0 || now < self.last_accepted_unix {
            return None;
        }
        let a = self.accounts.get(&account)?;
        let mut active = a.devices.keys().copied().filter(|device| {
            a.authorize_device(*device, peer.0, a.control_epoch, CAPABILITY, now)
                .is_ok()
        });
        let device = active.next()?;
        if active.next().is_some() {
            return None;
        }
        Some((
            device,
            a.control_epoch,
            self.latest_enrollment(account, device)?,
        ))
    }
    fn active_devices(&self) -> usize {
        self.accounts
            .values()
            .flat_map(|a| a.devices.values())
            .filter(|d| d.status == DeviceStatus::Active)
            .count()
    }
    fn transition(&mut self, entry: &Entry) -> Reply {
        match entry {
            Entry::Bootstrap { world, seed } => {
                if self.region.is_some() || world.0 == [0; 32] {
                    return Reply::Denied;
                }
                self.region = Some((*world, Survey::new(*seed)));
                Reply::Ready
            }
            Entry::Register {
                account,
                controller,
                recovery,
            } => {
                if self.region.is_none()
                    || self.accounts.contains_key(account)
                    || self.accounts.len() >= MAX_ACCOUNTS
                {
                    return Reply::Denied;
                }
                let Ok(a) = AccountState::new(
                    *account,
                    [IdentityId(controller.0)].into(),
                    recovery.clone(),
                ) else {
                    return Reply::Denied;
                };
                self.accounts.insert(*account, a);
                Reply::Ready
            }
            Entry::Control {
                account,
                peer,
                intent,
            } => {
                let Some(a) = self.accounts.get_mut(account) else {
                    return Reply::Denied;
                };
                if intent.operation.0 == [0; 16] || peer.0 == [0; 32] {
                    return Reply::Denied;
                }
                // An approval names the proposal. Do not reassign its identifier
                // to a different recovery after cancellation.
                if let AccountCommand::ProposeRecovery { proposal } = &intent.command {
                    if self.log.iter().any(|old| {
                        let Entry::Control {
                            account: id,
                            intent: prior,
                            ..
                        } = old
                        else {
                            return false;
                        };
                        let AccountCommand::ProposeRecovery { proposal: p } = &prior.command else {
                            return false;
                        };
                        id == account && prior != intent && p.proposal == proposal.proposal
                    }) {
                        return Reply::Denied;
                    }
                }
                a.apply(IdentityId(peer.0), intent.clone())
                    .map(Reply::Controlled)
                    .unwrap_or(Reply::Denied)
            }
            Entry::Submit {
                world,
                peer,
                now_unix,
                change: c,
            } => {
                let latest = self.latest_enrollment(c.account, c.device);
                let Some((domain, survey)) = self.region.as_mut() else {
                    return Reply::Denied;
                };
                let Some(a) = self.accounts.get(&c.account) else {
                    return Reply::Denied;
                };
                if domain != world
                    || *now_unix == 0
                    || *now_unix < self.last_accepted_unix
                    || a.authorize_device(c.device, peer.0, c.epoch, CAPABILITY, *now_unix)
                        .is_err()
                {
                    return Reply::Denied;
                }
                // Same-epoch re-enrollment must not revive delayed pre-revocation requests.
                if latest != Some(c.enrollment) {
                    return Reply::Denied;
                }
                let intent = Intent {
                    actor: IdentityId(c.account.0),
                    seed: c.seed,
                    operation: c.operation,
                    site: c.site,
                    action: c.action,
                    expected_revision: c.expected_revision,
                };
                match survey.apply(intent) {
                    Ok(decision) => {
                        if !decision.replayed {
                            self.last_accepted_unix = *now_unix;
                        }
                        Reply::Applied(decision)
                    }
                    Err(e) => Reply::Rejected(e),
                }
            }
        }
    }
}
impl Application for AccountRegion {
    type State = State;
    type Request = Entry;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x5752523a;
    const PROFILE: &'static str = "wrp-account-pelagos-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-account-pelagos-raft-quic-alpha/1";
    fn noop() -> Reply {
        Reply::Noop
    }
    fn apply(state: &mut State, entry: Entry) -> Reply {
        if !postcard::to_stdvec(&entry).is_ok_and(|b| b.len() <= MAX_EVENT_BYTES) {
            return Reply::Capacity;
        }
        let mut next = state.clone();
        let reply = next.transition(&entry);
        let commit = match &reply {
            Reply::Ready => true,
            Reply::Controlled(d) => !d.replayed,
            Reply::Applied(d) => !d.replayed,
            _ => false,
        };
        if commit {
            next.log.push(entry);
            // Even at capacity, retain enough slots for one revoke per live device.
            if next.log.len() + next.active_devices() > MAX_EVENTS {
                return Reply::Capacity;
            }
            *state = next;
        }
        reply
    }
    fn encode(state: &State) -> io::Result<Vec<u8>> {
        postcard::to_stdvec(&(Self::PROFILE, &state.log))
            .map_err(|_| invalid("account region encoding"))
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<State> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("account region byte budget"));
        }
        let ((profile, log), tail) = postcard::take_from_bytes::<(&str, Vec<Entry>)>(bytes)
            .map_err(|_| invalid("account region encoding"))?;
        if !tail.is_empty() || profile != Self::PROFILE || log.len() > MAX_EVENTS {
            return Err(invalid("account region profile or budget"));
        }
        let mut state = State::default();
        for entry in log {
            let before = state.log.len();
            Self::apply(&mut state, entry);
            if state.log.len() != before + 1 {
                return Err(invalid("rejected or duplicate account region event"));
            }
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical account region"));
        }
        Ok(state)
    }
    fn extends_history(state: &State, old: &State) -> bool {
        state.log.starts_with(&old.log)
    }
}
#[cfg(test)]
mod tests;
