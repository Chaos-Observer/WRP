//! One independently initialized directory per replica group. The operator
//! chooses account records OR a role policy. All live user operations and
//! enrollment revocations are checked against the same committed log.
use crate::{application::Application, journal};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use wrp_core::{
    account::AccountId,
    account_directory::{AccountDirectory, DirectoryDecision, DirectoryError, DirectoryIntent},
    authorization::{Principal, PrincipalKind},
    role_directory::{
        RoleCatalog, RoleDirectory, RoleDirectoryDecision, RoleDirectoryError, RoleDirectoryIntent,
    },
    OperationId,
};
use wrp_protocol::NodeId;

pub const MAX_SEATS: usize = 64;
pub const MAX_ENTRIES: usize = 384;
pub const MAX_ENTRY_BYTES: usize = 48 * 1024;
// Reserve one small revocation per originally enrolled client, even when
// ordinary state changes have consumed the application's history budget.
const REVOCATION_RESERVE: usize = MAX_SEATS * 64;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    pub peer: NodeId,
    pub enrollment: OperationId,
    pub principal: Principal,
    pub account: Option<AccountId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Kind {
    Accounts { document_keys: BTreeSet<[u8; 32]> },
    Roles { catalog: Box<RoleCatalog> },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub domain: [u8; 32],
    pub kind: Kind,
    /// Strictly sorted by peer. Endpoint addresses never confer authority.
    pub seats: Vec<Seat>,
}

impl Genesis {
    pub fn valid(&self) -> bool {
        if self.domain == [0; 32]
            || self.seats.is_empty()
            || self.seats.len() > MAX_SEATS
            || self.seats.windows(2).any(|s| s[0].peer >= s[1].peer)
        {
            return false;
        }
        let mut ids = BTreeSet::new();
        if self.seats.iter().any(|s| {
            s.peer.0 == [0; 32]
                || s.principal.id.0 == [0; 32]
                || s.enrollment.0 == [0; 16]
                || !ids.insert(s.enrollment)
        }) {
            return false;
        }
        match &self.kind {
            Kind::Accounts { document_keys } => {
                !document_keys.is_empty()
                    && document_keys.len() <= MAX_SEATS
                    && !document_keys.contains(&[0; 32])
                    && self.seats.iter().all(|s| {
                        s.principal.kind == PrincipalKind::Account
                            && s.account.is_some_and(|id| id.0 != [0; 32])
                    })
                    && self.seats.iter().all(|a| {
                        self.seats
                            .iter()
                            .all(|b| a.account != b.account || a.principal == b.principal)
                    })
            }
            Kind::Roles { catalog } => {
                catalog.policy.domain.0 == self.domain
                    && catalog.validate().is_ok()
                    && self.seats.iter().all(|s| s.account.is_none())
                    && catalog.governors.iter().all(|id| {
                        let expected = if *id == catalog.policy.owner.id {
                            catalog.policy.owner
                        } else {
                            Principal::account(*id)
                        };
                        self.seats.iter().any(|s| s.principal == expected)
                    })
            }
        }
    }
}

/// Captured once at connection admission. Neither the principal nor the
/// account is chosen by a client. The state derives both again at commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub peer: NodeId,
    pub enrollment: OperationId,
    pub epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Open(Box<Genesis>),
    /// Host administration only. The public user listener cannot construct it.
    Revoke {
        peer: NodeId,
        enrollment: OperationId,
    },
    /// Trusted operator may re-enable only the original peer/principal with
    /// a fresh enrollment. Changing an actor requires a new policy.
    Reinstate {
        peer: NodeId,
        previous: OperationId,
        enrollment: OperationId,
    },
    Account {
        ticket: Ticket,
        intent: DirectoryIntent,
    },
    Role {
        ticket: Ticket,
        intent: Box<RoleDirectoryIntent>,
        admitted_at_unix: u64,
    },
}

impl std::fmt::Display for Entry {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("directory admission")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Ready,
    EnrollmentChanged,
    Account(DirectoryDecision),
    Role(RoleDirectoryDecision),
    AccountRejected(DirectoryError),
    RoleRejected(RoleDirectoryError),
    WrongSession,
    Conflict,
    Capacity,
    Noop,
}

impl Reply {
    fn fresh(&self) -> bool {
        match self {
            Self::Ready | Self::EnrollmentChanged => true,
            Self::Account(d) => !d.replayed,
            Self::Role(d) => !d.replayed,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    history: Vec<Entry>,
    seats: BTreeMap<NodeId, Seat>,
    used: BTreeSet<OperationId>,
    revoked: BTreeSet<OperationId>,
    accounts: Option<AccountDirectory>,
    roles: Option<RoleDirectory>,
}

impl State {
    pub fn genesis(&self) -> Option<&Genesis> {
        match self.history.first()? {
            Entry::Open(g) => Some(g),
            _ => None,
        }
    }
    pub fn accounts(&self) -> Option<&AccountDirectory> {
        self.accounts.as_ref()
    }
    pub fn roles(&self) -> Option<&RoleDirectory> {
        self.roles.as_ref()
    }

    pub fn ticket(&self, peer: NodeId) -> Option<Ticket> {
        let seat = self.seats.get(&peer)?;
        if self.revoked.contains(&seat.enrollment) {
            return None;
        }
        let epoch = if let Some(roles) = self.roles() {
            roles.catalog().policy.epoch
        } else {
            match self.accounts()?.get(seat.account?) {
                Some(record) if record.controller == seat.principal.id => record.control_epoch,
                Some(_) => return None,
                None => 0,
            }
        };
        Some(Ticket {
            peer,
            enrollment: seat.enrollment,
            epoch,
        })
    }

    pub fn resolve(&self, ticket: Ticket) -> Option<&Seat> {
        if self.ticket(ticket.peer)? != ticket {
            return None;
        }
        self.seats.get(&ticket.peer)
    }

    fn execute(&mut self, entry: &Entry) -> Reply {
        match entry {
            Entry::Open(g) => {
                if !self.history.is_empty() || !g.valid() {
                    return Reply::Conflict;
                }
                match &g.kind {
                    Kind::Accounts { .. } => self.accounts = Some(AccountDirectory::default()),
                    Kind::Roles { catalog } => {
                        let Ok(directory) = RoleDirectory::new((**catalog).clone()) else {
                            return Reply::Conflict;
                        };
                        self.roles = Some(directory);
                    }
                }
                for seat in &g.seats {
                    self.used.insert(seat.enrollment);
                    self.seats.insert(seat.peer, seat.clone());
                }
                Reply::Ready
            }
            Entry::Revoke { peer, enrollment } => {
                if self
                    .seats
                    .get(peer)
                    .is_none_or(|s| s.enrollment != *enrollment)
                    || !self.revoked.insert(*enrollment)
                {
                    return Reply::WrongSession;
                }
                Reply::EnrollmentChanged
            }
            Entry::Reinstate {
                peer,
                previous,
                enrollment,
            } => {
                let Some(seat) = self.seats.get_mut(peer) else {
                    return Reply::WrongSession;
                };
                if seat.enrollment != *previous
                    || !self.revoked.contains(previous)
                    || enrollment.0 == [0; 16]
                    || !self.used.insert(*enrollment)
                {
                    return Reply::WrongSession;
                }
                seat.enrollment = *enrollment;
                Reply::EnrollmentChanged
            }
            Entry::Account { ticket, intent } => {
                let Some(seat) = self.resolve(*ticket) else {
                    return Reply::WrongSession;
                };
                if seat.account != Some(intent.command.account())
                    || ticket.epoch != intent.command.expected_control_epoch()
                {
                    return Reply::WrongSession;
                }
                let actor = seat.principal.id;
                let Some(accounts) = &mut self.accounts else {
                    return Reply::WrongSession;
                };
                match accounts.apply(actor, intent.clone()) {
                    Ok(d) => Reply::Account(d),
                    Err(e) => Reply::AccountRejected(e),
                }
            }
            Entry::Role {
                ticket,
                intent,
                admitted_at_unix,
            } => {
                let Some(seat) = self.resolve(*ticket) else {
                    return Reply::WrongSession;
                };
                if ticket.epoch != intent.expected_epoch {
                    return Reply::WrongSession;
                }
                let actor = seat.principal;
                let Some(roles) = &mut self.roles else {
                    return Reply::WrongSession;
                };
                match roles.apply_at(actor, (**intent).clone(), *admitted_at_unix) {
                    Ok(d) => Reply::Role(d),
                    Err(e) => Reply::RoleRejected(e),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Directories;

impl Application for Directories {
    type Request = Entry;
    type Response = Reply;
    type State = State;
    const PROFILE: &'static str = "wrp-directory-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-directory-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x5752_5246;

    fn apply(state: &mut State, entry: Entry) -> Reply {
        if !postcard::to_stdvec(&entry).is_ok_and(|bytes| bytes.len() <= MAX_ENTRY_BYTES) {
            return Reply::Capacity;
        }
        let mut candidate = state.clone();
        let reply = candidate.execute(&entry);
        if !reply.fresh() {
            return reply;
        }
        let revoking = matches!(entry, Entry::Revoke { .. });
        candidate.history.push(entry);
        let Ok(bytes) = Self::encode(&candidate) else {
            return Reply::Capacity;
        };
        if !revoking
            && (candidate.history.len() > MAX_ENTRIES - MAX_SEATS
                || bytes.len() > MAX_ENTRIES * 1024 - REVOCATION_RESERVE)
        {
            return Reply::Capacity;
        }
        *state = candidate;
        reply
    }

    fn noop() -> Reply {
        Reply::Noop
    }

    fn encode(state: &State) -> io::Result<Vec<u8>> {
        journal::encode(Self::PROFILE, &state.history, MAX_ENTRIES)
    }

    fn decode_validate(bytes: &[u8]) -> io::Result<State> {
        journal::replay(
            bytes,
            Self::PROFILE,
            MAX_ENTRIES,
            |state, entry| Self::apply(state, entry).fresh(),
            |state| &state.history,
        )
    }

    fn extends_history(state: &State, previous: &State) -> bool {
        state.history.starts_with(&previous.history)
    }
}

#[cfg(test)]
mod tests;
