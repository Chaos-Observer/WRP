//! Authorized portability projection. The cursor lives at the source. Never
//! serialize the source revision, policy internals, invitations, room roster,
//! private blocks, messages, delivery state or the other person's preferences.
use super::{IdentityId, RoomId, SocialState, MAX_RELATIONSHIPS, MAX_ROOMS};
use serde::Serialize;
use std::collections::BTreeSet;
use wrp_core::{asset_instance::DomainId, OperationId};

pub const MAX_PAGE: usize = 64;

/// A current, authenticated policy snapshot supplied by the host. Contacts
/// require BOTH parties' explicit export consent. Rooms require permission of
/// subject and room. Following or owning a room alone never creates consent.
#[derive(Clone, PartialEq, Eq)]
pub struct Consent {
    pub source: DomainId,
    pub subject: IdentityId,
    pub request: OperationId,
    /// Bind consent to this verified graph view, including room generations.
    pub source_revision: u64,
    pub epoch: u64,
    pub starts: u64,
    pub expires: u64,
    pub contacts: BTreeSet<IdentityId>,
    pub memberships: BTreeSet<RoomId>,
}

/// Actor and source are bound by an authenticated session and fresh barrier.
/// None means unavailable or revoked. Never fall back to cached consent.
pub struct Read<'a> {
    pub source: DomainId,
    pub actor: IdentityId,
    pub now: u64,
    pub state: &'a SocialState,
    pub consent: Option<&'a Consent>,
}

impl Read<'_> {
    fn verified(&self) -> Option<&Consent> {
        let c = self.consent?;
        if self.actor.0 == [0; 32]
            || self.source.0 == [0; 32]
            || self.source != c.source
            || c.source_revision != self.state.revision()
            || self.actor != c.subject
            || c.request.0 == [0; 16]
            || c.epoch == 0
            || c.starts == 0
            || self.now < c.starts
            || self.now >= c.expires
            || c.contacts.len() > MAX_RELATIONSHIPS
            || c.memberships.len() > MAX_ROOMS
            || c.contacts.contains(&self.actor)
            || c.contacts.contains(&IdentityId([0; 32]))
            || c.memberships.contains(&RoomId([0; 16]))
        {
            return None;
        }
        Some(c)
    }
}

/// Portable hints only. These confer no automatic follow, membership, access
/// to history or room administration on a destination service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Edge {
    Contact(IdentityId),
    Member(RoomId),
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Page {
    pub subject: IdentityId,
    pub items: Vec<Edge>,
    pub more: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Limit,
    Restart,
    Closed,
}

/// Session-local cursor over the currently permitted subsequence only. Any
/// policy or state change invalidates it. The caller must start a fresh read.
pub struct Export {
    consent: Consent,
    revision: u64,
    last_time: u64,
    offset: usize,
    closed: bool,
}

impl Export {
    pub fn begin(read: &Read<'_>) -> Result<Self, Error> {
        let c = read.verified().ok_or(Error::Denied)?;
        Ok(Self {
            consent: c.clone(),
            revision: read.state.revision(),
            last_time: read.now,
            offset: 0,
            closed: false,
        })
    }

    pub fn page(&mut self, read: &Read<'_>, limit: usize) -> Result<Page, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if read.verified() != Some(&self.consent)
            || read.now < self.last_time
            || read.state.revision() != self.revision
        {
            self.closed = true;
            return Err(Error::Restart);
        }
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Error::Limit);
        }
        let actor = self.consent.subject;
        let s = read.state;
        let contacts = self
            .consent
            .contacts
            .iter()
            .copied()
            .filter(|&peer| {
                s.follows(actor, peer) && s.follows(peer, actor) && !s.blocked(actor, peer)
            })
            .map(Edge::Contact);
        let rooms = self
            .consent
            .memberships
            .iter()
            .copied()
            .filter(|room| {
                s.rooms
                    .get(room)
                    .is_some_and(|r| r.members.contains_key(&actor) && !s.blocked(actor, r.owner))
            })
            .map(Edge::Member);
        let mut items: Vec<_> = contacts
            .chain(rooms)
            .skip(self.offset)
            .take(limit + 1)
            .collect();
        let more = items.len() > limit;
        items.truncate(limit);
        self.offset += items.len();
        self.closed = !more;
        self.last_time = read.now;
        Ok(Page {
            subject: actor,
            items,
            more,
        })
    }
}

#[cfg(test)]
mod tests;
