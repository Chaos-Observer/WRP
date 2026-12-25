//! Two bounded, source-specific activity projections. Only an authenticated
//! service adapter can supply the current read barrier and authority. Never
//! expose the backing application or another reader's events in a response.
use serde::{Deserialize, Serialize};
use wrp_core::{
    account::AccountId,
    asset_instance::{components as things, AssetInstanceId},
    IdentityId, OperationId,
};
use wrp_framework::lifecycle::DomainScope;
use wrp_replication::{application::Application, things::Things, workshop::WorkshopApplication};
use wrp_world::workshop;

pub const MAX_WINDOW: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Objects,
    Workshop,
}
impl Topic {
    pub fn profile(self) -> &'static str {
        match self {
            Self::Objects => Things::PROFILE,
            Self::Workshop => WorkshopApplication::PROFILE,
        }
    }
}

/// The reader and account binding are derived from authenticated admission.
/// A workshop controller and a Things account have different access rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream {
    pub topic: Topic,
    pub authority: DomainScope,
    pub account: AccountId,
    pub reader: IdentityId,
}
impl Stream {
    pub fn valid(&self) -> bool {
        self.authority.is_bound()
            && self.account.0 != [0; 32]
            && self.reader.0 != [0; 32]
            && (self.topic == Topic::Workshop || self.reader.0 == self.account.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Intent {
    Objects(things::Intent),
    Workshop(workshop::Intent),
}
impl Intent {
    pub fn operation(&self) -> OperationId {
        match self {
            Self::Objects(i) => i.operation,
            Self::Workshop(i) => i.operation,
        }
    }
    pub fn matches(&self, scope: &Stream) -> bool {
        scope.valid()
            && self.operation().0 != [0; 16]
            && match self {
                Self::Objects(i) => {
                    scope.topic == Topic::Objects && i.domain.0 == scope.authority.domain
                }
                Self::Workshop(i) => {
                    scope.topic == Topic::Workshop
                        && i.domain.0 == scope.authority.domain
                        && i.account == scope.account
                }
            }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Outcome {
    Object {
        revision: u64,
    },
    Workshop {
        position: u64,
        outcome: workshop::Outcome,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Change {
    Custody,
    Components,
    Crafted,
}

/// Only information about the reader's own accepted operations. A historical
/// event cannot indicate present ownership, permissions or possession.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub sequence: u64,
    pub operation: OperationId,
    pub object: AssetInstanceId,
    pub kind: Change,
}

pub enum State<'a> {
    Objects(&'a things::Objects),
    Workshop(&'a workshop::Workshop),
}

/// The hosting service constructs this only after authenticating the reader,
/// current policy and obtaining a fresh read barrier in the named domain.
pub struct Snapshot<'a> {
    pub stream: Stream,
    pub at: u64,
    pub state: State<'a>,
}

impl Snapshot<'_> {
    pub fn valid(&self) -> bool {
        if !self.stream.valid() || self.at == 0 {
            return false;
        }
        let domain = self.stream.authority.domain;
        match &self.state {
            State::Objects(s) => {
                self.stream.topic == Topic::Objects
                    && s.genesis().is_some_and(|g| g.domain.0 == domain)
            }
            State::Workshop(s) => {
                self.stream.topic == Topic::Workshop
                    && matches!(s.history().first(),Some(workshop::Entry::Open(g)) if g.domain.0==domain)
            }
        }
    }

    /// No match is unknown, never a definitive negative outcome.
    pub fn lookup(&self, original: &Intent) -> Result<Option<Outcome>, Refusal> {
        if !self.valid() || !original.matches(&self.stream) {
            return Err(Refusal::Scope);
        }
        let reader = self.stream.reader;
        match (&self.state,original) {
            (State::Objects(s),Intent::Objects(i))=>Ok(s.history().iter().enumerate()
                .find(|(_,e)|matches!(e,things::Entry::Submit{actor,intent} if *actor==reader && intent==i))
                .map(|(index,_)|Outcome::Object{revision:index as u64})),
            (State::Workshop(s),Intent::Workshop(i))=>s.receipt_for(reader,self.at,reader,i)
                .map(|r|r.map(|(position,outcome)|Outcome::Workshop{position,outcome}))
                .map_err(|_|Refusal::Scope),
            _=>Err(Refusal::Scope)
        }
    }

    /// Bounded pull. Positive cursors must identify an event visible to this
    /// reader. Gaps belonging to another actor remain invisible.
    pub fn subscribe(&self, after: u64, window: usize) -> Result<Vec<Event>, Refusal> {
        if !self.valid() {
            return Err(Refusal::Scope);
        }
        if !(1..=MAX_WINDOW).contains(&window) {
            return Err(Refusal::Window);
        }
        let reader = self.stream.reader;
        match &self.state {
            State::Workshop(s) => s
                .events_for(reader, self.stream.account, after, window)
                .map(|page| {
                    page.into_iter()
                        .map(|e| Event {
                            sequence: e.sequence,
                            operation: e.operation,
                            object: e.item,
                            kind: Change::Crafted,
                        })
                        .collect()
                })
                .map_err(|_| Refusal::History),
            State::Objects(s) => {
                let offset = usize::try_from(after).map_err(|_| Refusal::History)?;
                if after != 0
                    && !matches!(s.history().get(offset),Some(things::Entry::Submit{actor,..}) if *actor==reader)
                {
                    return Err(Refusal::History);
                }
                Ok(s.history()
                    .iter()
                    .enumerate()
                    .skip(offset + 1)
                    .filter_map(|(i, e)| {
                        let things::Entry::Submit { actor, intent } = e else {
                            return None;
                        };
                        if *actor != reader {
                            return None;
                        }
                        Some(Event {
                            sequence: i as u64,
                            operation: intent.operation,
                            object: intent.action.instance(),
                            kind: match &intent.action {
                                things::Action::Object(_) => Change::Custody,
                                things::Action::UpdateComponents { .. } => Change::Components,
                            },
                        })
                    })
                    .take(window)
                    .collect())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Inactive,
    Policy,
    Scope,
    Window,
    History,
    Storage,
    Conflict,
    Invalid,
}
