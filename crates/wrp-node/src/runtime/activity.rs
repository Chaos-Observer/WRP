//! Hosted client operations for two data-only application profiles. The
//! caller authenticates the source read on every poll or original lookup.
//! No network send, automatic retry, signing or domain decision is made here.
mod adapter;
use super::host::{CallCheck, CallPath, CallPolicy, DependencyCheck, NodeRuntime};
use crate::services::activity::{
    Event, Intent, Outcome, Refusal, Snapshot, State, Stream, MAX_WINDOW,
};
pub use adapter::{JournalAdapter, Namespace};
use ring::digest::{digest, SHA256};
use std::fmt::Write;
use wrp_core::{operation::OperationRef, OperationId};
use wrp_framework::{Binding, Instance, OperationGate, Role};
use wrp_store::client::ClientJournal;

fn instance(module: &str, role: &str) -> Instance {
    Instance {
        role: Role::new(module, role),
        domain: None,
    }
}
fn commit(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 size")
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for n in bytes {
        write!(s, "{n:02x}").expect("string formatting");
    }
    s
}

/// An exact local reference, scoped to the original actor and application.
/// Prediction is not authority. A duplicate permits a lookup only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub reference: OperationRef,
    pub prediction: Prediction,
    pub first_record: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prediction {
    ObjectBase(u64),
    WorkshopPending,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub stream: Stream,
    pub after: u64,
    pub through: u64,
    pub events: Vec<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access<'a> {
    Prepare(&'a OperationRef),
    Lookup(OperationId),
    Subscribe,
}

pub trait ActivityPolicy: CallPolicy {
    /// Check exact scope, current enrollment, any revocation and, for
    /// non-local reads, the authority and read barrier of this observation.
    fn authorized(
        &self,
        stream: &Stream,
        access: Access<'_>,
        source: Option<&Snapshot<'_>>,
    ) -> bool;
}

/// Account-scoped reads always require identity verification, even if a
/// policy would disable it for an anonymous public stream.
struct Authenticated<'a>(&'a dyn ActivityPolicy);
impl CallPolicy for Authenticated<'_> {
    fn permitted(&self, c: &CallCheck<'_>) -> bool {
        self.0.permitted(c)
    }
    fn applies(&self, c: &CallCheck<'_>, b: &Binding) -> Option<bool> {
        if b.dependency == "selected_identity" {
            Some(true)
        } else {
            self.0.applies(c, b)
        }
    }
    fn verify(&self, c: &CallCheck<'_>, g: &OperationGate) -> DependencyCheck {
        self.0.verify(c, g)
    }
}

fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Refusal> {
    serde_json::to_vec(v).map_err(|_| Refusal::Invalid)
}

/// Only call after filtering through Snapshot::subscribe. Two different
/// accepted entries can have the same redacted Event. Persist a private
/// binding to the authorized source entry alongside the projection. Never
/// return this commitment, timestamps or the original command to the UI.
fn inbox_record(read: &Snapshot<'_>, event: &Event) -> Result<Vec<u8>, Refusal> {
    let original = match &read.state {
        State::Objects(state) => {
            let position = usize::try_from(event.sequence).map_err(|_| Refusal::History)?;
            let entry = state.history().get(position).ok_or(Refusal::History)?;
            if !matches!(entry,wrp_core::asset_instance::components::Entry::Submit{actor,intent}
                if *actor==read.stream.reader && intent.operation==event.operation && intent.action.instance()==event.object)
            {
                return Err(Refusal::History);
            }
            encode(entry)?
        }
        State::Workshop(state) => {
            use wrp_world::workshop::{Entry, Outcome};
            let (position, result) = state
                .lookup(read.stream.account, event.operation)
                .ok_or(Refusal::History)?;
            if result
                != (Outcome::Crafted {
                    item: event.object,
                    event: event.sequence,
                })
            {
                return Err(Refusal::History);
            }
            let index = usize::try_from(position)
                .ok()
                .and_then(|n| n.checked_sub(1))
                .ok_or(Refusal::History)?;
            let entry = state.history().get(index).ok_or(Refusal::History)?;
            if !matches!(entry,Entry::Submit{intent,..} if intent.account==read.stream.account && intent.operation==event.operation)
            {
                return Err(Refusal::History);
            }
            encode(entry)?
        }
    };
    encode(&("wrp-activity-inbox/1-candidate", event, commit(&original)))
}

impl NodeRuntime {
    fn account_operation(
        &self,
        op: &str,
        stream: &Stream,
        access: Access<'_>,
        source: Option<&Snapshot<'_>>,
        policy: &dyn ActivityPolicy,
    ) -> Result<(), Refusal> {
        if !stream.valid() || source.is_some_and(|read| read.stream != *stream || !read.valid()) {
            return Err(Refusal::Scope);
        }
        let (role, path) = match access {
            Access::Prepare(_) => (instance("Interaction", "client_input"), CallPath::Local),
            _ => (instance("SDK", "client_library"), CallPath::ClientRequest),
        };
        let call = CallCheck {
            consumer: &role,
            operation: op,
            signals: None,
            allow_retained_read: false,
        };
        if self.check_call(&call, &Authenticated(policy)) != Ok(path)
            || !policy.authorized(stream, access, source)
        {
            return Err(Refusal::Policy);
        }
        Ok(())
    }

    fn journal_for(&mut self, s: &Stream) -> Result<&mut ClientJournal, Refusal> {
        self.adapter_mut::<JournalAdapter>(&instance("Store", "client_journal"))
            .ok_or(Refusal::Inactive)?
            .journal(s)
    }

    pub fn prepare_intent(
        &mut self,
        stream: &Stream,
        request: &Intent,
        policy: &dyn ActivityPolicy,
    ) -> Result<Prepared, Refusal> {
        if !request.matches(stream) {
            return Err(Refusal::Scope);
        }
        let bytes = encode(request)?;
        if bytes.len() > 8192 {
            return Err(Refusal::Invalid);
        }
        let reference = OperationRef {
            profile: stream.topic.profile().to_owned(),
            domain: hex(&stream.authority.domain),
            subject: hex(&stream.account.0),
            stream: hex(&stream.binding()),
            key: hex(&request.operation().0),
            body_ref: hex(&commit(&bytes)),
        };
        self.account_operation(
            "prepareIntent",
            stream,
            Access::Prepare(&reference),
            None,
            policy,
        )?;
        let store = CallCheck {
            consumer: &instance("Store", "client_journal"),
            operation: "prepareOriginal",
            signals: None,
            allow_retained_read: false,
        };
        if self.check_call(&store, policy) != Ok(CallPath::Local) {
            return Err(Refusal::Policy);
        }
        let db = self.journal_for(stream)?;
        let op = request.operation();
        if db
            .get(stream.account, op)
            .map_err(|_| Refusal::Storage)?
            .is_some_and(|row| row.request != bytes)
        {
            return Err(Refusal::Conflict);
        }
        let first_record = db
            .prepare(stream.account, op, &bytes)
            .map_err(|_| Refusal::Storage)?;
        let prediction = match request {
            Intent::Objects(i) => Prediction::ObjectBase(i.expected),
            Intent::Workshop(_) => Prediction::WorkshopPending,
        };
        Ok(Prepared {
            reference,
            prediction,
            first_record,
        })
    }

    /// Confirm only the exact persisted request. A missing reply is still
    /// unknown. Never substitute a cached decision or resend on this path.
    pub fn lookup_activity(
        &mut self,
        read: &Snapshot<'_>,
        op: OperationId,
        policy: &dyn ActivityPolicy,
    ) -> Result<Option<Outcome>, Refusal> {
        let stream = &read.stream;
        let authorize = |host: &Self| {
            host.account_operation(
                "lookupOrResume",
                stream,
                Access::Lookup(op),
                Some(read),
                policy,
            )
        };
        authorize(self)?;
        let stored = self
            .journal_for(stream)?
            .get(stream.account, op)
            .map_err(|_| Refusal::Storage)?
            .ok_or(Refusal::Invalid)?;
        let original: Intent =
            serde_json::from_slice(&stored.request).map_err(|_| Refusal::History)?;
        if original.operation() != op
            || encode(&original)? != stored.request
            || !original.matches(stream)
        {
            return Err(Refusal::History);
        }
        let outcome = read.lookup(&original)?;
        if outcome.is_none() && stored.decision.is_some() {
            return Err(Refusal::History);
        }
        authorize(self)?;
        if let Some(value) = outcome {
            let bytes = encode(&value)?;
            if stored.decision.is_some_and(|old| old != bytes) {
                return Err(Refusal::History);
            }
            self.journal_for(stream)?
                .confirm(stream.account, op, &stored.request, &bytes)
                .map_err(|_| Refusal::Storage)?;
        }
        Ok(outcome)
    }

    /// Pull one window and atomically save its inbox and cursor. Subsequent
    /// reads recheck the entire visible prefix of these bounded profiles. No
    /// general-purpose unbounded-history replay is implied.
    pub fn subscribe_activity(
        &mut self,
        read: &Snapshot<'_>,
        window: usize,
        policy: &dyn ActivityPolicy,
    ) -> Result<Delivery, Refusal> {
        if !(1..=MAX_WINDOW).contains(&window) {
            return Err(Refusal::Window);
        }
        let stream = &read.stream;
        let authorize = |host: &Self| {
            host.account_operation("subscribe", stream, Access::Subscribe, Some(read), policy)
        };
        authorize(self)?;
        let db = self.journal_for(stream)?;
        let after = db.cursor(stream.account).map_err(|_| Refusal::Storage)?;
        let mut position = 0;
        while position < after {
            let rows = db
                .events(stream.account, position, MAX_WINDOW)
                .map_err(|_| Refusal::Storage)?;
            if rows.is_empty() {
                return Err(Refusal::History);
            }
            let original = read.subscribe(position, rows.len())?;
            if original.len() != rows.len() {
                return Err(Refusal::History);
            }
            for ((seq, bytes), e) in rows.into_iter().zip(original) {
                if seq != e.sequence
                    || bytes != inbox_record(read, &e)?
                    || seq <= position
                    || seq > after
                {
                    return Err(Refusal::History);
                }
                position = seq;
            }
        }
        let events = read.subscribe(after, window)?;
        let page = events
            .iter()
            .map(|e| Ok((e.sequence, inbox_record(read, e)?)))
            .collect::<Result<Vec<_>, Refusal>>()?;
        authorize(self)?;
        let db = self.journal_for(stream)?;
        if !db
            .advance(stream.account, after, &page)
            .map_err(|_| Refusal::Storage)?
        {
            return Err(Refusal::Conflict);
        }
        let through = events.last().map_or(after, |e| e.sequence);
        Ok(Delivery {
            stream: *stream,
            after,
            through,
            events,
        })
    }
}
