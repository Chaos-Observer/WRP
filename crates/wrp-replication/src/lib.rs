//! Experimental crash-fault replication with durable storage and replica QUIC.
//! User services must separately authenticate and bind actor and world scope.
//! Raft tolerates crash faults among enrolled voters, not Byzantine operators.
use serde::{Deserialize, Serialize};
use std::{fmt, io};
use wrp_core::{IdentityId, OperationId};
use wrp_world::{Command, Decision, Intent, World};
pub mod account_assets;
pub mod account_region;
pub mod accounts;
pub mod agent;
pub mod alpine;
pub mod application;
pub mod arbitration;
pub mod assets;
pub mod community;
pub mod compute;
pub mod control_migration;
pub mod directory;
pub mod im;
pub mod instances;
mod journal;
pub mod pelagos;
pub mod publication;
pub mod quic;
mod registry;
pub mod seam;
pub mod store;
pub mod things;
pub mod transfers;
pub mod workshop;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Submit(Intent),
    Admit {
        actor: IdentityId,
        operation: OperationId,
        command: Command,
    },
    /// Chosen by the leader host loop and replicated, never by a user.
    TickTo(u64),
}
impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Response {
    Applied(Decision),
    Tick(u64),
    Rejected(wrp_world::Error),
    Noop,
}
/// Application-typed OpenRaft configuration. The world alias retains all
/// original default Raft associated types and serialized representations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct ApplicationConfig<A: application::Application>(std::marker::PhantomData<A>);
impl<A: application::Application> openraft::RaftTypeConfig for ApplicationConfig<A> {
    type D = A::Request;
    type R = A::Response;
    type NodeId = u64;
    type Node = openraft::impls::BasicNode;
    type Term = u64;
    type LeaderId = openraft::impls::leader_id_adv::LeaderId<u64, u64>;
    type Vote = openraft::impls::Vote<Self::LeaderId>;
    type Membership = openraft::impls::Membership<Self::NodeId, Self::Node>;
    type MembershipEdit = openraft::impls::ChangeMembers<Self::NodeId, Self::Node>;
    type Payload = openraft::impls::EntryPayload<Self::D, Self::Membership>;
    type Entry = openraft::impls::Entry<
        <Self::LeaderId as openraft::vote::RaftLeaderId>::Committed,
        Self::Payload,
    >;
    type Responder<T>
        = openraft::impls::ProgressResponder<Self, T>
    where
        T: openraft::OptionalSend + 'static;
    type Batch<T>
        = openraft::impls::InlineBatch<T>
    where
        T: openraft::OptionalSend + 'static;
    type AsyncRuntime = openraft::impls::TokioRuntime;
    type ErrorSource = openraft::impls::BoxedErrorSource;
}
pub type TypeConfig = ApplicationConfig<application::WorldApplication>;
pub type SocialTypeConfig = ApplicationConfig<application::SocialApplication>;
pub type Entry = openraft::type_config::alias::EntryOf<TypeConfig>;
pub type LogId = openraft::type_config::alias::LogIdOf<TypeConfig>;
pub type Vote = openraft::type_config::alias::VoteOf<TypeConfig>;
pub type Membership = openraft::type_config::alias::StoredMembershipOf<TypeConfig>;
pub type Meta = openraft::type_config::alias::SnapshotMetaOf<TypeConfig>;
pub type Snapshot = openraft::type_config::alias::SnapshotOf<TypeConfig, Vec<u8>>;

pub(crate) fn invalid(message: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}
pub(crate) fn io_error(error: impl ToString) -> io::Error {
    io::Error::other(error.to_string())
}
pub(crate) fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(invalid)
}
pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(invalid)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub last: Option<LogId>,
    pub membership: Membership,
    pub world: Vec<u8>,
}
impl State {
    #[cfg(test)]
    fn validate(&self) -> io::Result<World> {
        self.validate_for::<application::WorldApplication>()
    }
    fn empty_for<A: application::Application>() -> io::Result<Self> {
        Ok(Self {
            world: A::encode(&A::State::default())?,
            ..Self::default()
        })
    }
    fn validate_for<A: application::Application>(&self) -> io::Result<A::State> {
        let world = A::decode_validate(&self.world)?;
        if self
            .membership
            .log_id()
            .as_ref()
            .is_some_and(|m| self.last.as_ref().is_none_or(|l| m.index > l.index))
        {
            return Err(invalid("membership exceeds applied state"));
        }
        Ok(world)
    }
    fn meta(&self) -> Meta {
        Meta {
            last_log_id: self.last,
            last_membership: self.membership.clone(),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod social_tests;

// Only tests that also need private state use the harness inside this crate.
// Public application scenarios compile in separate integration test targets.
#[cfg(test)]
use crate as runtime;
#[cfg(test)]
#[path = "../tests/support/quic.rs"]
mod foundation_cluster_tests;
