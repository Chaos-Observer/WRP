//! Deterministic application boundary. Authentication and quorum barriers are
//! host responsibilities. These adapters never perform I/O or choose actors.
use crate::{invalid, Request, Response};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{fmt::Debug, io};
use wrp_core::{IdentityId, OperationId};
use wrp_social::{Decision, Intent, SocialState};

pub trait Application: Clone + Copy + Default + Debug + Eq + Ord + Send + Sync + 'static {
    type Request: Clone
        + Debug
        + std::fmt::Display
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static;
    type Response: Clone + Debug + Serialize + DeserializeOwned + Send + Sync + 'static;
    type State: Default + Clone + Debug + Eq + Send + Sync + 'static;
    const PROFILE: &'static str;
    const REPLICATION_PROFILE: &'static str;
    const DATABASE_ID: i64;
    fn apply(state: &mut Self::State, request: Self::Request) -> Self::Response;
    fn noop() -> Self::Response;
    fn encode(state: &Self::State) -> io::Result<Vec<u8>>;
    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State>;
    fn extends_history(state: &Self::State, previous: &Self::State) -> bool;

    /// Frame the application bytes with an explicit strict profile. This is an
    /// application interchange envelope, not a snapshot signature or quorum proof.
    fn encode_checkpoint(state: &Self::State) -> io::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Envelope<'a> {
            profile: &'static str,
            state: &'a [u8],
        }
        let bytes = Self::encode(state)?;
        let envelope = serde_json::to_vec(&Envelope {
            profile: Self::PROFILE,
            state: &bytes,
        })
        .map_err(|_| invalid("invalid application checkpoint encoding"))?;
        if envelope.len() > 32 * 1024 * 1024 {
            return Err(invalid("application checkpoint budget"));
        }
        Ok(envelope)
    }

    fn decode_checkpoint(bytes: &[u8]) -> io::Result<Self::State> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            profile: String,
            state: Vec<u8>,
        }
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(invalid("application checkpoint budget"));
        }
        let envelope: Envelope = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid application checkpoint encoding"))?;
        if envelope.profile != Self::PROFILE {
            return Err(invalid("application checkpoint profile mismatch"));
        }
        Self::decode_validate(&envelope.state)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct WorldApplication;
impl Application for WorldApplication {
    type Request = Request;
    type Response = Response;
    type State = wrp_world::World;
    const PROFILE: &'static str = "wrp-world-application/1";
    const DATABASE_ID: i64 = 0x57525231;
    const REPLICATION_PROFILE: &'static str = "wrp-raft-quic-alpha/2";
    fn apply(state: &mut Self::State, request: Request) -> Response {
        match request {
            Request::TickTo(t) => state
                .advance_to_tick(t)
                .map(Response::Tick)
                .unwrap_or_else(Response::Rejected),
            Request::Submit(intent) => state
                .apply(intent)
                .map(Response::Applied)
                .unwrap_or_else(Response::Rejected),
            Request::Admit {
                actor,
                operation,
                command,
            } => state
                .admit(actor, operation, command)
                .map(Response::Applied)
                .unwrap_or_else(Response::Rejected),
        }
    }
    fn noop() -> Response {
        Response::Noop
    }
    fn encode(state: &Self::State) -> io::Result<Vec<u8>> {
        postcard::to_stdvec(state).map_err(|_| invalid("invalid world state encoding"))
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State> {
        let (world, rest): (Self::State, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|_| invalid("invalid world state encoding"))?;
        if !rest.is_empty() {
            return Err(invalid("trailing world bytes"));
        }
        world
            .validate()
            .map_err(|_| invalid("invalid world state history"))?;
        Ok(world)
    }
    fn extends_history(state: &Self::State, previous: &Self::State) -> bool {
        state.extends_history(previous)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SocialRequest {
    Submit(Intent),
    Admit {
        actor: IdentityId,
        operation: OperationId,
        command: wrp_social::Command,
    },
}
impl std::fmt::Display for SocialRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Log request kind only. Never log social commands or envelope bytes.
        f.write_str(match self {
            Self::Submit(_) => "social submit",
            Self::Admit { .. } => "social admit",
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SocialResponse {
    Applied(Decision),
    Rejected(wrp_social::Error),
    Noop,
}
/// The shared alpha store permits 8 MiB metadata records. A JSON byte vector
/// can expand fourfold at each of the state and retained-snapshot wrappers.
/// Reserve 64 KiB for bounded static-membership metadata before that expansion.
/// This additional application budget must be checked before accepting effects.
pub const MAX_SOCIAL_REPLICA_STATE_BYTES: usize = (8 * 1024 * 1024 - 64 * 1024) / 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct SocialApplication;
impl Application for SocialApplication {
    type Request = SocialRequest;
    type Response = SocialResponse;
    type State = SocialState;
    const PROFILE: &'static str = "wrp-social-application/1";
    const DATABASE_ID: i64 = 0x57525232;
    const REPLICATION_PROFILE: &'static str = "wrp-social-raft-quic-alpha/1";
    fn apply(state: &mut Self::State, request: SocialRequest) -> SocialResponse {
        let mut candidate = state.clone();
        let decision = match request {
            SocialRequest::Submit(intent) => candidate.apply(intent),
            SocialRequest::Admit {
                actor,
                operation,
                command,
            } => candidate.submit(actor, operation, command),
        };
        match decision {
            Err(error) => SocialResponse::Rejected(error),
            Ok(decision) => {
                if !decision.replayed && Self::encode(&candidate).is_err() {
                    return SocialResponse::Rejected(wrp_social::Error::Capacity);
                }
                *state = candidate;
                SocialResponse::Applied(decision)
            }
        }
    }
    fn noop() -> SocialResponse {
        SocialResponse::Noop
    }
    fn encode(state: &Self::State) -> io::Result<Vec<u8>> {
        let bytes = state.encode_checkpoint().map_err(invalid)?;
        if bytes.len() > MAX_SOCIAL_REPLICA_STATE_BYTES {
            return Err(invalid(
                "social replica state exceeds durable snapshot budget",
            ));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State> {
        if bytes.len() > MAX_SOCIAL_REPLICA_STATE_BYTES {
            return Err(invalid(
                "social replica state exceeds durable snapshot budget",
            ));
        }
        SocialState::decode_checkpoint(bytes).map_err(invalid)
    }
    fn extends_history(state: &Self::State, previous: &Self::State) -> bool {
        state.extends_history(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replica_encoding_capacity_rejects_before_mutation_and_preserves_original_key() {
        let mut state = SocialState::default();
        let actor = |n| IdentityId([n; 32]);
        let request = |who, key, command| SocialRequest::Admit {
            actor: actor(who),
            operation: OperationId([key; 16]),
            command,
        };
        assert!(matches!(
            SocialApplication::apply(
                &mut state,
                request(2, 1, wrp_social::Command::Follow(actor(1)))
            ),
            SocialResponse::Applied(_)
        ));
        let send = request(
            1,
            1,
            wrp_social::Command::Direct {
                to: actor(2),
                envelope: vec![255; wrp_social::MAX_ENVELOPE_BYTES],
            },
        );
        assert!(matches!(
            SocialApplication::apply(&mut state, send.clone()),
            SocialResponse::Applied(_)
        ));
        let before = state.clone();
        assert_eq!(
            SocialApplication::apply(
                &mut state,
                request(
                    1,
                    2,
                    wrp_social::Command::Direct {
                        to: actor(2),
                        envelope: vec![255; wrp_social::MAX_ENVELOPE_BYTES]
                    }
                )
            ),
            SocialResponse::Rejected(wrp_social::Error::Capacity)
        );
        assert_eq!(state, before);
        assert!(matches!(
            SocialApplication::apply(&mut state, send),
            SocialResponse::Applied(Decision { replayed: true, .. })
        ));
        let bytes = SocialApplication::encode(&state).unwrap();
        assert_eq!(SocialApplication::decode_validate(&bytes).unwrap(), state);
    }

    #[test]
    fn world_and_social_requests_have_distinct_typed_deterministic_adapters() {
        let mut world = wrp_world::World::default();
        let world_response = WorldApplication::apply(
            &mut world,
            Request::Admit {
                actor: IdentityId([1; 32]),
                operation: OperationId([1; 16]),
                command: wrp_world::Command::Join,
            },
        );
        assert!(matches!(world_response, Response::Applied(_)));
        let mut social = SocialState::default();
        let social_response = SocialApplication::apply(
            &mut social,
            SocialRequest::Admit {
                actor: IdentityId([1; 32]),
                operation: OperationId([2; 16]),
                command: wrp_social::Command::Follow(IdentityId([2; 32])),
            },
        );
        assert!(matches!(social_response, SocialResponse::Applied(_)));
        let restored_world =
            WorldApplication::decode_validate(&WorldApplication::encode(&world).unwrap()).unwrap();
        let restored_social =
            SocialApplication::decode_validate(&SocialApplication::encode(&social).unwrap())
                .unwrap();
        assert_eq!(restored_world, world);
        assert_eq!(restored_social, social);
        let world_checkpoint = WorldApplication::encode_checkpoint(&world).unwrap();
        let social_checkpoint = SocialApplication::encode_checkpoint(&social).unwrap();
        assert_eq!(
            WorldApplication::decode_checkpoint(&world_checkpoint).unwrap(),
            world
        );
        assert_eq!(
            SocialApplication::decode_checkpoint(&social_checkpoint).unwrap(),
            social
        );
        assert!(SocialApplication::decode_checkpoint(&world_checkpoint).is_err());
        assert!(WorldApplication::decode_checkpoint(&social_checkpoint).is_err());
        assert_eq!(WorldApplication::PROFILE, "wrp-world-application/1");
        assert_eq!(SocialApplication::PROFILE, "wrp-social-application/1");
        assert_ne!(
            WorldApplication::DATABASE_ID,
            SocialApplication::DATABASE_ID
        );
        assert!(WorldApplication::extends_history(&world, &restored_world));
        assert!(SocialApplication::extends_history(
            &social,
            &restored_social
        ));
    }
}
