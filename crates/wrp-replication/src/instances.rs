//! Typed replicated application for unique asset instances.

use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    asset_instance::{AssetDecision, AssetError, AssetInstanceState, AssetIntent},
    IdentityId,
};

pub const MAX_INSTANCE_STATE_BYTES: usize = 384 * 1024;
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Instances;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Submit {
        actor: IdentityId,
        intent: AssetIntent,
    },
}
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("asset instance transition")
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Applied(AssetDecision),
    Rejected(AssetError),
    Noop,
}
impl Application for Instances {
    type Request = Request;
    type Response = Response;
    type State = AssetInstanceState;
    const PROFILE: &'static str = "wrp-asset-instance-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-asset-instance-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525237;
    fn apply(state: &mut AssetInstanceState, request: Request) -> Response {
        let mut candidate = state.clone();
        let Request::Submit { actor, intent } = request;
        match candidate.apply(actor, intent) {
            Err(error) => Response::Rejected(error),
            Ok(decision) => match Self::encode(&candidate) {
                Ok(_) => {
                    *state = candidate;
                    Response::Applied(decision)
                }
                Err(_) => Response::Rejected(AssetError::HistoryLimit),
            },
        }
    }
    fn noop() -> Response {
        Response::Noop
    }
    fn encode(state: &AssetInstanceState) -> io::Result<Vec<u8>> {
        let bytes =
            postcard::to_stdvec(state).map_err(|_| invalid("asset instance state encoding"))?;
        if bytes.len() > MAX_INSTANCE_STATE_BYTES {
            return Err(invalid("asset instance state budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<AssetInstanceState> {
        if bytes.len() > MAX_INSTANCE_STATE_BYTES {
            return Err(invalid("asset instance state budget"));
        }
        let (state, rest): (AssetInstanceState, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|_| invalid("asset instance state encoding"))?;
        if !rest.is_empty() || state.validate().is_err() || Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical asset instance state"));
        }
        Ok(state)
    }
    fn extends_history(state: &AssetInstanceState, previous: &AssetInstanceState) -> bool {
        state.extends_history(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::{
        asset_instance::{AssetAction, AssetInstanceId, AssetLocation},
        OperationId,
    };
    #[test]
    fn unique_instance_transition_is_replicable_and_restorable() {
        let mut state = AssetInstanceState::default();
        let request = Request::Submit {
            actor: IdentityId([1; 32]),
            intent: AssetIntent {
                operation: OperationId([1; 16]),
                expected_revision: 0,
                action: AssetAction::Mint {
                    instance: AssetInstanceId([2; 32]),
                    class: "medkit".into(),
                    location: AssetLocation::Owned {
                        owner: IdentityId([1; 32]),
                    },
                    metadata_digest: [3; 32],
                },
            },
        };
        assert!(matches!(
            Instances::apply(&mut state, request),
            Response::Applied(_)
        ));
        let bytes = Instances::encode(&state).unwrap();
        assert_eq!(Instances::decode_validate(&bytes).unwrap(), state);
    }
}
