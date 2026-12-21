//! Static-voter replication for the seed and accepted habitat changes.
use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_world::pelagos::{Decision, Error, Intent, Survey};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pelagos;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Initialize(u32),
    Submit(Intent),
}
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("habitat change")
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Reply {
    Ready,
    Applied(Decision),
    Rejected(Error),
    Uninitialized,
    Noop,
}
impl Application for Pelagos {
    type State = Option<Survey>;
    type Request = Request;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x57525239;
    const PROFILE: &'static str = "wrp-pelagos-atoll-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-pelagos-atoll-raft-quic-alpha/1";
    fn apply(state: &mut Self::State, req: Request) -> Reply {
        match req {
            Request::Initialize(seed) => {
                if state.as_ref().is_some_and(|s| s.seed() != seed) {
                    return Reply::Rejected(Error::WrongRegion);
                }
                state.get_or_insert_with(|| Survey::new(seed));
                Reply::Ready
            }
            Request::Submit(intent) => match state {
                None => Reply::Uninitialized,
                Some(s) => s
                    .apply(intent)
                    .map(Reply::Applied)
                    .unwrap_or_else(Reply::Rejected),
            },
        }
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Self::State) -> io::Result<Vec<u8>> {
        postcard::to_stdvec(&(
            Self::PROFILE,
            state.as_ref().map(|s| (s.seed(), s.history())),
        ))
        .map_err(|_| invalid("pelagos encode"))
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Self::State> {
        if bytes.len() > 512 {
            return Err(invalid("pelagos byte budget"));
        }
        type Checkpoint<'a> = (&'a str, Option<(u32, Vec<Intent>)>);
        let ((profile, payload), tail) = postcard::take_from_bytes::<Checkpoint<'_>>(bytes)
            .map_err(|_| invalid("pelagos encoding"))?;
        if !tail.is_empty() || profile != Self::PROFILE {
            return Err(invalid("pelagos profile"));
        }
        let state = payload
            .map(|(seed, events)| Survey::restore(seed, &events))
            .transpose()
            .map_err(|_| invalid("pelagos history"))?;
        if Self::encode(&state)? != bytes {
            return Err(invalid("pelagos noncanonical"));
        }
        Ok(state)
    }
    fn extends_history(state: &Self::State, old: &Self::State) -> bool {
        old.as_ref().is_none_or(|before| {
            state
                .as_ref()
                .is_some_and(|after| after.extends_history(before))
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::{IdentityId, OperationId};
    use wrp_world::pelagos::Action;
    #[test]
    fn genesis_and_snapshot_cannot_replace_accepted_changes() {
        let mut state = None;
        let intent = Intent {
            actor: IdentityId([1; 32]),
            operation: OperationId([3; 16]),
            site: 1,
            seed: 0,
            expected_revision: 0,
            action: Action::Sample,
        };
        assert_eq!(
            Pelagos::apply(&mut state, Request::Submit(intent)),
            Reply::Uninitialized
        );
        assert_eq!(
            Pelagos::apply(&mut state, Request::Initialize(0)),
            Reply::Ready
        );
        let old = state.clone();
        assert!(matches!(
            Pelagos::apply(&mut state, Request::Submit(intent)),
            Reply::Applied(_)
        ));
        assert_eq!(
            Pelagos::apply(&mut state, Request::Initialize(0)),
            Reply::Ready
        );
        assert_eq!(
            Pelagos::apply(&mut state, Request::Initialize(1)),
            Reply::Rejected(Error::WrongRegion)
        );
        assert!(!Pelagos::extends_history(&old, &state));
        assert!(!Pelagos::extends_history(&None, &state));
        let mut bytes = Pelagos::encode(&state).unwrap();
        assert_eq!(Pelagos::decode_validate(&bytes).unwrap(), state);
        bytes.push(0);
        assert!(Pelagos::decode_validate(&bytes).is_err());
        let invalid =
            postcard::to_stdvec(&(Pelagos::PROFILE, Some((0u32, vec![intent, intent])))).unwrap();
        assert!(Pelagos::decode_validate(&invalid).is_err());
        assert!(Pelagos::decode_validate(&[0; 513]).is_err());
    }
}
