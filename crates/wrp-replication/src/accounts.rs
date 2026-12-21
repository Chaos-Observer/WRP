//! Typed replicated application for account control and recovery state.
//! Signature verification and account authorization remain node-host duties.

use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    account::{
        AccountDecision, AccountError, AccountId, AccountIntent, AccountState, RecoveryPolicy,
    },
    IdentityId,
};

pub const MAX_ACCOUNT_STATE_BYTES: usize = 384 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Accounts;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    account: Option<AccountState>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Initialize {
        account: AccountId,
        controllers: std::collections::BTreeSet<IdentityId>,
        recovery: RecoveryPolicy,
    },
    Apply {
        actor: IdentityId,
        intent: AccountIntent,
    },
}
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account control")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Initialized,
    Applied(AccountDecision),
    Rejected(AccountError),
    Noop,
}

impl Application for Accounts {
    type Request = Request;
    type Response = Response;
    type State = State;
    const PROFILE: &'static str = "wrp-account-control-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-account-control-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525235;
    fn apply(state: &mut State, request: Request) -> Response {
        match request {
            Request::Initialize {
                account,
                controllers,
                recovery,
            } => {
                if state.account.is_some() {
                    return Response::Rejected(AccountError::StateLimit);
                }
                match AccountState::new(account, controllers, recovery) {
                    Ok(account) => {
                        state.account = Some(account);
                        Response::Initialized
                    }
                    Err(error) => Response::Rejected(error),
                }
            }
            Request::Apply { actor, intent } => {
                let Some(current) = state.account.as_ref() else {
                    return Response::Rejected(AccountError::StateLimit);
                };
                let mut candidate = current.clone();
                match candidate.apply(actor, intent) {
                    Err(error) => Response::Rejected(error),
                    Ok(decision) => match Self::encode(&State {
                        account: Some(candidate.clone()),
                    }) {
                        Ok(_) => {
                            state.account = Some(candidate);
                            Response::Applied(decision)
                        }
                        Err(_) => Response::Rejected(AccountError::StateLimit),
                    },
                }
            }
        }
    }
    fn noop() -> Response {
        Response::Noop
    }
    fn encode(state: &State) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(state).map_err(|_| invalid("account state encoding"))?;
        if bytes.len() > MAX_ACCOUNT_STATE_BYTES {
            return Err(invalid("account state budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<State> {
        if bytes.len() > MAX_ACCOUNT_STATE_BYTES {
            return Err(invalid("account state budget"));
        }
        let (state, rest): (State, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| invalid("account state encoding"))?;
        if !rest.is_empty()
            || state
                .account
                .as_ref()
                .is_some_and(|account| account.validate().is_err())
        {
            return Err(invalid("account state invariant"));
        }
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical account state"));
        }
        Ok(state)
    }
    fn extends_history(state: &State, previous: &State) -> bool {
        match (&state.account, &previous.account) {
            (None, None) => true,
            (Some(current), Some(previous)) => current.extends_history(previous),
            (Some(_), None) => true,
            (None, Some(_)) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use wrp_core::{
        account::{AccountCommand, AccountId, RecoveryPolicy},
        OperationId,
    };

    fn state() -> AccountState {
        AccountState::new(
            AccountId([9; 32]),
            BTreeSet::from([IdentityId([1; 32])]),
            RecoveryPolicy {
                threshold: 1,
                members: BTreeSet::from([IdentityId([2; 32])]),
            },
        )
        .unwrap()
    }
    #[test]
    fn account_application_replays_and_restores_durable_control_state() {
        let mut state = State {
            account: Some(state()),
        };
        let request = Request::Apply {
            actor: IdentityId([1; 32]),
            intent: AccountIntent {
                operation: OperationId([1; 16]),
                expected_epoch: 0,
                command: AccountCommand::AddDevice {
                    device: wrp_core::account::DeviceId([3; 32]),
                    key: [4; 32],
                    capabilities: vec!["world.submit".into()],
                    expires_at_unix: 100,
                },
            },
        };
        assert!(matches!(
            Accounts::apply(&mut state, request.clone()),
            Response::Applied(_)
        ));
        assert!(matches!(
            Accounts::apply(&mut state, request),
            Response::Applied(AccountDecision { replayed: true, .. })
        ));
        let bytes = Accounts::encode(&state).unwrap();
        assert_eq!(Accounts::decode_validate(&bytes).unwrap(), state);
    }
}
