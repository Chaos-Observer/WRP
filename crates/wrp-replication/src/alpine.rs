//! Independent Alpine replication profile, without a user listener.
use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_world::{
    alpine::{Error, Intent, Survey},
    Decision,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Alpine;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Proposal {
    Submit(Intent),
    TickTo(u64),
}
impl std::fmt::Display for Proposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Submit(_) => "survey action",
            Self::TickTo(_) => "survey tick",
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Applied(Decision),
    Rejected(Error),
    Tick(u64),
    Noop,
}
impl Application for Alpine {
    type State = Survey;
    type Request = Proposal;
    type Response = Reply;
    const DATABASE_ID: i64 = 0x57525233;
    const PROFILE: &'static str = "wrp-alpine-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-alpine-raft-quic-alpha/1";
    fn apply(state: &mut Survey, request: Proposal) -> Reply {
        match request {
            Proposal::Submit(intent) => state
                .apply(intent)
                .map(Reply::Applied)
                .unwrap_or_else(Reply::Rejected),
            Proposal::TickTo(tick) => state
                .advance(tick)
                .map(Reply::Tick)
                .unwrap_or_else(Reply::Rejected),
        }
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Survey) -> io::Result<Vec<u8>> {
        postcard::to_stdvec(&(Self::PROFILE, state.tick(), state.history()))
            .map_err(|_| invalid("invalid survey encoding"))
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Survey> {
        if bytes.len() > 384 * 1024 {
            return Err(invalid("survey byte budget"));
        }
        type Snapshot<'a> = (&'a str, u64, Vec<(u64, Intent)>);
        let ((profile, tick, records), rest) = postcard::take_from_bytes::<Snapshot<'_>>(bytes)
            .map_err(|_| invalid("invalid survey encoding"))?;
        if !rest.is_empty() || profile != Self::PROFILE {
            return Err(invalid("survey profile or trailing data"));
        }
        let state =
            Survey::restore(tick, &records).map_err(|_| invalid("invalid survey history"))?;
        if Self::encode(&state)? != bytes {
            return Err(invalid("noncanonical survey history"));
        }
        Ok(state)
    }
    fn extends_history(state: &Survey, previous: &Survey) -> bool {
        state.extends_history(previous)
    }
}
