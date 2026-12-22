//! Explicit-enrollment workshop. Only the host constructs trusted log entries.
use crate::{
    replicated_world::{ReplicatedHost, WORK_TIMEOUT},
    Result,
};
use openraft::raft::ReadPolicy;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{sleep, timeout};
use wrp_core::{account::AccountId, IdentityId};
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_replication::{application::Application, workshop::WorkshopApplication};
use wrp_transport_quic::{receive_request, respond};
use wrp_world::workshop::{
    Action, Entry, Event, Genesis, Intent, Outcome, Refusal, Reply, Workshop, MAX_AGENTS,
};

pub const PROFILE: &str = "workshop-raft-host/1";
pub const MAX_INPUT: usize = 8192;
pub const PAGE_SIZE: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub profile: String,
    pub enrollment_policy: [u8; 32],
    pub command: Command,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Probe,
    Submit(Intent),
    /// The original actor identifies the historic request, never the reader.
    Lookup {
        original_actor: IdentityId,
        intent: Intent,
    },
    Events {
        account: AccountId,
        after: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Leader {
        profile: String,
        actor: IdentityId,
        policy: [u8; 32],
    },
    Decision {
        actor: IdentityId,
        intent: Box<Intent>,
        position: u64,
        outcome: Outcome,
        replayed: bool,
    },
    Unconfirmed,
    Events {
        account: AccountId,
        after: u64,
        events: Vec<Event>,
    },
    Refused(Refusal),
    Unavailable,
}

impl Response {
    pub(crate) fn kind(&self) -> MessageKind {
        match self {
            Self::Refused(_) | Self::Unavailable => MessageKind::Error,
            _ => MessageKind::Decision,
        }
    }
}

pub(crate) fn validate_genesis(
    mut genesis: Genesis,
    world: WorldId,
    clients: &BTreeMap<NodeId, IdentityId>,
) -> Result<Genesis> {
    let actors: BTreeSet<_> = clients.values().copied().collect();
    if actors.len() != clients.len()
        || actors.contains(&IdentityId([0; 32]))
        || genesis.domain.0 != world.0
        || genesis
            .accounts
            .iter()
            .any(|a| !actors.contains(&a.controller))
    {
        return Err("invalid workshop enrollment or domain".into());
    }
    genesis.accounts.sort_by_key(|a| a.account);
    genesis.materials.sort();
    if WorkshopApplication::apply(&mut Workshop::default(), Entry::Open(genesis.clone()))
        != Reply::Ready
    {
        return Err("invalid workshop genesis".into());
    }
    Ok(genesis)
}

fn parse(
    frame: &Frame,
    peer: NodeId,
    world: WorldId,
    policy: [u8; 32],
    enrolled: &BTreeMap<NodeId, IdentityId>,
) -> Result<Command> {
    if frame.header.kind != MessageKind::Intent
        || frame.header.sender != peer
        || frame.header.world != world
        || frame.payload.len() > MAX_INPUT
    {
        return Err("invalid workshop frame".into());
    }
    let input: Input = serde_json::from_slice(&frame.payload)?;
    if input.profile != PROFILE || input.enrollment_policy != policy {
        return Err("invalid workshop profile or policy".into());
    }
    match &input.command {
        Command::Submit(i) | Command::Lookup { intent: i, .. } => {
            if i.domain.0 != world.0
                || i.operation.0 == [0; 16]
                || matches!(input.command, Command::Submit(_))
                    && i.operation != frame.header.request
            {
                return Err("wrong operation binding".into());
            }
            let known = |key| enrolled.values().any(|actor| actor.0 == key);
            match &i.action {
                Action::Enroll { key, .. } if !known(*key) => return Err("unknown device".into()),
                Action::Delegate { agents, .. }
                    if agents.len() > MAX_AGENTS || agents.iter().any(|a| !known(a.0)) =>
                {
                    return Err("invalid agent roster".into())
                }
                _ => {}
            }
        }
        _ => {}
    }
    Ok(input.command)
}

fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl ReplicatedHost<WorkshopApplication> {
    fn opened(&self, state: &Workshop) -> Result<bool> {
        match state.history().first() {
            None => Ok(false),
            Some(Entry::Open(g)) if Some(g) == self.workshop_genesis.as_ref() => Ok(true),
            _ => Err("workshop genesis mismatch".into()),
        }
    }

    pub async fn initialize_workshop(&self) -> Result<()> {
        let genesis = self
            .workshop_genesis
            .as_ref()
            .ok_or("missing workshop genesis")?;
        loop {
            if self.opened(&self.store.local_state().await?)? {
                return Ok(());
            }
            // Lost acknowledgment: consult the installed history before retrying.
            // A second open cannot reissue supply.
            if self.raft.is_leader() {
                let _ = timeout(
                    WORK_TIMEOUT,
                    self.raft.client_write(Entry::Open(genesis.clone())),
                )
                .await;
            }
            sleep(Duration::from_millis(150)).await;
        }
    }

    async fn handle_workshop(&self, peer: NodeId, frame: &Frame) -> Result<Response> {
        let actor = *self.clients.get(&peer).ok_or("unknown workshop peer")?;
        let Ok(command) = parse(
            frame,
            peer,
            self.world,
            self.enrollment_policy,
            &self.clients,
        ) else {
            return Ok(Response::Refused(Refusal::Invalid));
        };
        if !matches!(command, Command::Submit(_)) {
            self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await?;
        }
        let state = self.store.local_state().await?;
        if !self.opened(&state)? {
            return Ok(Response::Unavailable);
        }
        Ok(match command {
            Command::Probe => Response::Leader {
                profile: PROFILE.to_owned(),
                actor,
                policy: self.enrollment_policy,
            },
            Command::Submit(intent) => {
                let entry = Entry::Submit {
                    peer: actor,
                    at: clock()?,
                    intent: intent.clone(),
                };
                match self.raft.client_write(entry).await?.data {
                    Reply::Decided {
                        position,
                        outcome,
                        replayed,
                    } => Response::Decision {
                        actor,
                        intent: Box::new(intent),
                        position,
                        outcome,
                        replayed,
                    },
                    Reply::Refused(r) => Response::Refused(r),
                    _ => Response::Unavailable,
                }
            }
            Command::Lookup {
                original_actor,
                intent,
            } => match state.receipt_for(actor, clock()?, original_actor, &intent) {
                Ok(Some((position, outcome))) => Response::Decision {
                    actor: original_actor,
                    intent: Box::new(intent),
                    position,
                    outcome,
                    replayed: true,
                },
                Ok(None) => Response::Unconfirmed,
                Err(r) => Response::Refused(r),
            },
            Command::Events { account, after } => {
                match state.events_for(actor, account, after, PAGE_SIZE) {
                    Ok(events) => Response::Events {
                        account,
                        after,
                        events,
                    },
                    Err(r) => Response::Refused(r),
                }
            }
        })
    }

    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(_permit) => match timeout(WORK_TIMEOUT, self.handle_workshop(peer, &frame)).await {
                Ok(Ok(reply)) => reply,
                _ => Response::Unavailable,
            },
            Err(_) => Response::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.hop = 0;
        header.kind = reply.kind();
        respond(send, &Frame::new(header, serde_json::to_vec(&reply)?)?).await
    }
}

#[cfg(test)]
mod tests;
