//! A portal-independent, opt-in domain for account control and inventory.
mod wire;
use crate::{
    asset_service::{decimal, BalanceView},
    runtime::group::{ReplicatedHost, WORK_TIMEOUT},
    Result,
};
use openraft::raft::ReadPolicy;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{sleep, timeout};
pub use wire::*;
use wrp_core::{account::AccountId, IdentityId};
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_replication::{
    account_assets::{AccountAssets, Entry, Genesis, Registration, Reply, State},
    application::Application,
    assets::Error,
};
use wrp_transport_quic::{receive_request, respond};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisConfig {
    accounts: Vec<Registration>,
    issuers: Vec<AccountId>,
}

impl GenesisConfig {
    pub(crate) fn validate(
        mut self,
        world: WorldId,
        clients: &BTreeMap<NodeId, IdentityId>,
    ) -> Result<Genesis> {
        self.accounts.sort_by_key(|r| r.account);
        self.issuers.sort();
        let genesis = Genesis {
            world,
            accounts: self.accounts,
            issuers: self.issuers,
            principals: clients
                .iter()
                .map(|(pin, id)| (*pin, AccountId(id.0)))
                .collect(),
        };
        if AccountAssets::apply(&mut State::default(), Entry::Bootstrap(genesis.clone()))
            != Reply::Ready
        {
            return Err("invalid account assets genesis".into());
        }
        Ok(genesis)
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn read(
    state: &State,
    command: Command,
    account: AccountId,
    peer: NodeId,
    now: u64,
    policy: [u8; 32],
) -> Result<Response> {
    let rejected = |error: Error| Response::Rejected(error.into());
    Ok(match command {
        Command::Access => state
            .access(account, peer, now)
            .map(Response::Access)
            .unwrap_or_else(|| rejected(Error::Forbidden)),
        Command::Balance { item } => match state.balance(account, peer, now, &item) {
            Ok((revision, balance, may_issue)) => Response::Balance(BalanceView {
                item,
                actor: IdentityId(account.0),
                revision: revision.to_string(),
                available: balance.available.to_string(),
                reserved: balance.reserved.to_string(),
                may_issue,
            }),
            Err(e) => rejected(e),
        },
        Command::Inventory { limit, cursor } => {
            let world = state.genesis().ok_or("inventory missing genesis")?.world;
            let at = match &cursor {
                Some(c) => Some((decimal(&c.revision)?, &c.after)),
                None => None,
            };
            match state.inventory(account, peer, now, limit, at) {
                Ok(page) => Response::Inventory {
                    account,
                    revision: page.revision.to_string(),
                    items: page
                        .items
                        .into_iter()
                        .map(|(item, pos)| Holding {
                            item,
                            available: pos.available.to_string(),
                            reserved: pos.reserved.to_string(),
                        })
                        .collect(),
                    next: page.next.map(|after| Cursor {
                        world,
                        account,
                        policy,
                        revision: page.revision.to_string(),
                        after,
                    }),
                },
                Err(e) => rejected(e),
            }
        }
        Command::Lookup(original) => match state.lookup(peer, now, &original.change()?) {
            Ok(Some(d)) => Response::Confirmed {
                original: Box::new(original),
                decision: d.into(),
            },
            Ok(None) => Response::Unconfirmed,
            Err(e) => rejected(e),
        },
        _ => Response::Invalid,
    })
}

impl ReplicatedHost<AccountAssets> {
    pub async fn initialize_account_assets(&self) -> Result<()> {
        let expected = self
            .genesis
            .account_assets()
            .ok_or("missing account assets genesis")?;
        loop {
            let state = self.store.local_state().await?;
            match state.genesis() {
                Some(actual) if expected == actual => return Ok(()),
                Some(_) => return Err("account assets genesis mismatch".into()),
                None if self.raft.is_leader() => {
                    // A lost response is ambiguous. Re-read state before a retry.
                    let _ = timeout(
                        WORK_TIMEOUT,
                        self.raft.client_write(Entry::Bootstrap(expected.clone())),
                    )
                    .await;
                }
                None => {}
            }
            sleep(Duration::from_millis(150)).await;
        }
    }

    fn parse(&self, frame: &Frame, peer: NodeId, account: AccountId) -> Result<Command> {
        if frame.header.kind != MessageKind::Intent
            || frame.header.world != self.world
            || frame.header.sender != peer
            || frame.header.request.0 == [0; 16]
        {
            return Err("invalid account assets frame".into());
        }
        let input: Input = decode(&frame.payload, MAX_INPUT)?;
        if input.profile != PROFILE
            || input.enrollment_policy != self.enrollment_policy
            || input
                .command
                .binding(self.world, account, self.enrollment_policy)?
                .is_some_and(|op| op != frame.header.request)
        {
            return Err("account assets scope mismatch".into());
        }
        Ok(input.command)
    }

    async fn handle_assets(&self, peer: NodeId, frame: &Frame) -> Result<Response> {
        let account = AccountId(self.clients.get(&peer).ok_or("unenrolled peer")?.0);
        let Ok(command) = self.parse(frame, peer, account) else {
            return Ok(Response::Invalid);
        };
        if !matches!(command, Command::Control { .. } | Command::Submit(_)) {
            self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await?;
        }
        let state = self.store.local_state().await?;
        if state.genesis().is_none() || state.genesis() != self.genesis.account_assets() {
            return Ok(Response::Unavailable);
        }
        let (proposal, original) = match command {
            Command::Probe => {
                return Ok(Response::Leader {
                    profile: PROFILE.into(),
                    world: self.world,
                    account,
                    policy: self.enrollment_policy,
                })
            }
            Command::Control { intent, .. } => (
                Entry::Control {
                    world: self.world,
                    account,
                    peer,
                    intent,
                },
                None,
            ),
            Command::Submit(original) => (
                Entry::Submit {
                    world: self.world,
                    peer,
                    now_unix: now()?,
                    change: original.change()?,
                },
                Some(original),
            ),
            other => return read(&state, other, account, peer, now()?, self.enrollment_policy),
        };
        Ok(
            match (self.raft.client_write(proposal).await?.data, original) {
                (Reply::Controlled(d), None) => Response::Controlled(d),
                (Reply::Applied(d), Some(s)) => Response::Confirmed {
                    original: Box::new(s),
                    decision: d.into(),
                },
                (Reply::Rejected(e), _) => Response::Rejected(e.into()),
                _ => Response::Unavailable,
            },
        )
    }

    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(_permit) => match timeout(WORK_TIMEOUT, self.handle_assets(peer, &frame)).await {
                Ok(Ok(reply)) => reply,
                _ => Response::Unavailable,
            },
            Err(_) => Response::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.hop = 0;
        header.kind = reply.kind();
        let bytes = serde_json::to_vec(&reply)?;
        if bytes.len() > MAX_OUTPUT {
            return Err("account assets response budget".into());
        }
        respond(send, &Frame::new(header, bytes)?).await
    }
}
