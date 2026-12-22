//! Authenticated, co-ordered account and survey commands. Rust alpha JSON.
//! Bootstrap and account registration stay on the trusted operator interface.
use crate::{
    replicated_world::{ReplicatedHost, WORK_TIMEOUT},
    Result,
};
use openraft::raft::ReadPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use wrp_core::account::{AccountId, AccountIntent};
use wrp_core::{
    account::{AccountCommand, DeviceId, RecoveryPolicy},
    IdentityId, OperationId,
};
use wrp_protocol::{Frame, MessageKind, NodeId, WorldId};
use wrp_replication::account_region::{AccountRegion, Change, Entry, Reply};
use wrp_replication::application::Application;
use wrp_transport_quic::{receive_request, respond};
pub const PROFILE: &str = "account-pelagos-raft-host/1";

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
    Snapshot,
    Control {
        account: AccountId,
        intent: AccountIntent,
    },
    Submit(Change),
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Response {
    Leader {
        account: AccountId,
        policy: [u8; 32],
    },
    Snapshot(View),
    Decision(Reply),
    Invalid,
    Unavailable,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub profile: String,
    pub world: WorldId,
    pub account: AccountId,
    pub device: DeviceId,
    pub epoch: u64,
    pub enrollment: OperationId,
    pub seed: u32,
    pub history: Vec<wrp_world::pelagos::Intent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    seed: u32,
    accounts: Vec<Registration>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    account: AccountId,
    controller: NodeId,
    recovery: RecoveryPolicy,
}

impl Genesis {
    pub(crate) fn validate(
        mut self,
        world: WorldId,
        clients: &BTreeMap<NodeId, IdentityId>,
    ) -> Result<Vec<Entry>> {
        if self.accounts.is_empty() {
            return Err("missing genesis accounts".into());
        }
        self.accounts.sort_by_key(|r| r.account);
        let mut entries = vec![Entry::Bootstrap {
            world,
            seed: self.seed,
        }];
        for Registration {
            account,
            controller,
            recovery,
        } in self.accounts
        {
            let actor = IdentityId(account.0);
            if clients.get(&controller) != Some(&actor)
                || recovery
                    .members
                    .iter()
                    .any(|member| clients.get(&NodeId(member.0)) != Some(&actor))
            {
                return Err("genesis principals must be enrolled for that account".into());
            }
            entries.push(Entry::Register {
                account,
                controller,
                recovery,
            });
        }
        let mut state = Default::default();
        if entries
            .iter()
            .any(|entry| AccountRegion::apply(&mut state, entry.clone()) != Reply::Ready)
        {
            return Err("invalid account genesis".into());
        }
        Ok(entries)
    }
}

impl ReplicatedHost<AccountRegion> {
    pub fn has_account_genesis(&self) -> bool {
        self.genesis.accounts().is_some()
    }

    /// A new leader resumes only an exact prefix. Rejection after a timeout
    /// may mean the original proposal won, so inspect durable state again.
    pub async fn initialize_accounts(&self) -> Result<()> {
        let entries = self.genesis.accounts().ok_or("missing account genesis")?;
        loop {
            let n = self
                .store
                .local_state()
                .await?
                .genesis_progress(entries)
                .ok_or("genesis mismatch")?;
            if n == entries.len() {
                return Ok(());
            }
            if self.raft.is_leader() {
                let _ =
                    tokio::time::timeout(WORK_TIMEOUT, self.raft.client_write(entries[n].clone()))
                        .await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }

    async fn handle_account(
        &self,
        frame: &Frame,
        peer: NodeId,
        enrolled: AccountId,
    ) -> Result<Response> {
        if frame.header.sender != peer
            || frame.header.world != self.world
            || frame.header.kind != MessageKind::Intent
            || frame.payload.len() > 8192
        {
            return Ok(Response::Invalid);
        }
        let Ok(input) = serde_json::from_slice::<Input>(&frame.payload) else {
            return Ok(Response::Invalid);
        };
        if input.profile != PROFILE || input.enrollment_policy != self.enrollment_policy {
            return Ok(Response::Invalid);
        }
        if let Some(genesis) = self.genesis.accounts() {
            if self.store.local_state().await?.genesis_progress(genesis) != Some(genesis.len()) {
                return Ok(Response::Unavailable);
            }
        }
        let entry = match input.command {
            Command::Probe | Command::Snapshot => {
                self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await?;
                if matches!(input.command, Command::Probe) {
                    return Ok(Response::Leader {
                        account: enrolled,
                        policy: self.enrollment_policy,
                    });
                }
                let state = self.store.local_state().await?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let Some((device, epoch, enrollment)) = state.survey_access(enrolled, peer, now)
                else {
                    return Ok(Response::Decision(Reply::Denied));
                };
                let survey = state.survey().ok_or("uninitialized region")?;
                return Ok(Response::Snapshot(View {
                    profile: PROFILE.into(),
                    world: self.world,
                    account: enrolled,
                    device,
                    epoch,
                    enrollment,
                    seed: survey.seed(),
                    history: survey.history().to_vec(),
                }));
            }
            Command::Control { account, intent }
                if account == enrolled && intent.operation == frame.header.request =>
            {
                let known = |key| self.clients.get(&NodeId(key)) == Some(&IdentityId(account.0));
                let valid = match &intent.command {
                    AccountCommand::AddDevice { key, .. } => known(*key),
                    AccountCommand::ProposeRecovery { proposal } => proposal
                        .new_controllers
                        .iter()
                        .chain(&proposal.new_recovery.members)
                        .all(|id| known(id.0)),
                    _ => true,
                };
                if !valid {
                    return Ok(Response::Invalid);
                }
                Entry::Control {
                    account,
                    peer,
                    intent,
                }
            }
            Command::Submit(change)
                if change.account == enrolled && change.operation == frame.header.request =>
            {
                Entry::Submit {
                    world: self.world,
                    peer,
                    change,
                    now_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                }
            }
            _ => return Ok(Response::Invalid),
        };
        Ok(Response::Decision(
            self.raft.client_write(entry).await?.data,
        ))
    }
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let (frame, send) = receive_request(connection, &self.pins).await?;

        let enrolled = AccountId(
            self.clients
                .get(&peer)
                .ok_or("missing account enrollment")?
                .0,
        );
        let response = match self.admission.clone().try_acquire_owned() {
            Ok(_permit) => match tokio::time::timeout(
                WORK_TIMEOUT,
                self.handle_account(&frame, peer, enrolled),
            )
            .await
            {
                Ok(Ok(response)) => response,
                _ => Response::Unavailable,
            },
            Err(_) => Response::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.hop = 0;
        header.kind = if matches!(
            response,
            Response::Leader { .. }
                | Response::Snapshot(_)
                | Response::Decision(Reply::Controlled(_) | Reply::Applied(_))
        ) {
            MessageKind::Decision
        } else {
            MessageKind::Error
        };
        respond(send, &Frame::new(header, serde_json::to_vec(&response)?)?).await
    }
}
