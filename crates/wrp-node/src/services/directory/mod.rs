//! Explicitly enrolled account and role directories. Each group runs one
//! directory. The portal has no special role in authentication or consensus.
mod wire;
pub use wire::{Command, Input, Leader, Response};

use super::{account_directory as account, role_directory as role};
use crate::{
    config,
    runtime::group::{self, ReplicatedHost, WORK_TIMEOUT},
    Result,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{sleep, timeout};
use wrp_core::{asset_instance::DomainId, authorization::AuthorizationDomain, IdentityId};
use wrp_protocol::{Frame, NodeId, WorldId};
use wrp_replication::{
    application::Application,
    directory::{Directories, Entry, Genesis, Kind, Reply, Ticket},
    quic::read_committed,
};
use wrp_transport_quic::{receive_request, respond};
use zeroize::Zeroizing;

pub const PROFILE: &str = "wrp-directory-raft-host/2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisConfig {
    pub genesis: Genesis,
    /// Local PKCS#8 file. Never serialized into the genesis or policy digest.
    pub document_private_key: Option<PathBuf>,
}

pub(crate) struct Installed {
    pub genesis: Genesis,
    signer: Option<Zeroizing<Vec<u8>>>,
    public: Option<[u8; 32]>,
}

impl GenesisConfig {
    pub(crate) fn validate(
        mut self,
        base: &Path,
        world: WorldId,
        clients: &BTreeMap<NodeId, IdentityId>,
    ) -> Result<Installed> {
        self.genesis.seats.sort_by_key(|s| s.peer);
        if world.0 != self.genesis.domain
            || clients.len() != self.genesis.seats.len()
            || self
                .genesis
                .seats
                .iter()
                .any(|s| clients.get(&s.peer) != Some(&s.principal.id))
            || Directories::apply(
                &mut Default::default(),
                Entry::Open(Box::new(self.genesis.clone())),
            ) != Reply::Ready
        {
            return Err("invalid directory genesis or client binding".into());
        }
        let (signer, public) = match (&self.genesis.kind, self.document_private_key) {
            (Kind::Accounts { document_keys }, Some(path)) => {
                let key = Zeroizing::new(config::read_bounded(&base.join(path), 4096)?);
                let signer = Ed25519KeyPair::from_pkcs8(&key)
                    .map_err(|_| "invalid account document signer")?;
                let public: [u8; 32] = signer.public_key().as_ref().try_into()?;
                if !document_keys.contains(&public) {
                    return Err("unregistered account document signer".into());
                }
                (Some(key), Some(public))
            }
            (Kind::Roles { .. }, None) => (None, None),
            _ => return Err("directory mode and document signing configuration disagree".into()),
        };
        Ok(Installed {
            genesis: self.genesis,
            signer,
            public,
        })
    }
}

impl ReplicatedHost<Directories> {
    fn directory_config(&self) -> Result<&Installed> {
        match &self.genesis {
            group::Genesis::Directory(config) => Ok(config),
            _ => Err("missing directory genesis".into()),
        }
    }

    pub async fn initialize_directory(&self) -> Result<()> {
        let genesis = &self.directory_config()?.genesis;
        loop {
            match self.store.local_state().await?.genesis() {
                Some(installed) if installed == genesis => return Ok(()),
                Some(_) => {
                    return Err("directory genesis differs from committed configuration".into())
                }
                None => {}
            }
            if self.raft.is_leader() {
                // A failed reply is ambiguous. Recheck installed state before retrying.
                let _ = timeout(
                    WORK_TIMEOUT,
                    self.raft
                        .client_write(Entry::Open(Box::new(genesis.clone()))),
                )
                .await;
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// Install the ticket once, after mutual TLS and an applied quorum read.
    /// End the connection on any transport error. A replacement enrollment
    /// must never silently become active on this connection.
    pub async fn serve_directory_session(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let ticket = {
            let _slot = self.admission.clone().try_acquire_owned()?;
            let committed = timeout(WORK_TIMEOUT, read_committed(&self.raft)).await??;
            if committed.state().genesis() != Some(&self.directory_config()?.genesis) {
                return Err("directory not initialized".into());
            }
            committed
                .state()
                .ticket(peer)
                .ok_or("no current directory enrollment")?
        };
        while !self.admission.is_closed() {
            let (frame, send) = receive_request(connection, &self.pins).await?;
            let reply = match self.admission.clone().try_acquire_owned() {
                Ok(_slot) => {
                    match timeout(WORK_TIMEOUT, self.handle_directory(ticket, &frame)).await {
                        Ok(Ok(response)) => response,
                        _ => Response::Unavailable,
                    }
                }
                Err(_) => Response::Unavailable,
            };
            let (kind, body) = reply.encode()?;
            let mut header = frame.header;
            header.kind = kind;
            header.sender = self.node_id;
            header.hop = 0;
            respond(send, &Frame::new(header, body)?).await?;
        }
        Ok(())
    }

    async fn handle_directory(&self, ticket: Ticket, frame: &Frame) -> Result<Response> {
        let Some(command) = wire::decode(frame, self.world, self.enrollment_policy) else {
            return Ok(Response::Invalid);
        };
        match &command {
            Command::Account(body) => {
                if let account::Request::Apply { intent } = &body.request {
                    return self
                        .commit_directory(Entry::Account {
                            ticket,
                            intent: intent.clone(),
                        })
                        .await;
                }
            }
            Command::Manage(intent) => {
                if intent.operation != frame.header.request {
                    return Ok(Response::Invalid);
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                return self
                    .commit_directory(Entry::Manage {
                        ticket,
                        intent: intent.clone(),
                        admitted_at_unix: now,
                    })
                    .await;
            }
            Command::Role(body) => {
                if let role::Request::Apply { intent } = &body.request {
                    let admitted_at_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                    return self
                        .commit_directory(Entry::Role {
                            ticket,
                            intent: intent.clone(),
                            admitted_at_unix,
                        })
                        .await;
                }
            }
            Command::Probe | Command::Lookup { .. } | Command::LifecycleStatus { .. } => {}
        }

        let snapshot = read_committed(&self.raft).await?;
        let state = snapshot.state();
        let Some(seat) = state.resolve(ticket) else {
            return Ok(Response::SessionExpired);
        };
        match command {
            Command::Probe => Ok(Response::Leader(Box::new(Leader {
                profile: PROFILE.to_owned(),
                enrollment_policy: self.enrollment_policy,
                domain: self.world,
                principal: seat.principal,
                account: seat.account,
                epoch: ticket.epoch,
                checkpoint: snapshot.digest(),
                document_key: self.directory_config()?.public,
            }))),
            Command::Manage(_) => unreachable!("handled above"),
            Command::Lookup { operation } => {
                if let Some(decision) = state
                    .managed()
                    .and_then(|accounts| accounts.lookup(seat.principal, operation))
                {
                    return Ok(Response::Managed(decision.clone()));
                }
                if let (Some(accounts), Some(account)) = (state.accounts(), seat.account) {
                    if let Some(decision) = accounts.lookup(seat.principal.id, account, operation) {
                        return Ok(Response::Account(Box::new(account::Response::Decision(
                            decision.clone(),
                        ))));
                    }
                }
                if let Some(decision) = state
                    .roles()
                    .and_then(|d| d.lookup(seat.principal, operation))
                {
                    return Ok(Response::Role(Box::new(role::Response::Decision(
                        decision.clone(),
                    ))));
                }
                Ok(Response::NotFound)
            }
            Command::LifecycleStatus { account } => {
                if seat.account != Some(account) {
                    return Ok(Response::NotFound);
                }
                let Some(status) = state
                    .managed()
                    .and_then(|managed| managed.status(seat.principal, account))
                else {
                    return Ok(Response::NotFound);
                };
                Ok(Response::ManagedStatus(Box::new(status.clone())))
            }
            Command::Account(body) => {
                let Some(account) = seat.account else {
                    return Ok(Response::Invalid);
                };
                let binding = account::SessionBinding::new(
                    seat.principal.id,
                    account,
                    ticket.epoch,
                    ticket.enrollment,
                )
                .map_err(|_| "invalid account binding")?;
                let mut view = account::Service::committed_view(&snapshot)
                    .map_err(|_| "no account checkpoint")?;
                if matches!(body.request, account::Request::GetSigned { .. }) {
                    let key = self
                        .directory_config()?
                        .signer
                        .as_ref()
                        .ok_or("signer unavailable")?;
                    view = view
                        .with_document_signer(DomainId(self.world.0), key)
                        .map_err(|_| "invalid account signer")?;
                }
                let inner = Frame::new(frame.header.clone(), serde_json::to_vec(&body)?)?;
                let result = view
                    .handle_bound_session(binding, &inner)
                    .unwrap_or_else(|code| account::Response::Rejected { code });
                Ok(Response::Account(Box::new(result)))
            }
            Command::Role(body) => {
                let Some(roles) = state.roles() else {
                    return Ok(Response::Invalid);
                };
                let binding = role::SessionBinding::new(
                    seat.principal,
                    AuthorizationDomain(self.world.0),
                    ticket.epoch,
                    ticket.enrollment,
                )
                .map_err(|_| "invalid role binding")?;
                let inner = Frame::new(frame.header.clone(), serde_json::to_vec(&body)?)?;
                let result = role::Service::new(roles.clone())
                    .handle_bound_session(binding, &inner)
                    .unwrap_or_else(|code| role::Response::Rejected { code });
                Ok(Response::Role(Box::new(result)))
            }
        }
    }

    async fn commit_directory(&self, entry: Entry) -> Result<Response> {
        Ok(match self.raft.client_write(entry).await?.data {
            Reply::Account(d) => Response::Account(Box::new(account::Response::Decision(d))),
            Reply::Managed(d) => Response::Managed(d),
            Reply::ManagedRejected(e) => Response::ManageRejected(e),
            Reply::Role(d) => Response::Role(Box::new(role::Response::Decision(d))),
            Reply::AccountRejected(e) => {
                Response::Account(Box::new(account::Response::Rejected { code: e.into() }))
            }
            Reply::RoleRejected(e) => {
                Response::Role(Box::new(role::Response::Rejected { code: e.into() }))
            }
            Reply::WrongSession => Response::SessionExpired,
            Reply::Capacity => Response::Capacity,
            _ => Response::Unavailable,
        })
    }
}
