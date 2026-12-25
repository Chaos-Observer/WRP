//! A portal-independent directory client. Race authenticated read probes,
//! then send at most one business command on the selected connection.
use crate::{
    config::{self, Client},
    pinned_group,
    services::{
        account_directory as account,
        directory::{Command, Input, Leader, Response, PROFILE},
        role_directory as role,
    },
    Result,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
use wrp_core::{asset_instance::DomainId, OperationId};
use wrp_protocol::{identity_document::AccountDocumentTrustAnchor, Frame};

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}

fn encode(policy: [u8; 32], command: Command) -> Result<Vec<u8>> {
    let encoded = serde_json::to_vec(&Input {
        profile: PROFILE.to_owned(),
        enrollment_policy: policy,
        command,
    })?;
    if encoded.len() > role::MAX_INPUT + 512 {
        return Err("directory command exceeds wire budget".into());
    }
    Ok(encoded)
}

fn decode(frame: Frame) -> Result<Response> {
    if frame.payload.len() > role::MAX_OUTPUT {
        return Err("directory response too large".into());
    }
    let response: Response = serde_json::from_slice(&frame.payload)?;
    let (kind, encoded) = response.encode()?;
    if frame.header.kind != kind
        || (matches!(response, Response::Account(_)) && frame.payload.len() > account::MAX_OUTPUT)
        || serde_json::from_slice::<serde_json::Value>(&encoded)?
            != serde_json::from_slice::<serde_json::Value>(&frame.payload)?
    {
        return Err("directory response class or encoding mismatch".into());
    }
    Ok(response)
}

fn operation(command: &Command) -> Result<OperationId> {
    let id = match command {
        Command::Account(body) if body.profile == account::PROFILE => match &body.request {
            account::Request::Apply { intent } => intent.operation,
            account::Request::Page { .. } => {
                return Err("account enumeration is not supported".into())
            }
            _ => pinned_group::read_key()?,
        },
        Command::Role(body) if body.profile == role::PROFILE => match &body.request {
            role::Request::Apply { intent } => intent.operation,
            _ => pinned_group::read_key()?,
        },
        Command::Lookup { operation } => *operation,
        Command::Probe => pinned_group::read_key()?,
        _ => return Err("unknown directory service profile".into()),
    };
    if id.0 == [0; 16] {
        return Err("empty directory operation".into());
    }
    Ok(id)
}

fn matches_reply(command: &Command, reply: &Response, leader: &Leader) -> bool {
    use account::{Request as A, Response as AR};
    use role::{Request as R, Response as RR};
    match (command, reply) {
        (
            _,
            Response::Unavailable
            | Response::Invalid
            | Response::SessionExpired
            | Response::Capacity
            | Response::TooLarge,
        ) => true,
        (Command::Lookup { .. }, Response::NotFound) => true,
        (Command::Lookup { operation }, Response::Account(resp)) => {
            leader.account.is_some()
                && matches!(resp.as_ref(), AR::Decision(d) if d.operation == *operation)
        }
        (Command::Lookup { operation }, Response::Role(resp)) => {
            leader.account.is_none()
                && matches!(resp.as_ref(), RR::Decision(d) if d.operation == *operation)
        }
        (Command::Account(body), Response::Account(resp)) => match (&body.request, resp.as_ref()) {
            (_, AR::Rejected { .. }) | (A::Get { .. }, AR::NotFound) => true,
            (A::Probe, AR::Ready { profile, .. }) => profile == account::PROFILE,
            (A::Apply { intent }, AR::Decision(d)) => {
                d.operation == intent.operation && Some(intent.command.account()) == leader.account
            }
            (A::Get { account }, AR::Account { record }) => {
                Some(*account) == leader.account
                    && record.account == *account
                    && record.controller == leader.principal.id
                    && record.control_epoch == leader.epoch
            }
            (A::GetSigned { account }, AR::SignedAccount { document }) => {
                let Some(key) = leader.document_key else {
                    return false;
                };
                // The pinned TLS leader supplied the key and expected checkpoint
                // in an earlier, independent quorum probe. Do not copy either
                // value from the document being verified.
                Some(*account) == leader.account
                    && document.record.account == *account
                    && document.record.controller == leader.principal.id
                    && document.record.control_epoch == leader.epoch
                    && AccountDocumentTrustAnchor::new(DomainId(leader.domain.0), key)
                        .is_ok_and(|anchor| document.verify(&anchor, leader.checkpoint).is_ok())
            }
            _ => false,
        },
        (Command::Role(body), Response::Role(resp)) => match (&body.request, resp.as_ref()) {
            (_, RR::Rejected { .. }) => true,
            (
                R::Probe,
                RR::Ready {
                    profile,
                    domain,
                    epoch,
                    ..
                },
            ) => profile == role::PROFILE && *domain == leader.domain.0 && *epoch == leader.epoch,
            (R::Apply { intent }, RR::Decision(d)) => d.operation == intent.operation,
            (R::Roles { limit, .. }, RR::Roles { records, epoch, .. }) => {
                records.len() <= usize::from(*limit) && *epoch == leader.epoch
            }
            (R::Grants { limit, .. }, RR::Grants { records, epoch, .. }) => {
                records.len() <= usize::from(*limit) && *epoch == leader.epoch
            }
            (R::Audit { limit, .. }, RR::Audit { records, epoch, .. }) => {
                records.len() <= usize::from(*limit) && *epoch == leader.epoch
            }
            (
                R::Proposal { proposal },
                RR::Proposal {
                    proposal: record,
                    epoch,
                },
            ) => {
                *epoch == leader.epoch && record.as_ref().is_none_or(|p| p.proposal.0 == *proposal)
            }
            _ => false,
        },
        _ => false,
    }
}

pub async fn execute(client: &Client, command: &Command) -> Result<Response> {
    let group = client
        .replicas
        .as_ref()
        .ok_or("missing directory replica group")?;
    let actor = client.config.actor.ok_or("missing directory actor")?;
    let operation = operation(command)?;
    timeout(Duration::from_secs(12), async {
        let (session, leader) = pinned_group::select(
            client,
            operation,
            encode(group.policy, Command::Probe)?,
            |frame| {
                let Response::Leader(leader) = decode(frame).ok()? else {
                    return None;
                };
                (leader.profile == PROFILE
                    && leader.domain == client.config.world
                    && leader.enrollment_policy == group.policy
                    && leader.principal.id == actor
                    && leader.checkpoint != [0; 32]
                    && leader.document_key.is_some() == leader.account.is_some())
                .then_some(leader)
            },
        )
        .await?
        .ok_or("no enrolled directory replica provided a matching quorum read")?;
        if matches!(command, Command::Probe) {
            return Ok(Response::Leader(leader));
        }
        if matches!(command, Command::Account(_)) && leader.account.is_none()
            || matches!(command, Command::Role(_)) && leader.account.is_some()
        {
            return Err("incompatible directory type".into());
        }
        let reply = decode(session.call(encode(group.policy, command.clone())?).await?)?;
        if !matches_reply(command, &reply, &leader) {
            return Err("unexpected directory response or changed checkpoint".into());
        }
        Ok(reply)
    })
    .await
    .map_err(|_| "directory request timed out")?
}
