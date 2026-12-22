//! Single-send native account inventory client. Only read-only leader probes race.
use crate::{
    config::{self, Client},
    pinned_group,
    services::account_assets::{decode, Command, Input, Response, MAX_INPUT, MAX_OUTPUT, PROFILE},
    Result,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
use wrp_core::account::AccountId;
use wrp_protocol::Frame;

mod diagnostics;
pub use diagnostics::{diagnose, Diagnostics};
pub mod journal;
#[cfg(test)]
mod tests;
mod verify;

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}

fn payload(command: Command, policy: [u8; 32]) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Input {
        profile: PROFILE.into(),
        enrollment_policy: policy,
        command,
    })?;
    if bytes.len() > MAX_INPUT {
        return Err("account assets request budget".into());
    }
    Ok(bytes)
}

fn response(frame: Frame) -> Result<Response> {
    let reply: Response = decode(&frame.payload, MAX_OUTPUT)?;
    if frame.header.kind != reply.kind() {
        return Err("account assets response class mismatch".into());
    }
    Ok(reply)
}

pub async fn execute(client: &Client, body: &Command) -> Result<Response> {
    let group = client
        .replicas
        .as_ref()
        .ok_or("missing account assets group")?;
    let account = AccountId(client.config.actor.ok_or("missing account")?.0);
    let world = client.config.world;
    let operation = match body.binding(world, account, group.policy)? {
        Some(op) => op,
        None => pinned_group::read_key()?,
    };
    let bytes = payload(body.clone(), group.policy)?;
    timeout(Duration::from_secs(12), async {
        let (channel, description) = pinned_group::select(
            client,
            operation,
            payload(Command::Probe, group.policy)?,
            |frame| {
                let reply = response(frame).ok()?;
                (matches!(reply, Response::Leader { .. })
                    && verify::check(&Command::Probe, &reply, account, world, group.policy).is_ok())
                .then_some(reply)
            },
        )
        .await?
        .ok_or("no enrolled account assets replica provided a matching quorum read")?;
        if matches!(body, Command::Probe) {
            return Ok(description);
        }
        let reply = response(channel.call(bytes).await?)?;
        verify::check(body, &reply, account, world, group.policy)?;
        Ok(reply)
    })
    .await
    .map_err(|_| "account assets request timed out")?
}
