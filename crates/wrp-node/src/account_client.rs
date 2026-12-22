//! Only read probes race across explicitly pinned endpoints. A write is sent once.
use crate::{
    account_region::{Command, Input, Response, PROFILE},
    config::{self, Client},
    pinned_group, Result,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}

pub async fn execute(client: &Client, body: &Command) -> Result<Response> {
    let group = client.replicas.as_ref().ok_or("missing account group")?;
    let actor = client.config.actor.ok_or("missing account")?;
    let operation = match body {
        Command::Control { account, intent } if account.0 == actor.0 => intent.operation,
        Command::Submit(change) if change.account.0 == actor.0 => change.operation,
        Command::Snapshot | Command::Probe => pinned_group::read_key()?,
        _ => return Err("configured account mismatch".into()),
    };
    let encode = |command| -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(&Input {
            profile: PROFILE.into(),
            enrollment_policy: group.policy,
            command,
        })?;
        if payload.len() > 8192 {
            return Err("account request budget".into());
        }
        Ok(payload)
    };
    timeout(Duration::from_secs(12), async {
        let (channel, description) =
            pinned_group::select(client, operation, encode(Command::Probe)?, |frame| {
                let response = serde_json::from_slice::<Response>(&frame.payload).ok()?;
                matches!(&response, Response::Leader{account,policy}
                if account.0 == actor.0 && *policy == group.policy)
                .then_some(response)
            })
            .await?
            .ok_or("no enrolled account replica provided a matching quorum read")?;
        if matches!(body, Command::Probe) {
            return Ok(description);
        }
        let response = channel.call(encode(body.clone())?).await?;
        let reply = serde_json::from_slice(&response.payload)?;
        match (&reply, body) {
            (Response::Snapshot(v), Command::Snapshot)
                if v.account.0 == actor.0
                    && v.world == client.config.world
                    && v.profile == PROFILE
                    && wrp_world::pelagos::Survey::restore(v.seed, &v.history).is_ok() => {}
            (
                Response::Decision(wrp_replication::account_region::Reply::Controlled(d)),
                Command::Control { .. },
            ) if d.operation == operation => {}
            (
                Response::Decision(wrp_replication::account_region::Reply::Applied(d)),
                Command::Submit(c),
            ) if c.expected_revision.checked_add(1) == Some(d.revision) => {}
            (
                Response::Invalid
                | Response::Unavailable
                | Response::Decision(
                    wrp_replication::account_region::Reply::Denied
                    | wrp_replication::account_region::Reply::Capacity
                    | wrp_replication::account_region::Reply::Rejected(_),
                ),
                _,
            ) => {}
            _ => return Err("unexpected account response".into()),
        }
        Ok(reply)
    })
    .await
    .map_err(|_| "account request timed out")?
}
