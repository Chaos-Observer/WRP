//! Only read probes race across explicitly pinned endpoints. A write is sent once.
use crate::{
    account_region::{Command, Input, Response, PROFILE},
    config::{self, Client, ClientTarget},
    Result,
};
use std::{path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{connect, request, PeerPins};

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}
struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection
            .close(0_u32.into(), b"account request ended");
    }
}
#[derive(Clone)]
struct Probe {
    endpoint: quinn::Endpoint,
    sender: NodeId,
    world: WorldId,
    actor: IdentityId,
    operation: OperationId,
    policy: [u8; 32],
}
impl Probe {
    async fn call(&self, channel: &Channel, body: &Command) -> Result<Response> {
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: self.operation,
                sender: self.sender,
                world: self.world,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(&Input {
                profile: PROFILE.into(),
                enrollment_policy: self.policy,
                command: body.clone(),
            })?,
        )?;
        if frame.payload.len() > 8192 {
            return Err("account request budget".into());
        }
        let response = request(&channel.connection, &channel.pins, &frame).await?;
        Ok(serde_json::from_slice(&response.payload)?)
    }
    async fn open(&self, target: ClientTarget) -> Result<(Channel, Response)> {
        let connection = connect(
            &self.endpoint,
            target.address,
            &target.server_name,
            &target.pins,
        )
        .await?;
        let channel = Channel {
            connection,
            pins: target.pins,
        };

        let description = self.call(&channel, &Command::Probe).await?;
        if !matches!(&description,Response::Leader{account,policy} if account.0==self.actor.0 && *policy==self.policy)
        {
            return Err("no matching account quorum".into());
        }
        Ok((channel, description))
    }
}

pub async fn execute(client: &Client, body: &Command) -> Result<Response> {
    let group = client.replicas.as_ref().ok_or("missing account group")?;
    let actor = client.config.actor.ok_or("missing account")?;
    let operation = match body {
        Command::Control { account, intent } if account.0 == actor.0 => intent.operation,
        Command::Submit(change) if change.account.0 == actor.0 => change.operation,
        Command::Snapshot | Command::Probe => {
            let mut key = [0; 16];
            getrandom::getrandom(&mut key).map_err(|_| "request id generation failed")?;
            OperationId(key)
        }
        _ => return Err("configured account mismatch".into()),
    };
    let probe = Probe {
        endpoint: client.endpoint.clone(),
        sender: client.node,
        world: client.config.world,
        actor,
        operation,
        policy: group.policy,
    };
    timeout(Duration::from_secs(12), async {
        let mut tasks = JoinSet::new();
        for target in &group.targets {
            let mut probe = probe.clone();
            probe.endpoint = client.endpoint_for(target.address)?.clone();
            let target = target.clone();
            let delay = client.probe_delay(target.address);
            tasks.spawn(async move {
                tokio::time::sleep(delay).await;
                timeout(Duration::from_secs(4), probe.open(target)).await
            });
        }
        let mut found = None;
        while let Some(reply) = tasks.join_next().await {
            if let Ok(Ok(Ok(selected))) = reply {
                found = Some(selected);
                break;
            }
        }
        tasks.shutdown().await;
        let (channel, description) =
            found.ok_or("no enrolled account replica provided a matching quorum read")?;
        if matches!(body, Command::Probe) {
            return Ok(description);
        }
        let reply = probe.call(&channel, body).await?;
        match (&reply, body) {
            (Response::Snapshot(v), Command::Snapshot)
                if v.account.0 == actor.0
                    && v.world == probe.world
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
