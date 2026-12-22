//! Social companion and native replica routing. Probe reads only, then send once.
use crate::{
    config::{Client, ClientTarget},
    replicated_social::PROFILE,
    social_service::{SocialReply, SocialRequest, SocialResponse, SOCIAL_PROFILE},
    Result,
};
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{connect, request, PeerPins};

struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"social request ended");
    }
}
#[derive(Clone)]
struct Probe {
    endpoint: quinn::Endpoint,
    sender: NodeId,
    domain: WorldId,
    actor: IdentityId,
    operation: OperationId,
    policy: Option<[u8; 32]>,
}
impl Probe {
    fn profile(&self) -> &'static str {
        if self.policy.is_some() {
            PROFILE
        } else {
            SOCIAL_PROFILE
        }
    }
    async fn call(&self, channel: &Channel, body: &SocialRequest) -> Result<SocialReply> {
        let frame = Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: self.operation,
                sender: self.sender,
                world: self.domain,
                hop: 0,
                ttl_seconds: 5,
            },
            serde_json::to_vec(body)?,
        )?;
        let response = request(&channel.connection, &channel.pins, &frame).await?;
        let reply: SocialResponse = serde_json::from_slice(&response.payload)?;
        if reply.profile != self.profile() {
            return Err("unexpected social response profile".into());
        }
        Ok(reply.reply)
    }
    async fn open(&self, target: ClientTarget) -> Result<(Channel, SocialReply)> {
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
        let description = self
            .call(
                &channel,
                &SocialRequest::Describe {
                    profile: self.profile().into(),
                },
            )
            .await?;
        match (&description, self.policy) {
            (SocialReply::Description(d), None) if d.validate(self.domain, self.actor) => {}
            (SocialReply::ReplicaDescription(d), Some(policy))
                if d.domain == self.domain
                    && d.actor == self.actor
                    && d.host_profile == PROFILE
                    && d.enrollment_policy == policy
                    && d.replicated
                    && !d.end_to_end_encryption
                    && !d.delivery_receipts
                    && d.read_policy == "quorum-read-index"
                    && d.maximum_encoded_state_bytes
                        == wrp_replication::application::MAX_SOCIAL_REPLICA_STATE_BYTES =>
            {
                let probe = SocialRequest::Lookup {
                    profile: PROFILE.into(),
                    operation: OperationId([0; 16]),
                };
                if !matches!(self.call(&channel, &probe).await?, SocialReply::Found(_)) {
                    return Err("no confirmed social quorum read".into());
                }
            }
            _ => return Err("social description does not match enrollment".into()),
        }
        Ok((channel, description))
    }
}
pub async fn execute(
    client: &Client,
    operation: OperationId,
    body: &SocialRequest,
) -> Result<SocialReply> {
    let probe = Probe {
        endpoint: client.endpoint.clone(),
        sender: client.node,
        domain: client.config.world,
        actor: client
            .config
            .actor
            .ok_or("social route requires configured actor")?,
        operation,
        policy: client.replicas.as_ref().map(|r| r.policy),
    };
    if body.profile() != probe.profile() {
        return Err("wrong social request profile".into());
    }
    timeout(Duration::from_secs(12), async {
        let (channel, description) = if let Some(group) = &client.replicas {
            let mut tasks = JoinSet::new();
            for target in &group.targets {
                let mut probe = probe.clone();
                probe.endpoint = client.endpoint_for(target.address)?.clone();
                let delay = client.probe_delay(target.address);
                let target = target.clone();
                tasks.spawn(async move {
                    tokio::time::sleep(delay).await;
                    timeout(Duration::from_secs(4), probe.open(target)).await
                });
            }
            let mut selected = None;
            while let Some(result) = tasks.join_next().await {
                if let Ok(Ok(Ok(route))) = result {
                    selected = Some(route);
                    break;
                }
            }
            tasks.shutdown().await;
            selected.ok_or("no enrolled social replica provided a matching quorum read")?
        } else {
            probe.open(client.primary_target()).await?
        };
        if matches!(body, SocialRequest::Describe { .. }) {
            return Ok(description);
        }
        probe.call(&channel, body).await
    })
    .await
    .map_err(|_| "social request timed out")?
}
