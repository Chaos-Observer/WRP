//! Authenticated routing for the asset replica group. Only read probes race.
//! The selected channel carries at most one effectful business request.
use crate::{
    asset_service::{decimal, Action, DecisionView, Reply, Request, MAX_REQUEST_BYTES, PROFILE},
    config::{self, Client, ClientTarget},
    Result,
};
use std::{path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use wrp_core::{IdentityId, OperationId, Outcome};
use wrp_protocol::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_transport_quic::{connect, request, PeerPins};

pub mod journal;

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}

struct Channel {
    connection: quinn::Connection,
    pins: PeerPins,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"asset request ended");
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
    async fn call(&self, channel: &Channel, body: &Request) -> Result<Reply> {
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
            serde_json::to_vec(body)?,
        )?;
        let response = request(&channel.connection, &channel.pins, &frame).await?;
        let reply: Reply = serde_json::from_slice(&response.payload)?;
        if response.header.kind != reply.kind() {
            return Err("asset reply class mismatch".into());
        }
        verify_reply(body, &reply, self.actor)?;
        Ok(reply)
    }
    async fn open(&self, target: ClientTarget) -> Result<(Channel, Reply)> {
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
        let description = self.call(&channel, &Request::Describe).await?;
        if !matches!(&description, Reply::Description(d) if d.host_profile==PROFILE && d.world==self.world && d.actor==self.actor &&
            d.enrollment_policy==self.policy && d.read_policy=="quorum-read-index" && d.maximum_encoded_state_bytes==wrp_replication::assets::MAX_ASSET_STATE_BYTES && d.maximum_accepted_operations==wrp_replication::assets::MAX_ASSET_OPERATIONS)
        {
            return Err("asset enrollment mismatch".into());
        }
        if !matches!(
            self.call(
                &channel,
                &Request::Lookup {
                    operation: OperationId([0; 16])
                }
            )
            .await?,
            Reply::Found(_)
        ) {
            return Err("no asset quorum read".into());
        }
        Ok((channel, description))
    }
}
pub async fn execute(client: &Client, operation: OperationId, body: &Request) -> Result<Reply> {
    let group = client
        .replicas
        .as_ref()
        .ok_or("asset route requires explicit replica group")?;
    if matches!(body, Request::Submit { operation: key, .. } if *key!=operation) {
        return Err("asset operation mismatch".into());
    }
    if serde_json::to_vec(body)?.len() > MAX_REQUEST_BYTES {
        return Err("asset request budget".into());
    }
    let probe = Probe {
        endpoint: client.endpoint.clone(),
        sender: client.node,
        world: client.config.world,
        actor: client.config.actor.ok_or("asset route requires actor")?,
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
            found.ok_or("no enrolled asset replica provided a matching quorum read")?;
        if matches!(body, Request::Describe) {
            return Ok(description);
        }
        probe.call(&channel, body).await
    })
    .await
    .map_err(|_| "asset request timed out")?
}

pub(super) fn decision_matches(
    decision: &DecisionView,
    operation: OperationId,
    expected_revision: &str,
    action: &Action,
) -> Result<bool> {
    let outcome = match action {
        Action::Issue { .. } => Outcome::Issued,
        Action::Transfer { .. } => Outcome::Transferred,
        Action::Reserve { .. } => Outcome::Reserved,
        Action::Release { .. } => Outcome::Released,
    };
    Ok(decision.operation == operation
        && decision.outcome == outcome
        && decimal(expected_revision)?.checked_add(1) == Some(decimal(&decision.revision)?))
}

/// Treat a typed but unrelated answer as unknown. A malformed response cannot
/// resolve a pending operation, even when the remote certificate is enrolled.
fn verify_reply(body: &Request, reply: &Reply, actor: IdentityId) -> Result<()> {
    let ok = match (body, reply) {
        (_, Reply::Unavailable | Reply::Invalid) => true,
        (Request::Describe, Reply::Description(d)) => d.actor == actor && d.host_profile == PROFILE,
        (Request::Balance { item }, Reply::Balance(balance)) => {
            let available = decimal(&balance.available)?;
            let reserved = decimal(&balance.reserved)?;
            &balance.item == item
                && balance.actor == actor
                && decimal(&balance.revision).is_ok()
                && available.checked_add(reserved).is_some()
        }
        (Request::Lookup { .. } | Request::LookupIntent { .. }, Reply::Found(None)) => true,
        (Request::Lookup { operation }, Reply::Found(Some(value))) => {
            value.operation == *operation && decimal(&value.revision)? > 0
        }
        (
            Request::Submit {
                operation,
                expected_revision,
                action,
            },
            Reply::Applied(value),
        ) => decision_matches(value, *operation, expected_revision, action)?,
        (
            Request::LookupIntent {
                operation,
                expected_revision,
                action,
            },
            Reply::Found(Some(value)),
        ) => value.replayed && decision_matches(value, *operation, expected_revision, action)?,
        (
            Request::LookupIntent { .. },
            Reply::Rejected(crate::asset_service::ErrorView::KeyConflict),
        ) => true,
        (
            Request::Submit {
                expected_revision, ..
            },
            Reply::Rejected(crate::asset_service::ErrorView::Stale { expected, actual }),
        ) => expected == expected_revision && decimal(actual)? != decimal(expected)?,
        (Request::Submit { .. }, Reply::Rejected(_)) => true,
        _ => false,
    };
    if !ok {
        return Err("asset reply does not match request".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::ItemName;

    #[test]
    fn exact_recovery_requires_the_original_key_successor_revision_outcome_and_replay_flag() {
        let actor = IdentityId([1; 32]);
        let operation = OperationId([2; 16]);
        let query = Request::LookupIntent {
            operation,
            expected_revision: "4".into(),
            action: Action::Reserve {
                item: ItemName::new("ore").unwrap(),
                quantity: "2".into(),
            },
        };
        let value = DecisionView {
            operation,
            revision: "5".into(),
            outcome: Outcome::Reserved,
            replayed: true,
        };
        let valid = |d| verify_reply(&query, &Reply::Found(Some(d)), actor).is_ok();
        assert!(valid(value.clone()));
        assert!(!valid(DecisionView {
            replayed: false,
            ..value.clone()
        }));
        assert!(!valid(DecisionView {
            operation: OperationId([7; 16]),
            ..value.clone()
        }));
        assert!(!valid(DecisionView {
            revision: "6".into(),
            ..value.clone()
        }));
        assert!(!valid(DecisionView {
            revision: "05".into(),
            ..value.clone()
        }));
        assert!(!valid(DecisionView {
            outcome: Outcome::Released,
            ..value.clone()
        }));
        assert!(verify_reply(&query, &Reply::Applied(value), actor).is_err());
        assert!(verify_reply(&query, &Reply::Found(None), actor).is_ok());
    }
}
