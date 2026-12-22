//! Explicit-enrollment crash-fault world service. No portal dependency.
//! Statically configured trusted voters only. No Byzantine fault tolerance.
pub use crate::runtime::group::{
    open, open_account_region, open_alpine, open_assets, open_workshop, HostConfig, Member,
    ReplicatedHost, Running, WORK_TIMEOUT,
};
use crate::{validate_world_request, Result, WorldReply, WorldRequest};
use openraft::raft::ReadPolicy;
use tokio::{sync::OwnedSemaphorePermit, time::timeout};
use wrp_core::IdentityId;
use wrp_protocol::{Frame, MessageKind};
use wrp_replication::{Request, Response};
use wrp_transport_quic::{receive_request, respond};

pub const PROFILE: &str = "helios-raft-host/2";

/// An operator clock attempt is distinct from a committed logical tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TickAdvance {
    NotLeader,
    Committed { tick: u64 },
    OutcomeUnknown { attempted_tick: u64 },
}
impl TickAdvance {
    pub(crate) fn confirmed(attempted_tick: u64, actual: u64) -> Result<Self> {
        if attempted_tick != actual {
            return Err("logical clock confirmation mismatch".into());
        }
        Ok(Self::Committed { tick: actual })
    }
}

impl ReplicatedHost {
    pub async fn serve_once(&self, connection: &quinn::Connection) -> Result<()> {
        let peer = self.pins.verify(connection)?;
        let actor = *self.clients.get(&peer).ok_or("client not enrolled")?;
        let (frame, send) = receive_request(connection, &self.pins).await?;
        let reply = match self.admission.clone().try_acquire_owned() {
            Ok(permit) => match timeout(WORK_TIMEOUT, self.handle(actor, &frame, permit)).await {
                Ok(reply) => reply,
                Err(_) => WorldReply::Unavailable,
            },
            Err(_) => WorldReply::Unavailable,
        };
        let mut header = frame.header;
        header.sender = self.node_id;
        header.kind = if matches!(reply, WorldReply::Unavailable | WorldReply::Rejected(_)) {
            MessageKind::Error
        } else {
            MessageKind::Decision
        };
        header.hop = 0;
        respond(send, &Frame::new(header, serde_json::to_vec(&reply)?)?).await
    }
    async fn handle(
        &self,
        actor: IdentityId,
        frame: &Frame,
        _permit: OwnedSemaphorePermit,
    ) -> WorldReply {
        let request = match validate_world_request(actor, self.world, frame) {
            Ok(request) => request,
            Err(e) => return WorldReply::Rejected(e),
        };
        let proposal = match request {
            WorldRequest::Describe => {
                let mut description = crate::ServiceDescription::single(self.world, actor);
                description.host_profile = PROFILE.into();
                description.enrollment_policy = Some(self.enrollment_policy);
                description.authority = "trusted-raft-cft".into();
                description.member = Some(self.raft.node_id().to_string());
                description.read_policy = "quorum-read-index".into();
                return WorldReply::Description(description);
            }
            WorldRequest::Submit { intent } => Request::Submit(intent),
            WorldRequest::Admit { operation, command } => Request::Admit {
                actor,
                operation,
                command,
            },
            WorldRequest::Snapshot | WorldRequest::Lookup { .. } => {
                // Fresh quorum acknowledgement, then wait for application. Never
                // fall back to a follower-local projection on failure.
                if self
                    .raft
                    .ensure_linearizable(ReadPolicy::ReadIndex)
                    .await
                    .is_err()
                {
                    return WorldReply::Unavailable;
                }
                let state = match self.store.local_world().await {
                    Ok(state) => state,
                    Err(_) => return WorldReply::Unavailable,
                };
                return match request {
                    WorldRequest::Snapshot => WorldReply::Snapshot(state.into()),
                    WorldRequest::Lookup { operation } => {
                        WorldReply::Found(state.lookup(actor, operation).map(Into::into))
                    }
                    _ => unreachable!(),
                };
            }
        };
        match self.raft.client_write(proposal).await {
            Ok(reply) => match reply.data {
                Response::Applied(d) => WorldReply::Applied(d.into()),
                Response::Rejected(e) if e != wrp_world::Error::InvariantViolation => {
                    WorldReply::Rejected(e.into())
                }
                _ => WorldReply::Unavailable,
            },
            Err(_) => WorldReply::Unavailable,
        }
    }
    /// Operator task only. A timed-out proposal has an unknown outcome.
    pub async fn advance_tick(&self) -> Result<TickAdvance> {
        if !self.raft.is_leader() {
            return Ok(TickAdvance::NotLeader);
        }
        let tick = self
            .store
            .local_world()
            .await?
            .tick()
            .checked_add(1)
            .ok_or("logical clock exhausted")?;
        // Leadership can change after the local hint. Raft arbitrates the write.
        match timeout(WORK_TIMEOUT, self.raft.client_write(Request::TickTo(tick))).await {
            Ok(Ok(reply)) => match reply.data {
                Response::Tick(actual) => TickAdvance::confirmed(tick, actual),
                _ => Err("logical clock application failed".into()),
            },
            Ok(Err(_)) | Err(_) => Ok(TickAdvance::OutcomeUnknown {
                attempted_tick: tick,
            }),
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    #[test]
    fn clock_confirmation_and_unknown_outcomes_are_distinct() {
        assert_eq!(
            TickAdvance::confirmed(9, 9).unwrap(),
            TickAdvance::Committed { tick: 9 }
        );
        assert!(TickAdvance::confirmed(9, 8).is_err());
        assert_eq!(
            serde_json::to_value(TickAdvance::OutcomeUnknown { attempted_tick: 9 }).unwrap(),
            serde_json::json!({"outcome":"outcome_unknown","attempted_tick":9})
        );
        assert_ne!(
            TickAdvance::NotLeader,
            TickAdvance::OutcomeUnknown { attempted_tick: 9 }
        );
    }
}
