//! Common routing for account, account-assets and workshop clients.
//! Only a service's read-only probe races. Never retry a state-changing call.
use crate::{config::Client, Result};
use std::time::Duration;
use tokio::{
    task::JoinSet,
    time::{timeout_at, Instant},
};
use wrp_core::OperationId;
use wrp_protocol::{Frame, FrameHeader, MessageKind, ProtocolVersion};
use wrp_transport_quic::{connect, request, PeerPins};

pub(crate) struct Session {
    connection: quinn::Connection,
    pins: PeerPins,
    header: FrameHeader,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"group request ended");
    }
}
impl Session {
    pub(crate) async fn call(&self, bytes: Vec<u8>) -> Result<Frame> {
        let frame = Frame::new(self.header.clone(), bytes)?;
        request(&self.connection, &self.pins, &frame).await
    }
}

pub(crate) fn read_key() -> Result<OperationId> {
    let mut key = [0; 16];
    getrandom::getrandom(&mut key).map_err(|_| "request id generation failed")?;
    if key == [0; 16] {
        return Err("zero read identifier".into());
    }
    Ok(OperationId(key))
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProbeError {
    HandshakeTimeout,
    Handshake,
    ReadTimeout,
    Read,
}
type Attempt = std::result::Result<(Session, Frame), ProbeError>;

/// Only a fixed profile's read-only probe may enter this fan-out.
pub(super) fn probes(
    client: &Client,
    operation: OperationId,
    probe: Vec<u8>,
) -> Result<JoinSet<(usize, Attempt)>> {
    let group = client.replicas.as_ref().ok_or("missing replica group")?;
    let header = FrameHeader {
        protocol: ProtocolVersion::CURRENT,
        kind: MessageKind::Intent,
        request: operation,
        sender: client.node,
        world: client.config.world,
        hop: 0,
        ttl_seconds: 5,
    };
    let mut tasks = JoinSet::new();
    for (i, target) in group.targets.iter().enumerate() {
        let endpoint = client.endpoint_for(target.address)?.clone();
        let target = target.clone();
        let delay = client.probe_delay(target.address);
        let header = header.clone();
        let probe = probe.clone();
        tasks.spawn(async move {
            tokio::time::sleep(delay).await;
            let deadline = Instant::now() + Duration::from_secs(4);
            let result = async {
                let connection = timeout_at(
                    deadline,
                    connect(&endpoint, target.address, &target.server_name, &target.pins),
                )
                .await
                .map_err(|_| ProbeError::HandshakeTimeout)?
                .map_err(|_| ProbeError::Handshake)?;
                let session = Session {
                    connection,
                    pins: target.pins,
                    header,
                };
                let response = timeout_at(deadline, session.call(probe))
                    .await
                    .map_err(|_| ProbeError::ReadTimeout)?
                    .map_err(|_| ProbeError::Read)?;
                Ok((session, response))
            }
            .await;
            (i, result)
        });
    }
    Ok(tasks)
}

pub(crate) async fn select<T>(
    client: &Client,
    operation: OperationId,
    probe: Vec<u8>,
    verify: impl Fn(Frame) -> Option<T>,
) -> Result<Option<(Session, T)>> {
    // Never fan out a business key as the identifier of an unrelated Probe.
    // Install it only on the chosen session after checking its read response.
    let mut tasks = probes(client, read_key()?, probe)?;
    let mut found = None;
    while let Some(result) = tasks.join_next().await {
        if let Ok((_, Ok((mut session, frame)))) = result {
            if let Some(reply) = verify(frame) {
                session.header.request = operation;
                found = Some((session, reply));
                break;
            }
        }
    }
    tasks.shutdown().await;
    Ok(found)
}
