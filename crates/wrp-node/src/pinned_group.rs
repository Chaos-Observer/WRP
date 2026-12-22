//! Common routing for the account region and workshop clients.
//! Only a service's read-only probe races. Never retry a state-changing call.
use crate::{config::Client, Result};
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};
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
    Ok(OperationId(key))
}

pub(crate) async fn select<T>(
    client: &Client,
    operation: OperationId,
    probe: Vec<u8>,
    verify: impl Fn(Frame) -> Option<T>,
) -> Result<Option<(Session, T)>> {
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
    for target in &group.targets {
        let endpoint = client.endpoint_for(target.address)?.clone();
        let target = target.clone();
        let delay = client.probe_delay(target.address);
        let header = header.clone();
        let probe = probe.clone();
        tasks.spawn(async move {
            tokio::time::sleep(delay).await;
            timeout(Duration::from_secs(4), async {
                let connection =
                    connect(&endpoint, target.address, &target.server_name, &target.pins).await?;
                let session = Session {
                    connection,
                    pins: target.pins,
                    header,
                };
                let response = session.call(probe).await?;
                Ok::<_, crate::Error>((session, response))
            })
            .await
        });
    }
    let mut found = None;
    while let Some(result) = tasks.join_next().await {
        if let Ok(Ok(Ok((session, frame)))) = result {
            if let Some(reply) = verify(frame) {
                found = Some((session, reply));
                break;
            }
        }
    }
    tasks.shutdown().await;
    Ok(found)
}
