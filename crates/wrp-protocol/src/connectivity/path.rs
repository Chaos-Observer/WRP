//! Opt-in, read-only Hello exchange on an existing authenticated connection.
//! The nonce belongs to a single transport probe, never a business operation.
//! An echo is not authorization, a session credential or a quorum response.
use crate::{Frame, FrameHeader, MessageKind, NodeId, ProtocolVersion, WorldId};
use wrp_core::OperationId;

pub const PROFILE: &str = "wrp-path-check/1-candidate";
const TTL: u32 = 5;

fn payload(ack: bool) -> Vec<u8> {
    let mut bytes = PROFILE.as_bytes().to_vec();
    bytes.push(0);
    bytes.push(if ack { 2 } else { 1 });
    bytes
}

pub fn probe(client: NodeId, world: WorldId, nonce: [u8; 16]) -> Option<Frame> {
    if client.0 == [0; 32] || world.0 == [0; 32] || nonce == [0; 16] {
        return None;
    }
    Frame::new(
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Hello,
            request: OperationId(nonce),
            sender: client,
            world,
            hop: 0,
            ttl_seconds: TTL,
        },
        payload(false),
    )
    .ok()
}
/// The caller authenticates both peer identities and checks the permitted
/// world before invoking this handler. Never forward a probe to a writer.
pub fn acknowledge(
    request: &Frame,
    client: NodeId,
    server: NodeId,
    world: WorldId,
) -> Option<Frame> {
    if server.0 == [0; 32]
        || client == server
        || *request != probe(client, world, request.header.request.0)?
    {
        return None;
    }
    let mut frame = request.clone();
    frame.header.sender = server;
    frame.payload = payload(true);
    Some(frame)
}
