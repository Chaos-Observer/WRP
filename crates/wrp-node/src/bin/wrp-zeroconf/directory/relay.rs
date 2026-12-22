//! Allocation quotas, attachment rules and datagram forwarding.
use super::{Session, State, TunnelEntry};
use crate::common::{
    epoch_seconds, error, valid_id, valid_session, MAX_ATTACHED, MAX_PAYLOAD_BYTES, MAX_SESSIONS,
    MAX_SESSION_QUOTA, MAX_SESSION_TTL_SECONDS, TURN_CONTROL_LEASE_SECONDS,
};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub(super) fn turn_listen(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    let now = Instant::now();
    state.turn_control.retain(|_, (_, seen)| {
        now.duration_since(*seen) < Duration::from_secs(TURN_CONTROL_LEASE_SECONDS)
    });
    if !state.turn_control.contains_key(node) && state.turn_control.len() >= MAX_ATTACHED {
        return vec![(error(None, "quota"), addr)];
    }
    state.turn_control.insert(node.to_owned(), (addr, now));
    vec![(json!({"type": "turn_listened", "node_id": node}), addr)]
}

pub(super) fn turn_permit(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(target) = valid_id(msg.get("target")) else {
        return vec![(error(None, "invalid"), addr)];
    };
    let Some(peer) = msg
        .get("peer")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<SocketAddr>().ok())
    else {
        return vec![(error(None, "invalid"), addr)];
    };
    if peer.ip().is_unspecified() || peer.ip().is_multicast() || peer.port() == 0 {
        return vec![(error(None, "invalid"), addr)];
    }
    let now = Instant::now();
    state.turn_control.retain(|_, (_, seen)| {
        now.duration_since(*seen) < Duration::from_secs(TURN_CONTROL_LEASE_SECONDS)
    });
    let Some((control_addr, _)) = state.turn_control.get(target).copied() else {
        return vec![(error(None, "unattached"), addr)];
    };
    vec![
        (
            json!({"type": "turn_permit_forwarded", "target": target}),
            addr,
        ),
        (
            json!({"type": "turn_permit", "node_id": target, "peer": peer.to_string()}),
            control_addr,
        ),
    ]
}

pub(super) fn allocate(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "unattached"), addr)];
    };
    let (Some(initiator), Some(peer)) = (valid_id(msg.get("initiator")), valid_id(msg.get("peer")))
    else {
        return vec![(error(Some(session), "unattached"), addr)];
    };
    if initiator == peer {
        return vec![(error(Some(session), "invalid"), addr)];
    }
    state.prune(Instant::now());
    if state.endpoint(initiator) != Some(addr) || state.endpoint(peer).is_none() {
        return vec![(error(Some(session), "unattached"), addr)];
    }
    let quota = msg
        .get("quota_bytes")
        .and_then(Value::as_u64)
        .map(|q| q.min(MAX_SESSION_QUOTA))
        .unwrap_or(MAX_SESSION_QUOTA);
    if quota == 0 {
        return vec![(error(Some(session), "quota"), addr)];
    }
    if state.sessions.contains_key(session) || state.tunnels.contains_key(session) {
        return vec![(error(Some(session), "session"), addr)];
    }
    if state.sessions.len() + state.tunnels.len() >= MAX_SESSIONS {
        return vec![(error(Some(session), "quota"), addr)];
    }
    state.sessions.insert(
        session.to_owned(),
        Session {
            a: initiator.to_owned(),
            b: peer.to_owned(),
            bytes: 0,
            quota,
            expires: Instant::now() + Duration::from_secs(MAX_SESSION_TTL_SECONDS),
        },
    );
    vec![(
        json!({
            "type": "allocated",
            "session": session,
            "expires_at": (epoch_seconds() + MAX_SESSION_TTL_SECONDS).to_string(),
        }),
        addr,
    )]
}

pub(super) fn data(state: &mut State, msg: &Value, addr: SocketAddr) -> Vec<(Value, SocketAddr)> {
    let Some(session_id) = valid_session(msg.get("session")) else {
        return vec![(error(None, "session"), addr)];
    };
    let Some(sender) = valid_id(msg.get("from")) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    let Some(payload) = msg.get("payload") else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    if state
        .sessions
        .get(session_id)
        .is_some_and(|session| Instant::now() >= session.expires)
    {
        state.sessions.remove(session_id);
        return vec![(error(Some(session_id), "expired"), addr)];
    }
    let Some(session) = state.sessions.get(session_id) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    let target = if sender == session.a {
        session.b.clone()
    } else if sender == session.b {
        session.a.clone()
    } else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    if state.endpoint(sender) != Some(addr) {
        return vec![(error(Some(session_id), "forbidden"), addr)];
    }
    let Some(target_addr) = state.endpoint(&target) else {
        return vec![(error(Some(session_id), "unattached"), addr)];
    };
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if size > MAX_PAYLOAD_BYTES {
        return vec![(error(Some(session_id), "quota"), addr)];
    }
    let Some(session) = state.sessions.get_mut(session_id) else {
        return vec![(error(Some(session_id), "session"), addr)];
    };
    if session.bytes + size as u64 > session.quota {
        return vec![(error(Some(session_id), "quota"), addr)];
    }
    session.bytes += size as u64;
    vec![(
        json!({"type": "data", "session": session_id, "from": sender, "payload": payload}),
        target_addr,
    )]
}

pub(super) fn open_tunnel(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
    bind_ip: IpAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "unattached"), addr)];
    };
    let (Some(initiator), Some(peer)) = (valid_id(msg.get("initiator")), valid_id(msg.get("peer")))
    else {
        return vec![(error(Some(session), "unattached"), addr)];
    };
    if initiator == peer {
        return vec![(error(Some(session), "invalid"), addr)];
    }
    state.prune(Instant::now());
    let Some(peer_control) = state.endpoint(peer) else {
        return vec![(error(Some(session), "unattached"), addr)];
    };
    if state.endpoint(initiator) != Some(addr)
        || (msg["require_listener"] == true && state.listener(peer).is_none())
    {
        return vec![(error(Some(session), "unattached"), addr)];
    }
    let quota = msg
        .get("quota_bytes")
        .and_then(Value::as_u64)
        .map(|q| q.min(MAX_SESSION_QUOTA))
        .unwrap_or(MAX_SESSION_QUOTA);
    if quota == 0 {
        return vec![(error(Some(session), "quota"), addr)];
    }
    let now = Instant::now();
    if state.tunnels.contains_key(session) || state.sessions.contains_key(session) {
        return vec![(error(Some(session), "session"), addr)];
    }
    if state.tunnels.len() + state.sessions.len() >= MAX_SESSIONS {
        return vec![(error(Some(session), "quota"), addr)];
    }
    let client_socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)) {
        Ok(socket) => socket,
        Err(_) => return vec![(error(Some(session), "quota"), addr)],
    };
    let peer_socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)) {
        Ok(socket) => socket,
        Err(_) => return vec![(error(Some(session), "quota"), addr)],
    };
    if client_socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .is_err()
        || peer_socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .is_err()
    {
        return vec![(error(Some(session), "quota"), addr)];
    }
    let (Ok(client_addr), Ok(peer_addr)) = (client_socket.local_addr(), peer_socket.local_addr())
    else {
        return vec![(error(Some(session), "quota"), addr)];
    };
    let expires = now + Duration::from_secs(MAX_SESSION_TTL_SECONDS);
    if std::thread::Builder::new()
        .spawn(move || run_tunnel(client_socket, peer_socket, quota, expires))
        .is_err()
    {
        return vec![(error(Some(session), "quota"), addr)];
    }
    state.tunnels.insert(
        session.to_owned(),
        TunnelEntry {
            peer: peer.to_owned(),
            peer_control,
            client_port: client_addr.port(),
            peer_port: peer_addr.port(),
            expires,
        },
    );
    let mut replies = vec![(
        json!({
            "type": "tunnel_opened",
            "session": session,
            "client_port": client_addr.port(),
            "peer_port": peer_addr.port(),
            "ttl_seconds": MAX_SESSION_TTL_SECONDS,
        }),
        addr,
    )];
    if let Some(listener) = state.listener(peer) {
        replies.push((
            json!({
                "type": "tunnel_offer",
                "session": session,
                "client_port": client_addr.port(),
                "peer_port": peer_addr.port(),
                "ttl_seconds": MAX_SESSION_TTL_SECONDS,
            }),
            listener,
        ));
    }
    replies
}

pub(super) fn join_tunnel(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
) -> Vec<(Value, SocketAddr)> {
    let Some(session) = valid_session(msg.get("session")) else {
        return vec![(error(None, "session"), addr)];
    };
    let Some(node) = valid_id(msg.get("node_id")) else {
        return vec![(error(Some(session), "forbidden"), addr)];
    };
    if state.endpoint(node) != Some(addr) {
        return vec![(error(Some(session), "forbidden"), addr)];
    }
    if state
        .tunnels
        .get(session)
        .is_some_and(|tunnel| Instant::now() >= tunnel.expires)
    {
        state.tunnels.remove(session);
        return vec![(error(Some(session), "expired"), addr)];
    }
    let Some(tunnel) = state.tunnels.get(session) else {
        return vec![(error(Some(session), "session"), addr)];
    };
    if tunnel.peer != node || tunnel.peer_control != addr {
        return vec![(error(Some(session), "forbidden"), addr)];
    }
    vec![(
        json!({
            "type": "tunnel_joined",
            "session": session,
            "client_port": tunnel.client_port,
            "peer_port": tunnel.peer_port,
            "ttl_seconds": tunnel.expires.saturating_duration_since(Instant::now()).as_secs().max(1),
        }),
        addr,
    )]
}

fn run_tunnel(client_socket: UdpSocket, peer_socket: UdpSocket, quota: u64, expires: Instant) {
    let mut client_addr: Option<SocketAddr> = None;
    let mut peer_addr: Option<SocketAddr> = None;
    let mut bytes: u64 = 0;
    let mut buffer = [0u8; 4097];
    while Instant::now() < expires && bytes < quota {
        if let Ok((size, from)) = client_socket.recv_from(&mut buffer) {
            if size == 0 || size >= buffer.len() || size as u64 > quota - bytes {
                continue;
            }
            if client_addr.is_none() {
                client_addr = Some(from);
            }
            if client_addr == Some(from) && size > 1 {
                if let Some(target) = peer_addr {
                    bytes = bytes.saturating_add(size as u64);
                    let _ = peer_socket.send_to(&buffer[..size], target);
                }
            }
        }
        if let Ok((size, from)) = peer_socket.recv_from(&mut buffer) {
            if size == 0 || size >= buffer.len() || size as u64 > quota - bytes {
                continue;
            }
            if peer_addr.is_none() {
                peer_addr = Some(from);
            }
            if peer_addr == Some(from) && size > 1 {
                if let Some(target) = client_addr {
                    bytes = bytes.saturating_add(size as u64);
                    let _ = client_socket.send_to(&buffer[..size], target);
                }
            }
        }
    }
}
