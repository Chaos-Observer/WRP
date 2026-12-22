//! Allocation quotas, attachment rules and datagram forwarding.
use super::{Session, State};
use crate::common::{
    epoch_seconds, error, valid_id, valid_session, MAX_ATTACHED, MAX_PAYLOAD_BYTES, MAX_SESSIONS,
    MAX_SESSION_QUOTA, MAX_SESSION_TTL_SECONDS, TURN_CONTROL_LEASE_SECONDS,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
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
