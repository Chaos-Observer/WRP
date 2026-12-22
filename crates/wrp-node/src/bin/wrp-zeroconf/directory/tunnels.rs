//! Port allocation and bounded retransmission of listener offers.
//! The relay never retries business datagrams on behalf of an application.
use super::{State, TunnelEntry};
use crate::common::{
    error, valid_id, valid_session, MAX_SESSIONS, MAX_SESSION_QUOTA, MAX_SESSION_TTL_SECONDS,
};
use serde_json::{json, Value};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RETRY_DELAYS_MS: [u64; 3] = [250, 500, 1000];

/// Only the original attached listener is eligible. Its captured expiry is
/// never extended by a later attachment, even if the endpoint is reused.
struct PendingOffer {
    control: Arc<UdpSocket>,
    listener: SocketAddr,
    lease_end: Instant,
    session: String,
    client_port: u16,
    peer_port: u16,
    expires: Instant,
    next: Instant,
    sent: usize,
}

impl PendingOffer {
    fn message(&self, now: Instant) -> Value {
        let ttl = self.expires.saturating_duration_since(now).as_secs();
        json!({"type":"tunnel_offer", "session":self.session, "client_port":self.client_port,
            "peer_port":self.peer_port,"ttl_seconds":ttl})
    }
    fn retry(&mut self, now: Instant) -> bool {
        if now >= self.lease_end
            || self.expires.saturating_duration_since(now) < Duration::from_secs(1)
            || self.sent == RETRY_DELAYS_MS.len()
        {
            return false;
        }
        if now < self.next {
            return true;
        }
        if let Ok(bytes) = serde_json::to_vec(&self.message(now)) {
            let _ = self.control.send_to(&bytes, self.listener);
        }
        self.sent += 1;
        let Some(delay) = RETRY_DELAYS_MS.get(self.sent) else {
            return false;
        };
        self.next = now + Duration::from_millis(*delay);
        true
    }
}

pub(super) fn open_tunnel(
    state: &mut State,
    msg: &Value,
    addr: SocketAddr,
    control: &Arc<UdpSocket>,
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
    let Ok(control_address) = control.local_addr() else {
        return vec![(error(Some(session), "unavailable"), addr)];
    };
    let bind_ip = control_address.ip();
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
    let pending = state
        .listener_lease(peer)
        .map(|(listener, lease_end)| PendingOffer {
            control: Arc::clone(control),
            listener,
            lease_end,
            session: session.to_owned(),
            client_port: client_addr.port(),
            peer_port: peer_addr.port(),
            expires,
            next: now + Duration::from_millis(RETRY_DELAYS_MS[0]),
            sent: 0,
        });
    let initial = pending
        .as_ref()
        .map(|offer| (offer.message(now), offer.listener));
    if std::thread::Builder::new()
        .spawn(move || run_tunnel(client_socket, peer_socket, quota, expires, pending))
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
    if let Some(offer) = initial {
        replies.push(offer);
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

fn run_tunnel(
    client_socket: UdpSocket,
    peer_socket: UdpSocket,
    quota: u64,
    expires: Instant,
    mut pending: Option<PendingOffer>,
) {
    let mut client_addr: Option<SocketAddr> = None;
    let mut peer_addr: Option<SocketAddr> = None;
    let mut bytes: u64 = 0;
    let mut buffer = [0u8; 4097];
    while Instant::now() < expires && bytes < quota {
        if pending
            .as_mut()
            .is_some_and(|offer| !offer.retry(Instant::now()))
        {
            pending = None;
        }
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
                pending = None;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(now: Instant) -> PendingOffer {
        let control = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        PendingOffer {
            listener: control.local_addr().unwrap(),
            control,
            lease_end: now + Duration::from_secs(30),
            session: "auto-test".into(),
            client_port: 1,
            peer_port: 2,
            expires: now + Duration::from_secs(600),
            next: now + Duration::from_millis(250),
            sent: 0,
        }
    }
    #[test]
    fn retries_are_bounded_by_original_lease_lifetime_and_count() {
        let now = Instant::now();
        let mut active = offer(now);
        assert!(active.retry(now));
        assert_eq!(active.sent, 0);
        assert!(active.retry(now + Duration::from_millis(250)));
        assert!(active.retry(now + Duration::from_millis(749)));
        assert_eq!(active.sent, 1);
        assert!(active.retry(now + Duration::from_millis(750)));
        assert!(!active.retry(now + Duration::from_millis(1750)));
        assert!(!active.retry(now + Duration::from_secs(3)));
        assert_eq!(active.sent, 3);

        let mut expired = offer(now);
        assert!(!expired.retry(expired.lease_end));
        assert_eq!(expired.sent, 0);
        let mut closing = offer(now);
        closing.expires = now + Duration::from_millis(500);
        assert!(!closing.retry(now + Duration::from_millis(250)));
        assert_eq!(closing.sent, 0);
    }
}
