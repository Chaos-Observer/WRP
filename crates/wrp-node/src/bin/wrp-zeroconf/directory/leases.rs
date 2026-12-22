//! Short transport leases are independent of signed discovery records.
use super::{State, MAX_ATTACHED};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub(super) const ATTACH_TTL: Duration = Duration::from_secs(30);
const RATE_LIMIT_PER_SECOND: f64 = 100.0;
pub(super) const RATE_LIMIT_BURST: f64 = 200.0;
pub(super) const MAX_RATE_BUCKETS: usize = 1024;

#[derive(Default)]
pub(super) struct RateLimiter {
    buckets: BTreeMap<IpAddr, (Instant, f64)>,
}

impl RateLimiter {
    pub(super) fn allow(&mut self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    pub(super) fn allow_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.buckets.len() >= MAX_RATE_BUCKETS && !self.buckets.contains_key(&ip) {
            // Recover only sources whose bucket would be full anyway.
            self.buckets.retain(|_, (last, tokens)| {
                *tokens + now.saturating_duration_since(*last).as_secs_f64() * RATE_LIMIT_PER_SECOND
                    < RATE_LIMIT_BURST
            });
            if self.buckets.len() >= MAX_RATE_BUCKETS {
                return false;
            }
        }
        let bucket = self.buckets.entry(ip).or_insert((now, RATE_LIMIT_BURST));
        let elapsed = now.saturating_duration_since(bucket.0).as_secs_f64();
        bucket.1 = (bucket.1 + elapsed * RATE_LIMIT_PER_SECOND).min(RATE_LIMIT_BURST);
        bucket.0 = now;
        if bucket.1 < 1.0 {
            false
        } else {
            bucket.1 -= 1.0;
            true
        }
    }
}

pub(super) struct Attachment {
    address: SocketAddr,
    expires: Instant,
    listening: bool,
}

impl State {
    pub(super) fn attach_at(
        &mut self,
        node: &str,
        address: SocketAddr,
        now: Instant,
    ) -> Result<(), &'static str> {
        if let Some(active) = self.attached.get_mut(node).filter(|a| a.expires > now) {
            if active.address != address {
                return Err("forbidden");
            }
            active.expires = now + ATTACH_TTL;
            return Ok(());
        }
        // Expired listeners and their message sessions must not transfer to
        // a new lease, even when the name and endpoint are reused.
        self.prune(now);
        if self.attached.len() >= MAX_ATTACHED {
            return Err("quota");
        }
        self.attached.insert(
            node.to_owned(),
            Attachment {
                address,
                expires: now + ATTACH_TTL,
                listening: false,
            },
        );
        Ok(())
    }

    pub(super) fn prune(&mut self, now: Instant) {
        self.attached.retain(|_, a| now < a.expires);
        self.sessions.retain(|_, session| {
            session.expires > now
                && self.attached.contains_key(&session.a)
                && self.attached.contains_key(&session.b)
        });
        // Opaque tunnels are independent data-plane allocations. Their own
        // deadline remains charged after a control endpoint disconnects.
        self.tunnels.retain(|_, tunnel| tunnel.expires > now);
    }

    pub(super) fn endpoint(&self, node: &str) -> Option<SocketAddr> {
        self.attached
            .get(node)
            .filter(|a| a.expires > Instant::now())
            .map(|a| a.address)
    }

    pub(super) fn listen(&mut self, node: &str, addr: SocketAddr) -> bool {
        if let Some(a) = self
            .attached
            .get_mut(node)
            .filter(|a| a.expires > Instant::now() && a.address == addr)
        {
            a.listening = true;
            return true;
        }
        false
    }

    pub(super) fn listener(&self, node: &str) -> Option<SocketAddr> {
        self.listener_lease(node).map(|(addr, _)| addr)
    }

    pub(super) fn listener_lease(&self, node: &str) -> Option<(SocketAddr, Instant)> {
        self.attached
            .get(node)
            .filter(|a| a.listening && a.expires > Instant::now())
            .map(|a| (a.address, a.expires))
    }
}
