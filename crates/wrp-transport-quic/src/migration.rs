//! Cooperative migration of one pinned QUIC session to a new local socket.
//! Rebinding a shared Quinn endpoint would move unrelated sessions too, so
//! this adapter constructs and owns a dedicated endpoint. Rebind is opt-in
//! and serialized with requests. A failed/cancelled probe fences the session.
use super::{certificate_id, client_endpoint, connect, request, PeerPins, Result, REQUEST_TIMEOUT};
use quinn::{Connection, Endpoint};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};
use tokio::time::{sleep, timeout_at, Instant};
use wrp_protocol::{connectivity::path, Frame, NodeId, WorldId};

pub struct Target<'a> {
    pub address: SocketAddr,
    pub server_name: &'a str,
    pub server: NodeId,
    pub world: WorldId,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub client: NodeId,
    pub server: NodeId,
    pub world: WorldId,
    pub remote: SocketAddr,
    pub local: SocketAddr,
}

/// Trusted local routing and revocation policy. Receiving a peer-supplied
/// address never authorizes binding a new local interface.
pub trait Policy {
    fn allows(&self, binding: Binding) -> bool;
}

pub struct Session {
    endpoint: Endpoint,
    connection: Connection,
    pins: PeerPins,
    binding: Binding,
    ready: bool,
}

impl Session {
    pub async fn establish(
        bind: SocketAddr,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        roots: RootCertStore,
        target: Target<'_>,
        policy: &dyn Policy,
    ) -> Result<Self> {
        let client = certificate_id(chain.first().ok_or("missing client certificate")?);
        if client == target.server
            || target.server.0 == [0; 32]
            || target.world.0 == [0; 32]
            || bind.is_ipv4() != target.address.is_ipv4()
            || target.address.port() == 0
            || target.address.ip().is_unspecified()
            || target.address.ip().is_multicast()
        {
            return Err("invalid migration target".into());
        }
        let endpoint = client_endpoint(bind, chain, key, roots)?;
        let binding = Binding {
            client,
            server: target.server,
            world: target.world,
            remote: target.address,
            local: endpoint.local_addr()?,
        };
        if !policy.allows(binding) {
            return Err("unapproved session".into());
        }
        let pins = PeerPins::new([target.server])?;
        let connection = connect(&endpoint, target.address, target.server_name, &pins).await?;
        let session = Self {
            endpoint,
            connection,
            pins,
            binding,
            ready: true,
        };
        session.check(policy)?;
        Ok(session)
    }

    pub fn binding(&self) -> Option<Binding> {
        (self.ready && self.connection.close_reason().is_none()).then_some(self.binding)
    }

    /// Local diagnostic identifier. Has no protocol or authorization meaning.
    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    fn check(&self, policy: &dyn Policy) -> Result<()> {
        if self.binding().is_none()
            || self.connection.remote_address() != self.binding.remote
            || self.endpoint.local_addr()? != self.binding.local
            || self.pins.verify(&self.connection)? != self.binding.server
            || !policy.allows(self.binding)
        {
            return Err("inactive or revoked session".into());
        }
        Ok(())
    }

    /// Exactly one send. On an unknown outcome the application must query
    /// its original intent. Changing paths never resubmits an application frame.
    pub async fn exchange(&mut self, frame: &Frame, policy: &dyn Policy) -> Result<Frame> {
        self.check(policy)?;
        if frame.header.world != self.binding.world || frame.header.sender != self.binding.client {
            return Err("session scope mismatch".into());
        }
        let response = request(&self.connection, &self.pins, frame).await?;
        self.check(policy)?;
        Ok(response)
    }

    /// Only a local address change within one IP family is supported.
    /// Preflight failure leaves the old path intact. After a successful
    /// rebind, cancellation or missing verification disables further use.
    pub async fn migrate_path(
        &mut self,
        local: SocketAddr,
        policy: &dyn Policy,
    ) -> Result<Binding> {
        self.check(policy)?;
        if self.binding.local.is_ipv4() != local.is_ipv4()
            || local == self.binding.local
            || local.ip().is_multicast()
            || self.endpoint.open_connections() != 1
        {
            return Err("unsupported local path".into());
        }
        let socket = UdpSocket::bind(local)?;
        let next = Binding {
            local: socket.local_addr()?,
            ..self.binding
        };
        if next.local == self.binding.local || !policy.allows(next) {
            return Err("path refused".into());
        }
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| "local probe unavailable")?;
        let query = path::probe(next.client, next.world, nonce).ok_or("invalid probe")?;
        let expected = path::acknowledge(&query, next.client, next.server, next.world)
            .ok_or("invalid response scope")?;
        let previous = self.connection.stats();
        self.endpoint.rebind(socket)?;
        self.ready = false;
        let expires = Instant::now() + REQUEST_TIMEOUT;
        let verified: Result<()> = timeout_at(expires, async {
            loop {
                if !policy.allows(next) || self.connection.close_reason().is_some() {
                    return Err("migration cancelled".into());
                }
                let stats = self.connection.stats();
                // Quinn initiates a PING on rebind. Require transport path
                // activity as well as a fresh, authenticated application echo.
                if stats.frame_rx.path_challenge > previous.frame_rx.path_challenge
                    && stats.frame_tx.path_response > previous.frame_tx.path_response
                {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
            if request(&self.connection, &self.pins, &query).await? != expected
                || self.connection.remote_address() != next.remote
                || self.endpoint.local_addr()? != next.local
                || self.connection.close_reason().is_some()
                || !policy.allows(next)
            {
                return Err("path not confirmed".into());
            }
            Ok(())
        })
        .await?;
        verified?;
        self.binding = next;
        self.ready = true;
        Ok(next)
    }
}
