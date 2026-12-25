//! Explicit-trust QUIC adapter. Authentication is transport-peer identity only.
//! No person identity, permission, replay window, consensus or discovery is implied.
//! A host must additionally bound connection admission and authorize every action.
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::{timeout_at, Instant};
use wrp_protocol::{Frame, NodeId, MAX_FRAME_BYTES};

pub mod migration;

pub const ALPN: &[u8] = b"wrp-alpha/1";
pub const MAX_PEER_PINS: usize = 256;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// A peer is named by its current certificate fingerprint. Stable node and user
/// identities require a separate signed binding and rotation history above TLS.
pub fn certificate_id(certificate: &CertificateDer<'_>) -> NodeId {
    NodeId(Sha256::digest(certificate.as_ref()).into())
}

#[derive(Clone)]
pub struct PeerPins(BTreeSet<NodeId>);
impl PeerPins {
    pub fn new(pins: impl IntoIterator<Item = NodeId>) -> Result<Self> {
        let pins: BTreeSet<_> = pins.into_iter().collect();
        if pins.is_empty() || pins.len() > MAX_PEER_PINS {
            return Err("peer pin count outside alpha budget".into());
        }
        Ok(Self(pins))
    }
    pub fn verify(&self, connection: &Connection) -> Result<NodeId> {
        let identity = connection
            .peer_identity()
            .ok_or("missing peer certificate")?;
        let chain = identity
            .downcast::<Vec<CertificateDer<'static>>>()
            .map_err(|_| "unexpected peer certificate representation")?;
        let id = certificate_id(chain.first().ok_or("empty peer certificate chain")?);
        if !self.0.contains(&id) {
            connection.close(1_u32.into(), b"peer not enrolled");
            return Err("peer certificate is not explicitly pinned".into());
        }
        Ok(id)
    }
}

// This alpha uses rustls ring for existing TLS 1.3 interoperability. It makes
// no post-quantum confidentiality claim. A provider upgrade needs platform
// build and interoperability evidence before changing the supported profile.
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(8_u32.into());
    transport.max_concurrent_uni_streams(0_u32.into());
    transport.max_idle_timeout(Some(
        Duration::from_secs(10).try_into().expect("constant fits"),
    ));
    transport.stream_receive_window((MAX_FRAME_BYTES as u32).into());
    transport.receive_window((2 * MAX_FRAME_BYTES as u32).into());
    transport.send_window(2 * MAX_FRAME_BYTES as u64);
    transport.datagram_receive_buffer_size(None);
    transport
}

pub fn server_endpoint(
    bind: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: RootCertStore,
) -> Result<Endpoint> {
    let provider = crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        provider.clone(),
    )
    .build()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport()));
    Ok(Endpoint::server(config, bind)?)
}

pub fn client_endpoint(
    bind: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    server_roots: RootCertStore,
) -> Result<Endpoint> {
    let provider = crypto_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(server_roots)
        .with_client_auth_cert(chain, key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport()));
    // Bind the requested address family without Quinn's dual-stack client
    // convenience path, which can fail on Windows IPv6 loopback sockets.
    let socket = std::net::UdpSocket::bind(bind)?;
    let mut endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

pub async fn connect(
    endpoint: &Endpoint,
    address: SocketAddr,
    server_name: &str,
    pins: &PeerPins,
) -> Result<Connection> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let connection = timeout_at(deadline, endpoint.connect(address, server_name)?).await??;
    pins.verify(&connection)?;
    Ok(connection)
}

/// One frame per direction and stream. Any failure leaves the caller with an
/// unknown application outcome. The caller must retain its original operation key.
pub async fn request(connection: &Connection, pins: &PeerPins, frame: &Frame) -> Result<Frame> {
    let peer = pins.verify(connection)?;
    let bytes = frame.encoded_json()?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    timeout_at(deadline, async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(&bytes).await?;
        send.finish()?;
        let bytes = receive.read_to_end(MAX_FRAME_BYTES).await?;
        let response = Frame::decode_json(&bytes)?;
        if response.header.sender != peer
            || response.header.request != frame.header.request
            || response.header.world != frame.header.world
        {
            return Err("response peer, request or world binding mismatch".into());
        }
        Ok(response)
    })
    .await?
}

/// Host calls this only after admitting a bounded connection. A request sender
/// is bound to the authenticated certificate before any application callback.
pub async fn receive_request(
    connection: &Connection,
    pins: &PeerPins,
) -> Result<(Frame, quinn::SendStream)> {
    let peer = pins.verify(connection)?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    timeout_at(deadline, async {
        let (send, mut receive) = connection.accept_bi().await?;
        let bytes = receive.read_to_end(MAX_FRAME_BYTES).await?;
        let frame = Frame::decode_json(&bytes)?;
        if frame.header.sender != peer {
            return Err("request sender differs from authenticated peer".into());
        }
        Ok((frame, send))
    })
    .await?
}

pub async fn respond(mut send: quinn::SendStream, frame: &Frame) -> Result<()> {
    let bytes = frame.encoded_json()?;
    timeout_at(Instant::now() + REQUEST_TIMEOUT, async {
        send.write_all(&bytes).await?;
        send.finish()?;
        Ok(())
    })
    .await?
}
