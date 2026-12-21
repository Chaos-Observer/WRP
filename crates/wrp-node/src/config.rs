//! Operator-private explicit enrollment config. Paths resolve next to the config.
//! DER certificates and PKCS#8 DER private keys are supplied by the operator.
use crate::{Result, WorldHost, MAX_ENROLLED_PEERS};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use wrp_core::IdentityId;
use wrp_protocol::{NodeId, WorldId};
use wrp_transport_quic::{certificate_id, client_endpoint, server_endpoint, PeerPins};
use wrp_world_store::WorldJournal;

pub const MAX_CONFIG_BYTES: u64 = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub certificate: PathBuf,
    pub actor: IdentityId,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub bind: SocketAddr,
    pub world: WorldId,
    pub database: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub peers: Vec<Enrollment>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    #[serde(default)]
    pub replica_group: Option<ReplicaGroupConfig>,
    #[serde(default)]
    pub actor: Option<IdentityId>,
    /// Optional explicit local bind for the other address family.
    #[serde(default)]
    pub alternate_bind: Option<SocketAddr>,
    pub bind: SocketAddr,
    pub server_address: SocketAddr,
    pub server_name: String,
    pub world: WorldId,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub server_certificate: PathBuf,
}

/// Explicitly pinned alternate paths. These are user configuration, never redirects.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaGroupConfig {
    #[serde(default)]
    pub host_profile: Option<String>,
    pub enrollment_policy: [u8; 32],
    pub alternates: Vec<ReplicaTargetConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaTargetConfig {
    pub server_address: SocketAddr,
    pub server_name: String,
    pub server_certificate: PathBuf,
}
#[derive(Clone)]
pub struct ClientTarget {
    pub address: SocketAddr,
    pub server_name: String,
    pub pins: PeerPins,
}
pub struct ReplicaGroup {
    pub policy: [u8; 32],
    pub targets: Vec<ClientTarget>,
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err("input size outside configured limit".into());
    }
    Ok(bytes)
}
pub fn read_config<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded(
        path,
        MAX_CONFIG_BYTES,
    )?)?)
}
pub(crate) fn certificate(base: &Path, path: &Path) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(read_bounded(
        &base.join(path),
        MAX_CONFIG_BYTES,
    )?))
}
pub(crate) fn private_key(base: &Path, path: &Path) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivatePkcs8KeyDer::from(read_bounded(&base.join(path), MAX_CONFIG_BYTES)?).into())
}
pub(crate) fn base(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("."))
}

struct HostTransport {
    endpoint: quinn::Endpoint,
    node: NodeId,
    enrollment: BTreeMap<NodeId, IdentityId>,
    world: WorldId,
    database: PathBuf,
}
fn open_host_transport(path: &Path) -> Result<HostTransport> {
    let config: HostConfig = read_config(path)?;
    if config.peers.is_empty() || config.peers.len() > MAX_ENROLLED_PEERS {
        return Err("enrollment count outside alpha budget".into());
    }
    let base = base(path);
    let cert = certificate(base, &config.certificate)?;
    let node = certificate_id(&cert);
    let key = private_key(base, &config.private_key)?;
    let mut roots = RootCertStore::empty();
    let mut enrollment = BTreeMap::new();
    for peer in config.peers {
        let cert = certificate(base, &peer.certificate)?;
        if enrollment
            .insert(certificate_id(&cert), peer.actor)
            .is_some()
        {
            return Err("duplicate peer certificate enrollment".into());
        }
        roots.add(cert)?;
    }
    // Validate all peer trust configuration before opening the world database.
    let endpoint = server_endpoint(config.bind, vec![cert], key, roots)?;
    Ok(HostTransport {
        endpoint,
        node,
        enrollment,
        world: config.world,
        database: base.join(config.database),
    })
}

pub fn open_host(path: &Path) -> Result<(quinn::Endpoint, WorldHost)> {
    let HostTransport {
        endpoint,
        node,
        enrollment,
        world,
        database,
    } = open_host_transport(path)?;
    let journal = WorldJournal::open(database)?;
    Ok((endpoint, WorldHost::new(world, node, enrollment, journal)?))
}

pub fn open_social_host(
    path: &Path,
) -> Result<(quinn::Endpoint, crate::social_service::SocialHost)> {
    let HostTransport {
        endpoint,
        node,
        enrollment,
        world: domain,
        database,
    } = open_host_transport(path)?;
    let journal = wrp_social_store::SocialJournal::open(database)?;
    Ok((
        endpoint,
        crate::social_service::SocialHost::new(domain, node, enrollment, journal)?,
    ))
}

pub struct Client {
    pub replicas: Option<ReplicaGroup>,
    pub endpoint: quinn::Endpoint,
    pub alternate_endpoint: Option<quinn::Endpoint>,
    pub pins: PeerPins,
    pub node: NodeId,
    pub config: ClientConfig,
}
pub fn open_client(path: &Path) -> Result<Client> {
    open_service_client(path, crate::replicated_world::PROFILE)
}

pub fn open_social_client(path: &Path) -> Result<Client> {
    open_service_client(path, crate::replicated_social::PROFILE)
}

pub(crate) fn open_service_client(path: &Path, profile: &str) -> Result<Client> {
    let config: ClientConfig = read_config(path)?;
    if let Some(group) = &config.replica_group {
        if group
            .host_profile
            .as_deref()
            .unwrap_or(crate::replicated_world::PROFILE)
            != profile
        {
            if profile == crate::replicated_social::PROFILE {
                return Err("social replication is not supported by world replica routing".into());
            }
            return Err("invalid replica group profile".into());
        }
    } else if profile == crate::alpine::PROFILE
        || profile == crate::asset_service::PROFILE
        || profile == crate::account_region::PROFILE
    {
        return Err("survey requires explicit replica group".into());
    }
    if config.server_name.is_empty() || config.server_name.len() > 253 {
        return Err("invalid TLS server name".into());
    }
    if config.server_address.is_ipv6() != config.bind.is_ipv6()
        || config
            .alternate_bind
            .is_some_and(|bind| bind.is_ipv6() == config.bind.is_ipv6())
    {
        return Err("client binds must explicitly cover distinct address families".into());
    }
    let base = base(path);
    let cert = certificate(base, &config.certificate)?;
    let node = certificate_id(&cert);
    let server = certificate(base, &config.server_certificate)?;
    let primary_id = certificate_id(&server);
    let pins = PeerPins::new([primary_id])?;
    let mut roots = RootCertStore::empty();
    let replicas = if let Some(group) = &config.replica_group {
        if config.actor.is_none() || group.alternates.len() > 7 {
            return Err("replica client requires an actor and at most eight targets".into());
        }
        let mut addresses = BTreeSet::new();
        let mut targets = Vec::new();
        let mut add_target =
            |address: SocketAddr, server_name: &str, cert: CertificateDer<'static>| -> Result<()> {
                let id = certificate_id(&cert);
                if address.port() == 0
                    || address.ip().is_unspecified()
                    || address.ip().is_multicast()
                    || (address.is_ipv6() != config.bind.is_ipv6()
                        && config
                            .alternate_bind
                            .is_none_or(|bind| bind.is_ipv6() != address.is_ipv6()))
                    || server_name.is_empty()
                    || server_name.len() > 253
                    || !addresses.insert(address)
                {
                    return Err("invalid or duplicate replica client target".into());
                }
                roots.add(cert)?;
                targets.push(ClientTarget {
                    address,
                    server_name: server_name.into(),
                    pins: PeerPins::new([id])?,
                });
                Ok(())
            };
        add_target(config.server_address, &config.server_name, server)?;
        for alternate in &group.alternates {
            add_target(
                alternate.server_address,
                &alternate.server_name,
                certificate(base, &alternate.server_certificate)?,
            )?;
        }
        Some(ReplicaGroup {
            policy: group.enrollment_policy,
            targets,
        })
    } else {
        roots.add(server)?;
        None
    };
    let alternate_endpoint = config
        .alternate_bind
        .map(|bind| -> Result<quinn::Endpoint> {
            client_endpoint(
                bind,
                vec![cert.clone()],
                private_key(base, &config.private_key)?,
                roots.clone(),
            )
        })
        .transpose()?;
    let endpoint = client_endpoint(
        config.bind,
        vec![cert],
        private_key(base, &config.private_key)?,
        roots,
    )?;
    Ok(Client {
        replicas,
        endpoint,
        alternate_endpoint,
        pins,
        node,
        config,
    })
}

impl Client {
    pub async fn close(&self) {
        self.endpoint.close(0_u32.into(), b"client shutdown");
        if let Some(endpoint) = &self.alternate_endpoint {
            endpoint.close(0_u32.into(), b"client shutdown");
            tokio::join!(self.endpoint.wait_idle(), endpoint.wait_idle());
        } else {
            self.endpoint.wait_idle().await;
        }
    }
    /// Only configured local sockets are eligible. This never changes trust or
    /// enables an address learned from an unauthenticated redirect.
    pub fn endpoint_for(&self, address: SocketAddr) -> Result<&quinn::Endpoint> {
        if self.endpoint.local_addr()?.is_ipv6() == address.is_ipv6() {
            return Ok(&self.endpoint);
        }
        self.alternate_endpoint
            .as_ref()
            .filter(|endpoint| {
                endpoint
                    .local_addr()
                    .is_ok_and(|bind| bind.is_ipv6() == address.is_ipv6())
            })
            .ok_or_else(|| "no configured client socket for target address family".into())
    }
    /// IPv4 fallback probes start after a bounded IPv6 head start. Only read-only
    /// authenticated probes may be staggered. Business requests are sent once.
    pub fn probe_delay(&self, address: SocketAddr) -> std::time::Duration {
        if address.is_ipv4()
            && self
                .replicas
                .as_ref()
                .is_some_and(|group| group.targets.iter().any(|target| target.address.is_ipv6()))
        {
            std::time::Duration::from_millis(250)
        } else {
            std::time::Duration::ZERO
        }
    }
    pub fn primary_target(&self) -> ClientTarget {
        ClientTarget {
            address: self.config.server_address,
            server_name: self.config.server_name.clone(),
            pins: self.pins.clone(),
        }
    }
}
