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
    /// Optional DISCOVERY.json (relative to this config) resolving the primary
    /// replica target's candidate addresses. Only valid with `replica_group`.
    #[serde(default)]
    pub discovery_file: Option<String>,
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
    /// Optional DISCOVERY.json (relative to the client config) resolving this
    /// replica target's candidate addresses while keeping its pinned certificate.
    #[serde(default)]
    pub discovery_file: Option<String>,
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
    /// Discovery results kept alive so tunnel listeners live as long as the client.
    pub discovery: Vec<crate::discovery::Resolved>,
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
        || profile == crate::services::account_assets::PROFILE
        || profile == crate::workshop::PROFILE
        || profile == crate::services::directory::PROFILE
    {
        return Err("service requires explicit replica group".into());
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
    if config.discovery_file.is_some() && config.replica_group.is_none() {
        return Err(
            "discovery_file requires replica_group; single-authority clients take DISCOVERY.json as a CLI argument"
                .into(),
        );
    }
    let mut roots = RootCertStore::empty();
    let mut discovered = Vec::new();
    let replicas = if let Some(group) = &config.replica_group {
        if config.actor.is_none() || group.alternates.len() > 7 {
            return Err("replica client requires an actor and at most eight targets".into());
        }
        let mut addresses = BTreeSet::new();
        let mut targets = Vec::new();
        let mut add_target = |address: SocketAddr,
                              server_name: &str,
                              cert: CertificateDer<'static>,
                              discovery_file: Option<&str>|
         -> Result<()> {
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
            {
                return Err("invalid or duplicate replica client target".into());
            }
            roots.add(cert)?;
            let mut effective = vec![address];
            if let Some(relative) = discovery_file {
                let path = Path::new(relative);
                let full = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    base.join(path)
                };
                let Some(resolved) = crate::discovery::for_replica(&full)? else {
                    return Ok(());
                };
                let bind_v4 = !config.bind.is_ipv6();
                let can_v4 = bind_v4 || config.alternate_bind.is_some_and(|bind| !bind.is_ipv6());
                let can_v6 = !bind_v4 || config.alternate_bind.is_some_and(|bind| bind.is_ipv6());
                effective = resolved
                    .addresses
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        candidate.port() != 0
                            && !candidate.ip().is_unspecified()
                            && !candidate.ip().is_multicast()
                            && if candidate.is_ipv6() { can_v6 } else { can_v4 }
                    })
                    .collect();
                if effective.is_empty() {
                    return Err("discovery produced no usable replica target address".into());
                }
                discovered.push(resolved);
            }
            let pins = PeerPins::new([id])?;
            for effective_address in effective {
                if !addresses.insert(effective_address) {
                    return Err("invalid or duplicate replica client target".into());
                }
                targets.push(ClientTarget {
                    address: effective_address,
                    server_name: server_name.into(),
                    pins: pins.clone(),
                });
            }
            Ok(())
        };
        add_target(
            config.server_address,
            &config.server_name,
            server,
            config.discovery_file.as_deref(),
        )?;
        for alternate in &group.alternates {
            add_target(
                alternate.server_address,
                &alternate.server_name,
                certificate(base, &alternate.server_certificate)?,
                alternate.discovery_file.as_deref(),
            )?;
        }
        if targets.is_empty() {
            return Err("no reachable relay paths for enrolled voters".into());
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
        discovery: discovered,
    })
}

impl Client {
    fn begin_shutdown(&self) {
        self.endpoint.close(0_u32.into(), b"client shutdown");
        if let Some(endpoint) = &self.alternate_endpoint {
            endpoint.close(0_u32.into(), b"client shutdown");
        }
    }

    /// The one-shot CLI has already obtained its result or recorded an unknown
    /// outcome. A canceled read probe to an offline peer can spend several
    /// seconds draining QUIC. Bound only this final wait, never the request,
    /// journal commit, quorum read, or discovery resource cleanup.
    pub async fn finish_command(&self) {
        self.begin_shutdown();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), self.idle()).await;
    }

    /// Long-running clients can still wait for full transport shutdown.
    pub async fn close(&self) {
        self.begin_shutdown();
        self.idle().await;
    }

    async fn idle(&self) {
        if let Some(endpoint) = &self.alternate_endpoint {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn write_credentials(base: &Path, name: &str) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(base.join(format!("{name}.cert.der")), cert.der()).unwrap();
        std::fs::write(
            base.join(format!("{name}.key.der")),
            key_pair.serialize_der(),
        )
        .unwrap();
    }

    fn entry(address: &str, port: &str) -> serde_json::Value {
        serde_json::json!({
            "scope": "near-local",
            "address": address,
            "port": port,
            "priority": "250",
            "generation": "1",
        })
    }

    fn invite(node: &str, candidates: Vec<serde_json::Value>) -> String {
        serde_json::json!({
            "profile": wrp_protocol::connectivity::PROFILE,
            "node_id": node,
            "candidates": candidates,
        })
        .to_string()
    }

    #[tokio::test]
    async fn one_shot_shutdown_is_bounded_even_with_unanswered_quic_probes() {
        use std::time::Duration;
        use tokio::time::timeout;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for name in ["client", "server"] {
            write_credentials(base, name);
        }
        let v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let path = base.join("client.json");
        let value = serde_json::json!({
            "bind":"[::1]:0", "alternate_bind":"127.0.0.1:0",
            "server_address":v6.local_addr().unwrap(), "server_name":"localhost",
            "world":vec![5;32], "actor":vec![1;32],
            "certificate":"client.cert.der", "private_key":"client.key.der",
            "server_certificate":"server.cert.der"
        });
        std::fs::write(&path, value.to_string()).unwrap();
        let client = open_client(&path).unwrap();
        let mut probes = Vec::new();
        for sink in [&v4, &v6] {
            let addr = sink.local_addr().unwrap();
            let endpoint = client.endpoint_for(addr).unwrap();
            probes.push(endpoint.connect(addr, "localhost").unwrap());
            let mut datagram = [0; 2048];
            timeout(Duration::from_secs(2), sink.recv_from(&mut datagram))
                .await
                .unwrap()
                .unwrap();
        }
        // Model canceled read-only probes after a different voter responded.
        drop(probes);
        let start = tokio::time::Instant::now();
        client.finish_command().await;
        eprintln!("one-shot drain: {:?}", start.elapsed());
        assert!(start.elapsed() < Duration::from_secs(2));
        for sink in [&v4, &v6] {
            let addr = sink.local_addr().unwrap();
            let endpoint = client.endpoint_for(addr).unwrap();
            assert!(endpoint.connect(addr, "localhost").is_err());
        }
    }

    #[tokio::test]
    async fn paired_relay_outage_keeps_only_independent_pinned_alternates() {
        use std::net::UdpSocket;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for name in ["client", "host", "alternate"] {
            write_credentials(base, name);
        }
        // Hold both ports without an answering service to avoid depending
        // on other processes or on platform-specific ICMP behavior.
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut discovery = serde_json::json!({
            "peer":"host",
            "tunnel":{"relay":first.local_addr().unwrap(),"node_id":"alice","session":"auto"},
            "standby_tunnel":{"relay":second.local_addr().unwrap(),"node_id":"alice","session":"auto"}
        });
        let mut config = serde_json::json!({
            "actor": vec![1; 32],
            "bind":"127.0.0.1:0",
            "server_address":"127.0.0.1:1111",
            "server_name":"localhost",
            "world":vec![5; 32],
            "certificate":"client.cert.der",
            "private_key":"client.key.der",
            "server_certificate":"host.cert.der",
            "discovery_file":"relay.json",
            "replica_group":{
                "host_profile":"helios-raft-host/2",
                "enrollment_policy":vec![7; 32],
                "alternates":[{
                    "server_address":"127.0.0.1:2222",
                    "server_name":"localhost",
                    "server_certificate":"alternate.cert.der"
                }]
            }
        });
        let path = base.join("client.json");
        std::fs::write(&path, config.to_string()).unwrap();
        std::fs::write(base.join("relay.json"), discovery.to_string()).unwrap();
        let client = open_client(&path).unwrap();
        let targets = &client.replicas.as_ref().unwrap().targets;
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].address.to_string(), "127.0.0.1:2222");
        client.close().await;

        let original = config.clone();
        config["replica_group"]["alternates"] = serde_json::json!([]);
        std::fs::write(&path, config.to_string()).unwrap();
        assert_eq!(
            open_client(&path).err().unwrap().to_string(),
            "no reachable relay paths for enrolled voters"
        );

        discovery["standby_tunnel"]["session"] = serde_json::json!("fixed");
        std::fs::write(&path, original.to_string()).unwrap();
        std::fs::write(base.join("relay.json"), discovery.to_string()).unwrap();
        assert!(open_client(&path)
            .err()
            .unwrap()
            .to_string()
            .contains("automatic sessions"));
    }

    #[tokio::test]
    async fn replica_targets_expand_from_discovery_files() {
        let base =
            std::env::temp_dir().join(format!("wrp-config-discovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        write_credentials(&base, "client");
        write_credentials(&base, "host");
        write_credentials(&base, "alt");

        std::fs::write(
            base.join("primary-invite.json"),
            invite(
                "alice",
                vec![entry("192.168.1.20", "7810"), entry("192.168.1.21", "7811")],
            ),
        )
        .unwrap();
        std::fs::write(
            base.join("primary-discovery.json"),
            r#"{"invite_file":"primary-invite.json","peer":"alice"}"#,
        )
        .unwrap();
        std::fs::write(
            base.join("alt-invite.json"),
            invite("bob", vec![entry("192.168.1.30", "7810")]),
        )
        .unwrap();
        std::fs::write(
            base.join("alt-discovery.json"),
            r#"{"invite_file":"alt-invite.json","peer":"bob"}"#,
        )
        .unwrap();
        let config = serde_json::json!({
            "actor": vec![1; 32],
            "bind": "127.0.0.1:0",
            "server_address": "127.0.0.1:1111",
            "server_name": "localhost",
            "world": vec![5; 32],
            "certificate": "client.cert.der",
            "private_key": "client.key.der",
            "server_certificate": "host.cert.der",
            "discovery_file": "primary-discovery.json",
            "replica_group": {
                "host_profile": "helios-raft-host/2",
                "enrollment_policy": vec![7; 32],
                "alternates": [{
                    "server_address": "127.0.0.1:2222",
                    "server_name": "localhost",
                    "server_certificate": "alt.cert.der",
                    "discovery_file": "alt-discovery.json",
                }],
            },
        });
        let path = base.join("client.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let client = open_client(&path).unwrap();
        let targets = &client.replicas.as_ref().unwrap().targets;
        let addresses: Vec<String> = targets
            .iter()
            .map(|target| target.address.to_string())
            .collect();
        assert_eq!(addresses.len(), 3, "{addresses:?}");
        assert!(addresses.contains(&"192.168.1.20:7810".to_string()));
        assert!(addresses.contains(&"192.168.1.21:7811".to_string()));
        assert!(addresses.contains(&"192.168.1.30:7810".to_string()));
        assert!(!addresses.contains(&"127.0.0.1:1111".to_string()));
        assert_eq!(client.discovery.len(), 2);
        client.close().await;

        let mut invalid = config.clone();
        invalid.as_object_mut().unwrap().remove("replica_group");
        std::fs::write(&path, invalid.to_string()).unwrap();
        assert!(open_client(&path).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
