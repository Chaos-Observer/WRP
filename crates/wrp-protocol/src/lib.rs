//! Small, transport-independent WRP wire contract.
//!
//! This crate validates message shape and resource bounds and verifies the
//! signed peer-advertisement profile. It does not perform transport key
//! exchange, session encryption, application request authentication, replay
//! protection or consensus. Those responsibilities belong to a node
//! implementation and must be bound to an authenticated transport before
//! accepting state-changing commands.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, net::IpAddr, str::FromStr};
use wrp_core::{Intent, OperationId};

pub mod account_onboarding;
pub mod connectivity;
pub mod content;
pub mod control_migration_proof;
pub mod equivocation;
pub mod identity_document;
pub mod interop;
pub mod membership;
pub mod transfer_proof;

pub const PROTOCOL_NAME: &str = "wrp";
pub const PROTOCOL_MAJOR: u16 = 1;
pub const PROTOCOL_MINOR: u16 = 0;
pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 256;
pub const MAX_HOPS: u8 = 16;
pub const MAX_TTL_SECONDS: u32 = 86_400;
pub const MAX_ENDPOINTS: usize = 8;
pub const MAX_ADVERTISED_WORLDS: usize = 256;
pub const MAX_CACHED_ADVERTISEMENTS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Feature {
    AssetLedger,
    SocialEnvelope,
    WorldEvents,
    CheckpointExchange,
    WebTransport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub features: Vec<Feature>,
    pub max_frame_bytes: u32,
}

impl Capabilities {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > MAX_FRAME_BYTES as u32 {
            return Err(ProtocolError::InvalidCapabilities);
        }
        if self.features.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ProtocolError::InvalidCapabilities);
        }
        Ok(())
    }

    pub fn intersection(&self, other: &Self) -> Result<Self, ProtocolError> {
        self.validate()?;
        other.validate()?;
        Ok(Self {
            features: self
                .features
                .iter()
                .copied()
                .filter(|feature| other.features.contains(feature))
                .collect(),
            max_frame_bytes: self.max_frame_bytes.min(other.max_frame_bytes),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct WorldId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const CURRENT: Self = Self {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
    };

    pub fn compatible_with(self, other: Self) -> bool {
        self.major == other.major
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransportKind {
    QuicIpv6,
    QuicIpv4,
    WebTransport,
    LocalIpc,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub transport: TransportKind,
    /// URI is parsed and interpreted by the transport adapter. This layer only
    /// bounds it and rejects control characters.
    pub uri: String,
}

impl Endpoint {
    pub fn new(transport: TransportKind, uri: impl Into<String>) -> Result<Self, ProtocolError> {
        let endpoint = Self {
            transport,
            uri: uri.into(),
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.uri.is_empty() || self.uri.len() > 512 || self.uri.chars().any(char::is_control) {
            return Err(ProtocolError::InvalidEndpoint);
        }
        match self.transport {
            TransportKind::QuicIpv6 => {
                let (host, _) =
                    endpoint_host_port(&self.uri).ok_or(ProtocolError::InvalidEndpoint)?;
                let address = IpAddr::from_str(host).map_err(|_| ProtocolError::InvalidEndpoint)?;
                if !matches!(address, IpAddr::V6(_))
                    || address.is_unspecified()
                    || address.is_multicast()
                {
                    return Err(ProtocolError::InvalidEndpoint);
                }
            }
            TransportKind::QuicIpv4 => {
                let (host, _) =
                    endpoint_host_port(&self.uri).ok_or(ProtocolError::InvalidEndpoint)?;
                let address = IpAddr::from_str(host).map_err(|_| ProtocolError::InvalidEndpoint)?;
                if !matches!(address, IpAddr::V4(_))
                    || address.is_unspecified()
                    || address.is_multicast()
                {
                    return Err(ProtocolError::InvalidEndpoint);
                }
            }
            TransportKind::WebTransport | TransportKind::LocalIpc => {}
        }
        Ok(())
    }

    pub fn is_ipv6(&self) -> bool {
        self.transport == TransportKind::QuicIpv6
    }
}

fn endpoint_host_port(uri: &str) -> Option<(&str, u16)> {
    let (scheme, authority) = uri.split_once("://")?;
    if scheme != "quic" {
        return None;
    }
    let authority = authority.split('/').next()?;
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let port = port.parse::<u16>().ok()?;
        return (port != 0).then_some((host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (!host.is_empty() && port != 0).then_some((host, port))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdvertisement {
    pub node: NodeId,
    pub protocol: ProtocolVersion,
    pub endpoints: Vec<Endpoint>,
    pub worlds: Vec<WorldId>,
    pub expires_at_unix: u64,
}

impl PeerAdvertisement {
    pub fn validate(&self, now_unix: u64) -> Result<(), ProtocolError> {
        self.validate_shape()?;
        if self.expires_at_unix <= now_unix
            || self.expires_at_unix.saturating_sub(now_unix) > MAX_TTL_SECONDS as u64
        {
            return Err(ProtocolError::InvalidAdvertisement);
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), ProtocolError> {
        if self.protocol.major != PROTOCOL_MAJOR
            || self.endpoints.is_empty()
            || self.endpoints.len() > MAX_ENDPOINTS
            || self.worlds.len() > MAX_ADVERTISED_WORLDS
        {
            return Err(ProtocolError::InvalidAdvertisement);
        }
        if self
            .endpoints
            .iter()
            .any(|endpoint| endpoint.validate().is_err())
        {
            return Err(ProtocolError::InvalidAdvertisement);
        }
        Ok(())
    }
}

/// Signed node announcement with deterministic CBOR signing bytes. Node IDs
/// in this profile are SHA-256 digests of the Ed25519 public key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPeerAdvertisement {
    pub announcement: PeerAdvertisement,
    pub sequence: u64,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedPeerAdvertisement {
    pub fn validate(&self, now_unix: u64) -> Result<(), ProtocolError> {
        self.announcement.validate(now_unix)?;
        if self.sequence == 0
            || self.public_key == [0; 32]
            || self.signature.len() != 64
            || self.signature.iter().all(|byte| *byte == 0)
        {
            return Err(ProtocolError::InvalidAdvertisement);
        }
        Ok(())
    }

    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        // Fixed arrays, byte strings, text strings and unsigned integers avoid
        // map ordering, floating-point and indefinite-length ambiguity.
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut encoder = minicbor::Encoder::new(Vec::new());
            encoder
                .array(8)?
                .str("wrp-peer-advertisement/1")?
                .bytes(&self.announcement.node.0)?
                .array(2)?
                .u16(self.announcement.protocol.major)?
                .u16(self.announcement.protocol.minor)?
                .array(self.announcement.endpoints.len() as u64)?;
            for endpoint in &self.announcement.endpoints {
                let transport = match endpoint.transport {
                    TransportKind::QuicIpv6 => 0,
                    TransportKind::QuicIpv4 => 1,
                    TransportKind::WebTransport => 2,
                    TransportKind::LocalIpc => 3,
                };
                encoder.array(2)?.u8(transport)?.str(&endpoint.uri)?;
            }
            encoder.array(self.announcement.worlds.len() as u64)?;
            for world in &self.announcement.worlds {
                encoder.bytes(&world.0)?;
            }
            encoder
                .u64(self.announcement.expires_at_unix)?
                .u64(self.sequence)?
                .bytes(&self.public_key)?;
            Ok(encoder.into_writer())
        };
        encode().map_err(|_| ProtocolError::Encoding)
    }

    pub fn node_id(public_key: &[u8; 32]) -> NodeId {
        NodeId(Sha256::digest(public_key).into())
    }

    pub fn verify(&self, now_unix: u64) -> Result<(), ProtocolError> {
        self.validate(now_unix)?;
        self.verify_signature()
    }

    /// Verify the durable identity binding without requiring the announcement
    /// to still be within its publication window. This is used when restoring
    /// sequence high-water marks after downtime. Expired records remain useful
    /// for rejecting an older replay, while `preferred_endpoint` still hides
    /// them from routing.
    fn verify_signature(&self) -> Result<(), ProtocolError> {
        self.announcement.validate_shape()?;
        if self.announcement.node != Self::node_id(&self.public_key) {
            return Err(ProtocolError::AdvertisementSignature);
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, self.public_key)
            .verify(&self.signed_bytes()?, &self.signature)
            .map_err(|_| ProtocolError::AdvertisementSignature)
    }
}

/// Tracks the newest announcement per node and provides deterministic path
/// selection. Every insertion verifies the signature and key-to-node binding.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdvertisementStore {
    announcements: BTreeMap<NodeId, SignedPeerAdvertisement>,
}

impl AdvertisementStore {
    pub fn accept(
        &mut self,
        advertisement: SignedPeerAdvertisement,
        now_unix: u64,
    ) -> Result<bool, ProtocolError> {
        advertisement.verify(now_unix)?;
        if let Some(previous) = self.announcements.get(&advertisement.announcement.node) {
            if advertisement.sequence < previous.sequence {
                return Err(ProtocolError::AdvertisementSequence);
            }
            if advertisement.sequence == previous.sequence {
                return if previous == &advertisement {
                    Ok(false)
                } else {
                    Err(ProtocolError::AdvertisementSequence)
                };
            }
        }
        if !self
            .announcements
            .contains_key(&advertisement.announcement.node)
            && self.announcements.len() >= MAX_CACHED_ADVERTISEMENTS
        {
            return Err(ProtocolError::AdvertisementCapacity);
        }
        self.announcements
            .insert(advertisement.announcement.node, advertisement);
        Ok(true)
    }

    pub fn get(&self, node: NodeId) -> Option<&SignedPeerAdvertisement> {
        self.announcements.get(&node)
    }

    pub fn preferred_endpoint(&self, node: NodeId, now_unix: u64) -> Option<&Endpoint> {
        let advertisement = self.announcements.get(&node)?;
        if advertisement.announcement.expires_at_unix <= now_unix {
            return None;
        }
        let endpoints = &advertisement.announcement.endpoints;
        endpoints
            .iter()
            .find(|endpoint| endpoint.is_ipv6())
            .or_else(|| endpoints.first())
    }

    /// Encode the complete signed cache, including expired entries and their
    /// sequence numbers. Keeping expired entries prevents an old replay from
    /// becoming acceptable after a restart. JSON is used only for this local
    /// persistence envelope. Network signing bytes remain deterministic CBOR.
    pub fn encode_checkpoint(&self) -> Result<Vec<u8>, ProtocolError> {
        #[derive(Serialize)]
        struct Checkpoint<'a> {
            announcements: Vec<&'a SignedPeerAdvertisement>,
        }
        let bytes = serde_json::to_vec(&Checkpoint {
            announcements: self.announcements.values().collect(),
        })
        .map_err(|_| ProtocolError::Encoding)?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(ProtocolError::FrameTooLarge);
        }
        Ok(bytes)
    }

    pub fn decode_checkpoint(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > 8 * 1024 * 1024 {
            return Err(ProtocolError::FrameTooLarge);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Checkpoint {
            announcements: Vec<SignedPeerAdvertisement>,
        }
        let checkpoint: Checkpoint =
            serde_json::from_slice(bytes).map_err(|_| ProtocolError::Encoding)?;
        if checkpoint.announcements.len() > MAX_CACHED_ADVERTISEMENTS {
            return Err(ProtocolError::InvalidAdvertisement);
        }
        let mut announcements = BTreeMap::new();
        for advertisement in checkpoint.announcements {
            if advertisement.verify_signature().is_err()
                || announcements
                    .insert(advertisement.announcement.node, advertisement)
                    .is_some()
            {
                return Err(ProtocolError::InvalidAdvertisement);
            }
        }
        let store = Self { announcements };
        if store.encode_checkpoint()? != bytes {
            return Err(ProtocolError::Encoding);
        }
        Ok(store)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MessageKind {
    Hello,
    Intent,
    Decision,
    EventBatch,
    Checkpoint,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameHeader {
    pub protocol: ProtocolVersion,
    pub kind: MessageKind,
    pub request: OperationId,
    pub sender: NodeId,
    pub world: WorldId,
    pub hop: u8,
    pub ttl_seconds: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(header: FrameHeader, payload: Vec<u8>) -> Result<Self, ProtocolError> {
        let frame = Self { header, payload };
        frame.validate()?;
        Ok(frame)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.header.protocol.major != PROTOCOL_MAJOR
            || self.header.hop > MAX_HOPS
            || self.header.ttl_seconds > MAX_TTL_SECONDS
            || self.payload.len() > MAX_PAYLOAD_BYTES
        {
            return Err(ProtocolError::InvalidFrame);
        }
        let encoded = serde_json::to_vec(self).map_err(|_| ProtocolError::Encoding)?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        Ok(())
    }

    pub fn encoded_json(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| ProtocolError::Encoding)
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let frame: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::Encoding)?;
        frame.validate()?;
        Ok(frame)
    }

    pub fn payload_digest(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate()?;
        let mut hasher = Sha256::new();
        hasher.update(&self.payload);
        Ok(hasher.finalize().into())
    }

    pub fn increment_hop(&mut self) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.header.hop >= MAX_HOPS {
            return Err(ProtocolError::HopLimit);
        }
        self.header.hop += 1;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentPayload {
    pub intent: Intent,
}

impl IntentPayload {
    pub fn encode(intent: Intent) -> Result<Vec<u8>, ProtocolError> {
        let bytes = serde_json::to_vec(&Self { intent }).map_err(|_| ProtocolError::Encoding)?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    InvalidEndpoint,
    InvalidAdvertisement,
    InvalidFrame,
    FrameTooLarge,
    PayloadTooLarge,
    HopLimit,
    Encoding,
    InvalidCapabilities,
    AdvertisementSequence,
    AdvertisementSignature,
    AdvertisementCapacity,
    InvalidTransferReceipt,
    TransferReceiptBinding,
    TransferReceiptSignature,
    InvalidControlReceipt,
    ControlReceiptBinding,
    ControlReceiptSignature,
    InvalidAccountDocument,
    AccountDocumentBinding,
    AccountDocumentSignature,
    InvalidAccountRegistration,
    AccountRegistrationBinding,
    AccountRegistrationSignature,
    InvalidDeviceEnrollment,
    DeviceEnrollmentBinding,
    DeviceEnrollmentSignature,
    DeviceEnrollmentStaleEpoch,
    DeviceEnrollmentStaleRevision,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(byte: u8) -> NodeId {
        NodeId([byte; 32])
    }
    fn world(byte: u8) -> WorldId {
        WorldId([byte; 32])
    }
    fn operation(byte: u8) -> OperationId {
        OperationId([byte; 16])
    }

    fn header() -> FrameHeader {
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Hello,
            request: operation(1),
            sender: node(1),
            world: world(1),
            hop: 0,
            ttl_seconds: 30,
        }
    }

    #[test]
    fn frame_is_bounded_and_digest_is_deterministic() {
        let frame = Frame::new(header(), vec![1, 2, 3]).unwrap();
        assert_eq!(
            frame.payload_digest().unwrap(),
            frame.payload_digest().unwrap()
        );
        assert!(frame.encoded_json().unwrap().len() <= MAX_FRAME_BYTES);
    }

    #[test]
    fn hop_limit_and_major_version_are_enforced() {
        let mut frame = Frame::new(header(), vec![]).unwrap();
        frame.header.hop = MAX_HOPS;
        assert!(frame.increment_hop().is_err());
        frame.header.protocol.major = PROTOCOL_MAJOR + 1;
        assert_eq!(frame.validate(), Err(ProtocolError::InvalidFrame));
    }

    #[test]
    fn advertisement_expiry_and_endpoint_budget_are_checked() {
        let ad = PeerAdvertisement {
            node: node(1),
            protocol: ProtocolVersion::CURRENT,
            endpoints: vec![
                Endpoint::new(TransportKind::QuicIpv6, "quic://[2001:db8::1]:443").unwrap(),
            ],
            worlds: vec![world(1)],
            expires_at_unix: 130,
        };
        assert!(ad.validate(100).is_ok());
        assert_eq!(
            ad.validate(100_000),
            Err(ProtocolError::InvalidAdvertisement)
        );
    }

    #[test]
    fn payload_encoding_is_bounded() {
        let intent = Intent {
            operation: operation(1),
            expected_revision: 0,
            command: wrp_core::Command::Issue {
                item: wrp_core::ItemName::new("ore").unwrap(),
                to: wrp_core::IdentityId([2; 32]),
                quantity: 1,
            },
        };
        assert!(!IntentPayload::encode(intent).unwrap().is_empty());
    }

    #[test]
    fn failed_forward_preserves_frame_and_roundtrip_is_exact() {
        let mut frame = Frame::new(header(), vec![0, 255]).unwrap();
        frame.header.hop = MAX_HOPS;
        let before = frame.clone();
        assert_eq!(frame.increment_hop(), Err(ProtocolError::HopLimit));
        assert_eq!(frame, before);
        assert_eq!(
            Frame::decode_json(&frame.encoded_json().unwrap()).unwrap(),
            frame
        );
    }

    #[test]
    fn raw_advertisements_cannot_bypass_endpoint_or_world_budgets() {
        let mut ad = PeerAdvertisement {
            node: node(1),
            protocol: ProtocolVersion::CURRENT,
            endpoints: vec![Endpoint {
                transport: TransportKind::QuicIpv6,
                uri: "x\n".into(),
            }],
            worlds: vec![],
            expires_at_unix: 101,
        };
        assert_eq!(ad.validate(100), Err(ProtocolError::InvalidAdvertisement));
        ad.endpoints[0].uri = "quic://[2001:db8::1]:443".into();
        assert!(ad.validate(100).is_ok());
        assert!(ad.validate(101).is_err());
        ad.worlds = vec![world(1); MAX_ADVERTISED_WORLDS + 1];
        assert!(ad.validate(100).is_err());
    }

    #[test]
    fn capability_negotiation_is_symmetric_and_rejects_duplicates() {
        let a = Capabilities {
            features: vec![Feature::AssetLedger, Feature::SocialEnvelope],
            max_frame_bytes: 4096,
        };
        let b = Capabilities {
            features: vec![Feature::SocialEnvelope],
            max_frame_bytes: 2048,
        };
        assert_eq!(a.intersection(&b).unwrap(), b.intersection(&a).unwrap());
        assert_eq!(a.intersection(&b).unwrap(), b);
        let duplicate = Capabilities {
            features: vec![Feature::SocialEnvelope; 2],
            max_frame_bytes: 1024,
        };
        assert_eq!(
            a.intersection(&duplicate),
            Err(ProtocolError::InvalidCapabilities)
        );
    }

    #[test]
    fn decoding_rejects_unknown_fields_and_oversized_input() {
        let frame = Frame::new(header(), vec![]).unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&frame.encoded_json().unwrap()).unwrap();
        raw["header"]["admin"] = true.into();
        assert_eq!(
            Frame::decode_json(&serde_json::to_vec(&raw).unwrap()),
            Err(ProtocolError::Encoding)
        );
        assert_eq!(
            Frame::decode_json(&vec![b' '; MAX_FRAME_BYTES + 1]),
            Err(ProtocolError::FrameTooLarge)
        );
        assert!(Frame::new(header(), vec![255; MAX_PAYLOAD_BYTES]).is_err());
    }

    #[test]
    fn signed_advertisements_are_monotonic_and_prefer_ipv6() {
        use ring::signature::KeyPair;
        let mut store = AdvertisementStore::default();
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public_key: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let node_id = SignedPeerAdvertisement::node_id(&public_key);
        let make = |sequence| {
            let mut advertisement = SignedPeerAdvertisement {
                announcement: PeerAdvertisement {
                    node: node_id,
                    protocol: ProtocolVersion::CURRENT,
                    endpoints: vec![
                        Endpoint::new(TransportKind::QuicIpv4, "quic://192.0.2.9:443").unwrap(),
                        Endpoint::new(TransportKind::QuicIpv6, "quic://[2001:db8::9]:443").unwrap(),
                    ],
                    worlds: vec![world(1)],
                    expires_at_unix: 1_000,
                },
                sequence,
                public_key,
                signature: vec![],
            };
            advertisement.signature = key
                .sign(&advertisement.signed_bytes().unwrap())
                .as_ref()
                .to_vec();
            advertisement
        };
        assert!(store.accept(make(1), 100).unwrap());
        assert!(store.preferred_endpoint(node_id, 100).unwrap().is_ipv6());
        assert!(store.preferred_endpoint(node_id, 1_000).is_none());
        assert!(!store.accept(make(1), 100).unwrap());
        assert!(store.accept(make(2), 100).unwrap());
        assert_eq!(
            store.accept(make(1), 100),
            Err(ProtocolError::AdvertisementSequence)
        );
        let mut forged = make(3);
        forged.announcement.worlds.push(world(2));
        assert_eq!(
            store.accept(forged, 100),
            Err(ProtocolError::AdvertisementSignature)
        );
        let mut unbound = make(3);
        unbound.announcement.node = node(99);
        unbound.signature = key.sign(&unbound.signed_bytes().unwrap()).as_ref().to_vec();
        assert_eq!(
            store.accept(unbound, 100),
            Err(ProtocolError::AdvertisementSignature)
        );
        let checkpoint = store.encode_checkpoint().unwrap();
        let restored = AdvertisementStore::decode_checkpoint(&checkpoint).unwrap();
        assert_eq!(restored, store);
        let mut corrupted = checkpoint;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        assert!(AdvertisementStore::decode_checkpoint(&corrupted).is_err());
    }

    #[test]
    fn endpoint_validation_rejects_wrong_address_family_and_multicast() {
        assert!(Endpoint::new(TransportKind::QuicIpv6, "quic://192.0.2.1:443").is_err());
        assert!(Endpoint::new(TransportKind::QuicIpv6, "quic://[ff02::1]:443").is_err());
        assert!(Endpoint::new(TransportKind::QuicIpv4, "quic://[2001:db8::1]:443").is_err());
        assert!(Endpoint::new(TransportKind::QuicIpv6, "https://[2001:db8::1]:443").is_err());
        assert!(Endpoint::new(TransportKind::QuicIpv6, "quic://[2001:db8::1]:not-a-port").is_err());
        assert!(Endpoint::new(TransportKind::QuicIpv6, "quic://[2001:db8::1]:0").is_err());
    }

    #[test]
    fn published_peer_vector_freezes_cbor_bytes_and_signature() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/p2p/peer-advertisement-v1-vector.json"
        ))
        .unwrap();
        let advertisement: SignedPeerAdvertisement =
            serde_json::from_value(fixture["advertisement"].clone()).unwrap();
        advertisement
            .verify(fixture["now_unix"].as_u64().unwrap())
            .unwrap();
        let bytes = advertisement.signed_bytes().unwrap();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, fixture["signed_bytes_hex"].as_str().unwrap());
        let mut decoder = minicbor::Decoder::new(&bytes);
        assert_eq!(decoder.array().unwrap(), Some(8));
        assert_eq!(decoder.str().unwrap(), "wrp-peer-advertisement/1");
        assert_eq!(decoder.bytes().unwrap(), advertisement.announcement.node.0);
        for _ in 0..6 {
            decoder.skip().unwrap();
        }
        assert_eq!(decoder.position(), bytes.len());
    }
}
