//! Bounded data-only records for zero-configuration connectivity (`wrp-zero-config/1`).
//!
//! The module validates advertisement shape, candidate address classes, budgets
//! and deterministic ordering, and computes a deterministic CBOR digest for the
//! signed route-record candidate described in
//! `docs/current/architecture/network.md`.
//!
//! Signatures and route withdrawals are checked independently. The operator
//! supplies enrollment and policy. Neither proof establishes reachability,
//! NAT traversal, relay availability or account permissions.
pub mod path;
pub mod withdrawal;
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const PROFILE: &str = "wrp-zero-config/1";
pub const MAX_ADVERTISEMENT_BYTES: usize = 16 * 1024;
pub const MAX_SERVICE_PROFILES: usize = 8;
pub const MAX_SERVICE_PROFILE_LEN: usize = 96;
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_PRIORITY: u64 = 255;
pub const MAX_TTL_SECONDS: u64 = 7 * 86_400;
/// IPv6 probe delay from the candidate policy; 250 ms is only the alpha value.
pub const IPV6_PROBE_DELAY_MS: u64 = 250;
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_TOTAL_BUDGET_MS: u64 = 5_000;
/// Domain separator for Ed25519 signatures over the canonical route record.
pub const SIGNING_DOMAIN: &[u8] = b"wrp-zero-config/1 advertisement signature";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Scope {
    #[serde(rename = "global-v6")]
    GlobalV6,
    #[serde(rename = "ipv4")]
    Ipv4,
    #[serde(rename = "near-local")]
    NearLocal,
    #[serde(rename = "relay")]
    Relay,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GlobalV6 => "global-v6",
            Self::Ipv4 => "ipv4",
            Self::NearLocal => "near-local",
            Self::Relay => "relay",
        }
    }
    /// Selection rank: global IPv6 first, then IPv4, near-local and relay.
    pub fn rank(self) -> u8 {
        match self {
            Self::GlobalV6 => 0,
            Self::Ipv4 => 1,
            Self::NearLocal => 2,
            Self::Relay => 3,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub scope: Scope,
    /// Canonical textual address (`IpAddr::to_string`): lowercase, compressed.
    pub address: String,
    pub port: String,
    pub priority: String,
    pub generation: String,
}

impl Candidate {
    pub fn port_value(&self) -> Option<u16> {
        let n = decimal(&self.port)?;
        u16::try_from(n).ok().filter(|p| *p != 0)
    }
    pub fn priority_value(&self) -> Option<u64> {
        decimal(&self.priority).filter(|p| *p <= MAX_PRIORITY)
    }
    pub fn generation_value(&self) -> Option<u64> {
        decimal(&self.generation).filter(|g| *g > 0)
    }
    pub fn ip(&self) -> Option<IpAddr> {
        self.address.parse().ok()
    }
    pub fn validate(&self) -> Result<(), Error> {
        let ip = self.address.parse::<IpAddr>().map_err(|_| Error::Address)?;
        if ip.to_string() != self.address {
            return Err(Error::Address);
        }
        if self.port_value().is_none() {
            return Err(Error::Address);
        }
        if self.priority_value().is_none() || self.generation_value().is_none() {
            return Err(Error::Budget);
        }
        let allowed = match (self.scope, ip) {
            (Scope::GlobalV6 | Scope::Relay, IpAddr::V6(v6)) => is_global_v6(v6),
            (Scope::Ipv4 | Scope::Relay, IpAddr::V4(v4)) => is_public_v4(v4),
            (Scope::NearLocal, IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
            (Scope::NearLocal, IpAddr::V6(v6)) => is_near_local_v6(v6),
            _ => false,
        };
        if !allowed {
            return Err(Error::Address);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advertisement {
    pub profile: String,
    /// 32-byte node identity encoded as 64 lowercase hex characters.
    pub node_id: String,
    pub service_profiles: Vec<String>,
    /// 32-byte advertisement identity encoded as 64 lowercase hex characters.
    pub advertisement_id: String,
    pub seq: String,
    pub issued_at: String,
    pub expires_at: String,
    /// 32-byte signing key encoded as 64 lowercase hex characters.
    pub signing_key: String,
    /// 64-byte signature encoded as 128 lowercase hex characters.
    pub signature: String,
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Profile,
    Identity,
    Timestamp,
    Budget,
    Address,
    Order,
    ServiceProfile,
    Candidate,
    Signature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

fn decimal(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn fixed_hex(s: &str, bytes: usize) -> Option<Vec<u8>> {
    if s.len() != bytes * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut out = Vec::with_capacity(bytes);
    for i in 0..bytes {
        out.push(u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?);
    }
    Some(out)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    // IANA global unicast is 2000::/3; exclude documentation prefixes.
    (b[0] & 0xe0) == 0x20
        && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
        && !(b[0] == 0x3f && b[1] == 0xff && (b[2] & 0xf0) == 0)
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
}

fn is_near_local_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
}

fn valid_service_profile(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SERVICE_PROFILE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"/_.-".contains(&b))
        && !s.contains("..")
        && !s.contains("//")
}

fn candidate_sort(a: &Candidate, b: &Candidate) -> Ordering {
    (
        a.scope.rank(),
        a.address.as_str(),
        a.port_value().unwrap_or(0),
    )
        .cmp(&(
            b.scope.rank(),
            b.address.as_str(),
            b.port_value().unwrap_or(0),
        ))
        .then(
            a.priority_value()
                .unwrap_or(0)
                .cmp(&b.priority_value().unwrap_or(0)),
        )
        .then(
            a.generation_value()
                .unwrap_or(0)
                .cmp(&b.generation_value().unwrap_or(0)),
        )
}

impl Advertisement {
    /// Check the signature, time window and any duplicated projection fields of
    /// a lookup reply or an offline invite. Ownership of the signing key and
    /// authorization for the requested service remain local policy decisions.
    pub fn verify_record(
        record: &serde_json::Value,
        now: u64,
        max_future_skew: u64,
    ) -> Result<Self, Error> {
        let raw = record.get("advertisement").ok_or(Error::Encoding)?;
        let ad: Self = serde_json::from_value(raw.clone()).map_err(|_| Error::Encoding)?;
        if record.get("node_id") != Some(&raw["node_id"])
            || ["seq", "issued_at", "expires_at", "candidates"]
                .iter()
                .any(|key| record.get(key).is_some_and(|field| field != &raw[*key]))
        {
            return Err(Error::Identity);
        }
        let issued = decimal(&ad.issued_at).ok_or(Error::Timestamp)?;
        let expires = decimal(&ad.expires_at).ok_or(Error::Timestamp)?;
        if expires <= now || issued > now.saturating_add(max_future_skew) {
            return Err(Error::Timestamp);
        }
        ad.verify_signature()?;
        Ok(ad)
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_ADVERTISEMENT_BYTES {
            return Err(Error::Budget);
        }
        let shape: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        if !shape.is_object()
            || !shape["candidates"].as_array().is_some_and(|candidates| {
                !candidates.is_empty() && candidates.iter().all(serde_json::Value::is_object)
            })
        {
            return Err(Error::Encoding);
        }
        let candidate_shape: Advertisement =
            serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        candidate_shape.validate()?;
        Ok(candidate_shape)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.profile != PROFILE {
            return Err(Error::Profile);
        }
        if fixed_hex(&self.node_id, 32).is_none()
            || fixed_hex(&self.advertisement_id, 32).is_none()
            || fixed_hex(&self.signing_key, 32).is_none()
            || fixed_hex(&self.signature, 64).is_none()
        {
            return Err(Error::Identity);
        }
        if self.service_profiles.is_empty() || self.service_profiles.len() > MAX_SERVICE_PROFILES {
            return Err(Error::ServiceProfile);
        }
        if self
            .service_profiles
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::ServiceProfile);
        }
        for profile in &self.service_profiles {
            if !valid_service_profile(profile) {
                return Err(Error::ServiceProfile);
            }
        }
        let seq = decimal(&self.seq).ok_or(Error::Budget)?;
        if seq == 0 {
            return Err(Error::Budget);
        }
        let issued = decimal(&self.issued_at).ok_or(Error::Timestamp)?;
        let expires = decimal(&self.expires_at).ok_or(Error::Timestamp)?;
        if issued == 0 || expires <= issued || expires - issued > MAX_TTL_SECONDS {
            return Err(Error::Timestamp);
        }
        if self.candidates.is_empty() || self.candidates.len() > MAX_CANDIDATES {
            return Err(Error::Candidate);
        }
        for candidate in &self.candidates {
            candidate.validate()?;
        }
        if self
            .candidates
            .windows(2)
            .any(|pair| candidate_sort(&pair[0], &pair[1]) != Ordering::Less)
        {
            return Err(Error::Order);
        }
        Ok(())
    }

    /// Deterministic selection order for `auto` policy: scope rank first, then
    /// higher priority, newer generation, address and port.
    pub fn selection_order(&self) -> Vec<&Candidate> {
        let mut ordered: Vec<&Candidate> = self.candidates.iter().collect();
        ordered.sort_by(|a, b| {
            a.scope
                .rank()
                .cmp(&b.scope.rank())
                .then(
                    b.priority_value()
                        .unwrap_or(0)
                        .cmp(&a.priority_value().unwrap_or(0)),
                )
                .then(
                    b.generation_value()
                        .unwrap_or(0)
                        .cmp(&a.generation_value().unwrap_or(0)),
                )
                .then(a.address.cmp(&b.address))
                .then(a.port_value().cmp(&b.port_value()))
        });
        ordered
    }

    /// Deterministic CBOR field order:
    /// `[profile, node_id, service_profiles, advertisement_id, seq, issued_at,
    ///   expires_at, signing_key, signature, candidates]`; each candidate is
    /// `[scope, address, port, priority, generation]`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut e = minicbor::Encoder::new(Vec::new());
            e.array(10)?
                .str(&self.profile)?
                .bytes(&fixed_hex(&self.node_id, 32).expect("validated node id"))?
                .array(self.service_profiles.len() as u64)?;
            for profile in &self.service_profiles {
                e.str(profile)?;
            }
            e.bytes(&fixed_hex(&self.advertisement_id, 32).expect("validated advertisement id"))?
                .u64(decimal(&self.seq).expect("validated seq"))?
                .u64(decimal(&self.issued_at).expect("validated issued_at"))?
                .u64(decimal(&self.expires_at).expect("validated expires_at"))?
                .bytes(&fixed_hex(&self.signing_key, 32).expect("validated signing key"))?
                .bytes(&fixed_hex(&self.signature, 64).expect("validated signature"))?
                .array(self.candidates.len() as u64)?;
            for c in &self.candidates {
                e.array(5)?
                    .str(c.scope.as_str())?
                    .str(&c.address)?
                    .u64(c.port_value().expect("validated port") as u64)?
                    .u64(c.priority_value().expect("validated priority"))?
                    .u64(c.generation_value().expect("validated generation"))?;
            }
            Ok(e.into_writer())
        };
        encode().map_err(|_| Error::Encoding)
    }

    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }

    /// Signing input: domain bytes followed by canonical CBOR with the
    /// `signature` field set to 64 zero bytes (hex `00` repeated 64 times).
    pub fn signing_input(&self) -> Result<Vec<u8>, Error> {
        let mut zeroed = self.clone();
        zeroed.signature = "00".repeat(64);
        let mut input = SIGNING_DOMAIN.to_vec();
        input.extend_from_slice(&zeroed.canonical_bytes()?);
        Ok(input)
    }

    /// Fill `signing_key` and `signature` from an Ed25519 seed and its public key.
    pub fn sign(&mut self, seed: &[u8; 32], public_key: &[u8; 32]) -> Result<(), Error> {
        let pair = Ed25519KeyPair::from_seed_and_public_key(seed, public_key)
            .map_err(|_| Error::Identity)?;
        self.signing_key = public_key.iter().map(|b| format!("{b:02x}")).collect();
        let input = self.signing_input()?;
        self.signature = pair
            .sign(&input)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(())
    }

    /// Verify the Ed25519 signature over `signing_input()` with `signing_key`.
    /// This proves only that the holder of the key signed these bytes; it does
    /// not establish enrollment, revocation status or reachability.
    pub fn verify_signature(&self) -> Result<(), Error> {
        self.validate()?;
        let key = fixed_hex(&self.signing_key, 32).ok_or(Error::Identity)?;
        let signature = fixed_hex(&self.signature, 64).ok_or(Error::Identity)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.signing_input()?, &signature)
            .map_err(|_| Error::Signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(scope: Scope, address: &str, port: &str, priority: &str, gen: &str) -> Candidate {
        Candidate {
            scope,
            address: address.into(),
            port: port.into(),
            priority: priority.into(),
            generation: gen.into(),
        }
    }

    fn advertisement() -> Advertisement {
        Advertisement {
            profile: PROFILE.into(),
            node_id: "11".repeat(32),
            service_profiles: vec!["helios-single-host/1".into(), "wrp-world/1".into()],
            advertisement_id: "22".repeat(32),
            seq: "7".into(),
            issued_at: "1767225600".into(),
            expires_at: "1767229200".into(),
            signing_key: "aa".repeat(32),
            signature: "bb".repeat(64),
            candidates: vec![
                candidate(Scope::GlobalV6, "2001:4860:4860::8888", "7810", "200", "3"),
                candidate(Scope::Ipv4, "1.1.1.1", "7810", "100", "3"),
                candidate(Scope::Ipv4, "8.8.8.8", "7810", "180", "3"),
                candidate(Scope::NearLocal, "192.168.1.20", "7810", "250", "3"),
                candidate(Scope::Relay, "2001:4860:4860::8844", "3478", "50", "3"),
            ],
        }
    }

    fn summary(ad: &Advertisement) -> Vec<(String, String, String)> {
        ad.selection_order()
            .into_iter()
            .map(|c| (c.scope.as_str().into(), c.address.clone(), c.port.clone()))
            .collect()
    }

    #[test]
    fn valid_advertisement_round_trips_and_orders_candidates() {
        let ad = advertisement();
        ad.validate().unwrap();
        let json = serde_json::to_vec(&ad).unwrap();
        assert_eq!(Advertisement::decode_json(&json).unwrap(), ad);
        assert_eq!(ad.canonical_bytes().unwrap(), ad.canonical_bytes().unwrap());
        assert_eq!(ad.digest().unwrap(), ad.digest().unwrap());

        let order = summary(&ad);
        assert_eq!(order[0].1, "2001:4860:4860::8888");
        // Same scope: higher priority sorts first even though stored by address.
        assert_eq!(order[1].1, "8.8.8.8");
        assert_eq!(order[2].1, "1.1.1.1");
        assert_eq!(order[3].1, "192.168.1.20");
        assert_eq!(order[4].1, "2001:4860:4860::8844");
    }

    #[test]
    fn address_classes_and_non_canonical_text_are_rejected() {
        let cases = [
            (Scope::Ipv4, "10.0.0.5"),
            (Scope::Ipv4, "100.64.1.1"),
            (Scope::Ipv4, "127.0.0.1"),
            (Scope::Ipv4, "169.254.1.1"),
            (Scope::Ipv4, "192.0.2.1"),
            (Scope::Ipv4, "224.0.0.1"),
            (Scope::Ipv4, "240.0.0.1"),
            (Scope::Ipv4, "0.0.0.0"),
            (Scope::GlobalV6, "2001:db8::1"),
            (Scope::GlobalV6, "fe80::1"),
            (Scope::GlobalV6, "fc00::1"),
            (Scope::GlobalV6, "::1"),
            (Scope::GlobalV6, "2001:4860:4860::ABCD"),
            (Scope::NearLocal, "8.8.8.8"),
            (Scope::NearLocal, "2001:4860:4860::8888"),
            (Scope::NearLocal, "127.0.0.1"),
            (Scope::Relay, "10.0.0.5"),
            (Scope::Relay, "fe80::1"),
        ];
        for (scope, address) in cases {
            let c = candidate(scope, address, "443", "100", "1");
            assert_eq!(c.validate(), Err(Error::Address), "{scope:?} {address}");
        }
        for (scope, address) in [
            (Scope::GlobalV6, "2001:4860:4860::8888"),
            (Scope::Ipv4, "8.8.8.8"),
            (Scope::NearLocal, "192.168.1.20"),
            (Scope::NearLocal, "fe80::1"),
            (Scope::Relay, "2606:4700:4700::1111"),
            (Scope::Relay, "1.1.1.1"),
        ] {
            candidate(scope, address, "443", "100", "1")
                .validate()
                .unwrap_or_else(|e| panic!("{scope:?} {address}: {e:?}"));
        }
    }

    #[test]
    fn budgets_and_order_are_enforced() {
        let ad = advertisement();
        let mut changed = ad.clone();
        changed.profile = "wrp-zero-config/2".into();
        assert_eq!(changed.validate(), Err(Error::Profile));
        let mut changed = ad.clone();
        changed.node_id = format!("AA{}", &changed.node_id[2..]);
        assert_eq!(changed.validate(), Err(Error::Identity));
        let mut changed = ad.clone();
        changed.signature = "bb".repeat(32);
        assert_eq!(changed.validate(), Err(Error::Identity));
        let mut changed = ad.clone();
        changed.service_profiles.reverse();
        assert_eq!(changed.validate(), Err(Error::ServiceProfile));
        let mut changed = ad.clone();
        changed.service_profiles = vec![];
        assert_eq!(changed.validate(), Err(Error::ServiceProfile));
        let mut changed = ad.clone();
        changed.service_profiles = vec!["helios-single-host/1".into(); 2];
        assert_eq!(changed.validate(), Err(Error::ServiceProfile));
        let mut changed = ad.clone();
        changed.seq = "07".into();
        assert_eq!(changed.validate(), Err(Error::Budget));
        let mut changed = ad.clone();
        changed.seq = "0".into();
        assert_eq!(changed.validate(), Err(Error::Budget));
        let mut changed = ad.clone();
        changed.expires_at = changed.issued_at.clone();
        assert_eq!(changed.validate(), Err(Error::Timestamp));
        let mut changed = ad.clone();
        changed.expires_at = (1767225600 + MAX_TTL_SECONDS + 1).to_string();
        assert_eq!(changed.validate(), Err(Error::Timestamp));
        let mut changed = ad.clone();
        changed.candidates.swap(0, 1);
        assert_eq!(changed.validate(), Err(Error::Order));
        let mut changed = ad.clone();
        changed.candidates.clear();
        assert_eq!(changed.validate(), Err(Error::Candidate));
        let mut changed = ad.clone();
        changed
            .candidates
            .push(candidate(Scope::Relay, "1.1.1.1", "3478", "1", "1"));
        changed.candidates[1].port = "0".into();
        assert_eq!(changed.validate(), Err(Error::Address));
        let mut changed = ad.clone();
        changed.candidates[0].priority = "256".into();
        assert_eq!(changed.validate(), Err(Error::Budget));
        let mut changed = ad.clone();
        changed.candidates[0].generation = "0".into();
        assert_eq!(changed.validate(), Err(Error::Budget));
    }

    #[test]
    fn strict_json_and_duplicate_candidates_are_rejected() {
        let ad = advertisement();
        let mut value = serde_json::to_value(&ad).unwrap();
        value["unknown"] = serde_json::json!(true);
        assert_eq!(
            Advertisement::decode_json(&serde_json::to_vec(&value).unwrap()),
            Err(Error::Encoding)
        );
        assert_eq!(
            Advertisement::decode_json(&vec![b' '; MAX_ADVERTISEMENT_BYTES + 1]),
            Err(Error::Budget)
        );
        assert_eq!(Advertisement::decode_json(b"{} {}"), Err(Error::Encoding));
        assert_eq!(
            Advertisement::decode_json(
                format!(r#"{{"profile":"{}","profile":"x"}}"#, PROFILE).as_bytes()
            ),
            Err(Error::Encoding)
        );
        let mut changed = ad.clone();
        changed.candidates.insert(
            1,
            candidate(Scope::GlobalV6, "2001:4860:4860::8888", "7810", "200", "3"),
        );
        assert_eq!(changed.validate(), Err(Error::Order));
        let mut positional = serde_json::to_value(&ad).unwrap();
        positional["candidates"][0] =
            serde_json::json!(["global-v6", "2001:4860:4860::8888", "7810", "200", "3"]);
        assert_eq!(
            Advertisement::decode_json(&serde_json::to_vec(&positional).unwrap()),
            Err(Error::Encoding)
        );
    }

    #[test]
    fn signatures_bind_candidates_and_reject_tampering() {
        let seed: [u8; 32] = fixed_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            32,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let public: [u8; 32] = fixed_hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            32,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let mut ad = advertisement();
        ad.sign(&seed, &public).unwrap();
        ad.verify_signature().unwrap();
        let mut tampered = ad.clone();
        tampered.candidates[0].priority = "201".into();
        assert_eq!(tampered.verify_signature(), Err(Error::Signature));
        let mut wrong_key = ad.clone();
        wrong_key.signing_key = "ab".repeat(32);
        assert_eq!(wrong_key.verify_signature(), Err(Error::Signature));
        let mut unsigned = ad.clone();
        unsigned.signature = "00".repeat(64);
        assert_eq!(unsigned.verify_signature(), Err(Error::Signature));
        let mut invalid_shape = ad.clone();
        invalid_shape.signature = "zz".repeat(64);
        assert_eq!(invalid_shape.verify_signature(), Err(Error::Identity));
    }

    #[test]
    fn published_zero_config_vectors_freeze_cbor_digest_and_order() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/connectivity/zero-config-v1-vectors.json"
        ))
        .unwrap();
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        for vector in vectors["vectors"].as_array().unwrap() {
            let ad =
                Advertisement::decode_json(&serde_json::to_vec(&vector["advertisement"]).unwrap())
                    .unwrap();
            ad.verify_signature().unwrap();
            assert_eq!(
                hex(&ad.canonical_bytes().unwrap()),
                vector["canonical_bytes_hex"]
            );
            assert_eq!(hex(&ad.digest().unwrap()), vector["digest_hex"]);
            let expected: Vec<_> = vector["selection_order"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row[0].as_str().unwrap().to_string(),
                        row[1].as_str().unwrap().to_string(),
                        row[2].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            assert_eq!(summary(&ad), expected);
        }
    }
}
