//! Creation of signed route advertisements for the local node.
use crate::common::{epoch_seconds, hex_decode, hex_encode, DEFAULT_TTL_SECONDS, PROFILE};
use ring::digest::{digest, SHA256};
use ring::signature::Ed25519KeyPair;
use ring::signature::KeyPair;
use serde_json::{json, Value};
use wrp_protocol::connectivity::{Advertisement, Candidate};

pub(super) fn parse_advertise_entry(
    entry: &str,
    default_port: u16,
) -> Result<(String, u16), String> {
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, port_text) = rest
            .split_once("]:")
            .ok_or_else(|| format!("bad advertise address {entry:?}"))?;
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("bad advertise port {entry:?}"))?;
        return Ok((host.to_string(), port));
    }
    if entry.matches(':').count() == 1 {
        if let Some((host, port_text)) = entry.split_once(':') {
            if let Ok(port) = port_text.parse::<u16>() {
                return Ok((host.to_string(), port));
            }
        }
    }
    Ok((entry.to_string(), default_port))
}

pub(super) struct Signer {
    seed: [u8; 32],
    pub(super) public_bytes: [u8; 32],
    pub(super) public: String,
    advertisement_id: String,
}

pub(super) fn load_signer(seed_hex: &str) -> Result<Signer, String> {
    let bytes = hex_decode(seed_hex.trim()).ok_or("signing key must be 64 hex characters")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 64 hex characters")?;
    let pair =
        Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "invalid Ed25519 signing key")?;
    let public_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "invalid Ed25519 public key")?;
    let public = hex_encode(&public_bytes);
    let hash = digest(
        &SHA256,
        format!("wrp-zero-config/1 advertisement-id|{public}").as_bytes(),
    );
    Ok(Signer {
        seed,
        public_bytes,
        public,
        advertisement_id: hex_encode(hash.as_ref()),
    })
}

pub(super) fn signed_candidates(candidates: &[Value]) -> Result<Vec<Candidate>, String> {
    let mut list: Vec<Candidate> = Vec::new();
    for value in candidates {
        let Ok(candidate) = serde_json::from_value::<Candidate>(value.clone()) else {
            continue;
        };
        if candidate.validate().is_err() {
            continue;
        }
        if list.contains(&candidate) {
            continue;
        }
        list.push(candidate);
    }
    list.sort_by(|left, right| {
        (
            left.scope.rank(),
            left.address.as_str(),
            left.port_value(),
            left.priority_value(),
            left.generation_value(),
        )
            .cmp(&(
                right.scope.rank(),
                right.address.as_str(),
                right.port_value(),
                right.priority_value(),
                right.generation_value(),
            ))
    });
    if list.is_empty() {
        return Err(
            "signed registration needs at least one public or private non-loopback candidate"
                .into(),
        );
    }
    if list.len() > wrp_protocol::connectivity::MAX_CANDIDATES {
        return Err("too many signed route candidates".into());
    }
    Ok(list)
}

pub(super) fn build_advertisement(
    signer: &Signer,
    seq: u64,
    candidates: &[Value],
    now: u64,
) -> Result<Advertisement, String> {
    let mut advertisement = Advertisement {
        profile: PROFILE.into(),
        node_id: signer.public.clone(),
        service_profiles: vec!["wrp-world/1".into()],
        advertisement_id: signer.advertisement_id.clone(),
        seq: seq.to_string(),
        issued_at: now.to_string(),
        expires_at: (now + DEFAULT_TTL_SECONDS).to_string(),
        signing_key: "00".repeat(32),
        signature: "00".repeat(64),
        candidates: signed_candidates(candidates)?,
    };
    advertisement
        .sign(&signer.seed, &signer.public_bytes)
        .map_err(|error| format!("signing failed: {error}"))?;
    Ok(advertisement)
}

pub(super) fn registration_message(
    signer: Option<&Signer>,
    node_id: &str,
    seq: u64,
    candidates: &[Value],
) -> Result<Value, String> {
    let now = epoch_seconds();
    if let Some(signer) = signer {
        let advertisement = build_advertisement(signer, seq, candidates, now)?;
        let value = serde_json::to_value(&advertisement).map_err(|error| error.to_string())?;
        return Ok(json!({"type": "register", "advertisement": value}));
    }
    Ok(json!({
        "type": "register",
        "node_id": node_id,
        "seq": seq.to_string(),
        "issued_at": now.to_string(),
        "expires_at": (now + DEFAULT_TTL_SECONDS).to_string(),
        "candidates": candidates,
    }))
}

impl Signer {
    pub(super) fn withdrawal(
        &self,
        through: u64,
    ) -> Result<wrp_protocol::connectivity::withdrawal::Withdrawal, String> {
        wrp_protocol::connectivity::withdrawal::Withdrawal::issue(&self.seed, through)
            .map_err(|error| error.to_string())
    }
}
