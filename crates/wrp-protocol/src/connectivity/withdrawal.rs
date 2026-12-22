//! Direction-specific proof for retiring signed routes of a self-certifying
//! directory node. This never grants a right to revoke an account or a device.
use super::{decimal, fixed_hex, Error, PROFILE as ROUTES};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "wrp-route-withdrawal/1";
pub const MAX_BYTES: usize = 512;
const CONTEXT: &[u8] = b"wrp-route-withdrawal/1 signature";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    pub profile: String,
    /// Lowercase Ed25519 public key of the route publisher.
    pub node_id: String,
    /// All route sequence numbers up to and including this one.
    pub through: String,
    pub signature: String,
}

impl Withdrawal {
    pub fn issue(seed: &[u8; 32], through: u64) -> Result<Self, Error> {
        let signer = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| Error::Identity)?;
        let mut result = Self {
            profile: PROFILE.into(),
            node_id: signer
                .public_key()
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            through: through.to_string(),
            signature: String::new(),
        };
        result.signature = signer
            .sign(&result.signing_input()?)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(result)
    }

    /// The local policy must check the verified node against its own trust list.
    pub fn verify(&self) -> Result<u64, Error> {
        let key = fixed_hex(&self.node_id, 32).ok_or(Error::Identity)?;
        let signature = fixed_hex(&self.signature, 64).ok_or(Error::Signature)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.signing_input()?, &signature)
            .map_err(|_| Error::Signature)?;
        self.sequence()
    }

    fn sequence(&self) -> Result<u64, Error> {
        decimal(&self.through)
            .filter(|n| *n != 0)
            .ok_or(Error::Budget)
    }

    /// Context followed by canonical CBOR [withdrawal profile, route profile,
    /// node public key bytes, inclusive sequence]. Pins and routes are not proof.
    pub fn signing_input(&self) -> Result<Vec<u8>, Error> {
        if self.profile != PROFILE {
            return Err(Error::Profile);
        }
        let node = fixed_hex(&self.node_id, 32).ok_or(Error::Identity)?;
        let through = self.sequence()?;
        let mut enc = minicbor::Encoder::new(CONTEXT.to_vec());
        enc.array(4)
            .and_then(|e| e.str(PROFILE))
            .and_then(|e| e.str(ROUTES))
            .and_then(|e| e.bytes(&node))
            .and_then(|e| e.u64(through))
            .map_err(|_| Error::Encoding)?;
        Ok(enc.into_writer())
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(Error::Budget);
        }
        if bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
            return Err(Error::Encoding);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        value.verify()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_node_vectors_use_identical_signing_bytes() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../specs/connectivity/route-withdrawal-v1-vectors.json"
        ))
        .unwrap();
        assert_eq!(fixture["profile"], PROFILE);
        let cases = fixture["cases"].as_array().unwrap();
        let mut sequences = Vec::new();
        for row in cases {
            let proof =
                Withdrawal::decode_json(&serde_json::to_vec(&row["body"]).unwrap()).unwrap();
            let input: String = proof
                .signing_input()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(row["signing_input"], input);
            sequences.push(proof.verify().unwrap());
        }
        assert_eq!(sequences, [1, 24, 256, 65536, 1 << 32, u64::MAX]);
    }

    #[test]
    fn canonical_withdrawal_is_bound_to_profile_identity_and_floor() {
        let seed = [0x42; 32];
        assert!(Withdrawal::issue(&seed, 0).is_err());
        for n in [1, 24, 256, 65536, 1 << 32, u64::MAX] {
            let proof = Withdrawal::issue(&seed, n).unwrap();
            assert_eq!(proof.verify().unwrap(), n);
            let bytes = serde_json::to_vec(&proof).unwrap();
            assert_eq!(Withdrawal::decode_json(&bytes).unwrap(), proof);
            for text in ["0", "01", "-1", "18446744073709551616", "9"] {
                let mut other = proof.clone();
                other.through = text.into();
                assert!(other.verify().is_err());
            }
            let mut other = proof.clone();
            other.node_id = Withdrawal::issue(&[0x43; 32], n).unwrap().node_id;
            assert!(other.verify().is_err());
            let mut other = proof.clone();
            other.profile = ROUTES.into();
            assert!(other.verify().is_err());
            let dup = format!(
                "{{\"through\":\"1\",{}",
                &String::from_utf8(bytes).unwrap()[1..]
            );
            assert!(Withdrawal::decode_json(dup.as_bytes()).is_err());
        }
        assert!(Withdrawal::decode_json(&[b' '; MAX_BYTES + 1]).is_err());
    }
}
