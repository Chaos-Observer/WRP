//! Authenticated receipt envelope for the source-final transfer profile.
//!
//! This envelope authenticates a host's receipt and checkpoint binding. It is
//! still only an input to a domain adapter. Verification does not establish
//! inventory ownership, quorum finality, or a cross-domain transaction by
//! itself. The adapter supplies a locally enrolled key/configuration anchor
//! and binds the accepted transition to its local inventory transaction.

use crate::ProtocolError;
#[cfg(test)]
use ring::signature::{Ed25519KeyPair, KeyPair};
use ring::signature::{UnparsedPublicKey, ED25519};
use wrp_core::{
    asset_instance::DomainId,
    transfer::{Phase, Receipt},
};

pub const TRANSFER_RECEIPT_PROFILE: &str = "wrp-transfer-receipt/1";
pub const MAX_TRANSFER_RECEIPT_JSON_BYTES: usize = 8 * 1024;

/// Host-configured single attestor enrollment. It must come from local policy,
/// never from a peer's request. Dynamic enrollment and quorum certificates use
/// separate profiles. This type intentionally has no deserializer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptTrustAnchor {
    domain: DomainId,
    configuration: [u8; 32],
    public_key: [u8; 32],
}

impl ReceiptTrustAnchor {
    pub fn new(
        domain: DomainId,
        configuration: [u8; 32],
        public_key: [u8; 32],
    ) -> Result<Self, ProtocolError> {
        if configuration == [0; 32] || public_key == [0; 32] {
            return Err(ProtocolError::TransferReceiptBinding);
        }
        Ok(Self {
            domain,
            configuration,
            public_key,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTransferReceipt {
    #[serde(with = "receipt_json")]
    pub receipt: Receipt,
    pub signer_domain: DomainId,
    pub checkpoint: [u8; 32],
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedTransferReceipt {
    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let contract = &self.receipt.contract;
        let phase = match self.receipt.phase {
            Phase::Locked => 0,
            Phase::Prepared => 1,
            Phase::Exported => 2,
            Phase::Aborted => 3,
            Phase::Active => 4,
            Phase::Released => 5,
        };
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .array(16)
            .map_err(|_| ProtocolError::Encoding)?
            .str(TRANSFER_RECEIPT_PROFILE)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.transfer.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.source.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.target.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.asset.0)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(contract.generation)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.beneficiary.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.terms)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.source_configuration)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.target_configuration)
            .map_err(|_| ProtocolError::Encoding)?
            .u8(phase)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&self.receipt.domain.0)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(self.receipt.revision)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&self.signer_domain.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&self.checkpoint)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&self.public_key)
            .map_err(|_| ProtocolError::Encoding)?;
        Ok(encoder.into_writer())
    }

    pub fn validate_shape(&self) -> Result<(), ProtocolError> {
        if self.receipt.revision == 0
            || self.public_key == [0; 32]
            || self.checkpoint == [0; 32]
            || self.signature.len() != 64
            || self.signature.iter().all(|byte| *byte == 0)
            || self.receipt.domain != self.signer_domain
        {
            return Err(ProtocolError::InvalidTransferReceipt);
        }
        if self.receipt.contract.source == self.receipt.contract.target
            || self.receipt.contract.generation == u64::MAX
        {
            return Err(ProtocolError::InvalidTransferReceipt);
        }
        let phase_domain = match self.receipt.phase {
            Phase::Locked | Phase::Exported | Phase::Aborted => self.receipt.contract.source,
            Phase::Prepared | Phase::Active | Phase::Released => self.receipt.contract.target,
        };
        if self.receipt.domain != phase_domain {
            return Err(ProtocolError::InvalidTransferReceipt);
        }
        Ok(())
    }

    pub fn verify(
        &self,
        enrollment: &ReceiptTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<(), ProtocolError> {
        self.validate_shape()?;
        let configuration = if self.signer_domain == self.receipt.contract.source {
            self.receipt.contract.source_configuration
        } else {
            self.receipt.contract.target_configuration
        };
        if self.signer_domain != enrollment.domain
            || self.public_key != enrollment.public_key
            || configuration != enrollment.configuration
            || self.checkpoint != expected_checkpoint
        {
            return Err(ProtocolError::TransferReceiptBinding);
        }
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&self.signed_bytes()?, &self.signature)
            .map_err(|_| ProtocolError::TransferReceiptSignature)
    }

    /// Bounded JSON interchange envelope. The signature always covers CBOR,
    /// independent of JSON property order and whitespace.
    pub fn decode_json(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_TRANSFER_RECEIPT_JSON_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let proof: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::Encoding)?;
        proof.validate_shape()?;
        Ok(proof)
    }

    #[cfg(test)]
    fn sign_for_test(
        receipt: Receipt,
        signer_domain: DomainId,
        checkpoint: [u8; 32],
        key: &Ed25519KeyPair,
    ) -> Self {
        let mut signed = Self {
            receipt,
            signer_domain,
            checkpoint,
            public_key: key.public_key().as_ref().try_into().unwrap(),
            signature: Vec::new(),
        };
        signed.signature = key.sign(&signed.signed_bytes().unwrap()).as_ref().to_vec();
        signed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::Ed25519KeyPair;
    use wrp_core::asset_instance::AssetInstanceId;
    use wrp_core::asset_instance::DomainId;
    use wrp_core::transfer::{Contract, Phase};
    use wrp_core::{IdentityId, OperationId};

    fn receipt() -> Receipt {
        Receipt {
            contract: Contract {
                transfer: OperationId([1; 16]),
                source: DomainId([2; 32]),
                target: DomainId([3; 32]),
                asset: AssetInstanceId([4; 32]),
                generation: 0,
                beneficiary: IdentityId([5; 32]),
                terms: [6; 32],
                source_configuration: [7; 32],
                target_configuration: [8; 32],
            },
            domain: DomainId([2; 32]),
            phase: Phase::Exported,
            revision: 9,
        }
    }

    fn anchor(key: &Ed25519KeyPair) -> ReceiptTrustAnchor {
        ReceiptTrustAnchor::new(
            DomainId([2; 32]),
            [7; 32],
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn signed_receipt_binds_domain_checkpoint_and_canonical_bytes() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let checkpoint = [10; 32];
        let signed =
            SignedTransferReceipt::sign_for_test(receipt(), DomainId([2; 32]), checkpoint, &key);
        signed.verify(&anchor(&key), checkpoint).unwrap();
        assert_eq!(signed.signed_bytes().unwrap()[0], 0x90);

        let mut changed = signed.clone();
        changed.checkpoint[0] ^= 1;
        assert_eq!(
            changed.verify(&anchor(&key), checkpoint),
            Err(ProtocolError::TransferReceiptBinding)
        );
        let mut forged = signed;
        forged.receipt.revision += 1;
        assert_eq!(
            forged.verify(&anchor(&key), checkpoint),
            Err(ProtocolError::TransferReceiptSignature)
        );
    }

    #[test]
    fn malformed_receipts_fail_before_signature_work() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let mut signed =
            SignedTransferReceipt::sign_for_test(receipt(), DomainId([2; 32]), [10; 32], &key);
        signed.receipt.domain = DomainId([3; 32]);
        assert_eq!(
            signed.verify(&anchor(&key), [10; 32]),
            Err(ProtocolError::InvalidTransferReceipt)
        );
    }

    #[test]
    fn valid_signature_with_an_unenrolled_key_or_configuration_is_rejected() {
        let enrolled = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let other = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
        let proof =
            SignedTransferReceipt::sign_for_test(receipt(), DomainId([2; 32]), [10; 32], &other);
        assert_eq!(
            proof.verify(&anchor(&enrolled), [10; 32]),
            Err(ProtocolError::TransferReceiptBinding)
        );
        let mut different_config = receipt();
        different_config.contract.source_configuration = [99; 32];
        let proof = SignedTransferReceipt::sign_for_test(
            different_config,
            DomainId([2; 32]),
            [10; 32],
            &enrolled,
        );
        assert_eq!(
            proof.verify(&anchor(&enrolled), [10; 32]),
            Err(ProtocolError::TransferReceiptBinding)
        );
        let mut wrong_role = receipt();
        wrong_role.phase = Phase::Prepared;
        let proof = SignedTransferReceipt::sign_for_test(
            wrong_role,
            DomainId([2; 32]),
            [10; 32],
            &enrolled,
        );
        assert_eq!(
            proof.verify(&anchor(&enrolled), [10; 32]),
            Err(ProtocolError::InvalidTransferReceipt)
        );
    }

    #[test]
    fn receipt_json_rejects_unknown_fields_duplicate_fields_trailing_data_and_budget() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let proof =
            SignedTransferReceipt::sign_for_test(receipt(), DomainId([2; 32]), [10; 32], &key);
        let bytes = serde_json::to_vec(&proof).unwrap();
        assert_eq!(SignedTransferReceipt::decode_json(&bytes).unwrap(), proof);
        let mut value = serde_json::to_value(&proof).unwrap();
        value["authenticated"] = serde_json::json!(true);
        assert!(SignedTransferReceipt::decode_json(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut duplicate = bytes.clone();
        duplicate.pop();
        duplicate.extend_from_slice(b",\"signature\":[]}");
        assert!(SignedTransferReceipt::decode_json(&duplicate).is_err());
        let mut trailing = bytes;
        trailing.extend_from_slice(b"{}");
        assert!(SignedTransferReceipt::decode_json(&trailing).is_err());
        assert!(SignedTransferReceipt::decode_json(&vec![
            b' ';
            MAX_TRANSFER_RECEIPT_JSON_BYTES + 1
        ])
        .is_err());
    }
}

#[cfg(test)]
mod vector_tests {
    use super::*;
    #[test]
    fn published_vectors_match_all_phases_and_exact_u64_json_values() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/transfers/receipt-v1-vectors.json"
        ))
        .unwrap();
        for row in fixture["vectors"].as_array().unwrap() {
            let proof =
                SignedTransferReceipt::decode_json(&serde_json::to_vec(&row["proof"]).unwrap())
                    .unwrap();
            let enrollment = &row["enrollment"];
            let anchor = ReceiptTrustAnchor::new(
                serde_json::from_value(enrollment["domain"].clone()).unwrap(),
                serde_json::from_value(enrollment["configuration"].clone()).unwrap(),
                serde_json::from_value(enrollment["public_key"].clone()).unwrap(),
            )
            .unwrap();
            proof
                .verify(
                    &anchor,
                    serde_json::from_value(row["checkpoint"].clone()).unwrap(),
                )
                .unwrap();
            let bytes: String = proof
                .signed_bytes()
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(bytes, row["signed_bytes_hex"].as_str().unwrap());
            assert_eq!(serde_json::to_value(&proof).unwrap(), row["proof"]);
            for invalid in [
                serde_json::json!(0),
                serde_json::json!("01"),
                serde_json::json!("+1"),
                serde_json::json!("18446744073709551616"),
            ] {
                let mut changed = row["proof"].clone();
                changed["receipt"]["revision"] = invalid;
                assert!(
                    SignedTransferReceipt::decode_json(&serde_json::to_vec(&changed).unwrap())
                        .is_err()
                );
            }
        }
    }
}

// JSON uses decimal strings for u64 fields so browser parsers never round a
// generation or revision before signature verification. The core remains u64.
mod receipt_json {
    use super::*;
    use serde::{Deserialize, Serialize};
    use wrp_core::{asset_instance::AssetInstanceId, transfer::Contract, IdentityId, OperationId};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireContract {
        transfer: OperationId,
        source: DomainId,
        target: DomainId,
        asset: AssetInstanceId,
        #[serde(with = "decimal")]
        generation: u64,
        beneficiary: IdentityId,
        terms: [u8; 32],
        source_configuration: [u8; 32],
        target_configuration: [u8; 32],
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireReceipt {
        contract: WireContract,
        domain: DomainId,
        phase: Phase,
        #[serde(with = "decimal")]
        revision: u64,
    }
    pub fn serialize<S: serde::Serializer>(
        receipt: &Receipt,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let c = &receipt.contract;
        WireReceipt {
            contract: WireContract {
                transfer: c.transfer,
                source: c.source,
                target: c.target,
                asset: c.asset,
                generation: c.generation,
                beneficiary: c.beneficiary,
                terms: c.terms,
                source_configuration: c.source_configuration,
                target_configuration: c.target_configuration,
            },
            domain: receipt.domain,
            phase: receipt.phase,
            revision: receipt.revision,
        }
        .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Receipt, D::Error> {
        let w = WireReceipt::deserialize(deserializer)?;
        let c = w.contract;
        Ok(Receipt {
            contract: Contract {
                transfer: c.transfer,
                source: c.source,
                target: c.target,
                asset: c.asset,
                generation: c.generation,
                beneficiary: c.beneficiary,
                terms: c.terms,
                source_configuration: c.source_configuration,
                target_configuration: c.target_configuration,
            },
            domain: w.domain,
            phase: w.phase,
            revision: w.revision,
        })
    }
    mod decimal {
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&value.to_string())
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
            let s = String::deserialize(deserializer)?;
            if s.is_empty()
                || s.len() > 20
                || (s.len() > 1 && s.starts_with('0'))
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(serde::de::Error::custom("noncanonical u64 decimal"));
            }
            s.parse().map_err(serde::de::Error::custom)
        }
    }
}
