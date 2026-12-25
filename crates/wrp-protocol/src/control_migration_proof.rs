//! Authenticated receipt envelopes for bilateral account-control migration.
//!
//! A signed receipt proves that an enrolled domain attested to one local phase
//! at one checkpoint. It is an input to a domain adapter. It does not by itself
//! prove quorum finality, account ownership, or that the destination activated
//! the account. The adapter must validate the local policy and atomically apply
//! the corresponding transport-neutral state-machine command.

use crate::ProtocolError;
use ring::signature::{Ed25519KeyPair, KeyPair};
use ring::signature::{UnparsedPublicKey, ED25519};
use wrp_core::{
    account::AccountId,
    asset_instance::DomainId,
    control_migration::{Phase, Receipt},
    IdentityId,
};

pub const CONTROL_MIGRATION_RECEIPT_PROFILE: &str = "wrp.identity.control-migration.receipt/1.0.0";
pub const MAX_CONTROL_MIGRATION_RECEIPT_JSON_BYTES: usize = 8 * 1024;

/// A locally configured attestor enrollment. It is deliberately not
/// deserializable so a peer cannot replace the node's trust anchor in a request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlReceiptTrustAnchor {
    domain: DomainId,
    public_key: [u8; 32],
}

impl ControlReceiptTrustAnchor {
    pub fn new(domain: DomainId, public_key: [u8; 32]) -> Result<Self, ProtocolError> {
        if domain.0 == [0; 32] || public_key == [0; 32] {
            return Err(ProtocolError::ControlReceiptBinding);
        }
        Ok(Self { domain, public_key })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedControlMigrationReceipt {
    #[serde(with = "receipt_json")]
    pub receipt: Receipt,
    pub signer_domain: DomainId,
    pub checkpoint: [u8; 32],
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

mod receipt_json {
    use super::*;
    use serde::{Deserialize, Serialize};
    use wrp_core::{control_migration::Contract, OperationId};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireContract {
        migration: OperationId,
        account: AccountId,
        source: DomainId,
        target: DomainId,
        #[serde(with = "decimal")]
        generation: u64,
        #[serde(deserialize_with = "unique_controllers")]
        controllers: std::collections::BTreeSet<IdentityId>,
        checkpoint: [u8; 32],
        terms: [u8; 32],
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireReceipt {
        contract: WireContract,
        phase: Phase,
        domain: DomainId,
        #[serde(with = "decimal")]
        revision: u64,
    }
    fn unique_controllers<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<std::collections::BTreeSet<IdentityId>, D::Error> {
        let list = Vec::<IdentityId>::deserialize(deserializer)?;
        let len = list.len();
        let unique: std::collections::BTreeSet<_> = list.into_iter().collect();
        if unique.len() != len {
            return Err(serde::de::Error::custom("duplicate controller"));
        }
        Ok(unique)
    }
    pub fn serialize<S: serde::Serializer>(
        receipt: &Receipt,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let c = &receipt.contract;
        WireReceipt {
            contract: WireContract {
                migration: c.migration,
                account: c.account,
                source: c.source,
                target: c.target,
                generation: c.generation,
                controllers: c.controllers.clone(),
                checkpoint: c.checkpoint,
                terms: c.terms,
            },
            phase: receipt.phase,
            domain: receipt.domain,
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
                migration: c.migration,
                account: c.account,
                source: c.source,
                target: c.target,
                generation: c.generation,
                controllers: c.controllers,
                checkpoint: c.checkpoint,
                terms: c.terms,
            },
            phase: w.phase,
            domain: w.domain,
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

impl SignedControlMigrationReceipt {
    /// Sign a receipt after the local migration journal has durably advanced
    /// to the supplied checkpoint. The caller owns key custody and policy.
    pub fn sign(
        receipt: Receipt,
        signer_domain: DomainId,
        checkpoint: [u8; 32],
        key: &Ed25519KeyPair,
    ) -> Result<Self, ProtocolError> {
        let public_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| ProtocolError::ControlReceiptBinding)?;
        let mut signed = Self {
            receipt,
            signer_domain,
            checkpoint,
            public_key,
            signature: Vec::new(),
        };
        signed.signature = key.sign(&signed.signed_bytes()?).as_ref().to_vec();
        signed.validate_shape()?;
        Ok(signed)
    }

    /// Canonical CBOR bytes covered by the Ed25519 signature. Controllers are
    /// encoded in their sorted `BTreeSet` order, so every implementation signs
    /// the same bytes independently of JSON property order.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let contract = &self.receipt.contract;
        let phase = phase_code(self.receipt.phase)?;
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .array(15)
            .map_err(|_| ProtocolError::Encoding)?
            .str(CONTROL_MIGRATION_RECEIPT_PROFILE)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.migration.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.account.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.source.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.target.0)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(contract.generation)
            .map_err(|_| ProtocolError::Encoding)?
            .array(contract.controllers.len() as u64)
            .map_err(|_| ProtocolError::Encoding)?;
        for controller in &contract.controllers {
            encoder
                .bytes(&controller.0)
                .map_err(|_| ProtocolError::Encoding)?;
        }
        encoder
            .bytes(&contract.checkpoint)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&contract.terms)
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
        let c = &self.receipt.contract;
        if self.receipt.revision == 0
            || self.public_key == [0; 32]
            || self.checkpoint == [0; 32]
            || self.signature.len() != 64
            || self.signature.iter().all(|byte| *byte == 0)
            || self.receipt.domain != self.signer_domain
            || c.migration.0 == [0; 16]
            || c.account.0 == [0; 32]
            || c.source.0 == [0; 32]
            || c.target.0 == [0; 32]
            || c.source == c.target
            || c.generation == 0
            || c.generation == u64::MAX
            || c.controllers.is_empty()
            || c.controllers.iter().any(|id| id.0 == [0; 32])
            || c.checkpoint == [0; 32]
            || c.terms == [0; 32]
        {
            return Err(ProtocolError::InvalidControlReceipt);
        }
        let phase_domain = match self.receipt.phase {
            Phase::Locked | Phase::Relinquished | Phase::Cancelled => c.source,
            Phase::Accepted | Phase::Active => c.target,
            Phase::Released => return Err(ProtocolError::InvalidControlReceipt),
        };
        if self.receipt.domain != phase_domain {
            return Err(ProtocolError::InvalidControlReceipt);
        }
        Ok(())
    }

    pub fn verify(
        &self,
        enrollment: &ControlReceiptTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<(), ProtocolError> {
        self.validate_shape()?;
        if self.signer_domain != enrollment.domain
            || self.public_key != enrollment.public_key
            || self.checkpoint != expected_checkpoint
        {
            return Err(ProtocolError::ControlReceiptBinding);
        }
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&self.signed_bytes()?, &self.signature)
            .map_err(|_| ProtocolError::ControlReceiptSignature)
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_MIGRATION_RECEIPT_JSON_BYTES {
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
        Self::sign(receipt, signer_domain, checkpoint, key).unwrap()
    }
}

fn phase_code(phase: Phase) -> Result<u8, ProtocolError> {
    Ok(match phase {
        Phase::Locked => 0,
        Phase::Accepted => 1,
        Phase::Relinquished => 2,
        Phase::Active => 3,
        Phase::Cancelled => 4,
        Phase::Released => return Err(ProtocolError::InvalidControlReceipt),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use wrp_core::{control_migration::Contract, OperationId};

    fn domain(byte: u8) -> DomainId {
        DomainId([byte; 32])
    }
    fn account(byte: u8) -> AccountId {
        AccountId([byte; 32])
    }
    fn id(byte: u8) -> IdentityId {
        IdentityId([byte; 32])
    }
    fn receipt() -> Receipt {
        Receipt {
            contract: Contract {
                migration: OperationId([1; 16]),
                account: account(7),
                source: domain(2),
                target: domain(3),
                generation: 1,
                controllers: BTreeSet::from([id(4), id(5)]),
                checkpoint: [6; 32],
                terms: [7; 32],
            },
            phase: Phase::Relinquished,
            domain: domain(2),
            revision: 9,
        }
    }

    #[test]
    fn signed_receipt_binds_checkpoint_domain_and_canonical_bytes() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let checkpoint = [10; 32];
        let proof =
            SignedControlMigrationReceipt::sign_for_test(receipt(), domain(2), checkpoint, &key);
        let anchor = ControlReceiptTrustAnchor::new(
            domain(2),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap();
        proof.verify(&anchor, checkpoint).unwrap();
        assert_eq!(proof.signed_bytes().unwrap()[0], 0x8f);
        let json = serde_json::to_vec(&proof).unwrap();
        assert!(String::from_utf8(json)
            .unwrap()
            .contains("\"generation\":\"1\""));

        let mut changed = proof.clone();
        changed.receipt.revision += 1;
        assert_eq!(
            changed.verify(&anchor, checkpoint),
            Err(ProtocolError::ControlReceiptSignature)
        );
        let mut wrong_checkpoint = proof.clone();
        wrong_checkpoint.checkpoint[0] ^= 1;
        assert_eq!(
            wrong_checkpoint.verify(&anchor, checkpoint),
            Err(ProtocolError::ControlReceiptBinding)
        );
    }

    #[test]
    fn python_and_rust_agree_on_exact_json_cbor_and_signature_for_every_wire_phase() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/identity/control-migration-receipt-v1-vectors.json"
        ))
        .unwrap();
        let phases = [
            Phase::Locked,
            Phase::Accepted,
            Phase::Relinquished,
            Phase::Active,
            Phase::Cancelled,
        ];
        let cases = vectors["wire_cases"].as_array().unwrap();
        assert_eq!(phases.len(), cases.len());
        for (phase, case) in phases.into_iter().zip(cases) {
            let from_source = matches!(
                phase,
                Phase::Locked | Phase::Relinquished | Phase::Cancelled
            );
            let issuer = domain(if from_source { 2 } else { 3 });
            let seed = if from_source { 9 } else { 10 };
            let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let anchor = ControlReceiptTrustAnchor::new(
                issuer,
                key.public_key().as_ref().try_into().unwrap(),
            )
            .unwrap();
            let json = case["json_utf8"].as_str().unwrap().as_bytes();
            let proof = SignedControlMigrationReceipt::decode_json(json).unwrap();
            assert_eq!(proof.receipt.phase, phase);
            proof.verify(&anchor, [11; 32]).unwrap();
            let bytes = proof.signed_bytes().unwrap();
            let hex = bytes.iter().fold(String::new(), |mut output, byte| {
                use std::fmt::Write;
                write!(&mut output, "{byte:02x}").unwrap();
                output
            });
            assert_eq!(case["cbor_hex"], hex);
            let signed =
                SignedControlMigrationReceipt::sign(proof.receipt, issuer, [11; 32], &key).unwrap();
            assert_eq!(serde_json::to_vec(&signed).unwrap(), json);
            let mut changed: serde_json::Value = serde_json::from_slice(json).unwrap();
            let controllers = changed["receipt"]["contract"]["controllers"]
                .as_array_mut()
                .unwrap();
            controllers.reverse();
            let unsorted =
                SignedControlMigrationReceipt::decode_json(&serde_json::to_vec(&changed).unwrap())
                    .unwrap();
            unsorted.verify(&anchor, [11; 32]).unwrap();
            let controllers = changed["receipt"]["contract"]["controllers"]
                .as_array_mut()
                .unwrap();
            controllers.push(controllers[0].clone());
            assert!(SignedControlMigrationReceipt::decode_json(
                &serde_json::to_vec(&changed).unwrap()
            )
            .is_err());
        }
    }

    #[test]
    fn shape_rejects_wrong_phase_domain_and_json_unknown_fields() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let checkpoint = [10; 32];
        let proof =
            SignedControlMigrationReceipt::sign_for_test(receipt(), domain(2), checkpoint, &key);
        let mut wrong = proof.clone();
        wrong.receipt.domain = domain(3);
        assert_eq!(
            wrong.validate_shape(),
            Err(ProtocolError::InvalidControlReceipt)
        );
        let mut wrong_signer = proof.clone();
        wrong_signer.signer_domain = domain(3);
        assert_eq!(
            wrong_signer.validate_shape(),
            Err(ProtocolError::InvalidControlReceipt)
        );
        let mut json = serde_json::to_value(&proof).unwrap();
        json.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::Null);
        assert!(
            SignedControlMigrationReceipt::decode_json(&serde_json::to_vec(&json).unwrap())
                .is_err()
        );
    }
}
