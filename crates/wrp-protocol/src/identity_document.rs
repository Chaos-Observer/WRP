//! Signed public account documents for directory reads.
//!
//! A document is a bounded, cacheable statement from one account-control domain
//! at a checkpoint. It is not a global DID registry and it never grants the
//! reader authority to mutate the account.

use crate::ProtocolError;
use ring::signature::{Ed25519KeyPair, KeyPair};
use ring::signature::{UnparsedPublicKey, ED25519};
use wrp_core::{
    account::AccountId,
    account_directory::{AccountRecord, AccountStatus, MAX_DISPLAY_NAME_BYTES},
    asset_instance::DomainId,
    IdentityId,
};

pub const ACCOUNT_DOCUMENT_PROFILE: &str = "wrp.identity.account-document/1.0.0";
pub const MAX_ACCOUNT_DOCUMENT_JSON_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDocumentTrustAnchor {
    domain: DomainId,
    public_key: [u8; 32],
}

impl AccountDocumentTrustAnchor {
    pub fn new(domain: DomainId, public_key: [u8; 32]) -> Result<Self, ProtocolError> {
        if domain.0 == [0; 32] || public_key == [0; 32] {
            return Err(ProtocolError::AccountDocumentBinding);
        }
        Ok(Self { domain, public_key })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAccountDocument {
    #[serde(with = "record_json")]
    pub record: AccountRecord,
    pub signer_domain: DomainId,
    pub checkpoint: [u8; 32],
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

mod record_json {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireRecord {
        account: AccountId,
        controller: IdentityId,
        display_name: String,
        status: AccountStatus,
        #[serde(with = "decimal")]
        control_epoch: u64,
        #[serde(with = "decimal")]
        created_revision: u64,
        #[serde(with = "decimal")]
        updated_revision: u64,
    }
    pub fn serialize<S: serde::Serializer>(
        record: &AccountRecord,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        WireRecord {
            account: record.account,
            controller: record.controller,
            display_name: record.display_name.clone(),
            status: record.status,
            control_epoch: record.control_epoch,
            created_revision: record.created_revision,
            updated_revision: record.updated_revision,
        }
        .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<AccountRecord, D::Error> {
        let w = WireRecord::deserialize(deserializer)?;
        Ok(AccountRecord {
            account: w.account,
            controller: w.controller,
            display_name: w.display_name,
            status: w.status,
            control_epoch: w.control_epoch,
            created_revision: w.created_revision,
            updated_revision: w.updated_revision,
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

impl SignedAccountDocument {
    /// Sign a directory record at the caller's already-durable checkpoint.
    ///
    /// The key is deliberately supplied by the account-control adapter. This
    /// protocol type never persists private key material or decides when a
    /// checkpoint is authoritative.
    pub fn sign(
        record: AccountRecord,
        signer_domain: DomainId,
        checkpoint: [u8; 32],
        key: &Ed25519KeyPair,
    ) -> Result<Self, ProtocolError> {
        let public_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| ProtocolError::AccountDocumentBinding)?;
        let mut document = Self {
            record,
            signer_domain,
            checkpoint,
            public_key,
            signature: Vec::new(),
        };
        document.validate_shape()?;
        document.signature = key.sign(&document.signed_bytes()?).as_ref().to_vec();
        Ok(document)
    }

    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let record = &self.record;
        let status = match record.status {
            AccountStatus::Active => 0,
            AccountStatus::Closed => 1,
        };
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .array(11)
            .map_err(|_| ProtocolError::Encoding)?
            .str(ACCOUNT_DOCUMENT_PROFILE)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&record.account.0)
            .map_err(|_| ProtocolError::Encoding)?
            .bytes(&record.controller.0)
            .map_err(|_| ProtocolError::Encoding)?
            .str(&record.display_name)
            .map_err(|_| ProtocolError::Encoding)?
            .u8(status)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(record.control_epoch)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(record.created_revision)
            .map_err(|_| ProtocolError::Encoding)?
            .u64(record.updated_revision)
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
        if self.record.account.0 == [0; 32]
            || self.record.controller.0 == [0; 32]
            || self.record.display_name.is_empty()
            || self.record.display_name.len() > MAX_DISPLAY_NAME_BYTES
            || self.record.display_name.trim() != self.record.display_name
            || self.record.display_name.chars().any(char::is_control)
            || self.signer_domain.0 == [0; 32]
            || self.checkpoint == [0; 32]
            || self.public_key == [0; 32]
            || self.signature.len() != 64
            || self.signature.iter().all(|byte| *byte == 0)
            || self.record.updated_revision < self.record.created_revision
        {
            return Err(ProtocolError::InvalidAccountDocument);
        }
        Ok(())
    }

    pub fn verify(
        &self,
        anchor: &AccountDocumentTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<(), ProtocolError> {
        self.validate_shape()?;
        if self.signer_domain != anchor.domain
            || self.public_key != anchor.public_key
            || self.checkpoint != expected_checkpoint
        {
            return Err(ProtocolError::AccountDocumentBinding);
        }
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&self.signed_bytes()?, &self.signature)
            .map_err(|_| ProtocolError::AccountDocumentSignature)
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_ACCOUNT_DOCUMENT_JSON_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let document: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::Encoding)?;
        document.validate_shape()?;
        Ok(document)
    }

    #[cfg(test)]
    fn sign_for_test(
        record: AccountRecord,
        signer_domain: DomainId,
        checkpoint: [u8; 32],
        key: &Ed25519KeyPair,
    ) -> Self {
        Self::sign(record, signer_domain, checkpoint, key).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn account(byte: u8) -> AccountId {
        AccountId([byte; 32])
    }
    fn id(byte: u8) -> IdentityId {
        IdentityId([byte; 32])
    }
    fn domain(byte: u8) -> DomainId {
        DomainId([byte; 32])
    }
    fn record() -> AccountRecord {
        AccountRecord {
            account: account(1),
            controller: id(2),
            display_name: "Pilot".to_owned(),
            status: AccountStatus::Active,
            control_epoch: 3,
            created_revision: 4,
            updated_revision: 5,
        }
    }

    #[test]
    fn signed_document_binds_record_domain_and_checkpoint() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let checkpoint = [10; 32];
        let document = SignedAccountDocument::sign_for_test(record(), domain(7), checkpoint, &key);
        let anchor = AccountDocumentTrustAnchor::new(
            domain(7),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap();
        document.verify(&anchor, checkpoint).unwrap();
        assert_eq!(document.signed_bytes().unwrap()[0], 0x8b);
        let json = serde_json::to_vec(&document).unwrap();
        assert!(String::from_utf8(json)
            .unwrap()
            .contains("\"control_epoch\":\"3\""));
        let mut changed = document.clone();
        changed.record.display_name = "Tampered".to_owned();
        assert_eq!(
            changed.verify(&anchor, checkpoint),
            Err(ProtocolError::AccountDocumentSignature)
        );
    }

    #[test]
    fn malformed_documents_and_unknown_json_fields_fail_closed() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let checkpoint = [10; 32];
        let document = SignedAccountDocument::sign_for_test(record(), domain(7), checkpoint, &key);
        let mut invalid = document.clone();
        invalid.record.updated_revision = 1;
        assert_eq!(
            invalid.validate_shape(),
            Err(ProtocolError::InvalidAccountDocument)
        );
        let mut value = serde_json::to_value(&document).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::Null);
        assert!(SignedAccountDocument::decode_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
