//! Candidate account-registration and device-enrollment proof profiles.
//!
//! These types define bounded, deterministic signing subjects and verify
//! participant key possession. They do not open a QUIC listener, admit an
//! account to a domain, or persist an authorization decision. Those actions
//! remain the responsibility of a replicated account-control service.

use crate::ProtocolError;
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use wrp_core::{
    account::{AccountId, DeviceId, RecoveryPolicy},
    asset_instance::DomainId,
    IdentityId, OperationId,
};

pub const ACCOUNT_REGISTRATION_PROFILE: &str = "wrp.identity.account-registration/1.0.0";
pub const DEVICE_ENROLLMENT_PROFILE: &str = "wrp.identity.device-enrollment/1.0.0";
pub const MAX_REGISTRATION_BYTES: usize = 16_384;
pub const MAX_RECOVERY_MEMBERS: usize = 32;
pub const MAX_DEVICE_CAPABILITIES: usize = 64;
pub const MAX_CAPABILITY_BYTES: usize = 128;

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct KeyBinding {
    pub key_id: IdentityId,
    pub public_key: [u8; 32],
}

impl KeyBinding {
    pub fn from_ed25519(public_key: [u8; 32]) -> Result<Self, ProtocolError> {
        if public_key == [0; 32] {
            return Err(ProtocolError::InvalidAccountRegistration);
        }
        Ok(Self {
            key_id: derive_key_id(public_key),
            public_key,
        })
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.public_key == [0; 32] || self.key_id != derive_key_id(self.public_key) {
            return Err(ProtocolError::AccountRegistrationBinding);
        }
        Ok(())
    }
}

/// The profile-defined identifier for one Ed25519 verification key.
pub fn derive_key_id(public_key: [u8; 32]) -> IdentityId {
    let digest = Sha256::digest(
        [
            b"wrp.identity.key-id/1\0\x01".as_slice(),
            public_key.as_slice(),
        ]
        .concat(),
    );
    IdentityId(digest.into())
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationSubject {
    pub domain: DomainId,
    pub operation: OperationId,
    pub account: AccountId,
    pub expected_policy_epoch: u64,
    pub admission_policy_digest: [u8; 32],
    pub controller: KeyBinding,
    pub recovery_threshold: u8,
    /// Strictly sorted by KeyId. Every listed member consents to the same
    /// initial account/recovery subject by signing its canonical encoding.
    pub recovery_members: Vec<KeyBinding>,
    pub initial_device: DeviceId,
    pub initial_device_key: KeyBinding,
    pub initial_device_capabilities: Vec<String>,
    pub initial_device_expires_at_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryProof {
    pub key_id: IdentityId,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationProof {
    pub subject: AccountRegistrationSubject,
    pub controller_signature: Vec<u8>,
    pub recovery_signatures: Vec<RecoveryProof>,
    pub initial_device_signature: Vec<u8>,
}

impl AccountRegistrationSubject {
    /// Canonical CBOR array signing bytes, with fixed field order from the
    /// account-onboarding candidate profile.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut encoder = minicbor::Encoder::new(Vec::new());
            encoder
                .array(15)?
                .str(ACCOUNT_REGISTRATION_PROFILE)?
                .bytes(&self.domain.0)?
                .bytes(&self.operation.0)?
                .bytes(&self.account.0)?
                .u64(self.expected_policy_epoch)?
                .bytes(&self.admission_policy_digest)?
                .bytes(&self.controller.key_id.0)?
                .bytes(&self.controller.public_key)?
                .u8(self.recovery_threshold)?
                .array(self.recovery_members.len() as u64)?;
            for member in &self.recovery_members {
                encoder
                    .array(2)?
                    .bytes(&member.key_id.0)?
                    .bytes(&member.public_key)?;
            }
            encoder
                .bytes(&self.initial_device.0)?
                .bytes(&self.initial_device_key.key_id.0)?
                .bytes(&self.initial_device_key.public_key)?
                .array(self.initial_device_capabilities.len() as u64)?;
            for capability in &self.initial_device_capabilities {
                encoder.str(capability)?;
            }
            encoder.u64(self.initial_device_expires_at_unix)?;
            Ok(encoder.into_writer())
        };
        encode().map_err(|_| ProtocolError::Encoding)
    }

    pub fn validate_shape(&self, now_unix: u64) -> Result<(), ProtocolError> {
        if self.domain.0 == [0; 32]
            || self.operation.0 == [0; 16]
            || self.account.0 == [0; 32]
            || self.admission_policy_digest == [0; 32]
            || self.initial_device.0 == [0; 32]
            || self.recovery_members.is_empty()
            || self.recovery_members.len() > MAX_RECOVERY_MEMBERS
            || self.recovery_threshold == 0
            || usize::from(self.recovery_threshold) > self.recovery_members.len()
            || self.initial_device_expires_at_unix <= now_unix
            || self.initial_device_capabilities.is_empty()
            || self.initial_device_capabilities.len() > MAX_DEVICE_CAPABILITIES
        {
            return Err(ProtocolError::InvalidAccountRegistration);
        }
        self.controller.validate()?;
        self.initial_device_key.validate()?;
        if self
            .recovery_members
            .iter()
            .any(|key| key.validate().is_err())
            || self
                .recovery_members
                .iter()
                .any(|key| key.key_id == self.controller.key_id)
            || self.initial_device_key.key_id == self.controller.key_id
            || self
                .recovery_members
                .iter()
                .any(|key| key.key_id == self.initial_device_key.key_id)
            || self
                .recovery_members
                .windows(2)
                .any(|pair| pair[0].key_id >= pair[1].key_id)
            || self
                .initial_device_capabilities
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
            || self.initial_device_capabilities.iter().any(|capability| {
                capability.is_empty()
                    || capability.len() > MAX_CAPABILITY_BYTES
                    || capability.chars().any(char::is_control)
            })
        {
            return Err(ProtocolError::AccountRegistrationBinding);
        }
        let bytes = self.signed_bytes()?;
        if bytes.len() > MAX_REGISTRATION_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        Ok(())
    }
}

impl AccountRegistrationProof {
    pub fn verify(&self, now_unix: u64) -> Result<[u8; 32], ProtocolError> {
        self.subject.validate_shape(now_unix)?;
        let bytes = self.subject.signed_bytes()?;
        verify_ed25519(
            self.subject.controller.public_key,
            &self.controller_signature,
            &bytes,
            ProtocolError::AccountRegistrationSignature,
        )?;
        if self.recovery_signatures.len() != self.subject.recovery_members.len() {
            return Err(ProtocolError::InvalidAccountRegistration);
        }
        for (member, proof) in self
            .subject
            .recovery_members
            .iter()
            .zip(&self.recovery_signatures)
        {
            if member.key_id != proof.key_id {
                return Err(ProtocolError::AccountRegistrationBinding);
            }
            verify_ed25519(
                member.public_key,
                &proof.signature,
                &bytes,
                ProtocolError::AccountRegistrationSignature,
            )?;
        }
        verify_ed25519(
            self.subject.initial_device_key.public_key,
            &self.initial_device_signature,
            &bytes,
            ProtocolError::AccountRegistrationSignature,
        )?;
        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGrantSubject {
    pub domain: DomainId,
    pub account: AccountId,
    pub operation: OperationId,
    pub expected_control_epoch: u64,
    pub expected_account_revision: u64,
    pub device: DeviceId,
    pub device_key: KeyBinding,
    pub capabilities: Vec<String>,
    pub expires_at_unix: u64,
}

impl DeviceGrantSubject {
    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut encoder = minicbor::Encoder::new(Vec::new());
            encoder
                .array(11)?
                .str(DEVICE_ENROLLMENT_PROFILE)?
                .bytes(&self.domain.0)?
                .bytes(&self.account.0)?
                .bytes(&self.operation.0)?
                .u64(self.expected_control_epoch)?
                .u64(self.expected_account_revision)?
                .bytes(&self.device.0)?
                .bytes(&self.device_key.key_id.0)?
                .bytes(&self.device_key.public_key)?
                .array(self.capabilities.len() as u64)?;
            for capability in &self.capabilities {
                encoder.str(capability)?;
            }
            encoder.u64(self.expires_at_unix)?;
            Ok(encoder.into_writer())
        };
        encode().map_err(|_| ProtocolError::Encoding)
    }

    pub fn validate_shape(&self, now_unix: u64) -> Result<(), ProtocolError> {
        if self.domain.0 == [0; 32]
            || self.account.0 == [0; 32]
            || self.operation.0 == [0; 16]
            || self.device.0 == [0; 32]
            || self.expires_at_unix <= now_unix
            || self.capabilities.is_empty()
            || self.capabilities.len() > MAX_DEVICE_CAPABILITIES
        {
            return Err(ProtocolError::InvalidDeviceEnrollment);
        }
        self.device_key
            .validate()
            .map_err(|_| ProtocolError::DeviceEnrollmentBinding)?;
        if self
            .capabilities
            .windows(2)
            .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
            || self.capabilities.iter().any(|capability| {
                capability.is_empty()
                    || capability.len() > MAX_CAPABILITY_BYTES
                    || capability.chars().any(char::is_control)
            })
        {
            return Err(ProtocolError::InvalidDeviceEnrollment);
        }
        let bytes = self.signed_bytes()?;
        if bytes.len() > MAX_REGISTRATION_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAuthorityProof {
    pub key_id: IdentityId,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DeviceAuthorityProof {
    Controller {
        signature: Vec<u8>,
    },
    Recovery {
        signatures: Vec<RecoveryAuthorityProof>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEnrollmentProof {
    pub subject: DeviceGrantSubject,
    pub authority: DeviceAuthorityProof,
    pub new_device_signature: Vec<u8>,
}

/// State selected by the account's committed revision for a device grant.
/// The caller must source this value from the replicated account snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceEnrollmentContext {
    pub domain: DomainId,
    pub account: AccountId,
    pub control_epoch: u64,
    pub account_revision: u64,
    pub controller: KeyBinding,
    pub recovery: RecoveryPolicy,
    pub recovery_keys: Vec<KeyBinding>,
}

impl DeviceEnrollmentProof {
    /// Checks subject scope and versions against one committed snapshot before
    /// evaluating controller/recovery authority and device proof of possession.
    /// The caller remains responsible for obtaining the snapshot from the
    /// replicated account-control state machine and applying domain policy.
    pub fn verify(
        &self,
        current: &DeviceEnrollmentContext,
        now_unix: u64,
    ) -> Result<[u8; 32], ProtocolError> {
        self.subject.validate_shape(now_unix)?;
        if self.subject.domain != current.domain || self.subject.account != current.account {
            return Err(ProtocolError::DeviceEnrollmentBinding);
        }
        if self.subject.expected_control_epoch != current.control_epoch {
            return Err(ProtocolError::DeviceEnrollmentStaleEpoch);
        }
        if self.subject.expected_account_revision != current.account_revision {
            return Err(ProtocolError::DeviceEnrollmentStaleRevision);
        }
        current
            .controller
            .validate()
            .map_err(|_| ProtocolError::DeviceEnrollmentBinding)?;
        current
            .recovery
            .validate()
            .map_err(|_| ProtocolError::DeviceEnrollmentBinding)?;
        let recovery_keys: std::collections::BTreeMap<_, _> = current
            .recovery_keys
            .iter()
            .map(|binding| {
                binding
                    .validate()
                    .map_err(|_| ProtocolError::DeviceEnrollmentBinding)?;
                Ok((binding.key_id, *binding))
            })
            .collect::<Result<_, ProtocolError>>()?;
        if current
            .recovery
            .members
            .contains(&current.controller.key_id)
            || recovery_keys.len() != current.recovery_keys.len()
            || recovery_keys
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                != current.recovery.members
            || self.subject.device_key.key_id == current.controller.key_id
            || current
                .recovery
                .members
                .contains(&self.subject.device_key.key_id)
        {
            return Err(ProtocolError::DeviceEnrollmentBinding);
        }
        let bytes = self.subject.signed_bytes()?;
        match &self.authority {
            DeviceAuthorityProof::Controller { signature } => verify_ed25519(
                current.controller.public_key,
                signature,
                &bytes,
                ProtocolError::DeviceEnrollmentSignature,
            )?,
            DeviceAuthorityProof::Recovery { signatures } => {
                if signatures.len() < usize::from(current.recovery.threshold)
                    || signatures
                        .windows(2)
                        .any(|pair| pair[0].key_id >= pair[1].key_id)
                {
                    return Err(ProtocolError::DeviceEnrollmentBinding);
                }
                let mut used = std::collections::BTreeSet::new();
                for proof in signatures {
                    if !used.insert(proof.key_id)
                        || !current.recovery.members.contains(&proof.key_id)
                    {
                        return Err(ProtocolError::DeviceEnrollmentBinding);
                    }
                    let binding = recovery_keys
                        .get(&proof.key_id)
                        .ok_or(ProtocolError::DeviceEnrollmentBinding)?;
                    verify_ed25519(
                        binding.public_key,
                        &proof.signature,
                        &bytes,
                        ProtocolError::DeviceEnrollmentSignature,
                    )?;
                }
            }
        }
        verify_ed25519(
            self.subject.device_key.public_key,
            &self.new_device_signature,
            &bytes,
            ProtocolError::DeviceEnrollmentSignature,
        )?;
        Ok(Sha256::digest(bytes).into())
    }
}

fn verify_ed25519(
    public_key: [u8; 32],
    signature: &[u8],
    bytes: &[u8],
    error: ProtocolError,
) -> Result<(), ProtocolError> {
    if public_key == [0; 32] || signature.len() != 64 || signature.iter().all(|byte| *byte == 0) {
        return Err(error);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(bytes, signature)
        .map_err(|_| error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vector(name: &str) -> Value {
        let text = match name {
            "registration" => {
                include_str!("../../../specs/identity/account-onboarding-v1-vectors.json")
            }
            "device" => include_str!("../../../specs/identity/device-enrollment-v1-vectors.json"),
            _ => unreachable!(),
        };
        serde_json::from_str(text).unwrap()
    }

    fn hex_bytes(value: &Value) -> Vec<u8> {
        let text = value.as_str().expect("hex string");
        assert_eq!(text.len() % 2, 0);
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let nibble = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => panic!("invalid hex"),
                };
                nibble(pair[0]) * 16 + nibble(pair[1])
            })
            .collect()
    }

    fn fixed<const N: usize>(value: &Value) -> [u8; N] {
        hex_bytes(value).try_into().expect("fixed-width hex")
    }

    fn key(value: &Value) -> KeyBinding {
        KeyBinding {
            key_id: IdentityId(fixed(&value["key_id"])),
            public_key: fixed(&value["public_key"]),
        }
    }

    fn registration_case() -> (AccountRegistrationProof, String) {
        let case = &vector("registration")["cases"][0];
        let subject = &case["subject"];
        let recovery_members: Vec<KeyBinding> = subject["recovery_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(key)
            .collect();
        let signatures = &case["proofs"]["recovery_signatures_hex"];
        let recovery_signatures = recovery_members
            .iter()
            .map(|member| {
                let key_text = member
                    .key_id
                    .0
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                RecoveryProof {
                    key_id: member.key_id,
                    signature: hex_bytes(&signatures[&key_text]),
                }
            })
            .collect();
        let proof = AccountRegistrationProof {
            subject: AccountRegistrationSubject {
                domain: DomainId(fixed(&subject["domain_id"])),
                operation: OperationId(fixed(&subject["operation_id"])),
                account: AccountId(fixed(&subject["account_id"])),
                expected_policy_epoch: subject["expected_policy_epoch"].as_u64().unwrap(),
                admission_policy_digest: fixed(&subject["admission_policy_digest"]),
                controller: KeyBinding {
                    key_id: IdentityId(fixed(&subject["controller_key_id"])),
                    public_key: fixed(&subject["controller_public_key"]),
                },
                recovery_threshold: subject["recovery_threshold"].as_u64().unwrap() as u8,
                recovery_members,
                initial_device: DeviceId(fixed(&subject["initial_device_id"])),
                initial_device_key: KeyBinding {
                    key_id: IdentityId(fixed(&subject["initial_device_key_id"])),
                    public_key: fixed(&subject["initial_device_public_key"]),
                },
                initial_device_capabilities: subject["initial_device_capabilities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect(),
                initial_device_expires_at_unix: subject["initial_device_expires_at_unix"]
                    .as_u64()
                    .unwrap(),
            },
            controller_signature: hex_bytes(&case["proofs"]["controller_signature_hex"]),
            recovery_signatures,
            initial_device_signature: hex_bytes(&case["proofs"]["initial_device_signature_hex"]),
        };
        (
            proof,
            case["canonical_cbor_hex"].as_str().unwrap().to_owned(),
        )
    }

    fn device_case(index: usize) -> (DeviceEnrollmentProof, DeviceEnrollmentContext, String) {
        let case = &vector("device")["cases"][index];
        let subject = &case["subject"];
        let context = &case["account_context"];
        let controller =
            KeyBinding::from_ed25519(fixed(&context["controller_public_key"])).unwrap();
        let recovery_keys: Vec<KeyBinding> = context["recovery_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(key)
            .collect();
        let recovery = RecoveryPolicy {
            threshold: context["recovery_threshold"].as_u64().unwrap() as u8,
            members: recovery_keys.iter().map(|binding| binding.key_id).collect(),
        };
        let signatures = &case["proofs"]["recovery_signatures_hex"];
        let recovery_proofs: Vec<RecoveryAuthorityProof> = recovery_keys
            .iter()
            .filter_map(|binding| {
                let key_text = binding
                    .key_id
                    .0
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                signatures
                    .get(&key_text)
                    .map(|signature| RecoveryAuthorityProof {
                        key_id: binding.key_id,
                        signature: hex_bytes(signature),
                    })
            })
            .collect();
        let authority = if let Some(signature) = case["proofs"]["controller_signature_hex"].as_str()
        {
            DeviceAuthorityProof::Controller {
                signature: hex_bytes(&Value::String(signature.to_owned())),
            }
        } else {
            DeviceAuthorityProof::Recovery {
                signatures: recovery_proofs,
            }
        };
        let proof = DeviceEnrollmentProof {
            subject: DeviceGrantSubject {
                domain: DomainId(fixed(&subject["domain_id"])),
                account: AccountId(fixed(&subject["account_id"])),
                operation: OperationId(fixed(&subject["operation_id"])),
                expected_control_epoch: subject["expected_control_epoch"].as_u64().unwrap(),
                expected_account_revision: subject["expected_account_revision"].as_u64().unwrap(),
                device: DeviceId(fixed(&subject["device_id"])),
                device_key: KeyBinding {
                    key_id: IdentityId(fixed(&subject["device_key_id"])),
                    public_key: fixed(&subject["device_public_key"]),
                },
                capabilities: subject["capabilities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect(),
                expires_at_unix: subject["expires_at_unix"].as_u64().unwrap(),
            },
            authority,
            new_device_signature: hex_bytes(&case["proofs"]["new_device_signature_hex"]),
        };
        let committed = DeviceEnrollmentContext {
            domain: DomainId(fixed(&context["current_domain_id"])),
            account: AccountId(fixed(&context["current_account_id"])),
            control_epoch: context["current_control_epoch"].as_u64().unwrap(),
            account_revision: context["current_account_revision"].as_u64().unwrap(),
            controller,
            recovery,
            recovery_keys,
        };
        (
            proof,
            committed,
            case["canonical_cbor_hex"].as_str().unwrap().to_owned(),
        )
    }

    #[test]
    fn registration_vector_matches_canonical_cbor_and_all_possession_proofs() {
        let (proof, expected_bytes) = registration_case();
        assert_eq!(
            proof
                .subject
                .signed_bytes()
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            expected_bytes
        );
        let digest = proof.verify(1_900_000_000).unwrap();
        assert_eq!(
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            vector("registration")["cases"][0]["request_digest_sha256"]
                .as_str()
                .unwrap()
        );
    }

    #[test]
    fn registration_rejects_changed_domain_bad_key_binding_and_missing_guardian() {
        let (mut proof, _) = registration_case();
        proof.subject.domain = DomainId([0xee; 32]);
        assert_eq!(
            proof.verify(1_900_000_000),
            Err(ProtocolError::AccountRegistrationSignature)
        );
        let (mut proof, _) = registration_case();
        proof.subject.controller.key_id = IdentityId([0x01; 32]);
        assert_eq!(
            proof.verify(1_900_000_000),
            Err(ProtocolError::AccountRegistrationBinding)
        );
        let (mut proof, _) = registration_case();
        proof.recovery_signatures.pop();
        assert_eq!(
            proof.verify(1_900_000_000),
            Err(ProtocolError::InvalidAccountRegistration)
        );
    }

    #[test]
    fn device_controller_and_threshold_recovery_vectors_verify() {
        for index in 0..2 {
            let (proof, context, expected_bytes) = device_case(index);
            assert_eq!(
                proof
                    .subject
                    .signed_bytes()
                    .unwrap()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                expected_bytes
            );
            let digest = proof.verify(&context, 1_900_000_000).unwrap();
            let vectors = vector("device");
            let expected = vectors["cases"][index]["request_digest_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                expected
            );
        }
    }

    #[test]
    fn device_enrollment_rejects_altered_scope_missing_device_possession_and_stale_expiry() {
        let (mut proof, context, _) = device_case(0);
        proof.subject.account = AccountId([0xef; 32]);
        assert_eq!(
            proof.verify(&context, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentBinding)
        );
        let (mut proof, context, _) = device_case(0);
        proof.new_device_signature.fill(0);
        assert_eq!(
            proof.verify(&context, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentSignature)
        );
        let (proof, context, _) = device_case(0);
        assert_eq!(
            proof.verify(&context, proof.subject.expires_at_unix),
            Err(ProtocolError::InvalidDeviceEnrollment)
        );
    }

    #[test]
    fn device_enrollment_requires_exact_committed_scope_and_versions() {
        let (proof, context, _) = device_case(0);
        let mut stale_epoch = context.clone();
        stale_epoch.control_epoch -= 1;
        assert_eq!(
            proof.verify(&stale_epoch, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentStaleEpoch)
        );
        let mut stale_revision = context.clone();
        stale_revision.account_revision -= 1;
        assert_eq!(
            proof.verify(&stale_revision, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentStaleRevision)
        );
        let mut wrong_domain = context.clone();
        wrong_domain.domain = DomainId([0xdd; 32]);
        assert_eq!(
            proof.verify(&wrong_domain, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentBinding)
        );

        let mut overlapping_authority = context.clone();
        overlapping_authority
            .recovery
            .members
            .insert(context.controller.key_id);
        overlapping_authority.recovery_keys.push(context.controller);
        assert_eq!(
            proof.verify(&overlapping_authority, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentBinding)
        );
    }

    #[test]
    fn registration_and_enrollment_device_keys_are_distinct_from_authorities() {
        let (mut registration, _) = registration_case();
        registration.subject.initial_device_key = registration.subject.controller;
        assert_eq!(
            registration.verify(1_900_000_000),
            Err(ProtocolError::AccountRegistrationBinding)
        );

        let (mut enrollment, context, _) = device_case(0);
        enrollment.subject.device_key = context.controller;
        assert_eq!(
            enrollment.verify(&context, 1_900_000_000),
            Err(ProtocolError::DeviceEnrollmentBinding)
        );
    }

    #[test]
    fn key_id_matches_the_profile_vector_rule() {
        let (proof, _) = registration_case();
        assert_eq!(
            derive_key_id(proof.subject.controller.public_key),
            proof.subject.controller.key_id
        );
    }
}
