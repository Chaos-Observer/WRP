//! Password-encrypted backup of one MLS device signing key.
//!
//! The fixed experimental profile is specified in `specs/im/device-key-backup.md`.
//! Groups, ratchets, pending operations and message history remain ephemeral.

use super::{DeviceGrant, DeviceKey, Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use mls_rs::crypto::SignatureSecretKey;
use std::{fmt, ops::Range};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"WRPIMKB1";
const ACCOUNT: Range<usize> = 8..40;
const DEVICE: Range<usize> = 40..72;
const ENROLLMENT: Range<usize> = 72..88;
const CONTROL_EPOCH: Range<usize> = 88..96;
const VERIFICATION_KEY: Range<usize> = 96..128;
const SALT: Range<usize> = 128..144;
const NONCE: Range<usize> = 144..156;
const CIPHERTEXT: Range<usize> = 156..236;
const HEADER_LEN: usize = CIPHERTEXT.start;
const SECRET_LEN: usize = 64;
const TAG_LEN: usize = 16;
const MEMORY_KIB: u32 = 65_536;
const ITERATIONS: u32 = 3;
const LANES: u32 = 4;
const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Opt-in `wrp-im-device-key-backup/1` encrypted signing-key export.
/// Its authenticated public header exposes account and device metadata.
#[derive(Clone, Eq, PartialEq)]
pub struct DeviceKeyBackup([u8; CIPHERTEXT.end]);

impl fmt::Debug for DeviceKeyBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyBackup")
            .field("profile", &Self::PROFILE)
            .finish_non_exhaustive()
    }
}

impl DeviceKeyBackup {
    pub const PROFILE: &'static str = "wrp-im-device-key-backup/1";
    pub const BYTE_LEN: usize = CIPHERTEXT.end;

    pub(super) fn seal(
        secret: &SignatureSecretKey,
        public: [u8; 32],
        grant: DeviceGrant,
        passphrase: &[u8],
    ) -> Result<Self> {
        if public != grant.verification_key {
            return Err(Error::Authorization);
        }
        if secret.as_ref().len() != SECRET_LEN {
            return Err(Error::Backup);
        }
        let mut bytes = [0; Self::BYTE_LEN];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[ACCOUNT].copy_from_slice(&grant.account.0);
        bytes[DEVICE].copy_from_slice(&grant.device.0);
        bytes[ENROLLMENT].copy_from_slice(&grant.enrollment.0);
        bytes[CONTROL_EPOCH].copy_from_slice(&grant.epoch.to_be_bytes());
        bytes[VERIFICATION_KEY].copy_from_slice(&public);
        getrandom::getrandom(&mut bytes[SALT]).map_err(|_| Error::Backup)?;
        getrandom::getrandom(&mut bytes[NONCE]).map_err(|_| Error::Backup)?;
        let wrapping_key = derive_wrapping_key(passphrase, &bytes[SALT])?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(wrapping_key.as_ref()).map_err(|_| Error::Backup)?;
        let nonce: [u8; 12] = bytes[NONCE].try_into().map_err(|_| Error::Backup)?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret.as_ref(),
                    aad: &bytes[..HEADER_LEN],
                },
            )
            .map_err(|_| Error::Backup)?;
        if ciphertext.len() != SECRET_LEN + TAG_LEN {
            return Err(Error::Backup);
        }
        bytes[CIPHERTEXT].copy_from_slice(&ciphertext);
        Ok(Self(bytes))
    }

    /// Exact bytes for storage under the user's backup policy. No I/O occurs.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Accept only the fixed v1 size and public field encoding. Parsing does no
    /// password derivation, account authorization or authentication.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::BYTE_LEN] = bytes.try_into().map_err(|_| Error::InvalidMessage)?;
        if &bytes[..MAGIC.len()] != MAGIC
            || [ACCOUNT, DEVICE, ENROLLMENT, VERIFICATION_KEY]
                .iter()
                .any(|range| bytes[range.clone()].iter().all(|byte| *byte == 0))
        {
            return Err(Error::InvalidMessage);
        }
        Ok(Self(bytes))
    }

    /// Restore the signing identity under the caller's current authenticated
    /// grant. The caller must prevent simultaneous use of a copied key.
    /// Groups and original pending operations cannot be recovered here.
    pub fn restore(&self, grant: DeviceGrant, passphrase: &[u8]) -> Result<DeviceKey> {
        if self.0[ACCOUNT] != grant.account.0
            || self.0[DEVICE] != grant.device.0
            || self.0[ENROLLMENT] != grant.enrollment.0
            || self.0[CONTROL_EPOCH] != grant.epoch.to_be_bytes()
            || self.0[VERIFICATION_KEY] != grant.verification_key
        {
            return Err(Error::Authorization);
        }
        let wrapping_key = derive_wrapping_key(passphrase, &self.0[SALT])?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(wrapping_key.as_ref()).map_err(|_| Error::Backup)?;
        let nonce: [u8; 12] = self.0[NONCE].try_into().map_err(|_| Error::Backup)?;
        let clear = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &self.0[CIPHERTEXT],
                        aad: &self.0[..HEADER_LEN],
                    },
                )
                .map_err(|_| Error::InvalidMessage)?,
        );
        if clear.len() != SECRET_LEN {
            return Err(Error::InvalidMessage);
        }
        DeviceKey::from_backup_secret(SignatureSecretKey::new(clear.to_vec()), grant)
    }
}

fn derive_wrapping_key(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES || salt.len() != 16 {
        return Err(Error::Backup);
    }
    let parameters =
        Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32)).map_err(|_| Error::Backup)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters);
    let mut output = Zeroizing::new([0; 32]);
    argon
        .hash_password_into(passphrase, salt, output.as_mut())
        .map_err(|_| Error::Backup)?;
    Ok(output)
}

#[cfg(test)]
mod tests;
