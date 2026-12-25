//! Opt-in local export of selected *unresolved* references. The only plaintext
//! metadata is a version tag, random nonce and length. No rights proofs, asset
//! details, enrollment secrets, journal or controller capability are copied.
//! A consuming domain must fetch new evidence before admitting any action.
use super::{Approval, ControlVerifier, Denied, Purpose, Source, VerifiedControl};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ring::digest::{digest, SHA256};
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    vault::VaultIndex,
    IdentityId,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"WRPVREF1";
const NONCE: usize = 24;
const TAG: usize = 16;
const WIDTH: usize = 80;
const OVERHEAD: usize = MAGIC.len() + NONCE + TAG;
pub const MAX_REFERENCES: usize = 64;

/// A link only. No representation of active status, receipt, key or balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    pub domain: DomainId,
    pub instance: AssetInstanceId,
    pub generation: u64,
    pub minimum_revision: u64,
}

fn ordered(refs: &[Reference]) -> bool {
    (1..=MAX_REFERENCES).contains(&refs.len())
        && refs.iter().all(|r| {
            r.domain.0 != [0; 32]
                && r.instance.0 != [0; 32]
                && r.generation > 0
                && r.minimum_revision > 0
        })
        && refs
            .windows(2)
            .all(|p| (p[0].domain, p[0].instance) < (p[1].domain, p[1].instance))
}

fn encode(refs: &[Reference]) -> Result<Zeroizing<Vec<u8>>, Denied> {
    if !ordered(refs) {
        return Err(Denied::Invalid);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(refs.len() * WIDTH));
    for r in refs {
        data.extend(r.domain.0);
        data.extend(r.instance.0);
        data.extend(r.generation.to_be_bytes());
        data.extend(r.minimum_revision.to_be_bytes());
    }
    Ok(data)
}

fn commitment(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 size")
}

/// Calculate these during explicit user review, before issuing an approval.
pub fn export_purpose(refs: &[Reference]) -> Result<Purpose, Denied> {
    Ok(Purpose::ExportReferences(commitment(&encode(refs)?)))
}
pub fn import_purpose(blob: &[u8]) -> Result<Purpose, Denied> {
    if !blob.starts_with(MAGIC)
        || !(OVERHEAD + WIDTH..=OVERHEAD + WIDTH * MAX_REFERENCES).contains(&blob.len())
        || !(blob.len() - OVERHEAD).is_multiple_of(WIDTH)
    {
        return Err(Denied::Invalid);
    }
    Ok(Purpose::ImportReferences(commitment(blob)))
}

fn context(current: &VerifiedControl<'_>, recipient: IdentityId) -> Vec<u8> {
    let mut aad = MAGIC.to_vec();
    aad.extend(current.subject.authority.domain);
    aad.extend(current.subject.account.0);
    aad.extend(recipient.0);
    aad
}

/// Dedicated random recovery key held by the user's protected key store.
/// Never accept passwords, raw key files from peers or a key inside the blob.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);
impl RecoveryKey {
    pub fn from_keystore(key: Zeroizing<[u8; 32]>) -> Option<Self> {
        (*key != [0; 32]).then_some(Self(key))
    }
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }
}

impl ControlVerifier {
    pub fn export_vault(
        &mut self,
        source: &dyn Source,
        approval: Approval<'_>,
        vault: &VaultIndex,
        selected: &[Reference],
        key: &RecoveryKey,
    ) -> Result<Vec<u8>, Denied> {
        let current = self.fetch_control(source)?;
        let body = encode(selected)?;
        approval.allow_disclosure(&current, Purpose::ExportReferences(commitment(&body)))?;
        let owner = IdentityId(current.subject.account.0);
        if vault.owner() != Some(owner)
            || vault.validate().is_err()
            || selected.iter().any(|r| {
                vault
                    .usable(r.domain, r.instance, current.at)
                    .is_none_or(|p| {
                        p.beneficiary != owner
                            || p.generation != r.generation
                            || p.source_revision != r.minimum_revision
                    })
            })
        {
            return Err(Denied::Control);
        }
        let mut nonce = [0u8; NONCE];
        getrandom::getrandom(&mut nonce).map_err(|_| Denied::Unavailable)?;
        let aad = context(&current, approval.recipient);
        let cipher = key
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &body,
                    aad: &aad,
                },
            )
            .map_err(|_| Denied::Invalid)?;
        let mut out = MAGIC.to_vec();
        out.extend(nonce);
        out.extend(cipher);
        Ok(out)
    }

    /// Import does not write to the vault or dereference any source. The
    /// caller must resolve links under new, domain-specific read policies.
    pub fn import_vault(
        &mut self,
        source: &dyn Source,
        approval: Approval<'_>,
        blob: &[u8],
        key: &RecoveryKey,
    ) -> Result<Vec<Reference>, Denied> {
        let purpose = import_purpose(blob)?;
        let current = self.fetch_control(source)?;
        approval.allow_disclosure(&current, purpose)?;
        let (raw, cipher) = blob[MAGIC.len()..].split_at(NONCE);
        let nonce: [u8; NONCE] = raw.try_into().map_err(|_| Denied::Invalid)?;
        let aad = context(&current, approval.recipient);
        let data = Zeroizing::new(
            key.cipher()
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: cipher,
                        aad: &aad,
                    },
                )
                .map_err(|_| Denied::Invalid)?,
        );
        let mut refs = Vec::new();
        let (rows, remainder) = data.as_chunks::<WIDTH>();
        if !remainder.is_empty() {
            return Err(Denied::Invalid);
        }
        for row in rows {
            refs.push(Reference {
                domain: DomainId(row[..32].try_into().map_err(|_| Denied::Invalid)?),
                instance: AssetInstanceId(row[32..64].try_into().map_err(|_| Denied::Invalid)?),
                generation: u64::from_be_bytes(
                    row[64..72].try_into().map_err(|_| Denied::Invalid)?,
                ),
                minimum_revision: u64::from_be_bytes(
                    row[72..80].try_into().map_err(|_| Denied::Invalid)?,
                ),
            });
        }
        if !ordered(&refs) {
            return Err(Denied::Invalid);
        }
        Ok(refs)
    }
}
