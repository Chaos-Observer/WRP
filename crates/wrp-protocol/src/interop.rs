//! Candidate bilateral terms for the existing source-final transfer profile.
//! Local policy supplies both domain enrollments. Threshold agreement on the
//! rules and authentication of a phase receipt are different checks. Neither
//! substitutes for source inventory control or independent checkpoint finality.
use crate::{
    membership::{Governors, PublicKey, Signature, MAX_WINDOW_SECONDS},
    transfer_proof::{ReceiptTrustAnchor, SignedTransferReceipt, TRANSFER_RECEIPT_PROFILE},
};
use sha2::{Digest, Sha256};
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::{Command, Contract, Phase, Transfers},
    IdentityId, OperationId,
};

pub const PROFILE: &str = "wrp-bilateral-transfer/1-candidate";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Source,
    Target,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Binding,
    Approval,
    Window,
    Phase,
    Proof,
}

/// A local, trusted configuration view. The configuration commitment must bind
/// the exact membership, rules, application and failure model at this epoch.
/// An attestor below authenticates a receipt, not a quorum certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domain {
    pub id: DomainId,
    pub epoch: u64,
    pub configuration: [u8; 32],
    pub governance: [u8; 32],
    pub rules: [u8; 32],
    pub attestor: PublicKey,
}
impl Domain {
    fn valid(self) -> bool {
        self.epoch > 0
            && ![
                self.id.0,
                self.configuration,
                self.governance,
                self.rules,
                self.attestor,
            ]
            .contains(&[0; 32])
    }
    fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.id.0);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.configuration);
        out.extend(self.governance);
        out.extend(self.rules);
        out.extend(self.attestor);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pair {
    pub source: Domain,
    pub target: Domain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Terms {
    pub domains: Pair,
    pub transfer: OperationId,
    pub asset: AssetInstanceId,
    pub generation: u64,
    pub beneficiary: IdentityId,
    /// Both sides agree on the exact object/subtree, permitted transformation,
    /// disclosure and remedy. Unknown or unsupported mappings must be refused
    /// by each local policy before its governors sign.
    pub object: [u8; 32],
    pub mapping: [u8; 32],
    pub permissions: [u8; 32],
    pub remedy: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
}

impl Terms {
    fn body(&self) -> Result<Vec<u8>, Error> {
        let d = self.domains;
        if !d.source.valid()
            || !d.target.valid()
            || d.source.id == d.target.id
            || self.transfer.0 == [0; 16]
            || self.generation == u64::MAX
            || [
                self.asset.0,
                self.beneficiary.0,
                self.object,
                self.mapping,
                self.permissions,
                self.remedy,
            ]
            .contains(&[0; 32])
            || self.not_before == 0
            || self.expires <= self.not_before
            || self.expires - self.not_before > MAX_WINDOW_SECONDS
        {
            return Err(Error::Invalid);
        }
        let mut bytes = Vec::with_capacity(768);
        bytes.extend(PROFILE.as_bytes());
        bytes.push(0);
        bytes.extend(TRANSFER_RECEIPT_PROFILE.as_bytes());
        bytes.push(0);
        d.source.encode(&mut bytes);
        d.target.encode(&mut bytes);
        bytes.extend(self.transfer.0);
        bytes.extend(self.asset.0);
        bytes.extend(self.generation.to_be_bytes());
        bytes.extend(self.beneficiary.0);
        bytes.extend(self.object);
        bytes.extend(self.mapping);
        bytes.extend(self.permissions);
        bytes.extend(self.remedy);
        bytes.extend(self.not_before.to_be_bytes());
        bytes.extend(self.expires.to_be_bytes());
        Ok(bytes)
    }

    /// The same operator may participate in both domains. A signature for
    /// one side cannot be counted for the other even with overlapping keys.
    pub fn signing_bytes(&self, side: Side) -> Result<Vec<u8>, Error> {
        let mut body = self.body()?;
        body.push(match side {
            Side::Source => 1,
            Side::Target => 2,
        });
        Ok(body)
    }
    pub fn commitment(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.body()?).into())
    }
}

/// Both pins are supplied out of band. Never derive them from proposed terms.
pub struct Enrollment<'a> {
    pub local_view: Pair,
    pub source: &'a Governors,
    pub target: &'a Governors,
}

/// Keep both approved records for recovery. On restart review against the
/// pinned historical configuration. A review does not itself admit new work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Agreement {
    terms: Terms,
    contract: Contract,
}

impl Agreement {
    pub fn review(
        enrollment: &Enrollment<'_>,
        terms: Terms,
        source: &[Signature],
        target: &[Signature],
    ) -> Result<Self, Error> {
        let commitment = terms.commitment()?;
        if terms.domains != enrollment.local_view
            || terms.domains.source.governance != enrollment.source.commitment()
            || terms.domains.target.governance != enrollment.target.commitment()
        {
            return Err(Error::Binding);
        }
        if !enrollment
            .source
            .verify_approvals(&terms.signing_bytes(Side::Source)?, source)
            || !enrollment
                .target
                .verify_approvals(&terms.signing_bytes(Side::Target)?, target)
        {
            return Err(Error::Approval);
        }
        let contract = Contract {
            transfer: terms.transfer,
            source: terms.domains.source.id,
            target: terms.domains.target.id,
            asset: terms.asset,
            generation: terms.generation,
            beneficiary: terms.beneficiary,
            terms: commitment,
            source_configuration: terms.domains.source.configuration,
            target_configuration: terms.domains.target.configuration,
        };
        Ok(Self { terms, contract })
    }
    /// Reviewed terms only. A domain must compare its actual object and
    /// transformation against these exact commitments before admission.
    pub fn terms(&self) -> &Terms {
        &self.terms
    }
    pub fn contract(&self) -> &Contract {
        &self.contract
    }
    fn current(&self, current: Option<Pair>, now: u64) -> Result<(), Error> {
        if current != Some(self.terms.domains) {
            return Err(Error::Binding);
        }
        if now < self.terms.not_before || now >= self.terms.expires {
            return Err(Error::Window);
        }
        Ok(())
    }

    /// Start requires both fresh enrollments and an unexpired mandate.
    /// The source must also authorize the actor and reserve inventory.
    pub fn lock(&self, current: Pair, now: u64) -> Result<Command, Error> {
        self.current(Some(current), now)?;
        Ok(Command::Lock(self.contract.clone()))
    }

    /// Host must still independently establish checkpoint finality and admit
    /// the request at the correct domain. A timeout does not prove abortion.
    /// Expiry or a configuration change stops new preparation and export. A
    /// prior source-final decision must remain applicable to the exact pending
    /// target. Failure to establish the historical authority leaves it pending.
    pub fn advance(
        &self,
        local: &Transfers,
        proof: &SignedTransferReceipt,
        checkpoint: [u8; 32],
        current: Option<Pair>,
        now: u64,
    ) -> Result<Command, Error> {
        let r = &proof.receipt;
        if r.contract != self.contract {
            return Err(Error::Binding);
        }
        let pair = self.terms.domains;
        let (sender, receiver, prior) = match r.phase {
            Phase::Locked => (pair.source, pair.target, None),
            Phase::Prepared => (pair.target, pair.source, Some(Phase::Locked)),
            Phase::Exported | Phase::Aborted => (pair.source, pair.target, Some(Phase::Prepared)),
            _ => return Err(Error::Phase),
        };
        if local.domain() != Some(receiver.id) {
            return Err(Error::Binding);
        }
        if matches!(r.phase, Phase::Locked | Phase::Prepared) {
            self.current(current, now)?;
        }
        let anchor = ReceiptTrustAnchor::new(sender.id, sender.configuration, sender.attestor)
            .map_err(|_| Error::Binding)?;
        proof
            .verify(&anchor, checkpoint)
            .map_err(|_| Error::Proof)?;
        let previous = local.get(self.contract.transfer);
        if previous.is_some_and(|p| p.contract != self.contract)
            || previous.map(|p| p.phase) != prior
        {
            return Err(Error::Phase);
        }
        match r.phase {
            Phase::Locked => Ok(Command::Prepare(r.clone())),
            Phase::Prepared => Ok(Command::Export(r.clone())),
            Phase::Exported => Ok(Command::Activate(r.clone())),
            Phase::Aborted => Ok(Command::Release(r.clone())),
            _ => Err(Error::Phase),
        }
    }

    /// The host's own source policy authorizes cancellation. Never unlock
    /// the target without the resulting authenticated source decision.
    pub fn abort(&self, local: &Transfers) -> Result<Command, Error> {
        if local.domain() != Some(self.contract.source)
            || !local
                .get(self.contract.transfer)
                .is_some_and(|p| p.contract == self.contract && p.phase == Phase::Locked)
        {
            return Err(Error::Phase);
        }
        Ok(Command::Abort {
            transfer: self.contract.transfer,
        })
    }
}

#[cfg(test)]
mod tests;
