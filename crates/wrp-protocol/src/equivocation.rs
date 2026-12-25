//! Signed evidence for a replica equivocating at one log boundary.
//!
//! Raft handles crash faults. This profile does not turn Raft into Byzantine
//! consensus. It gives a node a portable, deterministic way to verify and
//! retain two conflicting signed statements, quarantine the member locally,
//! and refuse to use the evidence as a state transition without a governance
//! decision. The evidence can be carried to an operator or arbitration layer.

use minicbor::Encoder;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "wrp.replication.equivocation/1.0.0";
pub const MAX_EVIDENCE: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ReplicaBoundary {
    pub domain: [u8; 32],
    pub member: u64,
    pub term: u64,
    pub index: u64,
    pub configuration: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaStatement {
    pub boundary: ReplicaBoundary,
    pub state_root: [u8; 32],
}

impl ReplicaStatement {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, EvidenceError> {
        if self.boundary.domain == [0; 32]
            || self.boundary.member == 0
            || self.boundary.configuration == [0; 32]
            || self.state_root == [0; 32]
        {
            return Err(EvidenceError::InvalidStatement);
        }
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .array(8)
            .map_err(|_| EvidenceError::Encoding)?
            .str(PROFILE)
            .map_err(|_| EvidenceError::Encoding)?
            .bytes(&self.boundary.domain)
            .map_err(|_| EvidenceError::Encoding)?
            .u64(self.boundary.member)
            .map_err(|_| EvidenceError::Encoding)?
            .u64(self.boundary.term)
            .map_err(|_| EvidenceError::Encoding)?
            .u64(self.boundary.index)
            .map_err(|_| EvidenceError::Encoding)?
            .bytes(&self.boundary.configuration)
            .map_err(|_| EvidenceError::Encoding)?
            .bytes(&self.state_root)
            .map_err(|_| EvidenceError::Encoding)?;
        Ok(encoder.into_writer())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReplicaStatement {
    pub statement: ReplicaStatement,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedReplicaStatement {
    pub fn verify(&self) -> Result<(), EvidenceError> {
        if self.public_key == [0; 32]
            || self.signature.len() != 64
            || self.signature.iter().all(|byte| *byte == 0)
        {
            return Err(EvidenceError::InvalidSignature);
        }
        let bytes = self.statement.signing_bytes()?;
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&bytes, &self.signature)
            .map_err(|_| EvidenceError::InvalidSignature)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquivocationEvidence {
    pub first: SignedReplicaStatement,
    pub second: SignedReplicaStatement,
}

impl EquivocationEvidence {
    pub fn verify(&self) -> Result<(), EvidenceError> {
        self.first.verify()?;
        self.second.verify()?;
        if self.first.public_key != self.second.public_key
            || self.first.statement.boundary != self.second.statement.boundary
            || self.first.statement.state_root == self.second.statement.state_root
        {
            return Err(EvidenceError::NotEquivocation);
        }
        Ok(())
    }

    pub fn evidence_id(&self) -> Result<[u8; 32], EvidenceError> {
        self.verify()?;
        let mut bytes = self.first.statement.signing_bytes()?;
        bytes.extend(self.second.statement.signing_bytes()?);
        bytes.extend(&self.first.signature);
        bytes.extend(&self.second.signature);
        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EvidenceOutcome {
    Recorded,
    Replayed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EvidenceError {
    InvalidStatement,
    InvalidSignature,
    NotEquivocation,
    Encoding,
    Capacity,
}

/// Local evidence retention. Quarantine is fail-closed for this node and is
/// not itself a global membership change. Governance must decide replacement,
/// revocation and any cross-domain consequence.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceStore {
    evidence: BTreeMap<[u8; 32], EquivocationEvidence>,
    quarantined: BTreeSet<u64>,
}

impl EvidenceStore {
    pub fn record(
        &mut self,
        evidence: EquivocationEvidence,
    ) -> Result<EvidenceOutcome, EvidenceError> {
        let id = evidence.evidence_id()?;
        if self.evidence.contains_key(&id) {
            return Ok(EvidenceOutcome::Replayed);
        }
        if self.evidence.len() >= MAX_EVIDENCE {
            return Err(EvidenceError::Capacity);
        }
        self.quarantined
            .insert(evidence.first.statement.boundary.member);
        self.evidence.insert(id, evidence);
        Ok(EvidenceOutcome::Recorded)
    }

    pub fn is_quarantined(&self, member: u64) -> bool {
        self.quarantined.contains(&member)
    }

    pub fn len(&self) -> usize {
        self.evidence.len()
    }

    pub fn is_empty(&self) -> bool {
        self.evidence.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn statement(root: u8) -> ReplicaStatement {
        ReplicaStatement {
            boundary: ReplicaBoundary {
                domain: [1; 32],
                member: 7,
                term: 2,
                index: 19,
                configuration: [3; 32],
            },
            state_root: [root; 32],
        }
    }

    fn signed(key: &Ed25519KeyPair, statement: ReplicaStatement) -> SignedReplicaStatement {
        SignedReplicaStatement {
            signature: key
                .sign(&statement.signing_bytes().unwrap())
                .as_ref()
                .to_vec(),
            public_key: key.public_key().as_ref().try_into().unwrap(),
            statement,
        }
    }

    #[test]
    fn conflicting_signed_roots_quarantine_member_and_replay_is_idempotent() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let evidence = EquivocationEvidence {
            first: signed(&key, statement(4)),
            second: signed(&key, statement(5)),
        };
        let mut store = EvidenceStore::default();
        assert_eq!(
            store.record(evidence.clone()),
            Ok(EvidenceOutcome::Recorded)
        );
        assert!(store.is_quarantined(7));
        assert_eq!(store.record(evidence), Ok(EvidenceOutcome::Replayed));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn forged_or_nonconflicting_evidence_is_rejected_without_mutation() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let first = signed(&key, statement(4));
        let mut forged = signed(&key, statement(5));
        forged.signature[0] ^= 1;
        let mut store = EvidenceStore::default();
        assert_eq!(
            store.record(EquivocationEvidence {
                first: first.clone(),
                second: forged
            }),
            Err(EvidenceError::InvalidSignature)
        );
        assert!(store.is_empty());
        let same = signed(&key, statement(4));
        assert_eq!(
            store.record(EquivocationEvidence {
                first,
                second: same
            }),
            Err(EvidenceError::NotEquivocation)
        );
        assert!(store.is_empty());
    }
}
