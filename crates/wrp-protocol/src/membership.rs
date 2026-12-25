//! Candidate fixed-governor profile. Domain-specific signatures authorize
//! requesting a change, never confirm replication or authorize another domain.
//! Keys are locally enrolled. There is no signer discovery or key replacement.
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_GOVERNORS: usize = 16;
pub const MAX_SEATS: usize = 64;
pub const MAX_WINDOW_SECONDS: u64 = 3600;
pub type PublicKey = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Governors {
    keys: BTreeSet<PublicKey>,
    threshold: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub key: PublicKey,
    pub proof: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub term: u64,
    pub leader: u64,
    pub index: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    Learner(u64),
    Replace { outgoing: u64, incoming: u64 },
    FinishJoint,
}

/// All fields are covered, including the base membership and last applied
/// log IDs. The enrolled policy binds application, fixed peers and genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub reference: [u8; 32],
    pub domain: [u8; 32],
    pub policy: [u8; 32],
    pub epoch: Position,
    pub applied: Position,
    pub voters: Vec<BTreeSet<u64>>,
    pub nodes: BTreeSet<u64>,
    pub edit: Edit,
    pub not_before: u64,
    pub expires: u64,
}

fn seats(out: &mut Vec<u8>, ids: &BTreeSet<u64>) {
    out.push(ids.len() as u8);
    for id in ids {
        out.extend(id.to_be_bytes());
    }
}

impl Statement {
    /// Fixed fields, explicit count prefixes, ascending seats and unsigned
    /// big-endian integers. No JSON serialization participates in signing.
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if [self.reference, self.domain, self.policy].contains(&[0; 32])
            || !(3..=MAX_SEATS).contains(&self.nodes.len())
            || self.nodes.contains(&0)
            || !(1..=2).contains(&self.voters.len())
            || self
                .voters
                .iter()
                .any(|v| v.len() < 3 || v.len() > MAX_SEATS || !v.is_subset(&self.nodes))
            || self.epoch.index > self.applied.index
            || self.epoch.term > self.applied.term
            || (self.epoch.index == self.applied.index && self.epoch != self.applied)
            || self.not_before >= self.expires
            || self.expires - self.not_before > MAX_WINDOW_SECONDS
        {
            return None;
        }
        let mut out = b"wrp-managed-seats-approval/1-candidate\0".to_vec();
        out.extend(self.domain);
        out.extend(self.policy);
        out.extend(self.reference);
        for boundary in [self.epoch, self.applied] {
            for field in [boundary.term, boundary.leader, boundary.index] {
                out.extend(field.to_be_bytes());
            }
        }
        seats(&mut out, &self.nodes);
        out.push(self.voters.len() as u8);
        for group in &self.voters {
            seats(&mut out, group);
        }
        match self.edit {
            Edit::Learner(id)
                if id != 0
                    && self.voters.len() == 1
                    && self.nodes.len() < MAX_SEATS
                    && !self.nodes.contains(&id) =>
            {
                out.push(1);
                out.extend(id.to_be_bytes());
            }
            Edit::Replace { outgoing, incoming }
                if self.voters.len() == 1
                    && self.voters[0].contains(&outgoing)
                    && self.nodes.contains(&incoming)
                    && !self.voters[0].contains(&incoming) =>
            {
                out.push(2);
                out.extend(outgoing.to_be_bytes());
                out.extend(incoming.to_be_bytes());
            }
            Edit::FinishJoint
                if self.voters.len() == 2
                    && self.voters[0].difference(&self.voters[1]).count() == 1
                    && self.voters[1].difference(&self.voters[0]).count() == 1 =>
            {
                out.push(3)
            }
            _ => return None,
        }
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        Some(out)
    }
}

impl Governors {
    /// At least three distinct local enrollments. No threshold below an
    /// absolute majority and no duplicate key counted under another name.
    pub fn new(keys: &[PublicKey], threshold: usize) -> Option<Self> {
        if !(3..=MAX_GOVERNORS).contains(&keys.len())
            || threshold <= keys.len() / 2
            || threshold > keys.len()
            || keys.contains(&[0; 32])
        {
            return None;
        }
        let unique: BTreeSet<_> = keys.iter().copied().collect();
        (keys.len() == unique.len()).then_some(Self {
            keys: unique,
            threshold,
        })
    }

    pub fn commitment(&self) -> [u8; 32] {
        let mut d = Sha256::new();
        d.update(b"wrp-managed-governors/1-candidate\0");
        d.update([self.threshold as u8, self.keys.len() as u8]);
        for k in &self.keys {
            d.update(k);
        }
        d.finalize().into()
    }

    /// The caller supplies trusted time and must bind the policy and domain
    /// to its actual group, then compare both log IDs inside the Raft core.
    pub fn verify(&self, message: &Statement, signatures: &[Signature], now: u64) -> bool {
        if now < message.not_before
            || now >= message.expires
            || !(self.threshold..=self.keys.len()).contains(&signatures.len())
        {
            return false;
        }
        let Some(bytes) = message.signing_bytes() else {
            return false;
        };
        self.verify_approvals(&bytes, signatures)
    }

    /// The caller is a protocol profile with its own fixed domain separator.
    pub(crate) fn verify_approvals(&self, bytes: &[u8], signatures: &[Signature]) -> bool {
        if !(self.threshold..=self.keys.len()).contains(&signatures.len()) {
            return false;
        }
        let mut seen = BTreeSet::new();
        signatures.iter().all(|s| {
            self.keys.contains(&s.key)
                && seen.insert(s.key)
                && UnparsedPublicKey::new(&ED25519, s.key)
                    .verify(bytes, &s.proof)
                    .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn sample() -> Statement {
        let position = Position {
            term: 9,
            leader: 3,
            index: 26,
        };
        Statement {
            domain: [1; 32],
            policy: [2; 32],
            reference: [3; 32],
            epoch: position,
            applied: Position {
                index: 27,
                ..position
            },
            voters: vec![[1, 2, 3].into()],
            nodes: [1, 2, 3, 4].into(),
            edit: Edit::Replace {
                outgoing: 2,
                incoming: 4,
            },
            not_before: 10,
            expires: 100,
        }
    }

    #[test]
    fn majority_is_distinct_enrolled_current_and_bound_to_the_complete_change() {
        let keys: Vec<_> = (1..=4)
            .map(|i| Ed25519KeyPair::from_seed_unchecked(&[i; 32]).unwrap())
            .collect();
        let ids: Vec<PublicKey> = keys
            .iter()
            .map(|k| k.public_key().as_ref().try_into().unwrap())
            .collect();
        let group = Governors::new(&ids[..3], 2).unwrap();
        assert!(Governors::new(&ids[..3], 1).is_none());
        assert!(Governors::new(&ids, 2).is_none());
        assert!(Governors::new(&[ids[0], ids[0], ids[2]], 2).is_none());
        assert_eq!(
            group.commitment(),
            Governors::new(&[ids[2], ids[0], ids[1]], 2)
                .unwrap()
                .commitment()
        );
        let m = sample();
        let signed: Vec<_> = keys
            .iter()
            .zip(&ids)
            .map(|(key, id)| Signature {
                key: *id,
                proof: key
                    .sign(&m.signing_bytes().unwrap())
                    .as_ref()
                    .try_into()
                    .unwrap(),
            })
            .collect();
        assert!(group.verify(&m, &signed[..2], 10));
        assert!(group.verify(&m, &signed[..3], 99));
        assert!(!group.verify(&m, &signed[..2], 9));
        assert!(!group.verify(&m, &signed[..2], 100));
        assert!(!group.verify(&m, &signed[..1], 15));
        assert!(!group.verify(&m, &[signed[0].clone(), signed[0].clone()], 15));
        assert!(!group.verify(&m, &signed[2..], 15));
        for i in 0..11 {
            let mut changed = m.clone();
            match i {
                0 => changed.domain[0] += 1,
                1 => changed.policy[0] += 1,
                2 => changed.reference[0] += 1,
                3 => changed.epoch.term -= 1,
                4 => changed.applied.index += 1,
                5 => {
                    changed.nodes.insert(5);
                }
                6 => changed.voters[0] = [2, 3, 4].into(),
                7 => {
                    changed.edit = Edit::Replace {
                        outgoing: 3,
                        incoming: 4,
                    }
                }
                8 => changed.not_before -= 1,
                9 => changed.expires += 1,
                _ => changed.applied.leader += 1,
            }
            assert!(!group.verify(&changed, &signed[..2], 20));
        }
    }

    fn bytes<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn published_seat_vectors_match_signatures_and_full_width_identifiers() {
        use serde_json::Value;
        let doc: Value = serde_json::from_slice(include_bytes!(
            "../../../specs/architecture/managed-seats-v1-candidate-vectors.json"
        ))
        .unwrap();
        assert_eq!(doc["profile"], "wrp-managed-seats-approval/1-candidate");
        let keys: Vec<PublicKey> = doc["governor_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| bytes(k.as_str().unwrap()))
            .collect();
        let authority = Governors::new(&keys, doc["threshold"].as_u64().unwrap() as usize).unwrap();
        assert_eq!(
            authority.commitment(),
            bytes::<32>(doc["governor_commitment"].as_str().unwrap())
        );
        let uint = |v: &Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let log = |v: &Value| Position {
            term: uint(&v[0]),
            leader: uint(&v[1]),
            index: uint(&v[2]),
        };
        let group = |v: &Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(uint)
                .collect::<BTreeSet<_>>()
        };
        let fixtures = doc["vectors"].as_array().unwrap();
        assert_eq!(fixtures.len(), 3);
        for case in fixtures {
            let args = &case["arguments"];
            let edit = match case["edit"].as_str().unwrap() {
                "learner" => Edit::Learner(uint(&args[0])),
                "replace" => Edit::Replace {
                    outgoing: uint(&args[0]),
                    incoming: uint(&args[1]),
                },
                "finish_joint" => Edit::FinishJoint,
                _ => panic!(),
            };
            let m = Statement {
                domain: bytes(case["domain"].as_str().unwrap()),
                policy: bytes(case["policy"].as_str().unwrap()),
                reference: bytes(case["reference"].as_str().unwrap()),
                epoch: log(&case["epoch"]),
                applied: log(&case["applied"]),
                voters: case["voters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(group)
                    .collect(),
                nodes: group(&case["nodes"]),
                edit,
                not_before: uint(&case["window"][0]),
                expires: uint(&case["window"][1]),
            };
            let actual = m
                .signing_bytes()
                .unwrap()
                .iter()
                .fold(String::new(), |mut acc, b| {
                    use std::fmt::Write;
                    write!(acc, "{b:02x}").unwrap();
                    acc
                });
            assert_eq!(actual, case["signing_bytes"]);
            let approved: Vec<_> = case["approvals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| Signature {
                    key: bytes(a["key"].as_str().unwrap()),
                    proof: bytes(a["signature"].as_str().unwrap()),
                })
                .collect();
            assert!(authority.verify(&m, &approved, m.not_before));
            assert!(!authority.verify(&m, &approved, m.expires));
        }
    }
}
