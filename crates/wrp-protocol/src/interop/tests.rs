use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;
use wrp_core::transfer::Receipt;

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    let s = v.as_str().unwrap();
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}
fn number(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}
fn side(v: &Value) -> (Domain, Governors, Vec<Signature>) {
    let domain = Domain {
        id: DomainId(fixed(&v["id"])),
        epoch: number(&v["epoch"]),
        configuration: fixed(&v["configuration"]),
        governance: fixed(&v["governance"]),
        rules: fixed(&v["rules"]),
        attestor: fixed(&v["attestor"]),
    };
    let keys = v["governor_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(fixed)
        .collect::<Vec<_>>();
    let governors = Governors::new(&keys, v["threshold"].as_u64().unwrap() as usize).unwrap();
    let signatures = v["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Signature {
            key: fixed(&s["key"]),
            proof: fixed(&s["signature"]),
        })
        .collect();
    (domain, governors, signatures)
}

struct Fixture {
    terms: Terms,
    source: Governors,
    target: Governors,
    left: Vec<Signature>,
    right: Vec<Signature>,
}
impl Fixture {
    fn load(i: usize) -> Self {
        let rows: Value = serde_json::from_str(include_str!(
            "../../../../specs/architecture/bilateral-transfer-v1-candidate-vectors.json"
        ))
        .unwrap();
        assert_eq!(rows["profile"], PROFILE);
        let v = &rows["vectors"][i];
        let (a, source, left) = side(&v["source"]);
        let (b, target, right) = side(&v["target"]);
        let terms = Terms {
            domains: Pair {
                source: a,
                target: b,
            },
            transfer: OperationId(fixed(&v["transfer"])),
            asset: AssetInstanceId(fixed(&v["asset"])),
            generation: number(&v["generation"]),
            beneficiary: IdentityId(fixed(&v["beneficiary"])),
            object: fixed(&v["object"]),
            mapping: fixed(&v["mapping"]),
            permissions: fixed(&v["permissions"]),
            remedy: fixed(&v["remedy"]),
            not_before: number(&v["not_before"]),
            expires: number(&v["expires"]),
        };
        assert_eq!(terms.commitment().unwrap(), fixed(&v["commitment"]));
        Self {
            terms,
            source,
            target,
            left,
            right,
        }
    }
    fn enrollment(&self) -> Enrollment<'_> {
        Enrollment {
            local_view: self.terms.domains,
            source: &self.source,
            target: &self.target,
        }
    }
    fn review(&self) -> Agreement {
        Agreement::review(&self.enrollment(), self.terms, &self.left, &self.right).unwrap()
    }
}

// Deterministic synthetic attestors only. Their private input is never used
// outside the test profile. The public vectors contain only verification data.
fn signed(receipt: Receipt) -> SignedTransferReceipt {
    let label = if receipt.domain == receipt.contract.source {
        43
    } else {
        53
    };
    let key = Ed25519KeyPair::from_seed_unchecked(&[label; 32]).unwrap();
    let mut proof = SignedTransferReceipt {
        signer_domain: receipt.domain,
        receipt,
        checkpoint: [24; 32],
        public_key: key.public_key().as_ref().try_into().unwrap(),
        signature: Vec::new(),
    };
    proof.signature = key.sign(&proof.signed_bytes().unwrap()).as_ref().to_vec();
    proof
}

#[test]
fn independent_bilateral_vectors_bind_both_current_governances_and_all_terms() {
    for i in [0, 1] {
        let f = Fixture::load(i);
        let a = f.review();
        assert_eq!(a.contract().terms, f.terms.commitment().unwrap());
        let pair = f.terms.domains;
        assert!(a.lock(pair, f.terms.not_before).is_ok());
        assert_eq!(a.lock(pair, f.terms.not_before - 1), Err(Error::Window));
        assert_eq!(a.lock(pair, f.terms.expires), Err(Error::Window));
        let mut rotated = pair;
        rotated.target.epoch += 1;
        assert_eq!(a.lock(rotated, f.terms.not_before), Err(Error::Binding));
        let e = f.enrollment();
        for n in 0..10 {
            let mut terms = f.terms;
            match n {
                0 => terms.asset = AssetInstanceId([77; 32]),
                1 => terms.generation = 3,
                2 => terms.mapping = [88; 32],
                3 => terms.object = [14; 32],
                4 => terms.remedy = [15; 32],
                5 => terms.permissions = [17; 32],
                6 => terms.beneficiary = IdentityId([88; 32]),
                7 => terms.not_before += 1,
                8 => terms.expires -= 1,
                _ => terms.transfer = OperationId([99; 16]),
            }
            assert_eq!(
                Agreement::review(&e, terms, &f.left, &f.right),
                Err(Error::Approval)
            );
        }
        let mut duplicate = f.right.clone();
        duplicate[1] = duplicate[0].clone();
        for bad in [&f.left[..], &f.right[..1], &duplicate] {
            assert_eq!(
                Agreement::review(&e, f.terms, &f.left, bad),
                Err(Error::Approval)
            );
        }
        let mut unknown = e;
        unknown.source = &f.target;
        assert_eq!(
            Agreement::review(&unknown, f.terms, &f.left, &f.right),
            Err(Error::Binding)
        );
    }
}

#[test]
fn export_requires_live_consent_but_prior_finality_survives_expiry() {
    let f = Fixture::load(0);
    let pair = f.terms.domains;
    let a = f.review();
    let mut left = Transfers::new(pair.source.id);
    let mut right = Transfers::new(pair.target.id);
    let locked = signed(left.apply(a.lock(pair, 100).unwrap()).unwrap());
    assert_eq!(
        a.advance(&left, &locked, [24; 32], Some(pair), 101),
        Err(Error::Binding)
    );
    assert_eq!(
        a.advance(&right, &locked, [25; 32], Some(pair), 101),
        Err(Error::Proof)
    );
    assert_eq!(
        a.advance(&right, &locked, [24; 32], None, 101),
        Err(Error::Binding)
    );
    assert_eq!(
        a.advance(&right, &locked, [24; 32], Some(pair), 3700),
        Err(Error::Window)
    );
    let mut bad = locked.clone();
    bad.signature[5] ^= 1;
    assert_eq!(
        a.advance(&right, &bad, [24; 32], Some(pair), 101),
        Err(Error::Proof)
    );
    let prep = a
        .advance(&right, &locked, [24; 32], Some(pair), 101)
        .unwrap();
    let prepared = signed(right.apply(prep).unwrap());
    let export = a
        .advance(&left, &prepared, [24; 32], Some(pair), 102)
        .unwrap();
    let exported = signed(left.apply(export).unwrap());
    assert_eq!(a.abort(&left), Err(Error::Phase));
    let historical = f.review();
    let activate = historical
        .advance(&right, &exported, [24; 32], None, 4000)
        .unwrap();
    let active = right.apply(activate).unwrap();
    assert_eq!(active.phase, Phase::Active);
    assert_eq!(right.get(f.terms.transfer), Some(&active));
    assert_eq!(
        a.advance(&right, &exported, [24; 32], None, 4001),
        Err(Error::Phase)
    );
    assert_eq!(
        Fixture::load(1)
            .review()
            .advance(&right, &exported, [24; 32], None, 4001),
        Err(Error::Binding)
    );
}

#[test]
fn timeout_never_releases_target_without_a_verified_abort() {
    let f = Fixture::load(1);
    let a = f.review();
    let pair = f.terms.domains;
    let mut left = Transfers::new(pair.source.id);
    let mut right = Transfers::new(pair.target.id);
    let locked = signed(left.apply(a.lock(pair, 101).unwrap()).unwrap());
    let prep = a
        .advance(&right, &locked, [24; 32], Some(pair), 102)
        .unwrap();
    let prepared = signed(right.apply(prep).unwrap());
    assert_eq!(
        a.advance(&left, &prepared, [24; 32], Some(pair), 4000),
        Err(Error::Window)
    );
    assert_eq!(right.pending_finalizations(), 1);
    let abort = a.abort(&left).unwrap();
    let proof = signed(left.apply(abort).unwrap());
    let mut tampered = proof.clone();
    tampered.receipt.phase = Phase::Exported;
    assert_eq!(
        a.advance(&right, &tampered, [24; 32], None, 4000),
        Err(Error::Proof)
    );
    assert_eq!(right.pending_finalizations(), 1);
    let release = a.advance(&right, &proof, [24; 32], None, 4000).unwrap();
    assert_eq!(right.apply(release).unwrap().phase, Phase::Released);
    assert_eq!(right.pending_finalizations(), 0);
    assert!(left.validate().is_ok() && right.validate().is_ok());
}
