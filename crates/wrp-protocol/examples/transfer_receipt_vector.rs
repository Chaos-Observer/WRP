//! Public deterministic test keys. Never deploy these keys.
use ring::signature::{Ed25519KeyPair, KeyPair};
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::{Contract, Phase, Receipt},
    IdentityId, OperationId,
};
use wrp_protocol::transfer_proof::{
    ReceiptTrustAnchor, SignedTransferReceipt, TRANSFER_RECEIPT_PROFILE,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn main() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let public_key: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
    let mut vectors = Vec::new();
    for (name, phase, wide) in [
        ("source-lock", Phase::Locked, false),
        ("target-prepare", Phase::Prepared, false),
        ("source-export", Phase::Exported, false),
        ("source-abort", Phase::Aborted, false),
        ("target-active", Phase::Active, false),
        ("target-release", Phase::Released, false),
        ("u64-boundaries", Phase::Exported, true),
    ] {
        let source = DomainId([2; 32]);
        let target = DomainId([3; 32]);
        let source_side = matches!(phase, Phase::Locked | Phase::Exported | Phase::Aborted);
        let domain = if source_side { source } else { target };
        let configuration = if source_side { [7; 32] } else { [8; 32] };
        let mut proof = SignedTransferReceipt {
            receipt: Receipt {
                contract: Contract {
                    transfer: OperationId([1; 16]),
                    source,
                    target,
                    asset: AssetInstanceId([4; 32]),
                    generation: if wide { u64::MAX - 1 } else { 0 },
                    beneficiary: IdentityId([5; 32]),
                    terms: [6; 32],
                    source_configuration: [7; 32],
                    target_configuration: [8; 32],
                },
                domain,
                phase,
                revision: if wide { u64::MAX } else { 9 },
            },
            signer_domain: domain,
            checkpoint: [10; 32],
            public_key,
            signature: vec![],
        };
        let bytes = proof.signed_bytes().unwrap();
        proof.signature = key.sign(&bytes).as_ref().to_vec();
        proof
            .verify(
                &ReceiptTrustAnchor::new(domain, configuration, public_key).unwrap(),
                [10; 32],
            )
            .unwrap();
        vectors.push(serde_json::json!({
            "name":name, "proof":proof, "signed_bytes_hex":hex(&bytes),
            "enrollment":{"domain":domain,"configuration":configuration,"public_key":public_key},
            "checkpoint": vec![10;32],
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": TRANSFER_RECEIPT_PROFILE,
            "status":"candidate; static enrolled single attestor; no quorum or ownership claim",
            "purpose":"public test fixtures, never deploy their keys",
            "vectors":vectors,
        }))
        .unwrap()
    );
}
