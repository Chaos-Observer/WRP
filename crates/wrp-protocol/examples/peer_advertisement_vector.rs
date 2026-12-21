//! Reproduce the public signing vector. The deterministic seed is public test
//! data and must never be used to create a deployed node identity.
use ring::signature::{Ed25519KeyPair, KeyPair};
use wrp_protocol::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn main() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let public_key: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
    let mut advertisement = SignedPeerAdvertisement {
        announcement: PeerAdvertisement {
            node: SignedPeerAdvertisement::node_id(&public_key),
            protocol: ProtocolVersion::CURRENT,
            endpoints: vec![
                Endpoint::new(TransportKind::QuicIpv6, "quic://[2001:db8::9]:443").unwrap(),
            ],
            worlds: vec![WorldId([1; 32])],
            expires_at_unix: 1_000,
        },
        sequence: 1,
        public_key,
        signature: vec![],
    };
    let bytes = advertisement.signed_bytes().unwrap();
    advertisement.signature = key.sign(&bytes).as_ref().to_vec();
    advertisement.verify(100).unwrap();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "wrp-peer-advertisement/1",
            "purpose": "public deterministic test fixture, never deploy this identity",
            "now_unix": 100,
            "advertisement": advertisement,
            "signed_bytes_hex": hex(&bytes),
            "signature_hex": hex(&advertisement.signature),
            "public_key_hex": hex(&public_key),
        }))
        .unwrap()
    );
}
