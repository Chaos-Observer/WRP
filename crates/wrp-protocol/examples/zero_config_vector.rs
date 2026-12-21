use sha2::{Digest, Sha256};
use wrp_protocol::connectivity::{Advertisement, Candidate, Scope, PROFILE};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn candidate(
    scope: Scope,
    address: &str,
    port: &str,
    priority: &str,
    generation: &str,
) -> Candidate {
    Candidate {
        scope,
        address: address.into(),
        port: port.into(),
        priority: priority.into(),
        generation: generation.into(),
    }
}

fn advertisement(
    node: &str,
    advertisement_id: &str,
    seq: &str,
    issued_at: &str,
    expires_at: &str,
    service_profiles: &[&str],
    candidates: Vec<Candidate>,
) -> Advertisement {
    Advertisement {
        profile: PROFILE.into(),
        node_id: node.repeat(32),
        service_profiles: service_profiles.iter().map(|s| (*s).to_string()).collect(),
        advertisement_id: advertisement_id.repeat(32),
        seq: seq.into(),
        issued_at: issued_at.into(),
        expires_at: expires_at.into(),
        signing_key: "aa".repeat(32),
        signature: "bb".repeat(64),
        candidates,
    }
}

fn main() {
    let vectors = [
        (
            "dual-stack-lan-relay",
            advertisement(
                "11",
                "22",
                "7",
                "1767225600",
                "1767229200",
                &["helios-single-host/1", "wrp-world/1"],
                vec![
                    candidate(Scope::GlobalV6, "2001:4860:4860::8888", "7810", "200", "3"),
                    candidate(Scope::Ipv4, "1.1.1.1", "7810", "100", "3"),
                    candidate(Scope::Ipv4, "8.8.8.8", "7810", "180", "3"),
                    candidate(Scope::NearLocal, "192.168.1.20", "7810", "250", "3"),
                    candidate(Scope::Relay, "2001:4860:4860::8844", "3478", "50", "3"),
                ],
            ),
        ),
        (
            "home-nat-relay",
            advertisement(
                "33",
                "44",
                "12",
                "1767226000",
                "1767229600",
                &["helios-single-host/1"],
                vec![
                    candidate(Scope::NearLocal, "192.168.1.20", "7810", "250", "2"),
                    candidate(Scope::Relay, "2606:4700:4700::1111", "3478", "50", "2"),
                ],
            ),
        ),
    ];
    let rows: Vec<_> = vectors
        .iter()
        .map(|(name, ad)| {
            let canonical = ad.canonical_bytes().unwrap();
            let digest = Sha256::digest(&canonical);
            let order: Vec<_> = ad
                .selection_order()
                .into_iter()
                .map(|c| serde_json::json!([c.scope.as_str(), c.address, c.port]))
                .collect();
            serde_json::json!({
                "name": name,
                "advertisement": ad,
                "canonical_bytes_hex": hex(&canonical),
                "digest_hex": hex(&digest),
                "selection_order": order,
            })
        })
        .collect();
    let output = serde_json::json!({
        "profile": PROFILE,
        "vectors": rows,
    });
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
