use sha2::{Digest, Sha256};
use wrp_protocol::content::{File, Kind, Manifest, PROFILE};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let scene = br#"{"entities":[]}"#;
    let mesh = b"glb-fixture-v1";
    let manifest = Manifest {
        profile: PROFILE.into(),
        package: "demo-world-v1".into(),
        entry: "scene.json".into(),
        license: "Apache-2.0".into(),
        files: vec![
            File {
                path: "assets/mesh.glb".into(),
                kind: Kind::MeshGlb,
                bytes: mesh.len().to_string(),
                sha256: hex(&Sha256::digest(mesh)),
            },
            File {
                path: "scene.json".into(),
                kind: Kind::SceneJson,
                bytes: scene.len().to_string(),
                sha256: hex(&Sha256::digest(scene)),
            },
        ],
    };
    let canonical = manifest.canonical_bytes().unwrap();
    let digest = manifest.digest().unwrap();
    println!(
        "{}",
        serde_json::json!({
            "profile": PROFILE,
            "manifest": manifest,
            "resources": {
                "assets/mesh.glb": hex(mesh),
                "scene.json": hex(scene),
            },
            "canonical_bytes_hex": hex(&canonical),
            "digest_hex": hex(&digest),
        })
    );
}
