//! Bounded data-only content manifest. No filesystem access, archive extraction,
//! resource parsing, executable code, publisher authentication or network I/O.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROFILE: &str = "wrp-content-manifest/1";
pub const MAX_FILES: usize = 512;
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 128 * 1024;
pub const PROVENANCE_PROFILE: &str = "wrp-content-provenance/1.0.0";
pub const MAX_PROVENANCE_SOURCES: usize = 128;
pub const MAX_PROVENANCE_TEXT_BYTES: usize = 192;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "scene-json")]
    SceneJson,
    #[serde(rename = "mesh-glb")]
    MeshGlb,
    #[serde(rename = "texture-png")]
    TexturePng,
    #[serde(rename = "texture-webp")]
    TextureWebp,
}
impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SceneJson => "scene-json",
            Self::MeshGlb => "mesh-glb",
            Self::TexturePng => "texture-png",
            Self::TextureWebp => "texture-webp",
        }
    }
    fn extension(self) -> &'static str {
        match self {
            Self::SceneJson => "json",
            Self::MeshGlb => "glb",
            Self::TexturePng => "png",
            Self::TextureWebp => "webp",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub path: String,
    pub kind: Kind,
    pub bytes: String,
    pub sha256: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub profile: String,
    pub package: String,
    pub entry: String,
    pub license: String,
    pub files: Vec<File>,
}

/// A bounded, data-only provenance statement for one manifest digest.
///
/// This record describes where a package came from and whether its publisher
/// has withdrawn it. It does not authenticate a publisher by itself. A node
/// must bind the canonical bytes to a signed publication or withdrawal
/// evidence record before using the statement as an authority decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub profile: String,
    pub package: String,
    pub content_sha256: String,
    pub generator_id: String,
    pub generator_version: String,
    pub algorithm: String,
    pub publisher: String,
    pub published_at_unix: u64,
    pub sources: Vec<SourceReference>,
    pub withdrawn_at_unix: Option<u64>,
    pub withdrawal_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceReference {
    pub source_id: String,
    pub license: String,
    pub sha256: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Profile,
    Path,
    Order,
    Budget,
    Entry,
    Digest,
    Package,
    License,
    Provenance,
    Withdrawal,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

pub fn valid_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 192 {
        return false;
    }
    path.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with('.')
            && !part.ends_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
            && {
                let base = part.split('.').next().unwrap_or("");
                !matches!(base, "con" | "prn" | "aux" | "nul" | "clock$")
                    && !(base.len() == 4
                        && (base.starts_with("com") || base.starts_with("lpt"))
                        && matches!(base.as_bytes()[3], b'1'..=b'9'))
            }
    })
}
fn decimal(s: &str) -> Result<u64, Error> {
    if s.is_empty()
        || s.len() > 20
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Budget);
    }
    s.parse().map_err(|_| Error::Budget)
}
fn digest(s: &str) -> Result<[u8; 32], Error> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(Error::Digest);
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Digest)?;
    }
    Ok(bytes)
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
impl Manifest {
    /// Build a one-scene data package. The caller selects the parser separately.
    pub fn scene(package: String, license: String, data: &[u8]) -> Result<Self, Error> {
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(Error::Budget);
        }
        let manifest = Self {
            profile: PROFILE.into(),
            package,
            entry: "scene.json".into(),
            license,
            files: vec![File {
                path: "scene.json".into(),
                kind: Kind::SceneJson,
                bytes: data.len().to_string(),
                sha256: format!("{:x}", Sha256::digest(data)),
            }],
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Budget);
        }
        // Serde also accepts positional arrays for structs. The JSON profile
        // requires objects, including every individual file descriptor.
        let shape: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        if !shape["files"]
            .as_array()
            .is_some_and(|files| files.iter().all(serde_json::Value::is_object))
        {
            return Err(Error::Encoding);
        }
        let m: Self = serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        m.validate()?;
        Ok(m)
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.profile != PROFILE {
            return Err(Error::Profile);
        }
        if self.package.is_empty()
            || self.package.len() > 96
            || !self
                .package
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        {
            return Err(Error::Package);
        }
        if self.license.is_empty()
            || self.license.len() > 128
            || !self.license.bytes().all(|b| matches!(b, 32..=126))
        {
            return Err(Error::License);
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(Error::Budget);
        }
        if !valid_path(&self.entry) {
            return Err(Error::Path);
        }
        if self.files.windows(2).any(|p| p[0].path >= p[1].path) {
            return Err(Error::Order);
        }
        let paths: std::collections::BTreeSet<_> =
            self.files.iter().map(|file| file.path.as_str()).collect();
        for file in &self.files {
            for (index, _) in file.path.match_indices('/') {
                if paths.contains(&file.path[..index]) {
                    return Err(Error::Path);
                }
            }
        }
        let mut total = 0u64;
        for f in &self.files {
            if !valid_path(&f.path) || !f.path.ends_with(&format!(".{}", f.kind.extension())) {
                return Err(Error::Path);
            }
            let n = decimal(&f.bytes)?;
            if n > MAX_FILE_BYTES {
                return Err(Error::Budget);
            }
            total = total.checked_add(n).ok_or(Error::Budget)?;
            if total > MAX_PACKAGE_BYTES {
                return Err(Error::Budget);
            }
            digest(&f.sha256)?;
        }
        if !self
            .files
            .iter()
            .any(|f| f.path == self.entry && f.kind == Kind::SceneJson)
        {
            return Err(Error::Entry);
        }
        Ok(())
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut e = minicbor::Encoder::new(Vec::new());
            e.array(5)?
                .str(&self.profile)?
                .str(&self.package)?
                .str(&self.entry)?
                .str(&self.license)?
                .array(self.files.len() as u64)?;
            for f in &self.files {
                e.array(4)?
                    .str(&f.path)?
                    .str(f.kind.as_str())?
                    .u64(decimal(&f.bytes).expect("validated length"))?
                    .bytes(&digest(&f.sha256).expect("validated digest"))?;
            }
            Ok(e.into_writer())
        };
        encode().map_err(|_| Error::Encoding)
    }
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }
    pub fn verify_package(&self, resources: &[(&str, &[u8])]) -> Result<(), Error> {
        self.validate()?;
        if resources.len() != self.files.len() {
            return Err(Error::Package);
        }
        let mut seen = std::collections::BTreeSet::new();
        for (path, bytes) in resources {
            if !seen.insert(*path) {
                return Err(Error::Package);
            }
            let f = self
                .files
                .iter()
                .find(|f| f.path == *path)
                .ok_or(Error::Package)?;
            if bytes.len() as u64 != decimal(&f.bytes)? {
                return Err(Error::Budget);
            }
            let actual: [u8; 32] = Sha256::digest(bytes).into();
            if actual != digest(&f.sha256)? {
                return Err(Error::Digest);
            }
        }
        Ok(())
    }
}

fn valid_provenance_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROVENANCE_TEXT_BYTES
        && value.bytes().all(|byte| (32..=126).contains(&byte))
}

impl Provenance {
    pub fn validate(&self) -> Result<(), Error> {
        if self.profile != PROVENANCE_PROFILE
            || !valid_provenance_text(&self.package)
            || !valid_provenance_text(&self.generator_id)
            || !valid_provenance_text(&self.generator_version)
            || !valid_provenance_text(&self.algorithm)
            || !valid_provenance_text(&self.publisher)
            || self.published_at_unix == 0
            || self.sources.len() > MAX_PROVENANCE_SOURCES
        {
            return Err(Error::Provenance);
        }
        digest(&self.content_sha256)?;
        if self
            .sources
            .windows(2)
            .any(|pair| pair[0].source_id >= pair[1].source_id)
        {
            return Err(Error::Order);
        }
        for source in &self.sources {
            if !valid_provenance_text(&source.source_id) || !valid_provenance_text(&source.license)
            {
                return Err(Error::Provenance);
            }
            digest(&source.sha256)?;
        }
        match (self.withdrawn_at_unix, self.withdrawal_reason.as_deref()) {
            (None, None) => Ok(()),
            (Some(at), Some(reason))
                if at >= self.published_at_unix && valid_provenance_text(reason) =>
            {
                Ok(())
            }
            _ => Err(Error::Withdrawal),
        }
    }

    pub fn verify_manifest(&self, manifest: &Manifest) -> Result<(), Error> {
        self.validate()?;
        if self.package != manifest.package
            || self.content_sha256 != hex_digest(&manifest.digest()?)
        {
            return Err(Error::Digest);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let encode = || -> Result<Vec<u8>, minicbor::encode::Error<std::convert::Infallible>> {
            let mut e = minicbor::Encoder::new(Vec::new());
            e.array(11)?
                .str(&self.profile)?
                .str(&self.package)?
                .bytes(&digest(&self.content_sha256).expect("validated digest"))?
                .str(&self.generator_id)?
                .str(&self.generator_version)?
                .str(&self.algorithm)?
                .str(&self.publisher)?
                .u64(self.published_at_unix)?
                .array(self.sources.len() as u64)?;
            for source in &self.sources {
                e.array(3)?
                    .str(&source.source_id)?
                    .str(&source.license)?
                    .bytes(&digest(&source.sha256).expect("validated digest"))?;
            }
            match self.withdrawn_at_unix {
                Some(at) => e.u64(at)?,
                None => e.null()?,
            };
            match &self.withdrawal_reason {
                Some(reason) => e.str(reason)?,
                None => e.null()?,
            };
            Ok(e.into_writer())
        };
        encode().map_err(|_| Error::Encoding)
    }

    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest() -> Manifest {
        Manifest {
            profile: PROFILE.into(),
            package: "sample-world".into(),
            entry: "scene.json".into(),
            license: "Apache-2.0".into(),
            files: vec![File {
                path: "scene.json".into(),
                kind: Kind::SceneJson,
                bytes: "2".into(),
                sha256: format!("{:x}", Sha256::digest(b"{}")),
            }],
        }
    }
    #[test]
    fn verify_bytes_rejects_tamper_missing_and_extra_resources() {
        let m = manifest();
        m.verify_package(&[("scene.json", b"{}")]).unwrap();
        assert_eq!(
            m.verify_package(&[("scene.json", b"[]")]),
            Err(Error::Digest)
        );
        assert_eq!(m.verify_package(&[]), Err(Error::Package));
        assert_eq!(
            m.verify_package(&[("other.json", b"{}")]),
            Err(Error::Package)
        );
        assert_eq!(
            m.verify_package(&[("scene.json", b"{}"), ("other.json", b"{}")]),
            Err(Error::Package)
        );
    }
    #[test]
    fn dangerous_paths_and_case_aliases_are_rejected() {
        for p in [
            "../scene.json",
            "/scene.json",
            "a//b.json",
            "a/./b.json",
            "a/../b.json",
            "C:/a.json",
            "a\\b.json",
            "a%2fb.json",
            ".hidden/a.json",
            "con.json",
            "nul/a.json",
            "com1.glb",
            "lpt9.png",
            "a./b.json",
            "Scene.json",
            "a?b.json",
        ] {
            assert!(!valid_path(p), "{p}");
        }
        assert!(valid_path("terrain/zone-2/mesh_1.glb"));
    }
    #[test]
    fn ordering_budgets_entry_and_strict_json_are_enforced() {
        let m = manifest();
        let mut changed = m.clone();
        changed.files.push(changed.files[0].clone());
        assert_eq!(changed.validate(), Err(Error::Order));
        let mut changed = m.clone();
        changed.files[0].bytes = (MAX_FILE_BYTES + 1).to_string();
        assert_eq!(changed.validate(), Err(Error::Budget));
        let mut changed = m.clone();
        changed.files[0].bytes = "02".into();
        assert_eq!(changed.validate(), Err(Error::Budget));
        let mut changed = m.clone();
        changed.entry = "missing.json".into();
        assert_eq!(changed.validate(), Err(Error::Entry));
        let mut value = serde_json::to_value(&m).unwrap();
        value["script"] = serde_json::json!("run.js");
        assert_eq!(
            Manifest::decode_json(&serde_json::to_vec(&value).unwrap()),
            Err(Error::Encoding)
        );
        assert_eq!(
            Manifest::decode_json(&vec![b' '; MAX_MANIFEST_BYTES + 1]),
            Err(Error::Budget)
        );
        assert_eq!(
            Manifest::decode_json(&serde_json::to_vec(&m).unwrap()).unwrap(),
            m
        );
    }

    #[test]
    fn file_directory_aliases_and_duplicate_json_fields_are_rejected() {
        let m = manifest();
        let mut changed = m.clone();
        let mut child = changed.files[0].clone();
        child.path = "scene.json/child.json".into();
        changed.files.push(child);
        assert_eq!(changed.validate(), Err(Error::Path));
        // The prefix need not be the adjacent entry in ASCII order.
        let mut middle = m.files[0].clone();
        middle.path = "scene.json-other.json".into();
        changed.files.insert(1, middle);
        assert_eq!(changed.validate(), Err(Error::Path));
        let json = serde_json::to_string(&m).unwrap();
        let mut positional = serde_json::to_value(&m).unwrap();
        positional["files"][0] =
            serde_json::json!(["scene.json", "scene-json", "2", m.files[0].sha256]);
        assert_eq!(
            Manifest::decode_json(&serde_json::to_vec(&positional).unwrap()),
            Err(Error::Encoding)
        );
        for duplicate in [
            json.replacen("{", r#"{"package":"other","#, 1),
            json.replace(r#""bytes":"2""#, r#""bytes":"2","bytes":"2""#),
            format!("{json} {{}}"),
        ] {
            assert_eq!(
                Manifest::decode_json(duplicate.as_bytes()),
                Err(Error::Encoding)
            );
        }
    }

    #[test]
    fn provenance_binds_manifest_generator_sources_and_withdrawal_state() {
        let manifest = manifest();
        let provenance = Provenance {
            profile: PROVENANCE_PROFILE.into(),
            package: manifest.package.clone(),
            content_sha256: hex_digest(&manifest.digest().unwrap()),
            generator_id: "wrp.procgen.planetary".into(),
            generator_version: "3.2.1".into(),
            algorithm: "seeded-blue-noise".into(),
            publisher: "did:wrp:publisher-alpha".into(),
            published_at_unix: 100,
            sources: vec![SourceReference {
                source_id: "source:terrain".into(),
                license: "CC-BY-4.0".into(),
                sha256: format!("{:x}", Sha256::digest(b"terrain")),
            }],
            withdrawn_at_unix: None,
            withdrawal_reason: None,
        };
        provenance.validate().unwrap();
        provenance.verify_manifest(&manifest).unwrap();
        assert!(!provenance.canonical_bytes().unwrap().is_empty());
        assert_ne!(provenance.digest().unwrap(), [0; 32]);

        let mut withdrawn = provenance.clone();
        withdrawn.withdrawn_at_unix = Some(120);
        withdrawn.withdrawal_reason = Some("superseded generator".into());
        withdrawn.validate().unwrap();
        let mut invalid = withdrawn.clone();
        invalid.withdrawal_reason = None;
        assert_eq!(invalid.validate(), Err(Error::Withdrawal));
        let mut tampered = provenance;
        tampered.content_sha256 = format!("{:064x}", 0);
        assert_eq!(tampered.verify_manifest(&manifest), Err(Error::Digest));
    }

    #[test]
    fn provenance_rejects_unsorted_duplicate_sources_and_invalid_profile() {
        let manifest = manifest();
        let source = |id: &str| SourceReference {
            source_id: id.into(),
            license: "Apache-2.0".into(),
            sha256: format!("{:x}", Sha256::digest(id.as_bytes())),
        };
        let mut provenance = Provenance {
            profile: PROVENANCE_PROFILE.into(),
            package: manifest.package.clone(),
            content_sha256: hex_digest(&manifest.digest().unwrap()),
            generator_id: "generator".into(),
            generator_version: "1".into(),
            algorithm: "seed".into(),
            publisher: "publisher".into(),
            published_at_unix: 1,
            sources: vec![source("z"), source("a")],
            withdrawn_at_unix: None,
            withdrawal_reason: None,
        };
        assert_eq!(provenance.validate(), Err(Error::Order));
        provenance.sources = vec![source("a"), source("a")];
        assert_eq!(provenance.validate(), Err(Error::Order));
        provenance.sources.clear();
        provenance.profile = "other/1".into();
        assert_eq!(provenance.validate(), Err(Error::Provenance));
    }

    #[test]
    fn published_content_vectors_freeze_cbor_digest_and_resource_bytes() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/content/manifest-v1-vectors.json"
        ))
        .unwrap();
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        for vector in vectors["vectors"].as_array().unwrap() {
            let manifest =
                Manifest::decode_json(&serde_json::to_vec(&vector["manifest"]).unwrap()).unwrap();
            assert_eq!(
                hex(&manifest.canonical_bytes().unwrap()),
                vector["canonical_bytes_hex"]
            );
            assert_eq!(hex(&manifest.digest().unwrap()), vector["digest_hex"]);
            let resources: Vec<_> = vector["resources"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(path, value)| {
                    let text = value.as_str().unwrap();
                    let bytes: Vec<u8> = (0..text.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                        .collect();
                    (path.as_str(), bytes)
                })
                .collect();
            let borrowed: Vec<_> = resources.iter().map(|(p, b)| (*p, b.as_slice())).collect();
            manifest.verify_package(&borrowed).unwrap();
        }
    }
}
