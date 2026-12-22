//! Local, single-writer snapshots. A routing record cannot grant account rights.
use super::State;
use crate::common::{
    candidate_ok, epoch_seconds, valid_id_str, valid_window, MAX_CANDIDATES, MAX_RECORDS,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use wrp_protocol::connectivity::Advertisement;

const MAX_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_REVOCATIONS: usize = MAX_RECORDS * 4;
type Floors = BTreeMap<String, u64>;
type LoadedRecords = (BTreeMap<String, Value>, BTreeMap<String, SocketAddr>);

fn read_json(path: &Path) -> Result<Option<Value>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("expected regular file".into());
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("file too large".into());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::other("directory snapshot too large"));
    }
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| io::Error::other("snapshot name"))?;
    let temp = path.with_file_name(format!(
        ".wrp-directory-{:032x}.tmp",
        u128::from_le_bytes(nonce)
    ));
    // Never truncate an existing path, including an abandoned temporary file.
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| std::fs::rename(&temp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn floors(value: &Value) -> Result<Floors, String> {
    let obj = value
        .as_object()
        .ok_or("revocation store must be a JSON object")?;
    if obj.len() > MAX_REVOCATIONS {
        return Err("too many revocation thresholds".into());
    }
    obj.iter()
        .map(|(node, value)| {
            if !valid_id_str(node) {
                return Err("invalid revocation node".into());
            }
            let seq = value
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or("invalid revocation threshold")?;
            Ok((node.clone(), seq))
        })
        .collect()
}

pub(super) fn load_revocations(path: &Path) -> Result<Floors, String> {
    read_json(path)
        .map_err(|e| format!("revocation store: {e}"))?
        .as_ref()
        .map(floors)
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn persist_revocations(state: &State) -> io::Result<()> {
    match &state.revocation_store {
        Some(path) => replace(path, &serde_json::to_vec(&state.revocations)?),
        None => persist_records(state),
    }
}

fn storage_path(path: &Path) -> io::Result<PathBuf> {
    if path.try_exists()? {
        return path.canonicalize();
    }
    let name = path
        .file_name()
        .ok_or(io::Error::other("missing file name"))?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(dir.canonicalize()?.join(name))
}

pub(super) fn restore(state: &mut State) -> Result<(), String> {
    let mut thresholds = match &state.revocation_store {
        Some(path) => load_revocations(path)?,
        None => Floors::new(),
    };
    if let Some(path) = &state.record_store {
        let before = thresholds.clone();
        let separate = if let Some(other) = &state.revocation_store {
            let left = storage_path(path).map_err(|e| format!("record store: {e}"))?;
            let right = storage_path(other).map_err(|e| format!("revocation store: {e}"))?;
            if left == right
                || (cfg!(windows)
                    && left
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&right.to_string_lossy()))
            {
                return Err("record store and revocation store must be distinct".into());
            }
            other.try_exists().map_err(|e| e.to_string())?
        } else {
            false
        };
        let (records, sources) = load_records(path, &mut thresholds, &state.trust_keys, separate)
            .map_err(|e| format!("record store: {e}"))?;
        if let Some(file) = &state.revocation_store {
            // Initialize the separate file before marking a snapshot as dependent on it.
            // Switching from an embedded snapshot must not lose any floors.
            if !separate || before != thresholds {
                replace(
                    file,
                    &serde_json::to_vec(&thresholds).map_err(|e| e.to_string())?,
                )
                .map_err(|e| format!("revocation store: {e}"))?;
            }
        }
        state.records = records;
        state.record_sources = sources;
    }
    state.revocations = thresholds;
    Ok(())
}

pub(super) fn load_records(
    path: &Path,
    revocations: &mut Floors,
    trust_keys: &[String],
    separate: bool,
) -> Result<LoadedRecords, String> {
    let mut records = BTreeMap::new();
    let mut sources = BTreeMap::new();
    let Some(value) = read_json(path)? else {
        return Ok((records, sources));
    };
    match value.get("external_revocations") {
        Some(Value::Bool(true)) if !separate => {
            return Err("missing required revocation store".into())
        }
        Some(Value::Bool(_)) | None => {}
        _ => return Err("invalid revocation store flag".into()),
    }
    if let Some(embedded) = value.get("revocations") {
        for (node, floor) in floors(embedded)? {
            let item = revocations.entry(node).or_default();
            *item = (*item).max(floor);
        }
        if revocations.len() > MAX_REVOCATIONS {
            return Err("too many revocation thresholds".into());
        }
    }
    let entries = value
        .get("records")
        .and_then(Value::as_object)
        .ok_or("expected records object")?;
    if entries.len() > MAX_RECORDS {
        return Err("too many records".into());
    }
    let now = epoch_seconds();
    for (node, entry) in entries {
        let record = entry.get("record").ok_or("missing record")?;
        if !valid_id_str(node)
            || record["type"] != "record"
            || record["node_id"].as_str() != Some(node.as_str())
        {
            return Err("invalid node binding".into());
        }
        let seq = super::sequence(record).ok_or("invalid sequence")?;
        if revocations.get(node).is_some_and(|floor| seq <= *floor) {
            continue;
        }
        let expires = record["expires_at"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("invalid expiry")?;
        if expires <= now {
            continue;
        }
        match valid_window(record.get("issued_at"), record.get("expires_at")) {
            Ok(_) => {}
            Err("expired") => continue,
            Err(_) => return Err("invalid record lifetime".into()),
        }
        let candidates = record["candidates"]
            .as_array()
            .ok_or("missing candidates")?;
        if candidates.is_empty() || candidates.len() > MAX_CANDIDATES {
            return Err("invalid candidates".into());
        }
        if record.get("advertisement").is_some() {
            let ad = Advertisement::verify_record(record, now, 300)
                .map_err(|_| "signed route binding mismatch")?;
            if ad.node_id != ad.signing_key {
                return Err("signed route binding mismatch".into());
            }
            if !trust_keys.is_empty() && !trust_keys.contains(&ad.signing_key) {
                continue;
            }
        } else {
            if !trust_keys.is_empty() || node.len() > 32 {
                continue;
            }
            if !candidates.iter().all(candidate_ok) {
                return Err("invalid candidates".into());
            }
        }
        if let Some(source) = entry.get("source").and_then(Value::as_str) {
            sources.insert(
                node.clone(),
                source.parse().map_err(|_| "invalid source address")?,
            );
        }
        records.insert(node.clone(), record.clone());
    }
    Ok((records, sources))
}

pub(super) fn persist_records(state: &State) -> io::Result<()> {
    let Some(path) = &state.record_store else {
        return Ok(());
    };
    let mut entries = serde_json::Map::new();
    for (node, record) in &state.records {
        let floor = state.revocations.get(node).copied().unwrap_or_default();
        if super::sequence(record).is_none_or(|seq| seq <= floor) {
            continue;
        }
        let source = state.record_sources.get(node).map(SocketAddr::to_string);
        entries.insert(node.clone(), json!({"record":record, "source":source}));
    }
    replace(
        path,
        &serde_json::to_vec(&json!({
            "records":entries, "revocations":state.revocations,
            "external_revocations":state.revocation_store.is_some()
        }))?,
    )
}
