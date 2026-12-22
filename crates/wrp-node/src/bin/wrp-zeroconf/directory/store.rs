//! Restart persistence for directory records and revocation thresholds.
use super::State;
use crate::common::{candidate_ok, epoch_seconds, valid_id, MAX_CANDIDATES, MAX_RECORDS};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use wrp_protocol::connectivity::Advertisement;

pub(super) fn load_revocations(path: &Path) -> Result<BTreeMap<String, u64>, String> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = std::fs::read(path).map_err(|error| format!("revocation store: {error}"))?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("revocation store: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("revocation store must be a JSON object".into());
    };
    let mut map = BTreeMap::new();
    for (node, seq) in object {
        let Some(seq) = seq.as_u64().filter(|value| *value > 0) else {
            return Err("revocation store has an invalid threshold".into());
        };
        if node.is_empty() || node.len() > 64 {
            return Err("revocation store has an invalid node id".into());
        }
        map.insert(node.clone(), seq);
    }
    Ok(map)
}

fn save_revocations(path: &Path, revocations: &BTreeMap<String, u64>) {
    if let Ok(bytes) = serde_json::to_vec(revocations) {
        let _ = std::fs::write(path, bytes);
    }
}

pub(super) fn persist_revocations(state: &State) {
    if let Some(path) = &state.revocation_store {
        save_revocations(path, &state.revocations);
    }
}

type LoadedRecords = (BTreeMap<String, Value>, BTreeMap<String, SocketAddr>);

pub(super) fn load_records(
    path: &Path,
    revocations: &BTreeMap<String, u64>,
    trust_keys: &[String],
) -> Result<LoadedRecords, String> {
    let mut records = BTreeMap::new();
    let mut sources = BTreeMap::new();
    if !path.exists() {
        return Ok((records, sources));
    }
    let bytes = std::fs::read(path).map_err(|error| format!("record store: {error}"))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("record store is too large".into());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("record store: {error}"))?;
    let Some(entries) = value.get("records").and_then(Value::as_object) else {
        return Err("record store must contain a records object".into());
    };
    if entries.len() > MAX_RECORDS {
        return Err("record store exceeds MAX_RECORDS".into());
    }
    let now = epoch_seconds();
    for (node, entry) in entries {
        if valid_id(Some(&Value::String(node.clone()))).is_none() {
            return Err("record store has an invalid node id".into());
        }
        let Some(record) = entry.get("record") else {
            return Err("record store entry is missing record".into());
        };
        if record.get("type").and_then(Value::as_str) != Some("record")
            || record.get("node_id").and_then(Value::as_str) != Some(node.as_str())
        {
            return Err("record store entry has an invalid record".into());
        }
        let seq = record
            .get("seq")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<u64>().ok())
            .filter(|seq| *seq > 0)
            .ok_or("record store entry has an invalid seq")?;
        if revocations
            .get(node)
            .is_some_and(|threshold| seq <= *threshold)
        {
            continue;
        }
        let expires = record
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or("record store entry has an invalid expiry")?;
        if expires <= now {
            continue;
        }
        let Some(candidates) = record.get("candidates").and_then(Value::as_array) else {
            return Err("record store entry has no candidates".into());
        };
        if candidates.is_empty()
            || candidates.len() > MAX_CANDIDATES
            || !candidates.iter().all(candidate_ok)
        {
            return Err("record store entry has invalid candidates".into());
        }
        if let Some(ad_value) = record.get("advertisement") {
            let Ok(ad) = serde_json::from_value::<Advertisement>(ad_value.clone()) else {
                return Err("record store entry has an invalid advertisement".into());
            };
            if ad.node_id != *node || ad.validate().is_err() || ad.verify_signature().is_err() {
                return Err("record store entry advertisement failed validation".into());
            }
            if !trust_keys.is_empty() && !trust_keys.contains(&ad.signing_key) {
                continue;
            }
        }
        if let Some(source) = entry.get("source").and_then(Value::as_str) {
            if let Ok(address) = source.parse::<SocketAddr>() {
                sources.insert(node.clone(), address);
            }
        }
        records.insert(node.clone(), record.clone());
    }
    Ok((records, sources))
}

pub(super) fn persist_records(state: &State) {
    let Some(path) = &state.record_store else {
        return;
    };
    let mut entries = serde_json::Map::new();
    for (node, record) in &state.records {
        let source = state
            .record_sources
            .get(node)
            .map(|address| Value::String(address.to_string()))
            .unwrap_or(Value::Null);
        entries.insert(node.clone(), json!({"record": record, "source": source}));
    }
    let Ok(bytes) = serde_json::to_vec(&json!({"records": entries})) else {
        return;
    };
    let temp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("records.json")
    ));
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    };
    if let Err(error) = write() {
        let _ = std::fs::remove_file(&temp);
        eprintln!(
            "{}",
            json!({"error": format!("record store write: {error}")})
        );
    }
}
