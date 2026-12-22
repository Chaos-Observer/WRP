//! Commit a route or raise a revocation floor before reporting success.
use super::store::{persist_records, persist_revocations, MAX_REVOCATIONS};
use super::{error, sequence, State};
use crate::common::{epoch_seconds, DEFAULT_TTL_SECONDS, MAX_CONTROL_BYTES, MAX_RECORDS};
use serde_json::{json, Value};
use std::net::SocketAddr;

fn expired(record: &Value, now: u64) -> bool {
    record["expires_at"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .is_none_or(|t| t <= now)
}

pub(super) fn registration(
    state: &mut State,
    node: &str,
    record: Value,
    addr: SocketAddr,
) -> Vec<(Value, SocketAddr)> {
    let reply = match install(state, node, record, addr) {
        Ok(()) => json!({"type":"registered","ttl_seconds":DEFAULT_TTL_SECONDS,
                         "observed":{"address":addr.ip().to_string(),"port":addr.port()}}),
        Err(reason) => error(None, reason),
    };
    vec![(reply, addr)]
}

fn install(
    state: &mut State,
    node: &str,
    record: Value,
    addr: SocketAddr,
) -> Result<(), &'static str> {
    let seq = sequence(&record).ok_or("invalid")?;
    if state
        .revocations
        .get(node)
        .is_some_and(|floor| seq <= *floor)
    {
        return Err("revoked");
    }
    // A record returned by lookup has a larger envelope than a signed registration.
    if serde_json::to_vec(&record).map_err(|_| "invalid")?.len() > MAX_CONTROL_BYTES {
        return Err("quota");
    }
    let now = epoch_seconds();
    if let Some(old) = state.records.get(node).filter(|r| !expired(r, now)) {
        let prior = sequence(old).ok_or("invalid")?;
        if seq < prior {
            return Err("stale");
        }
        if seq == prior && old.get("advertisement").is_some() && old != &record {
            return Err("conflict");
        }
        if old == &record && state.record_sources.get(node) == Some(&addr) {
            return Ok(());
        }
    }
    if state.records.len() >= MAX_RECORDS && !state.records.contains_key(node) {
        state.records.retain(|_, r| !expired(r, now));
        state
            .record_sources
            .retain(|k, _| state.records.contains_key(k));
        if state.records.len() >= MAX_RECORDS {
            return Err("quota");
        }
    }
    let old_record = state.records.insert(node.into(), record);
    let old_source = state.record_sources.insert(node.into(), addr);
    if persist_records(state).is_err() {
        state.records.remove(node);
        state.record_sources.remove(node);
        if let Some(old) = old_record {
            state.records.insert(node.into(), old);
        }
        if let Some(source) = old_source {
            state.record_sources.insert(node.into(), source);
        }
        return Err("storage");
    }
    Ok(())
}

pub(super) fn apply_revocation(
    state: &mut State,
    node: &str,
    seq: u64,
) -> Result<bool, &'static str> {
    if seq == 0 {
        return Err("invalid");
    }
    let old = state.revocations.get(node).copied();
    if old.is_some_and(|floor| floor >= seq) {
        return Ok(false);
    }
    if old.is_none() && state.revocations.len() >= MAX_REVOCATIONS {
        return Err("quota");
    }
    state.revocations.insert(node.into(), seq);
    // With only --records-store, the new snapshot filters entries using the
    // tentative floor. With two stores, the threshold is the commit point.
    if persist_revocations(state).is_err() {
        if let Some(previous) = old {
            state.revocations.insert(node.into(), previous);
        } else {
            state.revocations.remove(node);
        }
        return Err("storage");
    }
    if state
        .records
        .get(node)
        .and_then(sequence)
        .is_some_and(|active| active <= seq)
    {
        state.records.remove(node);
        state.record_sources.remove(node);
    }
    if state.revocation_store.is_some() && persist_records(state).is_err() {
        eprintln!("directory cache cleanup deferred after installing revocation");
    }
    Ok(true)
}
