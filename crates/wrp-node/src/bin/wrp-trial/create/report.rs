//! Single-use opt-in export of a deterministic synthetic scenario. No local
//! paths, addresses, environment strings, keys, private input, raw logs or
//! ambient upload. A reproducibility check is not an attestation of the run.
use super::{PelagosJobs, Publications, SharedAgents};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};
use wrp_node::Result;
use wrp_replication::application::Application;

const MAX_REPORT: u64 = 8192;

pub(super) fn topology(mut body: Value, family: Option<IpAddr>) -> Value {
    body["scope"] = json!(if family.is_some() {
        "single_process_loopback_quorums"
    } else {
        "single_process_synthetic"
    });
    body["replication"] = json!(family.map(|ip| json!({
        "family":if ip.is_ipv6(){"ipv6"}else{"ipv4"},
        "transport":"QUIC","domains":3,"voters":9,
        "compute_leader_replaced":true,"stores_reopened":9
    })));
    body["profiles"] = json!([
        SharedAgents::PROFILE,
        PelagosJobs::PROFILE,
        Publications::PROFILE
    ]);
    body["limits"] = json!([
        "synthetic_authorities",
        "in_process_admission",
        "local_content_stores",
        "no_external_model",
        "no_public_network"
    ]);
    body
}

fn bytes(body: &Value) -> Result<Vec<u8>> {
    let mut b = serde_json::to_vec(body)?;
    b.push(b'\n');
    if b.len() as u64 > MAX_REPORT {
        return Err("report_limit".into());
    }
    Ok(b)
}

pub(super) fn save(body: &Value, path: &Path) -> Result<()> {
    let data = bytes(body)?;
    // No overwrite, even on a retry. Persist an already flushed artifact.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| "report_unavailable")?;
    tmp.write_all(&data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .map_err(|_| "report_unavailable")?;
    Ok(())
}

pub(in crate::create) async fn replay(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let path = args.next().ok_or("report_required")?;
    if args.next().is_some() {
        return Err("invalid_options".into());
    }
    let path = Path::new(&path);
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_REPORT)
    {
        return Err("invalid_trial_report".into());
    }
    let raw = wrp_node::runtime::config::read_bounded(path, MAX_REPORT)
        .map_err(|_| "invalid_trial_report")?;
    let input: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_trial_report")?;
    let seed = input["seed"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("invalid_trial_report")?;
    let family = match &input["replication"] {
        Value::Null => None,
        v if v["family"] == "ipv4" => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        v if v["family"] == "ipv6" => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => return Err("invalid_trial_report".into()),
    };
    // Never open a socket on instructions from a report. Reproduce the
    // domain results locally, then compare the exact allowlisted encoding.
    let local = super::exercise(seed, None).await?;
    let expected = topology(local.clone(), family);
    if bytes(&expected)? != raw {
        return Err("invalid_trial_report".into());
    }
    println!(
        "{}",
        json!({
            "schema":"wrp-creation-replay/1-candidate","seed":seed,
            "digest":local["digest"],"outcome_matches":true,
            "network_started":false,"topology_verified":false,"origin_verified":false
        })
    );
    Ok(())
}
