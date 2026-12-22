//! Explicit local self-check. Never serialize error text, addresses, identifiers,
//! tickets, paths or relay configuration. No upload or telemetry endpoint.
use crate::{Mode, Result, check, random};
use serde::Serialize;
use std::{
    fs::File,
    io::Write,
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Passed,
    Failed,
    Timeout,
}

#[derive(Serialize)]
struct Probe {
    outcome: Outcome,
    elapsed_ms: u128,
}

#[derive(Serialize)]
struct Report {
    profile: &'static str,
    scope: &'static str,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    custom_relays: bool,
    loopback: Probe,
    relay_only: Probe,
}

async fn probe(mode: Mode) -> Probe {
    let start = Instant::now();
    let outcome = match timeout(Duration::from_secs(90), check(mode)).await {
        Ok(Ok(())) => Outcome::Passed,
        Ok(Err(_)) => Outcome::Failed,
        Err(_) => Outcome::Timeout,
    };
    Probe {
        outcome,
        elapsed_ms: start.elapsed().as_millis(),
    }
}

impl Report {
    fn new(loopback: Probe, relay_only: Probe) -> Self {
        Self {
            profile: "wrp-link-diagnostics/1",
            scope: "single-machine",
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            custom_relays: std::env::var_os("WRP_LINK_RELAYS").is_some(),
            loopback,
            relay_only,
        }
    }
    fn passed(&self) -> bool {
        matches!(self.loopback.outcome, Outcome::Passed)
            && matches!(self.relay_only.outcome, Outcome::Passed)
    }
}

pub async fn run() -> Result<()> {
    println!("单机自检将访问预置中继。报告保存在本地，程序不会上传报告。");
    let loopback = probe(Mode::LocalTest).await;
    let relay_only = probe(Mode::RelayTest).await;
    let report = Report::new(loopback, relay_only);
    let path = format!(
        "wrp-diagnostics-{:032x}.json",
        u128::from_le_bytes(random()?)
    );
    let mut f = File::create_new(&path)?;
    f.write_all(&serde_json::to_vec_pretty(&report)?)?;
    f.sync_all()?;
    println!("WRP_DIAGNOSTICS {path}");
    if !report.passed() {
        return Err("部分自检未通过，已保留诊断报告".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_only_contains_declared_fields_and_preserves_failure() {
        let probe = |outcome| Probe {
            outcome,
            elapsed_ms: 7,
        };
        let report = Report::new(probe(Outcome::Passed), probe(Outcome::Timeout));
        assert!(!report.passed());
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::json!({
                "profile":"wrp-link-diagnostics/1", "scope":"single-machine",
                "version":env!("CARGO_PKG_VERSION"), "os":std::env::consts::OS,
                "arch":std::env::consts::ARCH,"custom_relays":report.custom_relays,
                "loopback":{"outcome":"passed","elapsed_ms":7},
                "relay_only":{"outcome":"timeout","elapsed_ms":7},
            })
        );
        assert!(!Report::new(probe(Outcome::Failed), probe(Outcome::Passed)).passed());
    }
}
