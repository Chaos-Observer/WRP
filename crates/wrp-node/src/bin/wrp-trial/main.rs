//! Small, synthetic distributed trial. No privileged portal, network setup or remote hosts.
mod cluster;
mod create;
mod cross;
mod plan;
mod quorum;
mod service;
mod site;
mod workspace;

use cluster::Cluster;
use serde_json::{json, Value};
use service::{Service, SUITE};
use std::{
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::Instant,
};
use wrp_node::Result;

const CHECKS: [&str; 12] = [
    "empty_quorum_read",
    "first_commit",
    "one_winner",
    "one_stale",
    "leader_replaced",
    "recover_original",
    "idempotent_retry",
    "minority_read_fenced",
    "minority_write_fenced",
    "state_after_restart",
    "lookup_after_restart",
    "dedup_after_restart",
];

fn source_revision() -> Option<&'static str> {
    option_env!("WRP_SOURCE_REVISION").filter(|hash| {
        hash.len() == 40
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

const USAGE: &str = "wrp-trial plan --architecture | --gaps | --list | --all | --services | --applications | --modules | --module MODULE | NAME | --file TEMPLATE.json
       wrp-trial plan --workflows | --workflow NAME
       wrp-trial plan --call NAME SCOPE/MODULE/ROLE OPERATION
Inspect the bundled candidate role plans or a private template. Offline, no services started.
wrp-trial create SEED [--quorum-ipv4|--quorum-ipv6] [--report NEW.json]
Optional loopback mode uses three groups of three voters and replaces the compute leader.
Exercise a bounded synthetic Pelagos creation, publication and replica fallback locally.
SEED is a canonical unsigned 32-bit decimal. No remote model, payments or live stores.
wrp-trial cross [--quorum-ipv4|--quorum-ipv6]
Exercise a cancelled crossing and a completed handoff between two synthetic Helios regions.
Optional loopback mode uses two groups of three voters and replaces the source leader.
wrp-trial replay-create REPORT.json
Recompute synthetic outcomes offline. This cannot verify report origin or network topology.
wrp-trial check [--ipv4|--ipv6] [--report NEW.json]
Start three local world replica processes, race two writers, interrupt the leader,
query the original operation, fence the minority and verify durable restart.
Only loopback traffic and fresh synthetic identities. No portal or external services.
The optional JSON report excludes addresses, identities, payloads and credentials.
wrp-trial play [WEB_DIRECTORY]
Serve the bundled Helios trial for two local players.\nwrp-trial suite [WEB_DIRECTORY]\nRun Helios, Alpine, Pelagos, assets and social with 15 local voters.\nStop with Enter, Ctrl+C or wait up to 30 minutes.";

fn workspace(prefix: &str) -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

fn join(actor: u8) -> Value {
    json!({
        "operation":vec![2;16],
        "request":{"Submit":{"intent":{
            "actor":vec![actor;32],"operation":vec![2;16],
            "expected_revision":1,"command":"Join"
        }}}
    })
}

fn record(checks: &mut Vec<&'static str>, name: &'static str, ok: bool) -> Result<()> {
    if CHECKS.get(checks.len()) != Some(&name) {
        return Err("invalid_check_order".into());
    }
    if !ok {
        return Err(name.into());
    }
    checks.push(name);
    eprintln!("  PASS {name}");
    Ok(())
}

async fn check(group: &mut Cluster, checks: &mut Vec<&'static str>) -> Result<()> {
    group.start(true).await?;
    let (first, view) = group.leader().await?;
    record(
        checks,
        "empty_quorum_read",
        view["Snapshot"]["revision"] == "0",
    )?;
    let original = json!({"operation":vec![1;16],"request":{"Admit":{"operation":vec![1;16],"command":"Join"}}});
    let applied = group.request(first, 1, &original).await?;
    record(
        checks,
        "first_commit",
        applied["Applied"]["revision"] == "1",
    )?;
    // Simulate a caller losing the reply. Only the original key may be used to recover it.
    drop(applied);
    let left = join(2);
    let right = join(3);
    let (a, b) = tokio::join!(
        group.request(first, 2, &left),
        group.request(first, 3, &right)
    );
    let replies = [a?, b?];
    record(
        checks,
        "one_winner",
        replies
            .iter()
            .filter(|v| v["Applied"]["revision"] == "2")
            .count()
            == 1,
    )?;
    record(
        checks,
        "one_stale",
        replies.iter().filter(|v| v["Rejected"] == "Stale").count() == 1,
    )?;
    group.crash(first).await?;
    let (second, view) = group.leader().await?;
    record(
        checks,
        "leader_replaced",
        second != first && view["Snapshot"]["revision"] == "2",
    )?;
    let lookup = json!({"operation":vec![101;16],"request":{"Lookup":{"operation":vec![1;16]}}});
    let recovered = group.request(second, 1, &lookup).await?;
    record(
        checks,
        "recover_original",
        recovered["Found"]["revision"] == "1",
    )?;
    let replay = group.request(second, 1, &original).await?;
    record(
        checks,
        "idempotent_retry",
        replay["Applied"]["revision"] == "1" && replay["Applied"]["replayed"] == true,
    )?;
    group.crash(6 - first - second).await?;
    let view = group.snapshot(second).await?;
    record(checks, "minority_read_fenced", view == "Unavailable")?;
    let attempt = group.request(second, 1, &original).await?;
    record(checks, "minority_write_fenced", attempt == "Unavailable")?;
    group.stop().await?;
    group.start(false).await?;
    let (restored, view) = group.leader().await?;
    record(
        checks,
        "state_after_restart",
        view["Snapshot"]["revision"] == "2"
            && view["Snapshot"]["players"]
                .as_array()
                .is_some_and(|rows| rows.len() == 2),
    )?;
    let read = group.request(restored, 1, &lookup).await?;
    record(
        checks,
        "lookup_after_restart",
        read["Found"]["revision"] == "1",
    )?;
    let replay = group.request(restored, 1, &original).await?;
    record(
        checks,
        "dedup_after_restart",
        replay["Applied"]["replayed"] == true && replay["Applied"]["revision"] == "1",
    )
}

fn options() -> Result<(Option<IpAddr>, Option<PathBuf>)> {
    let mut ip = None;
    let mut report = None;
    let mut args = std::env::args_os().skip(2);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--ipv4") if ip.is_none() => ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some("--ipv6") if ip.is_none() => ip = Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Some("--report") if report.is_none() => {
                let path = PathBuf::from(args.next().ok_or("missing_report_path")?);
                if path.extension().is_none_or(|ext| ext != "json") {
                    return Err("expected_new_json_path".into());
                }
                report = Some(path);
            }
            _ => return Err("invalid_options".into()),
        }
    }
    Ok((ip, report))
}

async fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("--help" | "-h") if args.next().is_none() => {
            println!("{USAGE}");
            return Ok(());
        }
        Some("plan") => return plan::run(args),
        Some("create") => return Box::pin(create::run(args)).await,
        Some("cross") => return Box::pin(cross::run(args)).await,
        Some("replay-create") => return Box::pin(create::replay(args)).await,
        Some("__local_workspace") if args.next().is_none() => return workspace::own().await,
        Some(mode @ ("play" | "suite")) => {
            let site = match args.next() {
                Some(path) => PathBuf::from(path),
                None => std::env::current_exe()?
                    .parent()
                    .and_then(|path| path.parent())
                    .ok_or("missing_web_directory")?
                    .join("web"),
            };
            if args.next().is_some() {
                return Err("invalid_options".into());
            }
            let suite = mode == "suite";
            let mut temp = workspace::Workspace::new().await?;
            let bind = cluster::choose_interface(None)?;
            let services = if suite { &SUITE[..] } else { &SUITE[..1] };
            let mut groups = Vec::new();
            for &service in services {
                let dir = temp.path().join(service.name());
                std::fs::create_dir(&dir)?;
                groups.push(Cluster::prepare(&dir, bind, service, false)?);
            }
            let result = tokio::select! {
                result = site::play(&mut groups, &site, suite) => result,
                _ = temp.owner.wait() => Err("workspace_owner_stopped".into()),
                signal = wrp_node::replica_runtime::stop_signal(true) => signal.map_err(Into::into),
            };
            let mut stopped = Ok(());
            for group in groups.iter_mut().rev() {
                if let Err(error) = group.stop().await {
                    stopped = Err(error);
                }
            }
            drop(groups);
            temp.close().await?;
            stopped?;
            return result;
        }
        Some("check") => {}
        _ => return Err("invalid_command".into()),
    }
    let (ip, report) = options()?;
    let mut file = report
        .map(|path| OpenOptions::new().write(true).create_new(true).open(path))
        .transpose()?;
    let started = Instant::now();
    let mut checks = Vec::new();
    let mut family = "unavailable";
    let mut cleaned = false;
    let outcome: Result<()> = async {
        let bind = cluster::choose_interface(ip)?;
        family = if bind.is_ipv6() { "IPv6" } else { "IPv4" };
        eprintln!("WRP controlled preview | 1 host | 3 voters | {family} loopback QUIC");
        let temp = workspace("wrp-synthetic-")?;
        let mut group = Cluster::prepare(temp.path(), bind, Service::Helios, true)?;
        let result = tokio::select! {
            outcome=check(&mut group, &mut checks)=>outcome,
            _=tokio::signal::ctrl_c()=>Err("interrupted".into()),
            _=tokio::time::sleep(std::time::Duration::from_secs(180))=>Err("deadline".into()),
        };
        let stopped = group.stop().await;
        drop(group);
        temp.close()?;
        stopped?;
        cleaned = true;
        result
    }
    .await;
    let passed = outcome.is_ok() && cleaned && checks == CHECKS;
    let stopped_at = if passed {
        None
    } else if family == "unavailable" {
        Some("loopback_unavailable")
    } else {
        Some(CHECKS.get(checks.len()).copied().unwrap_or("shutdown"))
    };
    let summary = json!({
        "schema":"wrp-trial/1","passed":passed,
        "runtime_version":env!("CARGO_PKG_VERSION"),"source_revision":source_revision(),
        "stopped_at":stopped_at,
        "profile":wrp_node::replicated_world::PROFILE,
        "replication":wrp_replication::quic::PROFILE,
        "scope":"loopback","transport":"QUIC","family":family,
        "physical_hosts":1,"voters":3,"operators":1,"failure_model":"crash",
        "os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "duration_ms":started.elapsed().as_millis(),
        "checks":checks,"cleaned":cleaned,"portal_required":false,
        "public_reachability_tested":false,
    });
    println!("{summary}");
    if let Some(ref mut f) = file {
        serde_json::to_writer_pretty(&mut *f, &summary)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    outcome?;
    if !passed {
        return Err("incomplete_trial".into());
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        let message = error.to_string();
        // Never forward raw child output, addresses, paths or secrets into a report.
        let reason = if message.len() <= 48
            && message.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            &message
        } else {
            "trial_or_file_error"
        };
        eprintln!("Trial stopped ({reason}). Use --help for supported inputs. Only new report files are accepted.");
        std::process::exit(1);
    }
}
