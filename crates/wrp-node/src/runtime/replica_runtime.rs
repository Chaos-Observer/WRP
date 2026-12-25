//! Native supervision for all fixed-membership replica programs. A bound
//! listener is observable before a replica can safely accept client work.
mod adapters;
use super::group::{ReplicatedHost, Running, WORK_LIMIT, WORK_TIMEOUT};
use crate::{replicated_world::TickAdvance, Result};
pub use adapters::Bootstrapped;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{interval, timeout, MissedTickBehavior},
};

/// Keep the original standalone command line and allow an explicit parent EOF signal.
pub fn launch_options(args: &[std::ffi::OsString]) -> Result<(bool, bool)> {
    let supervised = args.last().is_some_and(|arg| arg == "--supervised");
    let args = &args[..args.len() - usize::from(supervised)];
    if !(1..=2).contains(&args.len())
        || args[0].is_empty()
        || args[0].to_string_lossy().starts_with("--")
        || (args.len() == 2 && args[1] != "--initialize")
    {
        return Err("expected CONFIG.json [--initialize] [--supervised]".into());
    }
    Ok((args.len() == 2, supervised))
}

/// The parent owns the pipe's sole writer. Never block Tokio shutdown on stdin.
pub async fn stop_signal(supervised: bool) -> std::io::Result<()> {
    if !supervised {
        return tokio::signal::ctrl_c().await;
    }
    let (notify, eof) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("wrp-parent".into())
        .spawn(move || {
            use std::io::Read;
            let _ = std::io::stdin().read(&mut [0_u8]);
            let _ = notify.send(());
        })?;
    tokio::select! {
        _ = eof => Ok(()),
        signal = tokio::signal::ctrl_c() => signal,
    }
}

async fn drive_clock<A: Bootstrapped>(host: &ReplicatedHost<A>) -> Result<()> {
    let mut ticks = interval(Duration::from_millis(wrp_world::TICK_MS));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let outcome = A::tick(host).await?;
        if matches!(outcome, TickAdvance::OutcomeUnknown { .. }) {
            eprintln!("{}", serde_json::to_string(&outcome)?);
        }
    }
}

/// No new work, including on an already authenticated connection. Keep
/// replica traffic live while admitted operations finish. This does not
/// promise the client observed the reply. Lookup remains mandatory on loss.
async fn drain(admission: &Semaphore, limit: Duration) -> Result<()> {
    admission.close();
    timeout(limit, async {
        while admission.available_permits() != WORK_LIMIT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "replica drain deadline elapsed")?;
    Ok(())
}

pub async fn serve<A: Bootstrapped>(running: Running<A>, initialize: bool) -> Result<()> {
    serve_managed(running, initialize, false).await
}

pub async fn serve_managed<A: Bootstrapped>(
    running: Running<A>,
    initialize: bool,
    supervised: bool,
) -> Result<()> {
    let raft = running.host.raft.clone();
    if initialize {
        if running.members.keys().next() != Some(&running.member) {
            return Err("initialize only on the lowest enrolled member".into());
        }
        // Never turn an ordinary restart into implicit cluster formation.
        raft.initialize(running.members).await?;
    }
    let client_address = running.client_endpoint.local_addr()?.to_string();
    let replica_address = running.replica_endpoint.local_addr()?.to_string();
    let enrollment_policy = running.replica_network.policy_id();
    let serving = raft.clone();
    let mut replicas = tokio::spawn(async move { running.replica_network.serve(serving).await });
    let host = running.host.clone();
    let mut bootstrap = tokio::spawn(async move { A::bootstrap(&host).await });
    println!(
        "{}",
        serde_json::json!({"ready":true,"readiness":"listeners_bound",
        "profile":A::HOST_PROFILE,"member":running.member,
        "replica_profile":A::REPLICATION_PROFILE,"enrollment_policy":enrollment_policy,
        "client_address":client_address,"replica_address":replica_address})
    );
    let admission = Arc::new(Semaphore::new(16));
    let mut requests = JoinSet::new();
    let stopping = stop_signal(supervised);
    tokio::pin!(stopping);
    let clock = drive_clock(&running.host);
    tokio::pin!(clock);
    let mut replica_joined = false;
    let mut bootstrap_joined = false;
    let result = loop {
        tokio::select! {
            signal = &mut stopping => { break signal.map_err(Into::into); }
            result = &mut replicas => { replica_joined = true; break Err(format!("replica listener stopped {result:?}").into()); }
            result = &mut bootstrap, if !bootstrap_joined => {
                bootstrap_joined = true;
                match result {
                    Ok(Ok(())) => {},
                    other => break Err(format!("service genesis initialization failed {other:?}").into()),
                }
            }
            result=&mut clock, if bootstrap_joined && A::HAS_CLOCK => {
                break Err(format!("logical clock stopped {result:?}").into());
            }
            Some(result) = requests.join_next(), if !requests.is_empty() => {
                if result.is_err() { break Err("client session task failed".into()); }
            }
            // The replica listener must be active while local genesis is
            // verified, but no client handler may see a partial genesis.
            incoming = running.client_endpoint.accept(), if bootstrap_joined => {
                let Some(incoming) = incoming else { break Err("client listener closed".into()); };
                let Ok(permit) = admission.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let host = running.host.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(connection)) = timeout(Duration::from_secs(5), incoming).await {
                        while !host.admission.is_closed() && A::serve_once(&host,&connection).await.is_ok() {}
                        connection.close(0_u32.into(), b"world session ended");
                    }
                });
            }
        }
    };
    // Stop startup and the logical clock before waiting for client work.
    bootstrap.abort();
    if !bootstrap_joined {
        let _ = bootstrap.await;
    }
    let drained = drain(
        &running.host.admission,
        WORK_TIMEOUT + Duration::from_secs(1),
    )
    .await;
    running
        .client_endpoint
        .close(0_u32.into(), b"operator shutdown");
    running
        .replica_endpoint
        .close(0_u32.into(), b"operator shutdown");
    replicas.abort();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    if !replica_joined {
        let _ = replicas.await;
    }
    timeout(Duration::from_secs(5), raft.shutdown()).await??;
    result.and(drained)
}

#[cfg(test)]
mod launch_tests {
    use super::{drain, launch_options, Bootstrapped, WORK_LIMIT};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::Semaphore;

    #[test]
    fn native_programs_use_their_registered_adapter_and_only_world_clocks_tick() {
        use crate::runtime::group::{Registered, REGISTRATIONS};
        use wrp_replication::{
            account_assets::AccountAssets,
            account_region::AccountRegion,
            alpine::Alpine,
            application::{SocialApplication, WorldApplication},
            assets::Assets,
            workshop::WorkshopApplication,
        };
        fn check<A: Registered + Bootstrapped>(program: &str, clock: bool) {
            assert_eq!(A::HOST_PROFILE, A::REGISTRATION.host_profile);
            assert_eq!(A::HAS_CLOCK, clock);
            assert_eq!(A::REGISTRATION.program, program);
            assert!(REGISTRATIONS
                .iter()
                .any(|r| r.program == program && r.application_profile == A::PROFILE));
        }
        check::<WorldApplication>("world", true);
        check::<Alpine>("alpine", true);
        check::<wrp_replication::directory::Directories>("directory", false);
        check::<SocialApplication>("social", false);
        check::<Assets>("asset", false);
        check::<AccountAssets>("account-assets", false);
        check::<AccountRegion>("account", false);
        check::<WorkshopApplication>("workshop", false);
    }

    #[tokio::test]
    async fn shutdown_fences_the_next_request_and_waits_for_admitted_work() {
        let admission = Arc::new(Semaphore::new(WORK_LIMIT));
        let outstanding = admission.clone().try_acquire_owned().unwrap();
        let other = admission.clone();
        let shutdown = tokio::spawn(async move { drain(&other, Duration::from_secs(2)).await });
        while !admission.is_closed() {
            tokio::task::yield_now().await;
        }
        assert!(admission.try_acquire().is_err());
        assert!(!shutdown.is_finished());
        drop(outstanding);
        shutdown.await.unwrap().unwrap();
        assert_eq!(admission.available_permits(), WORK_LIMIT);
        assert!(admission.try_acquire().is_err());
    }

    #[tokio::test]
    async fn interrupted_drain_reports_unfinished_requests_and_remains_closed() {
        let admission = Semaphore::new(WORK_LIMIT);
        let work = admission.try_acquire().unwrap();
        assert!(drain(&admission, Duration::from_millis(10)).await.is_err());
        assert!(admission.try_acquire().is_err());
        drop(work);
        drain(&admission, Duration::from_secs(1)).await.unwrap();
        assert!(admission.try_acquire().is_err());
    }
    use std::ffi::OsString;

    #[test]
    fn supervision_is_explicit_and_never_implies_reinitialization() {
        let parse = |line: &str| {
            launch_options(
                &line
                    .split_whitespace()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(parse("node.json").unwrap(), (false, false));
        assert_eq!(parse("node.json --initialize").unwrap(), (true, false));
        assert_eq!(parse("node.json --supervised").unwrap(), (false, true));
        assert_eq!(
            parse("node.json --initialize --supervised").unwrap(),
            (true, true)
        );
        for invalid in [
            "",
            "--initialize",
            "--supervised",
            "node.json --unknown",
            "node.json --supervised --initialize",
            "node.json --supervised --supervised",
        ] {
            assert!(parse(invalid).is_err());
        }
    }
}
