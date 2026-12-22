//! Runnable static-enrollment CFT replica, with a separate user listener.
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{interval, timeout, MissedTickBehavior},
};
use wrp_node::{replicated_world, Result};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{}", serde_json::json!({"error":error.to_string()}));
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-world-replica CONFIG.json [--initialize] [--supervised]\nWith --supervised, EOF on the parent pipe also stops the replica.\nTrusted static voters, crash-fault consensus. Initialize once on the lowest member only. Normal restarts omit the flag. Listener readiness does not assert quorum readiness. Use wrp-world-client on the leader's client listener. Stop with Ctrl+C.");
        return Ok(());
    }
    let supervised = args.last().is_some_and(|arg| arg == "--supervised");
    if supervised {
        args.pop();
    }
    if args.is_empty() || args.len() > 2 || (args.len() == 2 && args[1] != "--initialize") {
        return Err("expected CONFIG.json and optional --initialize".into());
    }
    // The launcher keeps the write end open for its lifetime. A dedicated
    // thread avoids a blocking stdin read delaying Tokio runtime shutdown.
    let (parent, mut eof) = tokio::sync::oneshot::channel();
    if supervised {
        std::thread::spawn(move || {
            use std::io::Read;
            let _ = std::io::stdin().read(&mut [0_u8]);
            let _ = parent.send(());
        });
    }
    let running = replicated_world::open(Path::new(&args[0])).await?;
    let raft = running.host.raft.clone();
    if args.len() == 2 {
        if running.members.keys().next() != Some(&running.member) {
            return Err("initialize only on the lowest enrolled member".into());
        }
        // Never turn an ordinary restart into implicit cluster formation.
        raft.initialize(running.members).await?;
    }
    let enrollment_policy = running.replica_network.policy_id();
    let serving = raft.clone();
    let mut replicas = tokio::spawn(async move { running.replica_network.serve(serving).await });
    let host = running.host.clone();
    let mut clock = tokio::spawn(async move {
        let mut ticks = interval(Duration::from_millis(wrp_world::TICK_MS));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticks.tick().await;
        loop {
            ticks.tick().await;
            let outcome = host.advance_tick().await?;
            if matches!(
                outcome,
                replicated_world::TickAdvance::OutcomeUnknown { .. }
            ) {
                eprintln!("{}", serde_json::to_string(&outcome)?);
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });
    println!(
        "{}",
        serde_json::json!({"ready":true,"readiness":"listeners_bound",
        "profile":replicated_world::PROFILE,"member":running.member,
        "replica_profile":wrp_replication::quic::PROFILE,"enrollment_policy":enrollment_policy,
        "client_address":running.client_endpoint.local_addr()?.to_string(),
        "replica_address":running.replica_endpoint.local_addr()?.to_string()})
    );
    let admission = Arc::new(Semaphore::new(16));
    let mut requests = JoinSet::new();
    let stopping = tokio::signal::ctrl_c();
    tokio::pin!(stopping);
    let mut replica_joined = false;
    let mut clock_joined = false;
    let result = loop {
        tokio::select! {
            _ = &mut eof, if supervised => { break Ok(()); }
            signal = &mut stopping => { break signal.map_err(Into::into); }
            result = &mut replicas => { replica_joined = true; break Err(format!("replica listener stopped {result:?}").into()); }
            result = &mut clock => { clock_joined = true; break Err(format!("logical clock stopped {result:?}").into()); }
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            incoming = running.client_endpoint.accept() => {
                let Some(incoming) = incoming else { break Err("client listener closed".into()); };
                let Ok(permit) = admission.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let host = running.host.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(connection)) = timeout(Duration::from_secs(5), incoming).await {
                        while host.serve_once(&connection).await.is_ok() {}
                        connection.close(0_u32.into(), b"world session ended");
                    }
                });
            }
        }
    };
    running
        .client_endpoint
        .close(0_u32.into(), b"operator shutdown");
    running
        .replica_endpoint
        .close(0_u32.into(), b"operator shutdown");
    clock.abort();
    replicas.abort();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    if !clock_joined {
        let _ = clock.await;
    }
    if !replica_joined {
        let _ = replicas.await;
    }
    timeout(Duration::from_secs(5), raft.shutdown()).await??;
    result
}
