//! Runnable static-enrollment CFT replica, with a separate user listener.
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use wrp_node::{replicated_world, Result};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{}", serde_json::json!({"error":error.to_string()}));
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-account-replica CONFIG.json [--initialize]\nTrusted static voters, crash-fault consensus. Initialize once on the lowest member only. Normal restarts omit the flag. Listener readiness does not assert quorum readiness. Use wrp-account-client on the leader's client listener. Stop with Ctrl+C.");
        return Ok(());
    }
    if args.is_empty() || args.len() > 2 || (args.len() == 2 && args[1] != "--initialize") {
        return Err("expected CONFIG.json and optional --initialize".into());
    }
    let config: replicated_world::HostConfig = wrp_node::config::read_config(Path::new(&args[0]))?;
    if config.account_genesis.is_none() {
        return Err("account_genesis configuration required".into());
    }
    let running = replicated_world::open_account_region(Path::new(&args[0])).await?;
    if !running.host.has_account_genesis() {
        return Err("account_genesis configuration required".into());
    }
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
    let mut bootstrap = tokio::spawn(async move { host.initialize_accounts().await });
    println!(
        "{}",
        serde_json::json!({"ready":true,"readiness":"listeners_bound",
        "profile":wrp_node::account_region::PROFILE,"member":running.member,
        "replica_profile":<wrp_replication::account_region::AccountRegion as wrp_replication::application::Application>::REPLICATION_PROFILE,"enrollment_policy":enrollment_policy,
        "client_address":running.client_endpoint.local_addr()?.to_string(),
        "replica_address":running.replica_endpoint.local_addr()?.to_string()})
    );
    let admission = Arc::new(Semaphore::new(16));
    let mut requests = JoinSet::new();
    let stopping = tokio::signal::ctrl_c();
    tokio::pin!(stopping);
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
                    other => break Err(format!("account genesis initialization failed {other:?}").into()),
                }
            }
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
    bootstrap.abort();
    replicas.abort();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    if !bootstrap_joined {
        let _ = bootstrap.await;
    }
    if !replica_joined {
        let _ = replicas.await;
    }
    timeout(Duration::from_secs(5), raft.shutdown()).await??;
    result
}
