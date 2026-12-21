//! Independent single-authority social host. No federation or E2EE.
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use wrp_node::{config::open_social_host, Result};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{}", serde_json::json!({"error": error.to_string()}));
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-social-host CONFIG.json\nSingle-host social alpha over explicit-enrollment QUIC. No replication, federation, account recovery or E2EE. Stop with Ctrl+C.");
        return Ok(());
    }
    if args.len() != 1 {
        return Err("expected a private host configuration path".into());
    }
    let (endpoint, host) = open_social_host(Path::new(&args[0]))?;
    let host = Arc::new(host);
    println!(
        "{}",
        serde_json::json!({"ready":true,"address":endpoint.local_addr()?.to_string(),"profile":wrp_node::social_service::SOCIAL_PROFILE})
    );
    let admission = Arc::new(Semaphore::new(16));
    let mut tasks = JoinSet::new();
    let stopping = tokio::signal::ctrl_c();
    tokio::pin!(stopping);
    loop {
        tokio::select! {
            signal = &mut stopping => { signal?; break; }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let permit = match admission.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => { incoming.refuse(); continue; }
                };
                let host = host.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(connection)) = timeout(Duration::from_secs(5), incoming).await {
                        while host.serve_once(&connection).await.is_ok() {}
                        connection.close(0_u32.into(), b"session ended");
                    }
                });
            }
        }
    }
    endpoint.close(0_u32.into(), b"operator shutdown");
    while tasks.join_next().await.is_some() {}
    endpoint.wait_idle().await;
    Ok(())
}
