//! Runnable static-enrollment CFT replica, with a separate user listener.
use std::path::Path;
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
    wrp_node::replica_runtime::serve(running, args.len() == 2).await
}
