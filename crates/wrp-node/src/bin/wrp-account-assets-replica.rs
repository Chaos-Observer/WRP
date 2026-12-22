//! Runnable static-enrollment CFT replica, with a separate user listener.
use std::path::Path;
use wrp_node::{runtime::group, Result};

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
        println!("wrp-account-assets-replica CONFIG.json [--initialize]\nTrusted static voters, crash-fault consensus. Initialize once on the lowest member only. Normal restarts omit the flag. Listener readiness does not assert quorum readiness. Use wrp-account-assets-client on the leader's client listener. Stop with Ctrl+C.");
        return Ok(());
    }
    if args.is_empty() || args.len() > 2 || (args.len() == 2 && args[1] != "--initialize") {
        return Err("expected CONFIG.json and optional --initialize".into());
    }
    let running = group::open_account_assets(Path::new(&args[0])).await?;
    wrp_node::replica_runtime::serve(running, args.len() == 2).await
}
