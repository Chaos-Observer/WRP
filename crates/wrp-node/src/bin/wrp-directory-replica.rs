//! Runnable static-enrollment CFT replica, with a separate user listener.
use std::path::Path;
use wrp_node::{runtime::group, Result};

#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{}", serde_json::json!({"error":error.to_string()}));
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-directory-replica CONFIG.json [--initialize] [--supervised]\nWith --supervised, EOF on the parent pipe also stops the replica.\nTrusted static voters, crash-fault consensus. Initialize once on the lowest member only. Normal restarts omit the flag. Listener readiness does not assert quorum readiness. Use the enrolled directory protocol on the leader client listener. Stop with Ctrl+C.");
        return Ok(());
    }
    let (initialize, supervised) = wrp_node::replica_runtime::launch_options(&args)?;
    let running = group::open_directory(Path::new(&args[0])).await?;
    wrp_node::replica_runtime::serve_managed(running, initialize, supervised).await
}
