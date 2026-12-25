//! Single command over authenticated QUIC. The caller retains its operation ID.
use std::{io::Read, path::Path};
use wrp_node::{
    clients::directory::{execute, open_client},
    services::{
        directory::{Command, Response},
        role_directory::MAX_INPUT,
    },
    Result,
};

#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::json!({"error":error.to_string(),"outcome":"unknown_if_sent",
            "retry":"keep the original operation and query Lookup before retrying"})
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-directory-client CONFIG.json < command.json\nUse Probe, Account, Role or Lookup. Role writes use effective_at_unix=0 for host time. No automatic write retries.");
        return Ok(());
    }
    if args.len() != 1 {
        return Err("expected directory client CONFIG.json".into());
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err("directory command too large".into());
    }
    let command: Command = serde_json::from_slice(&bytes)?;
    if serde_json::from_slice::<serde_json::Value>(&bytes)? != serde_json::to_value(&command)? {
        return Err("noncanonical directory command fields".into());
    }
    let client = open_client(Path::new(&args[0]))?;
    let result = execute(&client, &command).await;
    client.finish_command().await;
    let reply = result?;
    if matches!(reply, Response::Unavailable) {
        return Err("directory outcome unavailable".into());
    }
    println!("{}", serde_json::to_string(&reply)?);
    Ok(())
}
