//! One-shot native workshop client. Never retry a write automatically.
use std::{io::Read, path::Path};
use wrp_node::{
    workshop::{Command, MAX_INPUT},
    workshop_client::{execute, open_client},
    Result,
};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::json!({"error":error.to_string(),"outcome":"unknown_if_sent",
            "retry":"keep the original actor and intent for Lookup"})
        );
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-workshop-client CONFIG.json < request.json\nProbe, Submit, Lookup or Events. Retain the original actor and intent on unknown outcomes. No automatic write retries.");
        return Ok(());
    }
    if args.len() != 1 {
        return Err("expected a private client configuration path".into());
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err("workshop request too large".into());
    }
    let body: Command = serde_json::from_slice(&bytes)?;
    let client = open_client(Path::new(&args[0]))?;
    let result = execute(&client, &body).await;
    client.close().await;
    println!("{}", serde_json::to_string(&result?)?);
    Ok(())
}
