//! Portal-independent client. Input retains its operation key on network failure.
use std::{io::Read, path::Path};
use wrp_node::{
    account_client::{execute, open_client},
    account_region::{Command, Response},
    Result,
};
#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::json!({"error":error.to_string(),"outcome":"unknown_if_sent","retry":"retain original operation and intent"})
        );
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-account-client CONFIG.json < request.json\nSend one Control, Submit or JSON string Snapshot. Use --export without stdin to emit an offline survey record. Reads one response without automatic resubmission. Required replica_group probes only explicitly pinned endpoints.");
        return Ok(());
    }
    let export = args.len() == 2 && args[1] == "--export";
    if args.len() != 1 && !export {
        return Err("expected a private client configuration path".into());
    }
    let input = if export {
        Command::Snapshot
    } else {
        let mut bytes = Vec::new();
        std::io::stdin().take(8193).read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err("request exceeds 8192 bytes".into());
        }
        serde_json::from_slice(&bytes)?
    };
    let client = open_client(Path::new(&args[0]))?;
    let result = execute(&client, &input).await;
    client.finish_command().await;
    let reply = result?;
    if export {
        let Response::Snapshot(v) = reply else {
            return Err("no authorized snapshot available".into());
        };
        println!(
            "{}",
            serde_json::json!({"profile":wrp_world::pelagos::PROFILE,"seed":v.seed,"history":v.history})
        );
    } else {
        println!("{}", serde_json::to_string(&reply)?);
    }
    Ok(())
}
