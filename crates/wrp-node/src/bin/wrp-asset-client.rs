//! Portal-independent client. Input retains its operation key on network failure.
use std::{io::Read, path::Path};
use wrp_node::{
    asset_client::{
        execute,
        journal::{execute_recorded, recover_file, LocalCommand, RecoveryFile},
        open_client,
    },
    asset_service::{Input, MAX_REQUEST_BYTES},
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
        println!("wrp-asset-client CONFIG.json < request.json\nInput contains operation and request. Reads one response without automatic resubmission. Required replica_group probes only explicitly pinned endpoints.\nwrp-asset-client CONFIG.json --journal PRIVATE.sqlite < command.json\nSubmit, Recover or Resend. Saves the original request before business I/O. Unencrypted local files require a private directory and synthetic data.\nwrp-asset-client CONFIG.json --journal PRIVATE.sqlite --recover-file < wrp-asset-recovery.json\nRead-only network lookup. Imports only an exact, online-confirmed decision.");
        return Ok(());
    }
    let recorded = args.len() == 3 && args[1] == "--journal";
    let imported = args.len() == 4 && args[1] == "--journal" && args[3] == "--recover-file";
    if args.len() != 1 && !recorded && !imported {
        return Err("expected CONFIG.json and optional --journal PRIVATE.sqlite".into());
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err("request exceeds 8192 bytes".into());
    }
    let path = Path::new(&args[0]);
    let result = if imported {
        let file = RecoveryFile::parse(&bytes)?;
        let client = open_client(path)?;
        let result = recover_file(&client, Path::new(&args[2]), file).await;
        client.finish_command().await;
        result
    } else if recorded {
        let command: LocalCommand = serde_json::from_slice(&bytes)?;
        let client = open_client(path)?;
        let result = execute_recorded(&client, Path::new(&args[2]), command).await;
        client.finish_command().await;
        result
    } else {
        let input: Input = serde_json::from_slice(&bytes)?;
        let client = open_client(path)?;
        let result = execute(&client, input.operation, &input.request).await;
        client.finish_command().await;
        result
    };
    println!("{}", serde_json::to_string(&result?)?);
    Ok(())
}
