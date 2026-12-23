//! Native account control and inventory client. One explicit operation per run.
use serde_json::Value;
use std::{io::Read, path::Path};
use wrp_core::OperationId;
use wrp_node::{
    clients::account_assets::{
        diagnose, execute,
        journal::{execute_recorded, RecoveryFile},
        open_client,
    },
    config::Client,
    services::account_assets::{decode, MAX_INPUT},
    Result,
};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::json!({"error":error.to_string(),"outcome":"unknown_if_sent","retry":"keep the exact original for a read-only lookup"})
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-account-assets-client CONFIG.json < command.json\nProbe, Access, Control, Balance, Inventory, Submit or Lookup.\nUse CONFIG.json --diagnose without stdin for redacted read-only path results. One business call per run.\nwrp-account-assets-client CONFIG.json --journal PRIVATE.sqlite < command.json\nSubmit, Recover or explicit Resend. Store synthetic data only in a private directory.\nAppend --export and pass an operation ID array on stdin for a recovery file.\nAppend --recover-file and pass that file on stdin for a read-only online lookup on a currently authorized device.");
        return Ok(());
    }
    if args.len() == 2 && args[1] == "--diagnose" {
        let client = open_client(Path::new(&args[0]))?;
        let report = diagnose(&client).await;
        client.finish_command().await;
        println!("{}", serde_json::to_string(&report?)?);
        return Ok(());
    }
    let mode = match args.as_slice() {
        [_]=>Mode::Direct,
        [_,flag,path] if flag=="--journal"=>Mode::Recorded(Path::new(path)),
        [_,flag,path,option] if flag=="--journal" && option=="--export"=>Mode::Export(Path::new(path)),
        [_,flag,path,option] if flag=="--journal" && option=="--recover-file"=>Mode::Import(Path::new(path)),
        _=>return Err("expected CONFIG.json and optional --journal PRIVATE.sqlite [--export | --recover-file]".into()),
    };
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err("account assets input exceeds 8192 bytes".into());
    }
    let client = open_client(Path::new(&args[0]))?;
    let result = process(&client, mode, &bytes).await;
    client.finish_command().await;
    println!("{}", result?);
    Ok(())
}
enum Mode<'a> {
    Direct,
    Recorded(&'a Path),
    Export(&'a Path),
    Import(&'a Path),
}

async fn process(client: &Client, mode: Mode<'_>, bytes: &[u8]) -> Result<Value> {
    let reply = match mode {
        Mode::Direct => execute(client, &decode(bytes, MAX_INPUT)?).await?,
        Mode::Recorded(path) => execute_recorded(client, path, decode(bytes, MAX_INPUT)?).await?,
        Mode::Export(path) => {
            let key: OperationId = decode(bytes, MAX_INPUT)?;
            return Ok(serde_json::to_value(RecoveryFile::export(
                client, path, key,
            )?)?);
        }
        Mode::Import(path) => RecoveryFile::parse(bytes)?.recover(client, path).await?,
    };
    Ok(serde_json::to_value(reply)?)
}
