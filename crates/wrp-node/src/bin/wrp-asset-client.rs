//! Portal-independent client. Input retains its operation key on network failure.
use std::{io::Read, path::Path};
use wrp_node::{
    asset_service::{open_client, Input},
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
        println!("wrp-asset-client CONFIG.json < request.json\nInput contains operation and request. Reads one response without automatic resubmission. Required replica_group probes only explicitly pinned endpoints.");
        return Ok(());
    }
    if args.len() != 1 {
        return Err("expected a private client configuration path".into());
    }
    let mut bytes = Vec::new();
    std::io::stdin().take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err("request exceeds 8192 bytes".into());
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let client = open_client(Path::new(&args[0]))?;
    let result = wrp_node::asset_service::execute(&client, input.operation, &input.request).await;
    client.close().await;
    println!("{}", serde_json::to_string(&result?)?);
    Ok(())
}
