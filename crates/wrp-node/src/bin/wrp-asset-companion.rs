//! User-owned loopback bridge. Never send its session capability to telemetry.
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};
use wrp_node::Result;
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
        println!("wrp-asset-companion [--account-assets] CLIENT_CONFIG.json EXACT_ALLOWED_WEB_ORIGIN\nUse --account-assets for device-authorized account inventory. Without it the profile is assets-raft-host/1.\nBinds loopback on an ephemeral port. The readiness capability is private, expires after 30 minutes and must not be captured in logs.");
        return Ok(());
    }
    let (account, path, origin) = match args.as_slice() {
        [flag, path, origin] if flag == "--account-assets" => (true, path, origin),
        [path, origin] if path != "--account-assets" => (false, path, origin),
        _ => return Err(
            "expected optional --account-assets, client configuration and exact allowed web origin"
                .into(),
        ),
    };
    let origin = origin.to_str().ok_or("invalid web origin")?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (listener, router, capability) = if account {
        wrp_node::companion::bind_account_assets(Path::new(path), origin, address).await?
    } else {
        wrp_node::companion::bind_assets(Path::new(path), origin, address).await?
    };
    println!(
        "{}",
        serde_json::json!({"ready":true,"address":listener.local_addr()?.to_string(),"capability":capability,"expires_in_seconds":wrp_node::companion::SESSION_SECONDS})
    );
    axum::serve(wrp_node::companion::BoundedListener::new(listener), router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
