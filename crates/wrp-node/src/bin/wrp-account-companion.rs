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
        println!("wrp-account-companion CLIENT_CONFIG.json EXACT_ALLOWED_WEB_ORIGIN\nBinds loopback on an ephemeral port. The readiness capability is private, expires after 30 minutes and must not be captured in logs.");
        return Ok(());
    }
    if args.len() != 2 {
        return Err("expected client configuration and exact allowed web origin".into());
    }
    let origin = args[1].to_str().ok_or("invalid web origin")?;
    let (listener, router, capability) = wrp_node::companion::bind_account(
        Path::new(&args[0]),
        origin,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .await?;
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
