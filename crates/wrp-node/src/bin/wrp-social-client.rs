//! Portal-independent client. Input retains its operation key on network failure.
use serde::Deserialize;
use std::{io::Read, path::Path};
use wrp_core::OperationId;
use wrp_node::social_service::{SocialRequest, SocialResponse, MAX_REQUEST_BYTES, SOCIAL_PROFILE};
use wrp_node::{config::open_social_client, Result};
use wrp_protocol::{Frame, FrameHeader, MessageKind, ProtocolVersion};
use wrp_transport_quic::{connect, request};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    operation: OperationId,
    request: SocialRequest,
}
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
        println!("wrp-social-client CONFIG.json [DISCOVERY.json] < request.json\nInput contains operation and request. Reads one response without automatic resubmission. Optional DISCOVERY.json resolves ordered direct candidate addresses via rendezvous lookup or offline invite; TLS pinning and enrollment still come from CONFIG.json.");
        return Ok(());
    }
    if args.len() != 1 && args.len() != 2 {
        return Err(
            "expected a private client configuration path and optional discovery path".into(),
        );
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err("social request exceeds byte budget".into());
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let expected_profile = if input.request.profile() == wrp_node::replicated_social::PROFILE {
        wrp_node::replicated_social::PROFILE
    } else {
        SOCIAL_PROFILE
    };
    let client = open_social_client(Path::new(&args[0]))?;
    let discovery = args.get(1).map(Path::new);
    if client.replicas.is_some() {
        if discovery.is_some() {
            return Err("discovery is not supported with replica_group".into());
        }
        let reply =
            wrp_node::social_client::execute(&client, input.operation, &input.request).await?;
        println!(
            "{}",
            serde_json::to_string(&SocialResponse {
                profile: expected_profile.into(),
                reply
            })?
        );
        client.endpoint.close(0_u32.into(), b"request complete");
        client.endpoint.wait_idle().await;
        return Ok(());
    }
    let frame = Frame::new(
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Intent,
            request: input.operation,
            sender: client.node,
            world: client.config.world,
            hop: 0,
            ttl_seconds: 5,
        },
        serde_json::to_vec(&input.request)?,
    )?;
    let resolved = match discovery {
        Some(path) => Some(wrp_node::discovery::resolve(path)?),
        None => None,
    };
    let addresses = match &resolved {
        Some(resolved) => resolved.addresses.clone(),
        None => vec![client.config.server_address],
    };
    let mut connection = None;
    let mut last_error = None;
    for address in addresses {
        let endpoint = match client.endpoint_for(address) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        match connect(endpoint, address, &client.config.server_name, &client.pins).await {
            Ok(opened) => {
                connection = Some(opened);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let Some(connection) = connection else {
        return Err(last_error.unwrap_or_else(|| "no discovered candidate address".into()));
    };
    let response = request(&connection, &client.pins, &frame).await?;
    let reply: SocialResponse = serde_json::from_slice(&response.payload)?;
    if reply.profile != expected_profile {
        return Err("unexpected social response profile".into());
    }
    println!("{}", serde_json::to_string(&reply)?);
    client.close().await;
    Ok(())
}
