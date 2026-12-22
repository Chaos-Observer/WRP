//! Diagnostic output is deliberately low-cardinality. No network addresses,
//! account identifiers, certificate pins or operation payloads are exported.
use super::{payload, response, Client, Command, Response, Result, PROFILE};
use crate::pinned_group;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Diagnostics {
    profile: &'static str,
    paths: Vec<PathStatus>,
}
#[derive(Debug, Serialize)]
struct PathStatus {
    index: usize,
    family: &'static str,
    adapter: &'static str,
    status: Status,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    QuorumRead,
    Unavailable,
    Rejected,
    Unexpected,
    #[serde(untagged)]
    Failed(pinned_group::ProbeError),
}

/// Test only explicitly configured, pinned endpoints. Never send a business
/// intent. Wait for every bounded probe. No result authorizes a subsequent call.
pub async fn diagnose(client: &Client) -> Result<Diagnostics> {
    let group = client
        .replicas
        .as_ref()
        .ok_or("missing account assets group")?;
    let actor = client.config.actor.ok_or("missing account")?;
    let mut tasks = pinned_group::probes(
        client,
        pinned_group::read_key()?,
        payload(Command::Probe, group.policy)?,
    )?;
    let mut paths = Vec::new();
    while let Some(attempt) = tasks.join_next().await {
        let (index, result) = attempt?;
        let target = &group.targets[index];
        let status = match result {
            Err(e) => Status::Failed(e),
            Ok((_session, frame)) => match response(frame) {
                Ok(Response::Leader {
                    profile,
                    world,
                    account,
                    policy,
                }) if profile == PROFILE
                    && world == client.config.world
                    && account.0 == actor.0
                    && policy == group.policy =>
                {
                    Status::QuorumRead
                }
                Ok(Response::Unavailable) => Status::Unavailable,
                Ok(Response::Invalid | Response::Rejected(_)) => Status::Rejected,
                _ => Status::Unexpected,
            },
        };
        let adapter = client
            .discovery
            .iter()
            .find_map(|r| r.adapter(target.address))
            .unwrap_or("direct");
        let family = if target.address.is_ipv6() {
            "ipv6"
        } else {
            "ipv4"
        };
        paths.push(PathStatus {
            index,
            adapter,
            family,
            status,
        });
    }
    paths.sort_by_key(|row| row.index);
    Ok(Diagnostics {
        profile: "wrp-account-asset-paths/1",
        paths,
    })
}
