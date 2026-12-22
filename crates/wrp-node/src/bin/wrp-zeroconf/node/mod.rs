//! Local demonstration node and candidate selection.
mod client;
use crate::advertisement::{load_signer, parse_advertise_entry, registration_message};
use crate::args::NodeArgs;
use crate::common::{
    candidate_scope, epoch_seconds, make_candidate, resolve_list, resolve_socket, valid_id_str,
    DEFAULT_TTL_SECONDS, PROFILE,
};
use client::NodeCli;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

fn matches_route(value: &Value, target: &str) -> bool {
    if value["node_id"] != target {
        return false;
    }
    if value.get("advertisement").is_some() || target.len() == 64 {
        return wrp_protocol::connectivity::Advertisement::verify_record(
            value,
            epoch_seconds(),
            300,
        )
        .is_ok_and(|ad| ad.signing_key == target && value.get("candidates").is_some());
    }
    value.get("expires_at").is_none()
        || crate::common::decimal(value.get("expires_at")).is_some_and(|t| t > epoch_seconds())
}

pub(super) fn run_node(args: &NodeArgs) -> Result<i32, String> {
    let signer = match &args.signing_key {
        Some(seed) => Some(load_signer(seed)?),
        None => None,
    };
    let node_id = match &signer {
        Some(signer) => {
            if !args.id.is_empty() && args.id != signer.public {
                return Err("--id must equal the signing key public key in signed mode".into());
            }
            signer.public.clone()
        }
        None => args.id.clone(),
    };
    if !valid_id_str(&node_id) {
        return Err("invalid --id".into());
    }
    let bind = resolve_socket(&args.listen)?;
    let socket = UdpSocket::bind(bind).map_err(|error| format!("bind failed: {error}"))?;
    let local = socket.local_addr().map_err(|error| error.to_string())?;
    let mut node = NodeCli {
        id: node_id.clone(),
        secret: args.secret.clone().into_bytes(),
        socket,
        port: local.port(),
        results: BTreeMap::new(),
    };

    if let Some(invite_arg) = &args.peer_invite {
        let text = if let Some(path) = invite_arg.strip_prefix('@') {
            std::fs::read_to_string(path).map_err(|error| format!("bad invite: {error}"))?
        } else {
            invite_arg.clone()
        };
        let invite: Value =
            serde_json::from_str(&text).map_err(|error| format!("bad invite: {error}"))?;
        if let Some(profile) = invite["profile"].as_str() {
            if profile != PROFILE {
                return Err("invite profile mismatch".into());
            }
        }
        let target = args
            .peer
            .clone()
            .or_else(|| invite["node_id"].as_str().map(str::to_owned))
            .ok_or("invite has no valid node_id")?;
        if !valid_id_str(&target) || !matches_route(&invite, &target) {
            return Err("invite does not match the target or route time window".into());
        }
        for candidate in invite["candidates"].as_array().cloned().unwrap_or_default() {
            if candidate["scope"] == "relay" {
                if let (Some(address), Some(port)) = (
                    candidate["address"].as_str(),
                    candidate["port"]
                        .as_str()
                        .and_then(|s| s.parse::<u16>().ok()),
                ) {
                    if let Ok(ip) = address.parse::<IpAddr>() {
                        let _ = node.attach(SocketAddr::new(ip, port));
                    }
                }
            }
        }
        let mut outcome = node.perform(&invite, &target, &args.text);
        if let Value::Object(map) = &mut outcome {
            map.insert("event".into(), json!("result"));
            map.insert("from".into(), json!(node_id));
            map.insert("to".into(), json!(target));
            map.insert("text".into(), json!(args.text));
            map.insert("mode".into(), json!("invite"));
        }
        println!("{outcome}");
        return Ok(if outcome["status"] == "ok" { 0 } else { 1 });
    }

    let servers_text = args
        .rendezvous
        .as_deref()
        .or(args.relay.as_deref())
        .ok_or("need --rendezvous, --relay or --peer-invite")?;
    let relays_text = args
        .relay
        .as_deref()
        .or(args.rendezvous.as_deref())
        .unwrap_or(servers_text);
    let servers = resolve_list(servers_text)?;
    let relays = resolve_list(relays_text)?;
    if servers.is_empty() {
        return Err("no server endpoint".into());
    }
    if let (true, Some(signer)) = (args.revoke, &signer) {
        let seq = args
            .revoke_seq
            .parse::<u64>()
            .map_err(|_| "invalid --revoke-seq")?;
        let proof = signer.withdrawal(seq)?;
        let message = json!({"type":"withdraw","withdrawal":proof});
        let mut confirmed = 0;
        let mut reply = Value::Null;
        // A withdrawal does not re-register the route. Send the same proof to
        // every configured directory and record partial confirmation explicitly.
        for server in &servers {
            node.send(&message, *server);
            if let Some((observed, _)) = node.wait_for(
                |msg, source| {
                    source == *server
                        && ((msg["type"] == "revoked"
                            && msg["node_id"] == node_id
                            && msg["seq"] == proof.through)
                            || msg["type"] == "error")
                },
                Duration::from_secs(1),
            ) {
                if observed["type"] == "revoked" {
                    confirmed += 1;
                }
                reply = observed;
            }
        }
        let ok = confirmed == servers.len();
        println!(
            "{}",
            json!({"event":"revoke","node_id":node_id,"reply":reply,"confirmed":confirmed,"directories":servers.len(),"complete":ok})
        );
        return Ok(if ok { 0 } else { 1 });
    }
    for relay in &relays {
        let _ = node.attach(*relay);
    }

    let mut candidates: Vec<Value> = Vec::new();
    if !args.no_direct {
        let addresses: Vec<String> = if local.ip().is_unspecified() {
            vec!["127.0.0.1".into()]
        } else {
            vec![local.ip().to_string()]
        };
        for address in addresses {
            if let Some(candidate) = make_candidate("near-local", &address, node.port, 250, 1) {
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
    }
    for entry in args
        .advertise
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (address, port) = parse_advertise_entry(entry, node.port)?;
        let scope = candidate_scope(&address)
            .ok_or_else(|| format!("cannot advertise address {entry:?}"))?;
        let candidate = make_candidate(scope, &address, port, 230, 1)
            .ok_or_else(|| format!("cannot advertise address {entry:?}"))?;
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    for (index, relay) in relays.iter().enumerate() {
        let priority = 50u32.saturating_sub(index as u32);
        if let Some(candidate) =
            make_candidate("relay", &relay.ip().to_string(), relay.port(), priority, 1)
        {
            candidates.push(candidate);
        }
    }

    let mut sequence = args.sequence;
    let mut registered_once = false;
    let mut observed_reply: Option<Value> = None;
    let mut message = registration_message(signer.as_ref(), &node_id, sequence, &candidates)?;
    for server in &servers {
        if let Some(reply) = node.send_registration(*server, &message) {
            registered_once = true;
            if observed_reply.is_none() {
                observed_reply = reply.get("observed").cloned();
            }
        }
    }
    if !registered_once {
        return Err("rendezvous register failed".into());
    }

    if !args.no_direct {
        if let Some(observed) = &observed_reply {
            if let (Some(address), Some(port)) =
                (observed["address"].as_str(), observed["port"].as_u64())
            {
                if let Ok(ip) = address.parse::<IpAddr>() {
                    let text = ip.to_string();
                    let port = port as u16;
                    let port_text = port.to_string();
                    let exists = candidates.iter().any(|c| {
                        c["address"] == text && c["port"].as_str() == Some(port_text.as_str())
                    });
                    if !exists {
                        if let Some(scope) = candidate_scope(&text) {
                            if let Some(candidate) = make_candidate(scope, &text, port, 240, 1) {
                                candidates.push(candidate);
                                sequence =
                                    sequence.checked_add(1).ok_or("route sequence exhausted")?;
                                message = registration_message(
                                    signer.as_ref(),
                                    &node_id,
                                    sequence,
                                    &candidates,
                                )?;
                                for server in &servers {
                                    let _ = node.send_registration(*server, &message);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let now = epoch_seconds();
    let invite = if let Some(ad) = message.get("advertisement") {
        json!({"profile":PROFILE, "node_id":node_id, "advertisement":ad,
               "candidates":ad["candidates"], "issued_at":ad["issued_at"], "expires_at":ad["expires_at"]})
    } else {
        json!({"profile":PROFILE, "node_id":node_id, "issued_at":now.to_string(),
               "expires_at":(now + DEFAULT_TTL_SECONDS).to_string(), "candidates": candidates})
    };
    println!(
        "{}",
        json!({
            "event": "ready",
            "profile": PROFILE,
            "node_id": node_id,
            "signed": signer.is_some(),
            "sequence":sequence.to_string(),
            "listen_port": node.port,
            "candidates": candidates,
            "invite": invite,
            "mode": if args.peer.is_some() { "send" } else { "responder" },
        })
    );
    let _ = std::io::stdout().flush();

    if args.revoke {
        let message = json!({"type":"revoke","node_id":node_id,"seq":args.revoke_seq});
        node.send(&message, servers[0]);
        let reply = node
            .wait_for(
                |msg, source| {
                    source == servers[0] && (msg["type"] == "revoked" || msg["type"] == "error")
                },
                Duration::from_secs(1),
            )
            .map(|(msg, _)| msg)
            .unwrap_or(Value::Null);
        let ok = reply["type"] == "revoked";
        println!(
            "{}",
            json!({"event": "revoke", "node_id": node_id, "reply": reply})
        );
        return Ok(if ok { 0 } else { 1 });
    }
    if args.peer.is_none() {
        let refresh = Duration::from_secs(args.refresh_seconds);
        let mut last_route = Instant::now();
        let mut last_attach = Instant::now();
        loop {
            if let Some((msg, addr)) = node.recv(Duration::from_millis(200)) {
                node.handle_local(&msg, addr);
            }
            // Attachment is a short transport lease independent of publication.
            if last_attach.elapsed() >= wrp_node::tunnel::RENEW_INTERVAL {
                for relay in &relays {
                    node.send(&json!({"type":"attach","node_id":node_id}), *relay);
                }
                last_attach = Instant::now();
            }
            if !refresh.is_zero() && last_route.elapsed() >= refresh {
                sequence = sequence.checked_add(1).ok_or("route sequence exhausted")?;
                let message =
                    registration_message(signer.as_ref(), &node_id, sequence, &candidates)?;
                for server in &servers {
                    node.send(&message, *server);
                }
                last_route = Instant::now();
            }
        }
    }
    let peer = args.peer.clone().unwrap_or_default();
    let mut record = None;
    for server in &servers {
        node.send(&json!({"type": "lookup", "peer": peer}), *server);
        if let Some((msg, _)) = node.wait_for(
            |msg, source| source == *server && msg["type"] == "record" && matches_route(msg, &peer),
            Duration::from_secs(1),
        ) {
            record = Some(msg);
            break;
        }
    }
    let Some(record) = record else {
        println!(
            "{}",
            json!({"event": "error", "error": "peer not found", "peer": peer})
        );
        return Ok(1);
    };
    let mut outcome = node.perform(&record, &peer, &args.text);
    if let Value::Object(map) = &mut outcome {
        map.insert("event".into(), json!("result"));
        map.insert("from".into(), json!(node_id));
        map.insert("to".into(), json!(peer));
        map.insert("text".into(), json!(args.text));
    }
    println!("{outcome}");
    Ok(if outcome["status"] == "ok" { 0 } else { 1 })
}
