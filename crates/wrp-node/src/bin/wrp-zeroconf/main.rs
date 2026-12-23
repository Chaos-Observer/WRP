//! Dispatch the wrp-zero-config/1 directory, relay and demonstration clients.
use crate::args::TunnelHostArgs;
use crate::common::{resolve_socket, PROFILE};
use serde_json::json;
use std::io::Write;
use std::time::Duration;

mod advertisement;
mod args;
mod common;
mod directory;
mod node;
mod private_input;
mod turn_service;

use args::{parse_command, Command};
use directory::run_serve;
use node::run_node;
use turn_service::{run_turn_host, run_turn_server};

fn run_tunnel_host(args: &TunnelHostArgs) -> Result<(), String> {
    let forwarder = wrp_node::tunnel::start_host_forwarder(
        &args.relay,
        &args.id,
        args.session.as_deref(),
        &args.target,
        &args.listen,
    )
    .map_err(|error| error.to_string())?;
    println!(
        "{}",
        json!({
            "event": "tunnel-host-ready",
            "profile": PROFILE,
            "node_id": args.id,
            "session": args.session,
            "target": args.target,
            "listen": forwarder.listen.map(|address| address.to_string()),
        })
    );
    let _ = std::io::stdout().flush();
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    match command {
        Command::Help => {
            println!("wrp-zeroconf serve --listen HOST:PORT [--trust-key HEX] [--revocation-store FILE] [--records-store FILE] [--propagate-to HOST:PORT[,..]] | stun-probe --server HOST:PORT [--timeout-ms N] | node --id ID [--listen HOST:PORT] --rendezvous HOST:PORT[,..] [--relay HOST:PORT[,..]] [--peer ID] [--text TEXT] [--advertise ADDR[:PORT],..] [--peer-invite JSON|@FILE] [--secret S] [--signing-key HEX64] [--publisher-store PRIVATE.sqlite] [--sequence N] [--refresh-seconds N] [--no-direct] [--revoke [--revoke-seq N] | --retry-withdrawal] | tunnel-host --id ID --relay HOST:PORT [--session ID] --target HOST:PORT [--listen HOST:PORT] | turn-server --listen HOST:PORT --public-ip IP --user NAME=PASSWORD [--realm R] [--relay-bind ADDR] [--audit-log FILE] [--credential-ttl SECONDS] [--auth-rate N] | turn-host --server HOST:PORT --username U --password P --realm R --target HOST:PORT [--allow-peer IP] [--rendezvous HOST:PORT --id NODE_ID [--max-peers N]]
Rendezvous + relay, node, QUIC tunnel forwarder and standard TURN server/host CLI for wrp-zero-config/1. TURN uses long-term credentials (RFC 8656 via the turn crate).
Prefer --private-stdin immediately after node, turn-host or turn-server. Supply one UTF-8 JSON object via a private pipe, then EOF (16 KiB limit).
node: signing_key and optional secret. turn-host: password. turn-server: users array with username and password. Never mix with credential flags.");
        }
        Command::Serve {
            listen,
            trust_keys,
            revocation_store,
            record_store,
            propagate,
        } => run_serve(
            &listen,
            &trust_keys,
            revocation_store.as_deref(),
            record_store.as_deref(),
            &propagate,
        ),
        Command::Node(node_args) => match run_node(&node_args) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(error) => {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        },
        Command::TunnelHost(tunnel) => {
            if let Err(error) = run_tunnel_host(&tunnel) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::TurnServer(turn_server) => {
            if let Err(error) = run_turn_server(&turn_server) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::TurnHost(turn_host) => {
            if let Err(error) = run_turn_host(&turn_host) {
                eprintln!("{}", json!({"event": "error", "error": error}));
                std::process::exit(1);
            }
        }
        Command::StunProbe { server, timeout_ms } => {
            let outcome = resolve_socket(&server).and_then(|address| {
                wrp_node::stun::query(address, Duration::from_millis(timeout_ms.clamp(100, 5_000)))
                    .map_err(|error| error.to_string())
                    .map(|mapped| (address, mapped))
            });
            match outcome {
                Ok((address, mapped)) => {
                    println!(
                        "{}",
                        json!({
                            "event": "stun-mapping",
                            "profile": PROFILE,
                            "server": address.to_string(),
                            "address": mapped.to_string(),
                            "ip": mapped.ip().to_string(),
                            "port": mapped.port(),
                        })
                    );
                }
                Err(error) => {
                    eprintln!("{}", json!({"event": "error", "error": error}));
                    std::process::exit(1);
                }
            }
        }
    }
}
