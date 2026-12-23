//! Local CLI parsing. No network state is mutated during argument parsing.
use crate::common::resolve_list;
use crate::private_input::{self, Private};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

const DEFAULT_SECRET: &str = "wrp-zeroconf-demo-secret";

pub(super) struct NodeArgs {
    pub(super) id: String,
    pub(super) listen: String,
    pub(super) rendezvous: Option<String>,
    pub(super) relay: Option<String>,
    pub(super) peer: Option<String>,
    pub(super) text: String,
    pub(super) advertise: Option<String>,
    pub(super) peer_invite: Option<String>,
    pub(super) secret: String,
    pub(super) no_direct: bool,
    pub(super) revoke: bool,
    pub(super) revoke_seq: Option<u64>,
    pub(super) retry_withdrawal: bool,
    pub(super) publisher_store: Option<PathBuf>,
    pub(super) signing_key: Option<String>,
    pub(super) refresh_seconds: u64,
    pub(super) sequence: Option<u64>,
}

pub(super) struct TunnelHostArgs {
    pub(super) id: String,
    pub(super) relay: String,
    pub(super) session: Option<String>,
    pub(super) target: String,
    pub(super) listen: String,
}

pub(super) struct TurnServerArgs {
    pub(super) listen: String,
    pub(super) public_ip: IpAddr,
    pub(super) relay_bind: String,
    pub(super) realm: String,
    pub(super) users: Vec<(String, String)>,
    pub(super) audit_log: Option<PathBuf>,
    pub(super) credential_ttl_seconds: u64,
    pub(super) auth_rate: u64,
}

pub(super) struct TurnHostArgs {
    pub(super) server: String,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) realm: String,
    pub(super) target: String,
    pub(super) software: Option<String>,
    pub(super) allow_peers: Vec<IpAddr>,
    pub(super) rendezvous: Option<String>,
    pub(super) id: String,
    pub(super) max_peers: usize,
}

pub(super) enum Command {
    Help,
    Serve {
        listen: String,
        trust_keys: Vec<String>,
        revocation_store: Option<PathBuf>,
        record_store: Option<PathBuf>,
        propagate: Vec<SocketAddr>,
    },
    Node(Box<NodeArgs>),
    TunnelHost(Box<TunnelHostArgs>),
    TurnServer(Box<TurnServerArgs>),
    TurnHost(Box<TurnHostArgs>),
    StunProbe {
        server: String,
        timeout_ms: u64,
    },
}

fn parse_node_args(args: &[String], private: Private) -> Result<NodeArgs, String> {
    let mut parsed = NodeArgs {
        id: String::new(),
        listen: "0.0.0.0:0".into(),
        rendezvous: None,
        relay: None,
        peer: None,
        text: "hello".into(),
        advertise: None,
        peer_invite: None,
        secret: private
            .secret
            .or_else(|| std::env::var("WRP_ZEROCONF_SECRET").ok())
            .unwrap_or_else(|| DEFAULT_SECRET.to_string()),
        no_direct: false,
        revoke: false,
        revoke_seq: None,
        retry_withdrawal: false,
        publisher_store: None,
        signing_key: private
            .key
            .or_else(|| std::env::var("WRP_ZEROCONF_SIGNING_KEY").ok()),
        refresh_seconds: 300,
        sequence: None,
    };
    let take = |index: &mut usize, name: &str| -> Result<String, String> {
        *index += 1;
        args.get(*index)
            .cloned()
            .ok_or_else(|| format!("{name} requires a value"))
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--id" => parsed.id = take(&mut index, "--id")?,
            "--listen" => parsed.listen = take(&mut index, "--listen")?,
            "--rendezvous" => parsed.rendezvous = Some(take(&mut index, "--rendezvous")?),
            "--relay" => parsed.relay = Some(take(&mut index, "--relay")?),
            "--peer" => parsed.peer = Some(take(&mut index, "--peer")?),
            "--text" => parsed.text = take(&mut index, "--text")?,
            "--advertise" => parsed.advertise = Some(take(&mut index, "--advertise")?),
            "--peer-invite" => parsed.peer_invite = Some(take(&mut index, "--peer-invite")?),
            "--secret" => parsed.secret = take(&mut index, "--secret")?,
            "--revoke-seq" => {
                parsed.revoke_seq = Some(
                    take(&mut index, "--revoke-seq")?
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("invalid --revoke-seq")?,
                );
            }
            "--retry-withdrawal" => parsed.retry_withdrawal = true,
            "--publisher-store" => {
                parsed.publisher_store = Some(PathBuf::from(take(&mut index, "--publisher-store")?))
            }
            "--signing-key" => parsed.signing_key = Some(take(&mut index, "--signing-key")?),
            "--sequence" => {
                parsed.sequence = Some(
                    take(&mut index, "--sequence")?
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("invalid --sequence")?,
                );
            }
            "--refresh-seconds" => {
                let value = take(&mut index, "--refresh-seconds")?;
                parsed.refresh_seconds = value
                    .parse::<u64>()
                    .map_err(|_| "--refresh-seconds must be a non-negative integer".to_string())?;
            }
            "--no-direct" => parsed.no_direct = true,
            "--revoke" => parsed.revoke = true,
            other => return Err(format!("unexpected argument: {other}")),
        }
        index += 1;
    }
    if parsed.id.is_empty() && parsed.signing_key.is_none() {
        return Err("node requires --id (or --signing-key)".into());
    }
    if parsed.publisher_store.is_some()
        && (parsed.signing_key.is_none() || parsed.peer_invite.is_some())
    {
        return Err("--publisher-store requires a signed directory node".into());
    }
    if parsed.retry_withdrawal
        && (parsed.publisher_store.is_none()
            || parsed.revoke
            || parsed.revoke_seq.is_some()
            || parsed.sequence.is_some())
    {
        return Err("--retry-withdrawal only reads an existing --publisher-store".into());
    }
    if parsed.revoke_seq.is_some() && !parsed.revoke {
        return Err("--revoke-seq requires --revoke".into());
    }
    if (parsed.revoke || parsed.retry_withdrawal)
        && (parsed.peer_invite.is_some() || parsed.peer.is_some())
    {
        return Err("withdrawal cannot be combined with a peer request".into());
    }
    if parsed.revoke && parsed.publisher_store.is_some() && parsed.sequence.is_some() {
        return Err("use --revoke-seq for a withdrawal".into());
    }
    Ok(parsed)
}

pub(super) fn parse_command(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    let (private, args) = if args.get(1).is_some_and(|arg| arg == "--private-stdin") {
        (private_input::receive(first, &args[2..])?, &args[1..])
    } else {
        (Private::default(), args)
    };
    match first.as_str() {
        "--help" | "-h" | "help" => Ok(Command::Help),
        "serve" => {
            let mut listen = "0.0.0.0:9000".to_string();
            let mut trust_keys = Vec::new();
            let mut revocation_store = None;
            let mut record_store = None;
            let mut propagate = Vec::new();
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--listen" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--listen requires a value".into());
                        };
                        listen = value.clone();
                        index += 1;
                    }
                    "--trust-key" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--trust-key requires a value".into());
                        };
                        trust_keys.push(value.clone());
                        index += 1;
                    }
                    "--revocation-store" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--revocation-store requires a value".into());
                        };
                        revocation_store = Some(PathBuf::from(value));
                        index += 1;
                    }
                    "--records-store" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--records-store requires a value".into());
                        };
                        record_store = Some(PathBuf::from(value));
                        index += 1;
                    }
                    "--propagate-to" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--propagate-to requires a value".into());
                        };
                        propagate.extend(resolve_list(value)?);
                        index += 1;
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            Ok(Command::Serve {
                listen,
                trust_keys,
                revocation_store,
                record_store,
                propagate,
            })
        }
        "node" => Ok(Command::Node(Box::new(parse_node_args(
            &args[1..],
            private,
        )?))),
        "tunnel-host" => {
            let mut id = String::new();
            let mut relay = None;
            let mut session = None;
            let mut target = None;
            let mut listen = "127.0.0.1:0".to_string();
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--id" => id = value(&mut index, "--id")?,
                    "--relay" => relay = Some(value(&mut index, "--relay")?),
                    "--session" => session = Some(value(&mut index, "--session")?),
                    "--target" => target = Some(value(&mut index, "--target")?),
                    "--listen" => listen = value(&mut index, "--listen")?,
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            if id.is_empty() || relay.is_none() || target.is_none() {
                return Err("tunnel-host requires --id, --relay and --target".into());
            }
            Ok(Command::TunnelHost(Box::new(TunnelHostArgs {
                id,
                relay: relay.unwrap_or_default(),
                session,
                target: target.unwrap_or_default(),
                listen,
            })))
        }
        "turn-host" => {
            let mut server = String::new();
            let mut username = String::new();
            let mut password = private.password.unwrap_or_default();
            let mut realm = String::new();
            let mut target = String::new();
            let mut software = None;
            let mut allow_peers = Vec::new();
            let mut rendezvous = None;
            let mut id = String::new();
            let mut max_peers = 64usize;
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--server" => server = value(&mut index, "--server")?,
                    "--username" => username = value(&mut index, "--username")?,
                    "--password" => password = value(&mut index, "--password")?,
                    "--realm" => realm = value(&mut index, "--realm")?,
                    "--target" => target = value(&mut index, "--target")?,
                    "--rendezvous" => rendezvous = Some(value(&mut index, "--rendezvous")?),
                    "--id" => id = value(&mut index, "--id")?,
                    "--max-peers" => {
                        let text = value(&mut index, "--max-peers")?;
                        max_peers = text
                            .parse::<usize>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--max-peers must be a positive integer")?
                            .min(256);
                    }
                    "--software" => software = Some(value(&mut index, "--software")?),
                    "--allow-peer" => {
                        let text = value(&mut index, "--allow-peer")?;
                        allow_peers.push(
                            text.parse::<IpAddr>()
                                .map_err(|_| "--allow-peer must be an IP address".to_string())?,
                        );
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            if server.is_empty()
                || username.is_empty()
                || password.is_empty()
                || realm.is_empty()
                || target.is_empty()
            {
                return Err(
                    "turn-host requires --server, --username, --password, --realm and --target"
                        .into(),
                );
            }
            if rendezvous.is_some() && id.is_empty() {
                return Err("turn-host --rendezvous requires --id NODE_ID".into());
            }
            Ok(Command::TurnHost(Box::new(TurnHostArgs {
                server,
                username,
                password,
                realm,
                target,
                software,
                allow_peers,
                rendezvous,
                id,
                max_peers,
            })))
        }
        "turn-server" => {
            let mut listen = "0.0.0.0:3478".to_string();
            let mut public_ip: Option<IpAddr> = None;
            let mut relay_bind = "0.0.0.0".to_string();
            let mut realm = "wrp-zero-config".to_string();
            let mut users = private.users;
            let mut audit_log = None;
            let mut credential_ttl_seconds = 0u64;
            let mut auth_rate = 0u64;
            let mut index = 1;
            while index < args.len() {
                let value = |index: &mut usize, name: &str| -> Result<String, String> {
                    *index += 1;
                    args.get(*index)
                        .cloned()
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match args[index].as_str() {
                    "--listen" => listen = value(&mut index, "--listen")?,
                    "--public-ip" => {
                        let text = value(&mut index, "--public-ip")?;
                        public_ip = Some(
                            text.parse::<IpAddr>()
                                .map_err(|_| "--public-ip must be an IP address".to_string())?,
                        );
                    }
                    "--relay-bind" => relay_bind = value(&mut index, "--relay-bind")?,
                    "--realm" => realm = value(&mut index, "--realm")?,
                    "--audit-log" => {
                        audit_log = Some(PathBuf::from(value(&mut index, "--audit-log")?))
                    }
                    "--credential-ttl" => {
                        let text = value(&mut index, "--credential-ttl")?;
                        credential_ttl_seconds = text.parse::<u64>().map_err(|_| {
                            "--credential-ttl must be a non-negative integer".to_string()
                        })?;
                    }
                    "--auth-rate" => {
                        let text = value(&mut index, "--auth-rate")?;
                        auth_rate = text
                            .parse::<u64>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--auth-rate must be a positive integer")?;
                    }
                    "--user" => {
                        let text = value(&mut index, "--user")?;
                        let (user, password) = text
                            .split_once('=')
                            .filter(|(user, password)| !user.is_empty() && !password.is_empty())
                            .ok_or_else(|| "--user must be NAME=PASSWORD".to_string())?;
                        users.push((user.to_string(), password.to_string()));
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            let Some(public_ip) = public_ip else {
                return Err("turn-server requires --public-ip".into());
            };
            if users.is_empty() {
                return Err("turn-server requires at least one --user NAME=PASSWORD".into());
            }
            Ok(Command::TurnServer(Box::new(TurnServerArgs {
                listen,
                public_ip,
                relay_bind,
                realm,
                users,
                audit_log,
                credential_ttl_seconds,
                auth_rate,
            })))
        }
        "stun-probe" => {
            let mut server = None;
            let mut timeout_ms = 1000u64;
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--server" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--server requires a value".into());
                        };
                        server = Some(value.clone());
                        index += 1;
                    }
                    "--timeout-ms" => {
                        let Some(value) = args.get(index + 1) else {
                            return Err("--timeout-ms requires a value".into());
                        };
                        timeout_ms = value
                            .parse::<u64>()
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or("--timeout-ms must be a positive integer")?;
                        index += 1;
                    }
                    other => return Err(format!("unexpected argument: {other}")),
                }
                index += 1;
            }
            let Some(server) = server else {
                return Err("stun-probe requires --server HOST:PORT".into());
            };
            Ok(Command::StunProbe { server, timeout_ms })
        }
        other => Err(format!("unknown command: {other}")),
    }
}
