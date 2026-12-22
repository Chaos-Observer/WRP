//! Limits, candidate validation and control message primitives.
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const TURN_CONTROL_LEASE_SECONDS: u64 = 120;
pub const PROFILE: &str = "wrp-zero-config/1";
pub const MAX_CONTROL_BYTES: usize = 4096;
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_PAYLOAD_BYTES: usize = 2048;
pub const DEFAULT_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_TTL_SECONDS: u64 = 600;
pub const MAX_SESSION_QUOTA: u64 = 1024 * 1024;
pub const MAX_RECORDS: usize = 1024;
pub const MAX_ATTACHED: usize = 1024;
pub const MAX_SESSIONS: usize = 1024;
const MAX_RECORD_TTL_SECONDS: u64 = 7 * 86_400;
const CLOCK_SKEW_SECONDS: u64 = 300;

pub(super) fn valid_window(
    issued: Option<&Value>,
    expires: Option<&Value>,
) -> Result<(u64, u64), &'static str> {
    let issued = issued
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("invalid")?;
    let expires = expires
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or("invalid")?;
    if expires <= issued || expires - issued > MAX_RECORD_TTL_SECONDS {
        return Err("invalid");
    }
    let now = epoch_seconds();
    if issued > now + CLOCK_SKEW_SECONDS {
        return Err("invalid");
    }
    if expires <= now {
        return Err("expired");
    }
    Ok((issued, expires))
}

pub(super) fn valid_id(value: Option<&Value>) -> Option<&str> {
    value?.as_str().filter(|text| valid_id_str(text))
}

pub(super) fn valid_session(value: Option<&Value>) -> Option<&str> {
    let text = value?.as_str()?;
    (!text.is_empty()
        && text.len() <= 96
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)))
    .then_some(text)
}

pub(super) fn error(session: Option<&str>, reason: &str) -> Value {
    json!({"type": "error", "session": session.unwrap_or(""), "reason": reason})
}

pub(super) fn decimal(value: Option<&Value>) -> Option<u64> {
    value?.as_str()?.parse::<u64>().ok()
}

pub(super) fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn resolve_socket(text: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut iter = text
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {text}: {error}"))?;
    iter.next().ok_or_else(|| format!("cannot resolve {text}"))
}

pub(super) fn resolve_list(text: &str) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if !part.is_empty() {
            let address = resolve_socket(part)?;
            if !out.contains(&address) {
                out.push(address);
            }
        }
    }
    Ok(out)
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

pub(super) fn valid_id_str(text: &str) -> bool {
    let simple = !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let signed = text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    simple || signed
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    (b[0] & 0xe0) == 0x20
        && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
        && !(b[0] == 0x3f && b[1] == 0xff && (b[2] & 0xf0) == 0)
}

fn is_near_local_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
}

pub(super) fn candidate_scope(address: &str) -> Option<&'static str> {
    let ip: IpAddr = address.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
                Some("near-local")
            } else if is_public_v4(v4) && !v4.is_multicast() {
                Some("ipv4")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || is_near_local_v6(v6) {
                Some("near-local")
            } else if is_global_v6(v6) {
                Some("global-v6")
            } else {
                None
            }
        }
    }
}

pub(super) fn make_candidate(
    scope: &str,
    address: &str,
    port: u16,
    priority: u32,
    generation: u32,
) -> Option<Value> {
    let ip: IpAddr = address.parse().ok()?;
    let canonical = ip.to_string();
    if canonical != address || port == 0 || priority > 255 || generation == 0 {
        return None;
    }
    let allowed = match scope {
        "ipv4" => matches!(ip, IpAddr::V4(v) if is_public_v4(v) && !v.is_multicast()),
        "global-v6" => matches!(ip, IpAddr::V6(v) if is_global_v6(v)),
        "near-local" => match ip {
            IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
            IpAddr::V6(v) => v.is_loopback() || is_near_local_v6(v),
        },
        "relay" => match ip {
            IpAddr::V4(v) => {
                v.is_loopback() || v.is_private() || (is_public_v4(v) && !v.is_multicast())
            }
            IpAddr::V6(v) => v.is_loopback() || is_near_local_v6(v) || is_global_v6(v),
        },
        _ => false,
    };
    if !allowed {
        return None;
    }
    Some(json!({
        "scope": scope,
        "address": canonical,
        "port": port.to_string(),
        "priority": priority.to_string(),
        "generation": generation.to_string(),
    }))
}

pub(super) fn candidate_ok(candidate: &Value) -> bool {
    let (Some(scope), Some(address)) = (candidate["scope"].as_str(), candidate["address"].as_str())
    else {
        return false;
    };
    let (Some(port), Some(priority), Some(generation)) = (
        candidate["port"]
            .as_str()
            .and_then(|s| s.parse::<u16>().ok()),
        candidate["priority"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok()),
        candidate["generation"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok()),
    ) else {
        return false;
    };
    make_candidate(scope, address, port, priority, generation).is_some()
}

pub(super) fn sort_candidates(list: &mut [Value]) {
    fn key(c: &Value) -> (u8, Reverse<u32>, Reverse<u32>, String, u16) {
        let rank = match c["scope"].as_str().unwrap_or("") {
            "global-v6" => 0,
            "ipv4" => 1,
            "near-local" => 2,
            _ => 3,
        };
        (
            rank,
            Reverse(
                c["priority"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            ),
            Reverse(
                c["generation"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            ),
            c["address"].as_str().unwrap_or("").to_owned(),
            c["port"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    }
    list.sort_by_key(key);
}
