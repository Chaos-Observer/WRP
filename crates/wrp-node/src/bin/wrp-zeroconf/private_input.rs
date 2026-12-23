//! Bounded, role-specific startup input from a private launcher pipe.
//! No input bytes, JSON field names, process arguments or parser errors are echoed.
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::{IsTerminal, Read};

const MAX_BYTES: u64 = 16 * 1024;
const INVALID: &str = "invalid private startup input";

#[derive(Default)]
pub(super) struct Private {
    pub(super) key: Option<String>,
    pub(super) secret: Option<String>,
    pub(super) password: Option<String>,
    pub(super) users: Vec<(String, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    signing_key: String,
    #[serde(default)]
    secret: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    users: Vec<Entry>,
}

fn valid(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn decode(role: &str, reader: impl Read) -> Result<Private, &'static str> {
    let mut raw = Vec::new();
    reader
        .take(MAX_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| INVALID)?;
    if raw.len() as u64 > MAX_BYTES || raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(INVALID);
    }
    let mut output = Private::default();
    match role {
        "node" => {
            let item: Publisher = serde_json::from_slice(&raw).map_err(|_| INVALID)?;
            if item.signing_key.len() != 64
                || !item
                    .signing_key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || item.secret.as_deref().is_some_and(|text| !valid(text, 512))
            {
                return Err(INVALID);
            }
            output.key = Some(item.signing_key);
            output.secret = item.secret;
        }
        "turn-host" => {
            let item: Host = serde_json::from_slice(&raw).map_err(|_| INVALID)?;
            if !valid(&item.password, 512) {
                return Err(INVALID);
            }
            output.password = Some(item.password);
        }
        "turn-server" => {
            let item: Server = serde_json::from_slice(&raw).map_err(|_| INVALID)?;
            if !(1..=64).contains(&item.users.len()) {
                return Err(INVALID);
            }
            let mut seen = BTreeSet::new();
            for entry in item.users {
                if !valid(&entry.username, 128)
                    || !valid(&entry.password, 512)
                    || !seen.insert(entry.username.clone())
                {
                    return Err(INVALID);
                }
                output.users.push((entry.username, entry.password));
            }
        }
        _ => return Err(INVALID),
    }
    Ok(output)
}

pub(super) fn receive(role: &str, args: &[String]) -> Result<Private, String> {
    if !matches!(role, "node" | "turn-host" | "turn-server")
        || args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "--signing-key" | "--secret" | "--password" | "--user" | "--private-stdin"
            )
        })
        || (role == "node"
            && ["WRP_ZEROCONF_SIGNING_KEY", "WRP_ZEROCONF_SECRET"]
                .iter()
                .any(|name| std::env::var_os(name).is_some()))
    {
        return Err("unsupported or conflicting private input source".into());
    }
    let input = std::io::stdin();
    if input.is_terminal() {
        return Err("private input requires a non-interactive pipe".into());
    }
    decode(role, input.lock()).map_err(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_single_object_for_an_explicit_role() {
        let data = br#"{"password":"example-only"}"#;
        assert!(decode("turn-host", data.as_slice()).is_ok());
        assert!(decode("turn-server", data.as_slice()).is_err());
        let mut bytes = data.to_vec();
        bytes.resize(MAX_BYTES as usize, b' ');
        assert!(decode("turn-host", bytes.as_slice()).is_ok());
        bytes.push(b' ');
        assert!(decode("turn-host", bytes.as_slice()).is_err());
        for malformed in [
            r#"{"password":"sample","password":"example-only"}"#,
            r#"{"example-only":1,"password":"ok"}"#,
            r#"{"password":"example-only"}{}"#,
            r#"["example-only"]"#,
            r#"{"password":""}"#,
        ] {
            assert_eq!(
                decode("turn-host", malformed.as_bytes()).err(),
                Some(INVALID)
            );
        }
    }

    #[test]
    fn validate_users_and_signing_material_before_dispatch() {
        use serde_json::json;
        let item = json!({"username": "pilot", "password": "for-test-only"});
        let group = |n| json!({"users":vec![item.clone(); n]}).to_string();
        assert!(decode("turn-server", group(1).as_bytes()).is_ok());
        for n in [0, 2, 65] {
            assert!(decode("turn-server", group(n).as_bytes()).is_err());
        }
        for (c, allowed) in [('0', true), ('a', true), ('A', false), ('g', false)] {
            let message = json!({"signing_key":c.to_string().repeat(64)}).to_string();
            assert_eq!(decode("node", message.as_bytes()).is_ok(), allowed);
        }
    }
}
