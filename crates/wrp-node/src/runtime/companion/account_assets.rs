//! A capability is bound to one live reader, including its enrollment operation.
//! Reads are checked again after execution, so a same-key re-enrollment cannot
//! expose another grant's inventory to the previous browser session.
use super::{Client, IntoResponse, Json, Response, Result, StatusCode};
use crate::{
    asset_service::Action,
    clients::account_assets::execute,
    services::account_assets::{decode, Command, Input, Response as Reply, MAX_INPUT, PROFILE},
};
use serde_json::json;
use wrp_protocol::WorldId;
use wrp_replication::account_assets::{Access, MAX_EVENTS, MAX_PAGE, MAX_STATE_BYTES};

pub(super) struct Binding {
    access: Access,
    world: WorldId,
    policy: [u8; 32],
}

impl Binding {
    pub(super) async fn pin(client: &Client) -> Result<Self> {
        let policy = client
            .replicas
            .as_ref()
            .ok_or("missing inventory group")?
            .policy;
        let Reply::Access(access) = execute(client, &Command::Access).await? else {
            return Err("account inventory requires a live device".into());
        };
        if !access.read {
            return Err("account inventory requires read permission".into());
        }
        Ok(Self {
            access,
            world: client.config.world,
            policy,
        })
    }

    async fn current(&self, client: &Client) -> std::result::Result<(), StatusCode> {
        match execute(client, &Command::Access).await {
            Ok(Reply::Access(access)) if access == self.access => Ok(()),
            Ok(Reply::Access(_) | Reply::Rejected(_)) => Err(StatusCode::FORBIDDEN),
            _ => Err(StatusCode::BAD_GATEWAY),
        }
    }

    pub(super) async fn session(&self, client: &Client) -> Response {
        if let Err(code) = self.current(client).await {
            return code.into_response();
        }
        Json(self.description()).into_response()
    }

    fn description(&self) -> serde_json::Value {
        json!({
            "host_profile":PROFILE, "world":self.world, "actor":self.access.account,
            "enrollment_policy":self.policy, "grant":self.access.grant,
            "read":self.access.read, "spend":self.access.spend, "issue":self.access.issue,
            "read_policy":"quorum-read-index", "maximum_encoded_state_bytes":MAX_STATE_BYTES,
            "maximum_events":MAX_EVENTS, "maximum_page":MAX_PAGE
        })
    }

    fn authorize(&self, input: Input) -> Option<Command> {
        if input.profile != PROFILE || input.enrollment_policy != self.policy || !self.access.read {
            return None;
        }
        let command = input.command;
        command
            .binding(self.world, self.access.account, self.policy)
            .ok()?;
        match &command {
            Command::Balance { .. } | Command::Inventory { .. } | Command::Lookup(_) => {}
            Command::Submit(s)
                if s.grant == self.access.grant
                    && match s.action {
                        Action::Issue { .. } => self.access.issue,
                        _ => self.access.spend,
                    } => {}
            _ => return None,
        }
        Some(command)
    }

    pub(super) async fn forward(&self, client: &Client, bytes: &[u8]) -> Response {
        let Ok(input) = decode(bytes, MAX_INPUT) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(command) = self.authorize(input) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        // The replicated transition checks the pinned grant for every write.
        // Never retry writes here. Lost replies must be resolved by exact lookup.
        let Ok(reply) = execute(client, &command).await else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        if let Err(code) = self.current(client).await {
            return code.into_response();
        }
        Json(reply).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn companion_restricts_public_commands_to_the_pinned_reader() {
        let suite: Value = serde_json::from_str(include_str!(
            "../../../../../specs/assets/account/vectors/browser.json"
        ))
        .unwrap();
        let replies: Value = serde_json::from_str(include_str!(
            "../../../../../specs/assets/account/vectors/replies.json"
        ))
        .unwrap();
        assert_eq!(suite["profile"], "wrp-account-asset-browser-conformance/1");
        let cases = suite["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 16);
        for case in cases {
            let mut session = suite["session"].clone();
            for name in [
                "read",
                "issue",
                "spend",
                "actor",
                "world",
                "enrollment_policy",
            ] {
                if let Some(value) = case.get(name) {
                    session[name] = value.clone();
                }
            }
            if case["rotate"] == true {
                session["grant"]["enrollment"] = json!(vec![99; 16]);
            }
            let binding = Binding {
                world: serde_json::from_value(session["world"].clone()).unwrap(),
                policy: serde_json::from_value(session["enrollment_policy"].clone()).unwrap(),
                access: serde_json::from_value(json!({
                    "account":session["actor"],"grant":session["grant"],"read":session["read"],
                    "spend":session["spend"],"issue":session["issue"]
                }))
                .unwrap(),
            };
            assert_eq!(binding.description(), session);
            let mut raw = replies["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == case["source"])
                .unwrap()["input"]
                .clone();
            if case["action"] == "Issue" {
                let action = &mut raw["command"]["Submit"]["action"];
                *action = json!({"Issue":action["Transfer"]});
            }
            let input: Input = decode(&serde_json::to_vec(&raw).unwrap(), MAX_INPUT).unwrap();
            assert_eq!(
                binding.authorize(input).is_some(),
                case["allow"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}
