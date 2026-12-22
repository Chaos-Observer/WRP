//! One explicit workshop command per call. Callers retain the original intent.
use crate::{
    config::{self, Client},
    pinned_group,
    workshop::{Command, Input, Response, MAX_INPUT, PAGE_SIZE, PROFILE},
    Result,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
use wrp_core::IdentityId;
use wrp_protocol::{Frame, WorldId};
use wrp_world::workshop::{Action, Outcome, MAX_ENTRIES, MAX_MATERIALS};

pub fn open_client(path: &Path) -> Result<Client> {
    config::open_service_client(path, PROFILE)
}

fn decode(frame: Frame) -> Result<Response> {
    let reply: Response = serde_json::from_slice(&frame.payload)?;
    if frame.header.kind != reply.kind() {
        return Err("workshop response class mismatch".into());
    }
    Ok(reply)
}

fn valid_reply(body: &Command, reply: &Response, actor: IdentityId, world: WorldId) -> bool {
    match (body, reply) {
        (_, Response::Refused(_) | Response::Unavailable) => true,
        (Command::Lookup { .. }, Response::Unconfirmed) => true,
        (
            Command::Events { account, after },
            Response::Events {
                account: a,
                after: c,
                events,
            },
        ) => {
            account == a
                && after == c
                && events.len() <= PAGE_SIZE
                && events.iter().all(|e| {
                    e.account == *account
                        && e.domain.0 == world.0
                        && e.sequence > *after
                        && e.sequence <= MAX_MATERIALS as u64
                })
                && events.windows(2).all(|p| p[0].sequence < p[1].sequence)
        }
        (
            _,
            Response::Decision {
                actor: original,
                intent,
                position,
                outcome,
                replayed,
            },
        ) => {
            let expected = match body {
                Command::Submit(i) if actor == *original => i,
                Command::Lookup {
                    original_actor,
                    intent: i,
                } if original_actor == original && *replayed => i,
                _ => return false,
            };
            if intent.as_ref() != expected
                || expected.domain.0 != world.0
                || !(2..=MAX_ENTRIES as u64).contains(position)
            {
                return false;
            }
            match (&expected.action, outcome) {
                (Action::Enroll { .. }, Outcome::Enrolled)
                | (Action::RevokeDevice { .. }, Outcome::DeviceRevoked)
                | (Action::Delegate { .. }, Outcome::Delegated)
                | (Action::RevokeGrant { .. }, Outcome::GrantRevoked)
                | (Action::Craft { .. }, Outcome::NoMaterial | Outcome::Exhausted) => true,
                (Action::Craft { material, .. }, Outcome::Crafted { item, event }) => {
                    item == material && (1..=MAX_MATERIALS as u64).contains(event)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

pub mod journal;

fn payload(policy: [u8; 32], command: Command) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Input {
        profile: PROFILE.into(),
        enrollment_policy: policy,
        command,
    })?;
    if bytes.len() > MAX_INPUT {
        return Err("workshop request budget".into());
    }
    Ok(bytes)
}

pub async fn execute(client: &Client, body: &Command) -> Result<Response> {
    let group = client.replicas.as_ref().ok_or("missing workshop group")?;
    let actor = client.config.actor.ok_or("missing workshop actor")?;
    let world = client.config.world;
    if matches!(body, Command::Submit(i) | Command::Lookup{intent:i,..}
        if i.domain.0 != world.0 || i.operation.0 == [0;16])
    {
        return Err("workshop request domain or operation mismatch".into());
    }
    let operation = match body {
        Command::Submit(i) => i.operation,
        _ => pinned_group::read_key()?,
    };
    let encode = |command| payload(group.policy, command);
    timeout(Duration::from_secs(12), async {
        let (session, leader) =
            pinned_group::select(client, operation, encode(Command::Probe)?, |frame| {
                let reply = decode(frame).ok()?;
                matches!(&reply, Response::Leader { actor:a, policy,profile }
                if *a == actor && *policy == group.policy && profile == PROFILE)
                .then_some(reply)
            })
            .await?
            .ok_or("no enrolled workshop replica provided a matching quorum read")?;
        if matches!(body, Command::Probe) {
            return Ok(leader);
        }
        let reply = decode(session.call(encode(body.clone())?).await?)?;
        if !valid_reply(body, &reply, actor, world) {
            return Err("unexpected workshop reply".into());
        }
        Ok(reply)
    })
    .await
    .map_err(|_| "workshop request timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::{
        account::AccountId,
        asset_instance::{AssetInstanceId, DomainId},
        OperationId,
    };
    use wrp_world::workshop::Intent;

    #[test]
    fn replies_must_match_actor_input_effect_and_operation() {
        let actor = IdentityId([7; 32]);
        let world = WorldId([1; 32]);
        let item = AssetInstanceId([2; 32]);
        let intent = Intent {
            account: AccountId([1; 32]),
            domain: DomainId(world.0),
            operation: OperationId([3; 16]),
            action: Action::Craft {
                grant: OperationId([4; 16]),
                material: item,
            },
        };
        let request = Command::Submit(intent.clone());
        let reply = |outcome| Response::Decision {
            actor,
            intent: Box::new(intent.clone()),
            position: 4,
            outcome,
            replayed: false,
        };
        let success = reply(Outcome::Crafted { item, event: 1 });
        assert!(valid_reply(&request, &success, actor, world));
        assert!(!valid_reply(&request, &success, IdentityId([8; 32]), world));
        assert!(!valid_reply(
            &request,
            &reply(Outcome::Delegated),
            actor,
            world
        ));
        assert!(!valid_reply(
            &request,
            &reply(Outcome::Crafted {
                item: AssetInstanceId([3; 32]),
                event: 1
            }),
            actor,
            world
        ));
        let mut changed = intent.clone();
        changed.operation = OperationId([4; 16]);
        assert!(!valid_reply(
            &Command::Submit(changed),
            &success,
            actor,
            world
        ));
        assert!(!valid_reply(
            &Command::Lookup {
                original_actor: actor,
                intent
            },
            &success,
            actor,
            world
        ));
        assert!(!valid_reply(&request, &Response::Unconfirmed, actor, world));
    }
}
