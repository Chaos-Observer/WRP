//! Native asset outbox. The route is replaceable. The authenticated identity,
//! policy, world and profile remain bound to the same private journal.
use super::{
    decimal, execute, Action, Client, OperationId, Reply, Request, Result, MAX_REQUEST_BYTES,
    PROFILE,
};
use crate::{
    asset_service::ErrorView,
    clients::recorded::{self, Entry},
    pinned_group,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use wrp_core::{account::AccountId, IdentityId};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalCommand {
    Submit {
        operation: OperationId,
        expected_revision: String,
        action: Action,
    },
    Recover {
        operation: OperationId,
    },
    Resend {
        operation: OperationId,
    },
}

/// Validate before reserving a key. State-dependent authorization and
/// availability are exclusively decided by the enrolled asset group.
fn canonical(request: &Request, key: OperationId, actor: IdentityId) -> Result<Vec<u8>> {
    let Request::Submit {
        operation,
        expected_revision,
        action,
    } = request
    else {
        return Err("saved asset request is not a submission".into());
    };
    if *operation != key || key.0 == [0; 16] {
        return Err("asset journal operation mismatch".into());
    }
    decimal(expected_revision)?;
    action.clone().command(actor)?;
    let bytes = serde_json::to_vec(request)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err("asset journal request budget".into());
    }
    Ok(bytes)
}

/// A successful decision is accepted only from the current authenticated
/// operation or a linearizable full-intent read. No transaction spans I/O.
pub async fn execute_recorded(client: &Client, path: &Path, body: LocalCommand) -> Result<Reply> {
    let actor = client.config.actor.ok_or("missing asset actor")?;
    // The actor partitions this profile's local store. No cross-service
    // account identity or authorization follows from this conversion.
    let partition = AccountId(actor.0);
    let mut db = recorded::open(client, path, PROFILE)?;
    let (original, entry) = match body {
        LocalCommand::Submit {
            operation,
            expected_revision,
            action,
        } => {
            let request = Request::Submit {
                operation,
                expected_revision,
                action,
            };
            let entry = Entry::prepare(
                &mut db,
                partition,
                operation,
                canonical(&request, operation, actor)?,
            )?;
            (request, entry)
        }
        LocalCommand::Recover { operation } | LocalCommand::Resend { operation } => {
            let entry = Entry::load(
                &db,
                partition,
                operation,
                matches!(body, LocalCommand::Resend { .. }),
            )?;
            let request: Request = serde_json::from_slice(entry.bytes())?;
            entry.check(&canonical(&request, operation, actor)?)?;
            (request, entry)
        }
    };
    let Request::Submit {
        operation,
        expected_revision,
        action,
    } = original
    else {
        return Err("invalid saved asset request".into());
    };
    let (frame, request) = if entry.send() {
        (
            operation,
            Request::Submit {
                operation,
                expected_revision,
                action,
            },
        )
    } else {
        (
            pinned_group::read_key()?,
            Request::LookupIntent {
                operation,
                expected_revision,
                action,
            },
        )
    };
    let reply = execute(client, frame, &request).await?;
    match &reply {
        Reply::Applied(decision) | Reply::Found(Some(decision)) => {
            // replayed is a property of delivery, not the historical decision.
            entry.confirm(&mut db, &decision_bytes(decision)?)?;
        }
        Reply::Found(None) | Reply::Rejected(ErrorView::KeyConflict) => entry.check_absent()?,
        _ => {}
    }
    Ok(reply)
}

fn decision_bytes(decision: &super::DecisionView) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        decision.operation,
        &decision.revision,
        decision.outcome,
    ))?)
}

/// Explicitly separate from LocalCommand. A recovery file is untrusted data.
/// No address, credential, write instruction or permission can be supplied.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    profile: String,
    world: wrp_protocol::WorldId,
    actor: IdentityId,
    enrollment_policy: [u8; 32],
    request: Submission,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Submission {
    Submit {
        operation: OperationId,
        expected_revision: String,
        action: Action,
    },
}

/// Only a bounded, validated envelope can reach the recovery path.
pub struct RecoveryFile {
    world: wrp_protocol::WorldId,
    actor: IdentityId,
    enrollment_policy: [u8; 32],
    operation: OperationId,
    bytes: Vec<u8>,
    query: Request,
}

impl RecoveryFile {
    pub fn parse(input: &[u8]) -> Result<Self> {
        if input.len() > MAX_REQUEST_BYTES {
            return Err("asset recovery file budget".into());
        }
        // Typed decoding rejects duplicate fields. Comparing the JSON shape
        // also excludes positional arrays accepted by some Serde structs.
        let file: Envelope = serde_json::from_slice(input)?;
        if file.profile != "wrp-asset-recovery/1"
            || serde_json::from_slice::<serde_json::Value>(input)? != serde_json::to_value(&file)?
        {
            return Err("invalid asset recovery envelope".into());
        }
        let Submission::Submit {
            operation,
            expected_revision,
            action,
        } = file.request;
        let bytes = canonical(
            &Request::Submit {
                operation,
                expected_revision: expected_revision.clone(),
                action: action.clone(),
            },
            operation,
            file.actor,
        )?;
        Ok(Self {
            world: file.world,
            actor: file.actor,
            enrollment_policy: file.enrollment_policy,
            operation,
            bytes,
            query: Request::LookupIntent {
                operation,
                expected_revision,
                action,
            },
        })
    }
}

pub async fn recover_file(client: &Client, path: &Path, file: RecoveryFile) -> Result<Reply> {
    if file.world != client.config.world
        || Some(file.actor) != client.config.actor
        || client.replicas.as_ref().map(|r| r.policy) != Some(file.enrollment_policy)
    {
        return Err("asset recovery file scope mismatch".into());
    }
    let RecoveryFile {
        operation,
        bytes,
        query,
        ..
    } = file;
    let partition = AccountId(file.actor.0);
    let mut db = recorded::open(client, path, PROFILE)?;
    let existing = db.get(partition, operation)?;
    if existing.as_ref().is_some_and(|row| row.request != bytes) {
        return Err("asset import conflicts with saved request".into());
    }
    let reply = execute(client, pinned_group::read_key()?, &query).await?;
    match &reply {
        Reply::Found(Some(decision)) => {
            db.import_confirmed(partition, operation, &bytes, &decision_bytes(decision)?)?;
        }
        Reply::Found(None) | Reply::Rejected(ErrorView::KeyConflict)
            if existing.as_ref().is_some_and(|row| row.decision.is_some()) =>
        {
            return Err("asset import contradicts a confirmed decision".into());
        }
        _ => {}
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../specs/assets/recovery-vectors.json"
        ))
        .unwrap()
    }

    #[test]
    fn shared_recovery_files_preserve_only_the_original_submission_and_exact_query() {
        let vectors = vectors();
        let cases = vectors["valid"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for vector in cases {
            let input = serde_json::to_vec(&vector["file"]).unwrap();
            let file = RecoveryFile::parse(&input).unwrap();
            let submit = &vector["file"]["request"];
            assert_eq!(
                serde_json::from_slice::<Value>(&file.bytes).unwrap(),
                *submit
            );
            assert_eq!(
                serde_json::to_value(file.query).unwrap(),
                serde_json::json!({"LookupIntent":submit["Submit"]})
            );
        }
    }

    #[test]
    fn malformed_files_are_rejected_before_any_client_or_database_is_opened() {
        let vectors = vectors();
        let cases = vectors["reject"].as_array().unwrap();
        assert!(!cases.is_empty());
        for vector in cases {
            let input = serde_json::to_vec(&vector["file"]).unwrap();
            assert!(RecoveryFile::parse(&input).is_err(), "{}", vector["name"]);
        }
        let raw = serde_json::to_string(&vectors["valid"][0]["file"]).unwrap();
        let dup = format!(r#"{{"profile":"wrp-asset-recovery/1",{}"#, &raw[1..]);
        assert!(RecoveryFile::parse(dup.as_bytes()).is_err());
        let mut padded = raw.into_bytes();
        padded.resize(MAX_REQUEST_BYTES, b' ');
        assert!(RecoveryFile::parse(&padded).is_ok());
        padded.push(b' ');
        assert!(RecoveryFile::parse(&padded).is_err());
    }
}
