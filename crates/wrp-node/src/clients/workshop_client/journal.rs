//! Explicit private client journal. File bytes do not grant any remote rights.
//! All return paths require fresh online authentication. No automatic resend.
use super::{execute, payload, Client, Command, Input, Response, Result, PROFILE};
use crate::clients::recorded::{self, Entry};
use serde::{Deserialize, Serialize};
use std::path::Path;
use wrp_core::{account::AccountId, OperationId};
use wrp_store::client::ClientJournal;
use wrp_world::workshop::{Event, Intent, MAX_MATERIALS};

/// Client-only commands. Never accept these as replica entries.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalCommand {
    Submit(Intent),
    Recover {
        account: AccountId,
        operation: OperationId,
    },
    Resend {
        account: AccountId,
        operation: OperationId,
    },
    Sync {
        account: AccountId,
    },
}

#[derive(Clone, Debug, Serialize)]
pub enum Observation {
    /// A current authenticated response, never a cached authorization.
    Online(Response),
    Synced {
        account: AccountId,
        after: u64,
        added: usize,
        through: u64,
        /// Creation events from this source, not a transferable balance.
        observed: Vec<Event>,
    },
}

async fn sync(db: &mut ClientJournal, client: &Client, account: AccountId) -> Result<Observation> {
    let after = db.cursor(account)?;
    let reply = execute(client, &Command::Events { account, after }).await?;
    let Response::Events { events, .. } = reply else {
        return Ok(Observation::Online(reply));
    };
    let page = events
        .iter()
        .map(|event| Ok((event.sequence, serde_json::to_vec(event)?)))
        .collect::<Result<Vec<_>>>()?;
    let added = db.accept_page(account, after, &page)?;
    // Every local record is checked against this source. The projection is
    // bounded by the immutable number of blanks in this application.
    let mut observed = Vec::new();
    for (seq, bytes) in db.events(account, 0, MAX_MATERIALS + 1)? {
        let event: Event = serde_json::from_slice(&bytes)?;
        if event.sequence != seq
            || seq > MAX_MATERIALS as u64
            || event.account != account
            || event.domain.0 != client.config.world.0
            || serde_json::to_vec(&event)? != bytes
        {
            return Err("invalid workshop event projection".into());
        }
        observed.push(event);
    }
    let through = observed.last().map_or(0, |e| e.sequence);
    Ok(Observation::Synced {
        account,
        after,
        added,
        through,
        observed,
    })
}

/// Use on a dedicated local client worker. SQLite calls are synchronous, and
/// an immediate write transaction is never held while waiting for the group.
pub async fn execute_recorded(
    client: &Client,
    path: &Path,
    body: LocalCommand,
) -> Result<Observation> {
    let policy = client
        .replicas
        .as_ref()
        .ok_or("missing workshop group")?
        .policy;
    let actor = client.config.actor.ok_or("missing workshop actor")?;
    let world = client.config.world.0;
    let mut db = recorded::open(client, path, PROFILE)?;
    let (intent, entry) = match body {
        LocalCommand::Sync { account } => return sync(&mut db, client, account).await,
        LocalCommand::Submit(i) => {
            if i.domain.0 != world {
                return Err("workshop domain mismatch".into());
            }
            let bytes = payload(policy, Command::Submit(i.clone()))?;
            let entry = Entry::prepare(&mut db, i.account, i.operation, bytes)?;
            (i, entry)
        }
        LocalCommand::Recover { account, operation }
        | LocalCommand::Resend { account, operation } => {
            let entry = Entry::load(
                &db,
                account,
                operation,
                matches!(body, LocalCommand::Resend { .. }),
            )?;
            let input: Input = serde_json::from_slice(entry.bytes())?;
            let Command::Submit(i) = input.command else {
                return Err("saved request must be a submission".into());
            };
            if i.operation != operation || i.account != account || i.domain.0 != world {
                return Err("saved workshop binding mismatch".into());
            }
            entry.check(&payload(policy, Command::Submit(i.clone()))?)?;
            (i, entry)
        }
    };
    let request = if entry.send() {
        Command::Submit(intent)
    } else {
        Command::Lookup {
            original_actor: actor,
            intent,
        }
    };
    let reply = execute(client, &request).await?;
    if let Response::Decision {
        position, outcome, ..
    } = &reply
    {
        let normalized = serde_json::to_vec(&(position, outcome))?;
        entry.confirm(&mut db, &normalized)?;
    } else if matches!(reply, Response::Unconfirmed) {
        entry.check_absent()?;
    }
    Ok(Observation::Online(reply))
}
