//! Signed route sequence allocation and withdrawal reconciliation.
//! Sender-side state is local to a key. No database lock spans a datagram.
use super::client::NodeCli;
use crate::{advertisement::Signer, args::NodeArgs};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use wrp_store::publisher::{Publication, Publisher};

fn storage(error: wrp_store::JournalError) -> String {
    format!("publisher store: {error}")
}

pub(super) fn open(args: &NodeArgs, signer: Option<&Signer>) -> Result<Option<Publisher>, String> {
    let Some(path) = &args.publisher_store else {
        return Ok(None);
    };
    let signer = signer.ok_or("persistent publication requires signing")?;
    if !path.is_file() && (args.retry_withdrawal || (args.revoke && args.revoke_seq.is_none())) {
        return Err("missing publisher state for withdrawal".into());
    }
    Publisher::open(path, signer.public_bytes)
        .map(Some)
        .map_err(storage)
}

/// A standalone withdrawal never registers a route. A retry reads the saved
/// inclusive threshold, even if the publisher has since issued a newer route.
pub(super) fn prepare_withdrawal(
    args: &NodeArgs,
    journal: Option<&mut Publisher>,
) -> Result<u64, String> {
    let through = match journal {
        Some(db) if args.retry_withdrawal => {
            let saved = db.current().map_err(storage)?.withdrawn_through;
            if saved == 0 {
                return Err("no saved withdrawal".into());
            }
            saved
        }
        Some(db) => db.withdraw(args.revoke_seq).map_err(storage)?,
        None => args.revoke_seq.unwrap_or(1),
    };
    Ok(through)
}

pub(super) fn withdraw(
    args: &NodeArgs,
    signer: &Signer,
    through: u64,
    node: &mut NodeCli,
    servers: &[SocketAddr],
) -> Result<i32, String> {
    let proof = signer.withdrawal(through)?;
    let message = json!({"type":"withdraw","withdrawal":proof});
    let mut confirmed = 0;
    let mut reply = Value::Null;
    // Send to every distinct endpoint before waiting, so a silent directory
    // cannot delay the first attempt to reach the others.
    let mut awaiting = servers.to_vec();
    for server in servers {
        node.send(&message, *server);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !awaiting.is_empty() {
        let Some((observed, source)) = node.wait_for(
            |msg, source| {
                awaiting.contains(&source)
                    && ((msg["type"] == "revoked"
                        && msg["node_id"] == proof.node_id
                        && msg["seq"] == proof.through)
                        || msg["type"] == "error")
            },
            deadline.saturating_duration_since(std::time::Instant::now()),
        ) else {
            break;
        };
        awaiting.retain(|addr| *addr != source);
        if observed["type"] == "revoked" {
            confirmed += 1;
        }
        reply = observed;
    }
    // UDP responses are diagnostic only. Never erase the durable threshold.
    let ok = confirmed == servers.len();
    println!(
        "{}",
        json!({"event":"revoke","node_id":signer.public,"reply":reply,
        "through":proof.through,"confirmed":confirmed,"directories":servers.len(),
        "complete":ok,"retry":args.retry_withdrawal})
    );
    Ok(if ok { 0 } else { 1 })
}

pub(super) struct Session {
    journal: Option<Publisher>,
    state: Publication,
}

impl Session {
    pub(super) fn start(
        mut journal: Option<Publisher>,
        explicit: Option<u64>,
    ) -> Result<Self, String> {
        let state = match &mut journal {
            Some(db) => db.start(explicit).map_err(storage)?,
            None => Publication {
                sequence: explicit.unwrap_or(1),
                withdrawn_through: 0,
            },
        };
        Ok(Self { journal, state })
    }

    pub(super) fn sequence(&self) -> u64 {
        self.state.sequence
    }

    pub(super) fn advance(&mut self) -> Result<u64, String> {
        if let Some(db) = &mut self.journal {
            self.state = db.advance(self.state.sequence).map_err(storage)?;
        } else {
            self.state.sequence = self
                .state
                .sequence
                .checked_add(1)
                .ok_or("route sequence exhausted")?;
        }
        Ok(self.sequence())
    }

    /// Detect a later process even if this responder has route refresh disabled.
    pub(super) fn check(&mut self) -> Result<(), String> {
        if let Some(db) = &self.journal {
            let current = db.current().map_err(storage)?;
            current.ensure_current(self.sequence()).map_err(storage)?;
            self.state = current;
        }
        Ok(())
    }

    /// Keep retrying the most recent threshold independently of the response
    /// count. Newly available directories can apply it without any old routes.
    pub(super) fn reconcile(
        &mut self,
        signer: Option<&Signer>,
        node: &NodeCli,
        servers: &[SocketAddr],
    ) -> Result<(), String> {
        self.check()?;
        let through = self.state.withdrawn_through;
        if through > 0 {
            let proof = signer
                .ok_or("withdrawal requires signing")?
                .withdrawal(through)?;
            let message = json!({"type":"withdraw","withdrawal":proof});
            for server in servers {
                node.send(&message, *server);
            }
        }
        Ok(())
    }
}
