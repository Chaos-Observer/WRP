//! Device-private outbox with explicit, read-only recovery on another device.
//! A file never conveys authority, addresses, a trusted verdict or a retry.
use super::{decode, execute, Client, Command, Response, Result, MAX_INPUT, PROFILE};
use crate::{
    asset_service::{DecisionView, ErrorView},
    clients::recorded::{self, Entry},
    services::account_assets::Submission,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use wrp_core::{account::AccountId, OperationId};

const FILE_PROFILE: &str = "wrp-account-asset-recovery/1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalCommand {
    Submit(Box<Submission>),
    Recover { operation: OperationId },
    Resend { operation: OperationId },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryFile {
    profile: String,
    enrollment_policy: [u8; 32],
    original: Submission,
}

fn scope(client: &Client) -> Result<(AccountId, [u8; 32])> {
    Ok((
        AccountId(client.config.actor.ok_or("missing account")?.0),
        client
            .replicas
            .as_ref()
            .ok_or("missing account assets group")?
            .policy,
    ))
}

fn canonical(client: &Client, s: &Submission, key: OperationId) -> Result<Vec<u8>> {
    let (account, policy) = scope(client)?;
    if Command::Submit(s.clone()).binding(client.config.world, account, policy)? != Some(key) {
        return Err("account assets journal operation mismatch".into());
    }
    let bytes = serde_json::to_vec(s)?;
    if bytes.len() > MAX_INPUT {
        return Err("account assets journal budget".into());
    }
    Ok(bytes)
}

fn receipt(d: &DecisionView) -> Result<Vec<u8>> {
    // Delivery replay is not part of the durable decision.
    Ok(serde_json::to_vec(&(d.operation, &d.revision, d.outcome))?)
}

fn original(client: &Client, entry: &Entry, key: OperationId) -> Result<Submission> {
    let s = decode(entry.bytes(), MAX_INPUT)?;
    entry.check(&canonical(client, &s, key)?)?;
    Ok(s)
}

pub async fn execute_recorded(
    client: &Client,
    path: &Path,
    body: LocalCommand,
) -> Result<Response> {
    let (account, _) = scope(client)?;
    let mut db = recorded::open(client, path, PROFILE)?;
    let (entry, s) = match body {
        LocalCommand::Submit(s) => {
            let bytes = canonical(client, &s, s.operation)?;
            (Entry::prepare(&mut db, account, s.operation, bytes)?, *s)
        }
        LocalCommand::Recover { operation } | LocalCommand::Resend { operation } => {
            let entry = Entry::load(
                &db,
                account,
                operation,
                matches!(body, LocalCommand::Resend { .. }),
            )?;
            let s = original(client, &entry, operation)?;
            (entry, s)
        }
    };
    let request = if entry.send() {
        Command::Submit(s)
    } else {
        Command::Lookup(s)
    };
    let reply = execute(client, &request).await?;
    match &reply {
        Response::Confirmed { decision, .. } => entry.confirm(&mut db, &receipt(decision)?)?,
        Response::Unconfirmed | Response::Rejected(ErrorView::KeyConflict) => {
            entry.check_absent()?
        }
        _ => {}
    }
    Ok(reply)
}

impl RecoveryFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let file: Self = decode(bytes, MAX_INPUT)?;
        if file.profile != FILE_PROFILE {
            return Err("invalid account asset recovery profile".into());
        }
        file.original.change()?;
        Ok(file)
    }

    /// The request is available offline. This export contains no cached proof.
    pub fn export(client: &Client, path: &Path, operation: OperationId) -> Result<Self> {
        let (account, enrollment_policy) = scope(client)?;
        let db = recorded::open(client, path, PROFILE)?;
        let entry = Entry::load(&db, account, operation, false)?;
        Ok(Self {
            profile: FILE_PROFILE.into(),
            enrollment_policy,
            original: original(client, &entry, operation)?,
        })
    }

    pub(super) fn check_scope(
        &self,
        world: wrp_protocol::WorldId,
        account: AccountId,
        policy: [u8; 32],
    ) -> Result<()> {
        if self.profile != FILE_PROFILE || policy != self.enrollment_policy {
            return Err("account asset recovery policy mismatch".into());
        }
        Command::Lookup(self.original.clone()).binding(world, account, policy)?;
        Ok(())
    }

    /// Only a live authorized exact match may add a *confirmed* local row.
    pub async fn recover(self, client: &Client, path: &Path) -> Result<Response> {
        let (account, policy) = scope(client)?;
        self.check_scope(client.config.world, account, policy)?;
        let key = self.original.operation;
        let bytes = canonical(client, &self.original, key)?;
        let mut db = recorded::open(client, path, PROFILE)?;
        let saved = db.get(account, key)?;
        if saved.as_ref().is_some_and(|row| row.request != bytes) {
            return Err("import conflicts with saved request".into());
        }
        let reply = execute(client, &Command::Lookup(self.original)).await?;
        match &reply {
            Response::Confirmed { decision, .. } => {
                db.import_confirmed(account, key, &bytes, &receipt(decision)?)?
            }
            Response::Unconfirmed | Response::Rejected(ErrorView::KeyConflict)
                if saved.as_ref().is_some_and(|row| row.decision.is_some()) =>
            {
                return Err("authenticated lookup contradicts a confirmed decision".into());
            }
            _ => {}
        }
        Ok(reply)
    }
}
