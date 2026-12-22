//! Common outbox rules for clients with authenticated, exact-intent reads.
//! Scope v1 is byte-compatible with the first workshop implementation.
//! These helpers never authorize an operation or return a cached decision.
use crate::{config::Client, Result};
use std::path::Path;
use wrp_core::{account::AccountId, OperationId};
use wrp_store::client::ClientJournal;

pub(super) fn open(client: &Client, path: &Path, profile: &str) -> Result<ClientJournal> {
    let policy = client
        .replicas
        .as_ref()
        .ok_or("missing client group")?
        .policy;
    let config = client
        .config
        .replica_group
        .as_ref()
        .ok_or("missing enrollment")?;
    if config.host_profile.as_deref() != Some(profile) || config.enrollment_policy != policy {
        return Err("client journal enrollment mismatch".into());
    }
    let actor = client.config.actor.ok_or("missing journal actor")?;
    let bytes = serde_json::to_vec(&(
        "wrp-client-journal/1",
        profile,
        client.config.world,
        policy,
        actor,
        client.node,
    ))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    Ok(ClientJournal::open(path, digest.as_ref().try_into()?)?)
}

pub(super) struct Entry {
    account: AccountId,
    operation: OperationId,
    request: Vec<u8>,
    already_confirmed: bool,
    send: bool,
}

impl Entry {
    /// The first process reserves the key. Every duplicate only reads.
    pub(super) fn prepare(
        db: &mut ClientJournal,
        account: AccountId,
        operation: OperationId,
        request: Vec<u8>,
    ) -> Result<Self> {
        if db.prepare(account, operation, &request)? {
            return Ok(Self {
                account,
                operation,
                request,
                already_confirmed: false,
                send: true,
            });
        }
        let entry = Self::load(db, account, operation, false)?;
        entry.check(&request)?;
        Ok(entry)
    }

    pub(super) fn load(
        db: &ClientJournal,
        account: AccountId,
        operation: OperationId,
        resend: bool,
    ) -> Result<Self> {
        let saved = db
            .get(account, operation)?
            .ok_or("no saved client request")?;
        let already_confirmed = saved.decision.is_some();
        Ok(Self {
            account,
            operation,
            request: saved.request,
            already_confirmed,
            send: resend && !already_confirmed,
        })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.request
    }
    pub(super) fn send(&self) -> bool {
        self.send
    }
    pub(super) fn check(&self, canonical: &[u8]) -> Result<()> {
        if self.request != canonical {
            return Err("saved client request bytes differ".into());
        }
        Ok(())
    }

    /// Only call after an authenticated, authorized negative lookup.
    /// A refusal or transport error does not contradict a prior decision.
    pub(super) fn check_absent(&self) -> Result<()> {
        if self.already_confirmed {
            return Err("authenticated lookup contradicts a confirmed decision".into());
        }
        Ok(())
    }

    pub(super) fn confirm(&self, db: &mut ClientJournal, canonical: &[u8]) -> Result<()> {
        db.confirm(self.account, self.operation, &self.request, canonical)?;
        Ok(())
    }
}
