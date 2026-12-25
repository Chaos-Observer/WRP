//! Local client outbox and ordered inbox. This does not authorize requests.
//! The caller supplies verified scope and typed, canonical bytes. The parent
//! directory must be private and trusted. Records are not encrypted at rest.
use super::JournalError as Error;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{path::Path, time::Duration};
use wrp_core::{account::AccountId, OperationId};

const APP_ID: i64 = 0x57525043;
const VERSION: i64 = 1;
const MAX_ENTRIES: i64 = 1024;
const MAX_BYTES: usize = 8192;
const MAX_PAGE: usize = 64;

fn bad(reason: &str) -> Error {
    Error::InvalidHistory(reason.to_owned())
}
fn bounded(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err(bad("client record length"));
    }
    Ok(())
}
fn check_key(account: AccountId, op: OperationId) -> Result<(), Error> {
    if account.0 == [0; 32] || op.0 == [0; 16] {
        return Err(bad("empty client operation key"));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Saved {
    pub request: Vec<u8>,
    pub decision: Option<Vec<u8>>,
}

pub struct ClientJournal {
    db: Connection,
    binding: [u8; 32],
}

fn load(db: &Connection, account: AccountId, op: OperationId) -> Result<Option<Saved>, Error> {
    check_key(account, op)?;
    let saved = db
        .query_row(
            "SELECT request,decision FROM outbox WHERE account=?1 AND op=?2",
            params![&account.0[..], &op.0[..]],
            |r| {
                Ok(Saved {
                    request: r.get(0)?,
                    decision: r.get(1)?,
                })
            },
        )
        .optional()?;
    if let Some(record) = &saved {
        bounded(&record.request)?;
        if let Some(bytes) = &record.decision {
            bounded(bytes)?;
        }
    }
    Ok(saved)
}

impl ClientJournal {
    /// Capture the exact validated contents for a maintenance window.
    pub fn maintenance_anchor(
        &mut self,
    ) -> std::result::Result<crate::maintenance::Anchor, crate::maintenance::Error> {
        self.maintenance(None).map(|report| report.preserved)
    }
    /// Repack SQLite pages while keeping every logical record. The caller
    /// must stop writers and supply the latest externally trusted anchor.
    pub fn compact(
        &mut self,
        expected: crate::maintenance::Anchor,
    ) -> std::result::Result<crate::maintenance::Report, crate::maintenance::Error> {
        self.maintenance(Some(expected))
    }
    fn maintenance(
        &mut self,
        expected: Option<crate::maintenance::Anchor>,
    ) -> std::result::Result<crate::maintenance::Report, crate::maintenance::Error> {
        use crate::maintenance::{maintain, Error, Schema};
        let binding = self.binding;
        let schema = Schema {
            id: APP_ID,
            version: VERSION,
            scans: &[
                "SELECT id,binding FROM scope ORDER BY id",
                "SELECT account,op,request,decision FROM outbox ORDER BY account,op",
                "SELECT account,seq,body FROM inbox ORDER BY account,seq",
            ],
        };
        maintain(&mut self.db, schema, expected, |db| {
            let ok: bool = db.query_row(
                "SELECT (SELECT count(*) FROM scope WHERE id=1 AND binding=?1)=1
                AND (SELECT count(*) FROM inbox)<=?2 AND (SELECT count(*) FROM outbox)<=?2
                AND NOT EXISTS(SELECT 1 FROM outbox WHERE account=zeroblob(32) OR op=zeroblob(16))
                AND NOT EXISTS(SELECT 1 FROM inbox WHERE account=zeroblob(32))",
                params![binding, MAX_ENTRIES],
                |r| r.get(0),
            )?;
            if !ok {
                return Err(Error::Invalid);
            }
            Ok(())
        })
    }

    /// Never adopt a nonempty unrelated database or replace its binding.
    pub fn open(path: impl AsRef<Path>, binding: [u8; 32]) -> Result<Self, Error> {
        Self::connect(path.as_ref(), binding, true)
    }

    /// A restart is not enrollment. Do not initialize an absent or empty DB.
    pub fn resume(path: impl AsRef<Path>, binding: [u8; 32]) -> Result<Self, Error> {
        Self::connect(path.as_ref(), binding, false)
    }

    fn connect(path: &Path, binding: [u8; 32], initialize: bool) -> Result<Self, Error> {
        if binding == [0; 32] {
            return Err(bad("empty client scope"));
        }
        let mut db = if initialize {
            Connection::open(path)?
        } else {
            if !path.is_file() {
                return Err(bad("missing client journal"));
            }
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?
        };
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "synchronous", "FULL")?;
        {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let app: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
            let objects: i64 = tx.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            if initialize && app == 0 && version == 0 && objects == 0 {
                tx.execute_batch("
                    CREATE TABLE scope (id INTEGER PRIMARY KEY CHECK(id=1), binding BLOB NOT NULL CHECK(length(binding)=32)) STRICT;
                    CREATE TABLE outbox (
                        account BLOB NOT NULL CHECK(length(account)=32),
                        op BLOB NOT NULL CHECK(length(op)=16),
                        request BLOB NOT NULL CHECK(length(request) BETWEEN 1 AND 8192),
                        decision BLOB CHECK(length(decision) BETWEEN 1 AND 8192),
                        PRIMARY KEY(account,op)
                    ) STRICT;
                    CREATE TABLE inbox (
                        account BLOB NOT NULL CHECK(length(account)=32),
                        seq INTEGER NOT NULL CHECK(seq>0),
                        body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 8192),
                        PRIMARY KEY(account,seq)
                    ) STRICT;
                ")?;
                tx.execute("INSERT INTO scope VALUES (1,?1)", params![&binding[..]])?;
                tx.pragma_update(None, "application_id", APP_ID)?;
                tx.pragma_update(None, "user_version", VERSION)?;
            } else if app != APP_ID || version != VERSION || objects != 3 {
                return Err(Error::UnsupportedSchema);
            }
            let matches: bool = tx.query_row(
                "SELECT binding=?1 FROM scope WHERE id=1",
                params![&binding[..]],
                |r| r.get(0),
            )?;
            if !matches {
                return Err(bad("client journal scope mismatch"));
            }
            let too_many: bool = tx.query_row(
                "SELECT (SELECT count(*) FROM outbox)>?1 OR (SELECT count(*) FROM inbox)>?1",
                [MAX_ENTRIES],
                |r| r.get(0),
            )?;
            if too_many {
                return Err(bad("client journal capacity"));
            }
            tx.commit()?;
        }
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if mode != "wal" {
            return Err(bad("client WAL unavailable"));
        }
        db.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { db, binding })
    }

    /// Operator-only backup of a quiescent *client* namespace into a new
    /// private local file. The result is as sensitive as the original. Keep
    /// the independent anchor, never treat a copy as a live second writer.
    /// Any abandoned destination on failure must remain quarantined.
    pub fn backup_local(
        &mut self,
        destination: &Path,
        expected: crate::maintenance::Anchor,
    ) -> Result<(), crate::maintenance::Error> {
        use crate::maintenance::Error as Check;
        if !destination.is_absolute() || !destination.parent().is_some_and(Path::is_dir) {
            return Err(Check::Invalid);
        }
        let path = destination.to_str().ok_or(Check::Invalid)?;
        if self.maintenance_anchor()? != expected {
            return Err(Check::Stale);
        }
        // Reserve the name without overwriting an existing file, including
        // the source. Both directories are private, trusted operator inputs.
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(destination).map_err(|_| Check::Storage)?);
        self.db.execute("VACUUM INTO ?1", [path])?;
        let mut check = Self::resume(destination, self.binding).map_err(|_| Check::Invalid)?;
        if check.maintenance_anchor()? != expected || self.maintenance_anchor()? != expected {
            return Err(Check::Changed);
        }
        drop(check);
        std::fs::OpenOptions::new()
            .write(true)
            .open(destination)
            .and_then(|f| f.sync_all())
            .map_err(|_| Check::Storage)?;
        Ok(())
    }

    /// True only for the process that first saved this request. A false return
    /// permits a lookup, never an implicit resend. No transaction spans I/O.
    pub fn prepare(
        &mut self,
        account: AccountId,
        op: OperationId,
        request: &[u8],
    ) -> Result<bool, Error> {
        bounded(request)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(saved) = load(&tx, account, op)? {
            if saved.request != request {
                return Err(bad("client key already bound to another request"));
            }
            return Ok(false);
        }
        let n: i64 = tx.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?;
        if n >= MAX_ENTRIES {
            return Err(bad("client operation capacity"));
        }
        tx.execute(
            "INSERT INTO outbox (account,op,request) VALUES (?1,?2,?3)",
            params![&account.0[..], &op.0[..], request],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn get(&self, account: AccountId, op: OperationId) -> Result<Option<Saved>, Error> {
        load(&self.db, account, op)
    }

    /// The caller verifies the decision first. Only the canonical result is
    /// compared, not the current query's network diagnostics or replay flag.
    pub fn confirm(
        &mut self,
        account: AccountId,
        op: OperationId,
        request: &[u8],
        decision: &[u8],
    ) -> Result<(), Error> {
        self.store_decision(account, op, request, decision, false)
    }

    /// Import an externally prepared request only after an authenticated
    /// exact-intent query. A crash cannot leave a resendable unconfirmed row.
    /// The caller verifies the original scope and decision before this call.
    pub fn import_confirmed(
        &mut self,
        account: AccountId,
        op: OperationId,
        request: &[u8],
        decision: &[u8],
    ) -> Result<(), Error> {
        self.store_decision(account, op, request, decision, true)
    }

    fn store_decision(
        &mut self,
        account: AccountId,
        op: OperationId,
        request: &[u8],
        decision: &[u8],
        allow_import: bool,
    ) -> Result<(), Error> {
        bounded(request)?;
        bounded(decision)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(saved) = load(&tx, account, op)? else {
            if !allow_import {
                return Err(bad("missing prepared operation"));
            }
            let n: i64 = tx.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?;
            if n >= MAX_ENTRIES {
                return Err(bad("client operation capacity"));
            }
            tx.execute(
                "INSERT INTO outbox (account,op,request,decision) VALUES (?1,?2,?3,?4)",
                params![&account.0[..], &op.0[..], request, decision],
            )?;
            tx.commit()?;
            return Ok(());
        };
        if saved.request != request {
            return Err(bad("client request mismatch"));
        }
        if let Some(old) = saved.decision {
            if old != decision {
                return Err(bad("contradictory client decisions"));
            }
            return Ok(());
        }
        let count = tx.execute(
            "UPDATE outbox SET decision=?3 WHERE account=?1 AND op=?2 AND decision IS NULL",
            params![&account.0[..], &op.0[..], decision],
        )?;
        if count != 1 {
            return Err(bad("missing client operation"));
        }
        tx.commit()?;
        Ok(())
    }

    /// The last durable event IS the cursor. Values can skip events outside
    /// this account. A filtered page must still start at the requested anchor.
    pub fn cursor(&self, account: AccountId) -> Result<u64, Error> {
        if account.0 == [0; 32] {
            return Err(bad("empty event account"));
        }
        let cursor: i64 = self.db.query_row(
            "SELECT coalesce(max(seq),0) FROM inbox WHERE account=?1",
            params![&account.0[..]],
            |r| r.get(0),
        )?;
        u64::try_from(cursor).map_err(|_| bad("negative event cursor"))
    }

    pub fn accept_page(
        &mut self,
        account: AccountId,
        after: u64,
        page: &[(u64, Vec<u8>)],
    ) -> Result<usize, Error> {
        self.save_page(account, after, page, false)?
            .ok_or_else(|| bad("unexpected cursor conflict"))
    }

    /// Compare and append in a single writer transaction. Unlike accept_page,
    /// a competing poll that advanced the same cursor is a visible conflict.
    pub fn advance(
        &mut self,
        account: AccountId,
        after: u64,
        page: &[(u64, Vec<u8>)],
    ) -> Result<bool, Error> {
        Ok(self.save_page(account, after, page, true)?.is_some())
    }

    fn save_page(
        &mut self,
        account: AccountId,
        after: u64,
        page: &[(u64, Vec<u8>)],
        exact: bool,
    ) -> Result<Option<usize>, Error> {
        if account.0 == [0; 32] || after > i64::MAX as u64 || page.len() > MAX_PAGE {
            return Err(bad("invalid client event page"));
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if exact {
            let current: i64 = tx.query_row(
                "SELECT coalesce(max(seq),0) FROM inbox WHERE account=?1",
                params![&account.0[..]],
                |r| r.get(0),
            )?;
            if current != after as i64 {
                return Ok(None);
            }
        }
        if after != 0
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM inbox WHERE account=?1 AND seq=?2)",
                params![&account.0[..], after as i64],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(bad("unknown client cursor"));
        }
        let n: i64 = tx.query_row("SELECT count(*) FROM inbox", [], |r| r.get(0))?;
        let mut added = 0;
        let mut cursor = after;
        for (seq, bytes) in page {
            if *seq <= cursor || *seq > i64::MAX as u64 {
                return Err(bad("unordered client events"));
            }
            bounded(bytes)?;
            let known: Option<(i64, Vec<u8>)> = tx
                .query_row(
                    "SELECT seq,body FROM inbox WHERE account=?1 AND seq>?2 ORDER BY seq LIMIT 1",
                    params![&account.0[..], cursor as i64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((prior, body)) = known {
                if prior != *seq as i64 || body != *bytes {
                    return Err(bad("conflicting client event history"));
                }
            } else {
                if n + added >= MAX_ENTRIES {
                    return Err(bad("client event capacity"));
                }
                tx.execute(
                    "INSERT INTO inbox VALUES (?1,?2,?3)",
                    params![&account.0[..], *seq as i64, bytes],
                )?;
                added += 1;
            }
            cursor = *seq;
        }
        tx.commit()?;
        Ok(Some(added as usize))
    }

    /// Internal history only. The caller must enforce current read permissions.
    pub fn events(
        &self,
        account: AccountId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        if account.0 == [0; 32] || after > i64::MAX as u64 || !(1..=MAX_PAGE).contains(&limit) {
            return Err(bad("invalid client read page"));
        }
        let mut statement = self.db.prepare(
            "SELECT seq,body FROM inbox WHERE account=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
        )?;
        let mut records = Vec::new();
        for row in statement
            .query_map(params![&account.0[..], after as i64, limit as i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
        {
            let (seq, body) = row?;
            bounded(&body)?;
            records.push((
                u64::try_from(seq).map_err(|_| bad("negative event sequence"))?,
                body,
            ));
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests;
