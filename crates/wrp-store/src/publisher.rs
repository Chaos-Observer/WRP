//! Crash-safe sequence numbers for one signed route publisher on one device.
//! No private keys, routes, acknowledgements or network I/O belong here.
//! The caller must use one trusted, non-rollbackable location per signing key.

use super::JournalError as Error;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::{path::Path, time::Duration};

const APP_ID: i64 = 0x57525050;
const VERSION: i64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Publication {
    pub sequence: u64,
    /// A non-zero threshold may be re-signed for offline or new directories.
    pub withdrawn_through: u64,
}

pub struct Publisher {
    db: Connection,
    key: [u8; 32],
}

fn invalid(message: &str) -> Error {
    Error::InvalidHistory(message.into())
}

fn read(db: &Connection, key: [u8; 32]) -> Result<Publication, Error> {
    let (owner, high, floor): ([u8; 32], [u8; 8], [u8; 8]) = db.query_row(
        "SELECT owner,high,floor FROM publisher WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let state = Publication {
        sequence: u64::from_be_bytes(high),
        withdrawn_through: u64::from_be_bytes(floor),
    };
    if owner != key {
        return Err(invalid("publisher key mismatch"));
    }
    if state.withdrawn_through > state.sequence {
        return Err(invalid("publisher threshold exceeds allocation"));
    }
    Ok(state)
}

impl Publisher {
    /// Reject anonymous databases and unrelated files. Values are ordered
    /// big-endian blobs because the wire protocol includes the entire u64 range.
    pub fn open(path: &Path, key: [u8; 32]) -> Result<Self, Error> {
        if key == [0; 32] || path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(invalid("missing persistent publisher path or key"));
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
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
            if (app, version, objects) == (0, 0, 0) {
                tx.execute_batch(
                    "CREATE TABLE publisher (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    owner BLOB NOT NULL CHECK(length(owner)=32),
                    high BLOB NOT NULL CHECK(length(high)=8),
                    floor BLOB NOT NULL CHECK(length(floor)=8 AND floor<=high)
                ) STRICT;",
                )?;
                tx.execute(
                    "INSERT INTO publisher VALUES (1,?1,zeroblob(8),zeroblob(8))",
                    params![key],
                )?;
                tx.pragma_update(None, "application_id", APP_ID)?;
                tx.pragma_update(None, "user_version", VERSION)?;
            } else if (app, version, objects) != (APP_ID, VERSION, 1) {
                return Err(Error::UnsupportedSchema);
            }
            read(&tx, key)?;
            tx.commit()?;
        }
        Ok(Self { db, key })
    }

    fn update(
        &mut self,
        change: impl FnOnce(&mut Publication) -> Result<(), Error>,
    ) -> Result<Publication, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = read(&tx, self.key)?;
        change(&mut state)?;
        let changed = tx.execute(
            "UPDATE publisher SET high=?1,floor=?2 WHERE singleton=1 AND owner=?3",
            params![
                state.sequence.to_be_bytes(),
                state.withdrawn_through.to_be_bytes(),
                self.key
            ],
        )?;
        if changed != 1 {
            return Err(invalid("missing publisher binding"));
        }
        tx.commit()?;
        Ok(state)
    }

    /// Claim the next generation before signing. An explicit initial number
    /// supports migration from a manual publisher but must be strictly newer.
    pub fn start(&mut self, explicit: Option<u64>) -> Result<Publication, Error> {
        self.update(|state| {
            let next = next_after(state.sequence)?;
            state.sequence = match explicit {
                Some(n) if n < next => return Err(invalid("publisher sequence already allocated")),
                Some(n) => n,
                None => next,
            };
            Ok(())
        })
    }

    /// Refreshes from a superseded process must never overtake a withdrawal
    /// or a new process on the same device.
    pub fn advance(&mut self, previous: u64) -> Result<Publication, Error> {
        self.update(|state| {
            state.ensure_current(previous)?;
            state.sequence = next_after(previous)?;
            Ok(())
        })
    }

    /// Record the withdrawal before the first datagram. A failed dispatch
    /// leaves the same threshold available for reconciliation at any time.
    pub fn withdraw(&mut self, through: Option<u64>) -> Result<u64, Error> {
        let state = self.update(|state| {
            let n = through.unwrap_or(state.sequence);
            if n == 0 || n < state.withdrawn_through {
                return Err(invalid("zero or regressing withdrawal threshold"));
            }
            state.withdrawn_through = n;
            state.sequence = state.sequence.max(n);
            Ok(())
        })?;
        Ok(state.withdrawn_through)
    }

    pub fn current(&self) -> Result<Publication, Error> {
        read(&self.db, self.key)
    }
}

impl Publication {
    pub fn ensure_current(self, sequence: u64) -> Result<(), Error> {
        if self.sequence != sequence || sequence <= self.withdrawn_through {
            return Err(invalid("publisher superseded or withdrawn"));
        }
        Ok(())
    }
}

fn next_after(value: u64) -> Result<u64, Error> {
    value
        .checked_add(1)
        .ok_or_else(|| invalid("route sequence exhausted"))
}

#[cfg(test)]
mod tests;
