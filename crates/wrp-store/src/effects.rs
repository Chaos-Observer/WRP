//! Private, single-executor effect journal. One durable database must be the
//! only writer authority for an executor. Never clone it to enable failover.
//! A locally missing response is not permission to repeat an external action.
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::{fs::OpenOptions, path::Path, time::Duration};
use wrp_core::{
    operation::{Effect, EffectReceipt},
    IdentityId,
};

const APPLICATION_ID: i64 = 0x57525045;
const VERSION: i64 = 1;
pub const MAX_EFFECTS: u32 = 4096;
const MAX_ADDRESS_BYTES: usize = 32768;
const MAX_REQUEST_BYTES: usize = 49152;
const MAX_RECEIPT_BYTES: usize = 384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub executor: IdentityId,
    /// Operator-pinned store identity, unique even across reinstalls.
    pub journal: [u8; 32],
}

/// A trusted outside floor can detect a simple rewind. Counts cannot prove
/// history continuity or detect a maliciously substituted divergent store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub claimed: u32,
    pub resolved: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Storage,
    Incompatible,
    WrongOwner,
    InvalidHistory,
    Conflict,
    Full,
    Missing,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    /// Even a missing local row is not a definitive answer from the executor.
    Missing,
    Unknown,
    Resolved(EffectReceipt),
}

/// Only the transaction that inserted the row can return NewlyClaimed.
#[derive(Debug, PartialEq, Eq)]
pub enum Claim {
    NewlyClaimed,
    AlreadyUnknown,
    Resolved(EffectReceipt),
}

pub struct EffectJournal {
    db: Connection,
    owner: Owner,
    floor: Progress,
}

fn address(effect: &Effect, owner: Owner) -> Result<Vec<u8>> {
    if effect.executor != owner.executor {
        return Err(Error::WrongOwner);
    }
    if !effect.bounded() {
        return Err(Error::Invalid);
    }
    serde_json::to_vec(&effect.operation.address()).map_err(|_| Error::Invalid)
}

fn decode(
    entry: &[u8],
    receipt: Option<&[u8]>,
    owner: Owner,
    key: &[u8],
    ordinal: u32,
) -> Result<(Effect, Observation)> {
    use Error::InvalidHistory;
    if entry.len() > MAX_REQUEST_BYTES
        || key.len() > MAX_ADDRESS_BYTES
        || receipt.is_some_and(|b| b.len() > MAX_RECEIPT_BYTES)
    {
        return Err(InvalidHistory);
    }
    let effect: Effect = serde_json::from_slice(entry).map_err(|_| InvalidHistory)?;
    if effect.ordinal != ordinal
        || address(&effect, owner).map_err(|_| InvalidHistory)? != key
        || serde_json::to_vec(&effect).map_err(|_| InvalidHistory)? != entry
    {
        return Err(InvalidHistory);
    }
    let Some(bytes) = receipt else {
        return Ok((effect, Observation::Unknown));
    };
    let value: EffectReceipt = serde_json::from_slice(bytes).map_err(|_| InvalidHistory)?;
    if value.result_ref == [0; 32]
        || serde_json::to_vec(&value).map_err(|_| InvalidHistory)? != bytes
    {
        return Err(InvalidHistory);
    }
    Ok((effect, Observation::Resolved(value)))
}

fn verify_progress(db: &Connection, owner: Owner, floor: Progress) -> Result<Progress> {
    let progress = db
        .query_row(
            "SELECT claimed,resolved FROM metadata WHERE id=1 AND executor=?1 AND journal=?2",
            params![owner.executor.0, owner.journal],
            |r| {
                Ok(Progress {
                    claimed: r.get(0)?,
                    resolved: r.get(1)?,
                })
            },
        )
        .map_err(|e| {
            if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                Error::WrongOwner
            } else {
                Error::Storage
            }
        })?;
    if progress.claimed > MAX_EFFECTS
        || progress.resolved > progress.claimed
        || progress.claimed < floor.claimed
        || progress.resolved < floor.resolved
    {
        return Err(Error::InvalidHistory);
    }
    let (count, resolved): (u32, u32) =
        db.query_row("SELECT COUNT(*),COUNT(receipt) FROM effects", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    if (count, resolved) != (progress.claimed, progress.resolved) {
        return Err(Error::InvalidHistory);
    }
    Ok(progress)
}

fn check_history(db: &Connection, owner: Owner) -> Result<()> {
    let oversized: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM effects WHERE length(address)>?1 OR length(request)>?2 OR length(receipt)>?3)",
        params![MAX_ADDRESS_BYTES as i64,MAX_REQUEST_BYTES as i64,MAX_RECEIPT_BYTES as i64], |r| r.get(0))?;
    if oversized {
        return Err(Error::InvalidHistory);
    }
    let mut stmt =
        db.prepare("SELECT address,ordinal,request,receipt FROM effects ORDER BY address,ordinal")?;
    let mut rows = stmt.query([])?;
    let mut previous: Option<(Vec<u8>, Effect)> = None;
    while let Some(row) = rows.next()? {
        let key: Vec<u8> = row.get(0)?;
        let (effect, _) = decode(
            &row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Option<Vec<u8>>>(3)?.as_deref(),
            owner,
            &key,
            row.get(1)?,
        )?;
        if let Some((last, old)) = &previous {
            if *last == key
                && (old.operation != effect.operation
                    || old.decision_ref != effect.decision_ref
                    || old.ordinal >= effect.ordinal)
            {
                return Err(Error::InvalidHistory);
            }
        }
        previous = Some((key, effect));
    }
    Ok(())
}

/// Match the original operation before considering the ordinal. A client cannot
/// change the body or decision and then select a new effect number to avoid a conflict.
fn find(db: &Connection, owner: Owner, key: &[u8], effect: &Effect) -> Result<Observation> {
    let mut stmt = db.prepare(
        "SELECT ordinal,request,receipt FROM effects WHERE address=?1 AND
        (ordinal=?2 OR ordinal=(SELECT MIN(ordinal) FROM effects WHERE address=?1))",
    )?;
    let mut rows = stmt.query(params![key, effect.ordinal])?;
    let mut result = Observation::Missing;
    while let Some(row) = rows.next()? {
        let (stored, state) = decode(
            &row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Option<Vec<u8>>>(2)?.as_deref(),
            owner,
            key,
            row.get(0)?,
        )?;
        if stored.operation != effect.operation || stored.decision_ref != effect.decision_ref {
            return Err(Error::Conflict);
        }
        if stored.ordinal == effect.ordinal {
            if stored != *effect {
                return Err(Error::Conflict);
            }
            result = state;
        }
    }
    Ok(result)
}

impl EffectJournal {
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
        let owner = self.owner;
        let floor = self.progress().map_err(|_| Error::Invalid)?;
        let schema = Schema {
            id: APPLICATION_ID,
            version: VERSION,
            scans: &[
                "SELECT id,executor,journal,claimed,resolved FROM metadata ORDER BY id",
                "SELECT address,ordinal,request,receipt FROM effects ORDER BY address,ordinal",
            ],
        };
        maintain(&mut self.db, schema, expected, |db| {
            verify_progress(db, owner, floor).map_err(|_| Error::Invalid)?;
            check_history(db, owner).map_err(|_| Error::Invalid)
        })
    }

    /// First enrollment only. A private, absolute operator path must not exist.
    /// On any failure preserve the file for investigation. Never truncate it.
    pub fn initialize(path: impl AsRef<Path>, owner: Owner) -> Result<Self> {
        Self::open(path.as_ref(), owner, Progress::default(), true)
    }

    /// Normal startup never creates an empty store. A missing store requires
    /// operator recovery and reconciliation, even when the floor is zero.
    pub fn resume(path: impl AsRef<Path>, owner: Owner, floor: Progress) -> Result<Self> {
        Self::open(path.as_ref(), owner, floor, false)
    }

    fn open(path: &Path, owner: Owner, floor: Progress, initialize: bool) -> Result<Self> {
        if !path.is_absolute()
            || owner.executor.0 == [0; 32]
            || owner.journal == [0; 32]
            || floor.resolved > floor.claimed
            || floor.claimed > MAX_EFFECTS
        {
            return Err(Error::Invalid);
        }
        if initialize {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|_| Error::Storage)?;
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.pragma_update(None, "synchronous", "FULL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let tables: i64 = tx.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        if initialize {
            if (app, version, tables) != (0, 0, 0) {
                return Err(Error::Incompatible);
            }
            tx.execute_batch(
                "CREATE TABLE metadata (
                    id INTEGER PRIMARY KEY CHECK (id=1), executor BLOB NOT NULL, journal BLOB NOT NULL,
                    claimed INTEGER NOT NULL, resolved INTEGER NOT NULL
                ) STRICT;
                CREATE TABLE effects (
                    address BLOB NOT NULL, ordinal INTEGER NOT NULL, request BLOB NOT NULL, receipt BLOB,
                    PRIMARY KEY(address,ordinal)
                ) STRICT, WITHOUT ROWID;")?;
            tx.execute(
                "INSERT INTO metadata VALUES(1,?1,?2,0,0)",
                params![owner.executor.0, owner.journal],
            )?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", VERSION)?;
        } else if (app, version, tables) != (APPLICATION_ID, VERSION, 2) {
            return Err(Error::Incompatible);
        }
        let progress = verify_progress(&tx, owner, floor)?;
        check_history(&tx, owner)?;
        tx.commit()?;
        Ok(Self {
            db,
            owner,
            floor: progress,
        })
    }

    pub fn owner(&self) -> Owner {
        self.owner
    }
    pub fn progress(&mut self) -> Result<Progress> {
        let tx = self.db.transaction()?;
        let progress = verify_progress(&tx, self.owner, self.floor)?;
        tx.commit()?;
        self.floor = progress;
        Ok(progress)
    }

    pub fn lookup(&mut self, effect: &Effect) -> Result<Observation> {
        let key = address(effect, self.owner)?;
        let tx = self.db.transaction()?;
        let progress = verify_progress(&tx, self.owner, self.floor)?;
        let result = find(&tx, self.owner, &key, effect)?;
        tx.commit()?;
        self.floor = progress;
        Ok(result)
    }

    /// Reserve once before dispatch. No database lock is held across an
    /// external call. A lost response to commit must be treated as unknown.
    pub fn claim(&mut self, effect: &Effect) -> Result<Claim> {
        let key = address(effect, self.owner)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut progress = verify_progress(&tx, self.owner, self.floor)?;
        let result = match find(&tx, self.owner, &key, effect)? {
            Observation::Missing => {
                if progress.claimed >= MAX_EFFECTS {
                    return Err(Error::Full);
                }
                let body = serde_json::to_vec(effect).map_err(|_| Error::Invalid)?;
                if key.len() > MAX_ADDRESS_BYTES || body.len() > MAX_REQUEST_BYTES {
                    return Err(Error::Invalid);
                }
                if tx.execute(
                    "INSERT INTO effects VALUES(?1,?2,?3,NULL)",
                    params![key, effect.ordinal, body],
                )? != 1
                    || tx.execute("UPDATE metadata SET claimed=claimed+1 WHERE id=1", [])? != 1
                {
                    return Err(Error::Storage);
                }
                progress.claimed += 1;
                Claim::NewlyClaimed
            }
            Observation::Unknown => Claim::AlreadyUnknown,
            Observation::Resolved(receipt) => Claim::Resolved(receipt),
        };
        tx.commit()?;
        self.floor = progress;
        Ok(result)
    }

    /// Only pass receipts authenticated by the executor adapter against this
    /// exact effect. Repeated identical receipts return false, conflicts fail.
    pub fn resolve(&mut self, effect: &Effect, receipt: EffectReceipt) -> Result<bool> {
        if receipt.result_ref == [0; 32] {
            return Err(Error::Invalid);
        }
        let key = address(effect, self.owner)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut progress = verify_progress(&tx, self.owner, self.floor)?;
        let changed = match find(&tx, self.owner, &key, effect)? {
            Observation::Missing => return Err(Error::Missing),
            Observation::Resolved(old) if old != receipt => return Err(Error::Conflict),
            Observation::Resolved(_) => false,
            Observation::Unknown => {
                let bytes = serde_json::to_vec(&receipt).map_err(|_| Error::Invalid)?;
                if bytes.len() > MAX_RECEIPT_BYTES {
                    return Err(Error::Invalid);
                }
                if tx.execute("UPDATE effects SET receipt=?3 WHERE address=?1 AND ordinal=?2 AND receipt IS NULL",
                    params![key,effect.ordinal,bytes])?!=1 ||
                    tx.execute("UPDATE metadata SET resolved=resolved+1 WHERE id=1",[])?!=1 {return Err(Error::Storage);}
                progress.resolved += 1;
                true
            }
        };
        tx.commit()?;
        self.floor = progress;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests;
