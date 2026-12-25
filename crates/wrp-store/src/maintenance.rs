//! Physical compaction for trusted, quiescent SQLite stores. This is not a
//! retention cutoff: it never deletes decisions, cursors, outstanding work or
//! revocations. Logical capacity limits are unchanged. Plan for VACUUM's disk
//! requirements and stop writers first. Busy, stale and changed are failures.
use rusqlite::{types::ValueRef, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

/// A local integrity comparison. Pin the latest value outside the store before
/// maintenance. Never use as authorization, a signature or a prefix proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Anchor(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub preserved: Anchor,
    pub pages_before: u64,
    pub pages_after: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Storage,
    Invalid,
    Busy,
    Stale,
    Changed,
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::Busy
            }
            _ => Self::Storage,
        }
    }
}

pub(super) struct Schema {
    pub id: i64,
    pub version: i64,
    pub scans: &'static [&'static str],
}

fn bytes(hash: &mut Sha256, b: &[u8]) {
    hash.update((b.len() as u64).to_be_bytes());
    hash.update(b);
}

fn scan(db: &Connection, schema: &Schema) -> Result<Anchor, Error> {
    let mut hash = Sha256::new();
    hash.update(b"wrp-local-maintenance/1");
    hash.update(schema.id.to_be_bytes());
    hash.update(schema.version.to_be_bytes());
    for sql in schema.scans {
        bytes(&mut hash, sql.as_bytes());
        let mut stmt = db.prepare(sql)?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            hash.update([1]);
            for i in 0..columns {
                match row.get_ref(i)? {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(n) => {
                        hash.update([1]);
                        hash.update(n.to_be_bytes());
                    }
                    ValueRef::Blob(b) => {
                        hash.update([2]);
                        bytes(&mut hash, b);
                    }
                    ValueRef::Text(t) => {
                        hash.update([3]);
                        bytes(&mut hash, t);
                    }
                    ValueRef::Real(_) => return Err(Error::Invalid),
                }
            }
        }
        hash.update([0]);
    }
    Ok(Anchor(hash.finalize().into()))
}

fn check(
    db: &mut Connection,
    schema: &Schema,
    validate: &impl Fn(&Connection) -> Result<(), Error>,
) -> Result<(Anchor, u64, u64), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let objects: i64 = tx.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    let integrity: String = tx.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if id != schema.id
        || version != schema.version
        || objects != schema.scans.len() as i64
        || integrity != "ok"
    {
        return Err(Error::Invalid);
    }
    validate(&tx)?;
    let pages = u64::from(tx.pragma_query_value(None, "page_count", |r| r.get::<_, u32>(0))?);
    let data_version =
        u64::from(tx.pragma_query_value(None, "data_version", |r| r.get::<_, u32>(0))?);
    let anchor = scan(&tx, schema)?;
    tx.commit()?;
    Ok((anchor, pages, data_version))
}

fn checkpoint(db: &Connection) -> Result<(), Error> {
    let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    match mode.as_str() {
        "wal" => {
            let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if busy != 0 {
                return Err(Error::Busy);
            }
        }
        "delete" | "truncate" | "persist" => {}
        _ => return Err(Error::Invalid),
    }
    Ok(())
}

pub(super) fn maintain(
    db: &mut Connection,
    schema: Schema,
    expected: Option<Anchor>,
    validate: impl Fn(&Connection) -> Result<(), Error>,
) -> Result<Report, Error> {
    let (preserved, pages_before, version) = check(db, &schema, &validate)?;
    let Some(floor) = expected else {
        return Ok(Report {
            preserved,
            pages_before,
            pages_after: pages_before,
        });
    };
    if preserved != floor {
        return Err(Error::Stale);
    }
    checkpoint(db)?;
    // VACUUM owns its transaction. A concurrent external commit cannot be
    // rolled back here, so also check data_version after the operation.
    db.execute_batch("VACUUM")?;
    checkpoint(db)?;
    let (after, pages_after, new_version) = check(db, &schema, &validate)?;
    if after != preserved || new_version != version {
        return Err(Error::Changed);
    }
    Ok(Report {
        preserved,
        pages_before,
        pages_after,
    })
}
