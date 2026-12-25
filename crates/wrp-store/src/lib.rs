//! Local operator-controlled journal. Authentication, networking, consensus and
//! external rollback protection must be supplied by the runtime profile.
pub mod client;
pub mod effects;
pub mod maintenance;
pub mod publisher;
#[cfg(test)]
mod testdir;

use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
    time::Duration,
};
use wrp_core::{ApplyError, Decision, Intent, WorldState, MAX_RECORDED_OPERATIONS};

const APPLICATION_ID: i64 = 0x57525031;
const SCHEMA_VERSION: i64 = 1;
const MAX_RECORD_BYTES: usize = 8192;

#[derive(Debug)]
pub enum JournalError {
    Storage(rusqlite::Error),
    Encoding(serde_json::Error),
    Rejected(ApplyError),
    InvalidHistory(String),
    UnsupportedSchema,
}

/// An offline backup receipt. The digest covers the complete SQLite file
/// produced by `VACUUM INTO`, while `anchor` and `revision` identify the
/// logical history that was copied. The receipt is an integrity record only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupReceipt {
    pub path: PathBuf,
    pub revision: u64,
    pub anchor: crate::maintenance::Anchor,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for JournalError {}
impl From<rusqlite::Error> for JournalError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}
impl From<serde_json::Error> for JournalError {
    fn from(value: serde_json::Error) -> Self {
        Self::Encoding(value)
    }
}
impl From<ApplyError> for JournalError {
    fn from(value: ApplyError) -> Self {
        Self::Rejected(value)
    }
}

pub struct Journal {
    connection: Connection,
}

impl Journal {
    /// Create a consistent, compact SQLite backup at a new path. The caller
    /// must keep the receipt and independently protect the destination. If a
    /// concurrent writer advances the journal during the copy, the backup is
    /// removed and `Changed` is returned rather than silently accepting a
    /// mixed checkpoint.
    pub fn backup_to(
        &mut self,
        destination: impl AsRef<Path>,
    ) -> std::result::Result<BackupReceipt, crate::maintenance::Error> {
        let destination = destination.as_ref().to_path_buf();
        if destination.exists() {
            return Err(crate::maintenance::Error::Invalid);
        }
        let before = self
            .maintenance_anchor()
            .map_err(|_| crate::maintenance::Error::Invalid)?;
        let revision = self
            .snapshot()
            .map_err(|_| crate::maintenance::Error::Invalid)?
            .revision();
        let sql_path = destination.to_string_lossy().to_string();
        self.connection
            .execute("VACUUM INTO ?1", [&sql_path])
            .map_err(crate::maintenance::Error::from)?;
        let after = self
            .maintenance_anchor()
            .map_err(|_| crate::maintenance::Error::Invalid)?;
        if after != before {
            let _ = fs::remove_file(&destination);
            return Err(crate::maintenance::Error::Changed);
        }
        let bytes = fs::read(&destination).map_err(|_| crate::maintenance::Error::Storage)?;
        let receipt = BackupReceipt {
            path: destination,
            revision,
            anchor: before,
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(&bytes).into(),
        };
        Ok(receipt)
    }

    /// Reopen and validate a backup against its receipt before promotion to a
    /// live store. This catches truncation, replacement and logical history
    /// edits. It never mutates the source backup.
    pub fn verify_backup(receipt: &BackupReceipt) -> Result<(), crate::maintenance::Error> {
        let bytes = fs::read(&receipt.path).map_err(|_| crate::maintenance::Error::Storage)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if bytes.len() as u64 != receipt.bytes || digest != receipt.sha256 {
            return Err(crate::maintenance::Error::Changed);
        }
        let mut journal =
            Self::open(&receipt.path).map_err(|_| crate::maintenance::Error::Invalid)?;
        let anchor = journal
            .maintenance_anchor()
            .map_err(|_| crate::maintenance::Error::Invalid)?;
        if anchor != receipt.anchor
            || journal
                .snapshot()
                .map_err(|_| crate::maintenance::Error::Invalid)?
                .revision()
                != receipt.revision
        {
            return Err(crate::maintenance::Error::Changed);
        }
        Ok(())
    }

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
        let schema = Schema {
            id: APPLICATION_ID,
            version: SCHEMA_VERSION,
            scans: &["SELECT revision,intent,decision FROM decisions ORDER BY revision"],
        };
        maintain(&mut self.connection, schema, expected, |db| {
            replay(db).map(|_| ()).map_err(|_| Error::Invalid)
        })
    }

    /// Opens an existing journal or initializes an otherwise empty database.
    /// The path is operator-selected and must be in a private data directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 =
                transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let application: i64 =
                transaction.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let tables: i64 = transaction.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |row| row.get(0)
            )?;
            if version == 0 && application == 0 && tables == 0 {
                transaction.execute_batch("CREATE TABLE decisions (revision INTEGER PRIMARY KEY CHECK(revision > 0), intent TEXT NOT NULL, decision TEXT NOT NULL);")?;
                transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            } else if version != SCHEMA_VERSION || application != APPLICATION_ID || tables != 1 {
                return Err(JournalError::UnsupportedSchema);
            }
            replay(&transaction)?;
            transaction.commit()?;
        }
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(JournalError::InvalidHistory("WAL unavailable".into()));
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { connection })
    }

    /// Reloads state from a consistent SQLite read transaction. Other writers
    /// can advance the journal, so callers must keep using revision preconditions.
    pub fn snapshot(&mut self) -> Result<WorldState, JournalError> {
        let transaction = self.connection.transaction()?;
        let state = replay(&transaction)?;
        transaction.commit()?;
        Ok(state)
    }

    /// Replays and applies while holding SQLite's writer reservation. A durable
    /// commit stores the original intent and decision together. No network retry
    /// is performed and no authorization is implied by opening a journal.
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, JournalError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = replay(&transaction)?;
        let decision = state.apply(intent.clone())?;
        if !decision.replayed {
            let intent_json = serde_json::to_string(&intent)?;
            let decision_json = serde_json::to_string(&decision)?;
            if intent_json.len() > MAX_RECORD_BYTES || decision_json.len() > MAX_RECORD_BYTES {
                return Err(JournalError::InvalidHistory("record exceeds budget".into()));
            }
            transaction.execute(
                "INSERT INTO decisions (revision,intent,decision) VALUES (?1,?2,?3)",
                rusqlite::params![
                    i64::try_from(decision.revision).map_err(|_| JournalError::InvalidHistory(
                        "revision outside SQLite range".into()
                    ))?,
                    intent_json,
                    decision_json
                ],
            )?;
        }
        transaction.commit()?;
        Ok(decision)
    }
}

fn replay(connection: &Connection) -> Result<WorldState, JournalError> {
    let count: i64 =
        connection.query_row("SELECT count(*) FROM decisions", [], |row| row.get(0))?;
    if count < 0 || count as u64 > MAX_RECORDED_OPERATIONS as u64 {
        return Err(JournalError::InvalidHistory(
            "history exceeds budget".into(),
        ));
    }
    let oversized: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM decisions WHERE typeof(intent) != 'text' OR typeof(decision) != 'text' OR length(CAST(intent AS BLOB)) > ?1 OR length(CAST(decision AS BLOB)) > ?1)",
        [MAX_RECORD_BYTES as i64], |row| row.get(0)
    )?;
    if oversized {
        return Err(JournalError::InvalidHistory(
            "invalid record storage".into(),
        ));
    }
    let mut state = WorldState::default();
    let mut statement =
        connection.prepare("SELECT revision,intent,decision FROM decisions ORDER BY revision")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let revision: u64 = u64::try_from(row.get::<_, i64>(0)?)
            .map_err(|_| JournalError::InvalidHistory("invalid revision".into()))?;
        if revision != state.revision() + 1 {
            return Err(JournalError::InvalidHistory("history has a gap".into()));
        }
        let intent: Intent = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let stored: Decision = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let computed = state.apply(intent)?;
        if computed != stored || computed.revision != revision || computed.replayed {
            return Err(JournalError::InvalidHistory(
                "decision does not match replay".into(),
            ));
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use wrp_core::{Command, IdentityId, ItemName, OperationId};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct TestDb(std::path::PathBuf);
    impl TestDb {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "wrp-rust-journal-{}-{}.sqlite",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }
    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            for suffix in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }
    fn issue(op: u8, revision: u64, quantity: u64) -> Intent {
        Intent {
            operation: OperationId([op; 16]),
            expected_revision: revision,
            command: Command::Issue {
                item: ItemName::new("alloy").unwrap(),
                to: IdentityId([1; 32]),
                quantity,
            },
        }
    }
    #[test]
    fn maintenance_preserves_domain_replay_and_original_revision() {
        let db = TestDb::new();
        let mut journal = Journal::open(&db.0).unwrap();
        let original = issue(1, 0, 9);
        journal.apply(original.clone()).unwrap();
        let stale = journal.maintenance_anchor().unwrap();
        journal.apply(issue(2, 1, 7)).unwrap();
        assert_eq!(journal.compact(stale), Err(maintenance::Error::Stale));
        let current = journal.maintenance_anchor().unwrap();
        let previous = journal.snapshot().unwrap();
        journal.compact(current).unwrap();
        drop(journal);
        let mut journal = Journal::open(&db.0).unwrap();
        assert_eq!(journal.maintenance_anchor().unwrap(), current);
        assert_eq!(journal.snapshot().unwrap(), previous);
        let receipt = journal.apply(original).unwrap();
        assert!(receipt.replayed);
        assert_eq!(receipt.revision, 1);
        assert_eq!(journal.snapshot().unwrap(), previous);
    }
    #[test]
    fn reopen_and_retry_preserve_one_decision() {
        let db = TestDb::new();
        let request = issue(1, 0, 9);
        let first = Journal::open(&db.0)
            .unwrap()
            .apply(request.clone())
            .unwrap();
        let mut journal = Journal::open(&db.0).unwrap();
        let retry = journal.apply(request).unwrap();
        assert!(retry.replayed);
        assert_eq!(retry.revision, first.revision);
        assert_eq!(
            journal
                .snapshot()
                .unwrap()
                .total_supply(&ItemName::new("alloy").unwrap())
                .unwrap(),
            9
        );
    }
    #[test]
    fn stale_and_conflicting_writers_do_not_append() {
        let db = TestDb::new();
        let mut a = Journal::open(&db.0).unwrap();
        let mut b = Journal::open(&db.0).unwrap();
        a.apply(issue(1, 0, 1)).unwrap();
        assert!(matches!(
            b.apply(issue(2, 0, 1)),
            Err(JournalError::Rejected(ApplyError::StaleRevision { .. }))
        ));
        assert!(matches!(
            b.apply(issue(1, 1, 2)),
            Err(JournalError::Rejected(ApplyError::OperationIdConflict))
        ));
        assert_eq!(b.snapshot().unwrap().revision(), 1);
    }
    #[test]
    fn insert_failure_rolls_back_without_cached_half_state() {
        let db = TestDb::new();
        let mut journal = Journal::open(&db.0).unwrap();
        journal.connection.execute_batch("CREATE TRIGGER reject_write BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
        assert!(matches!(
            journal.apply(issue(1, 0, 1)),
            Err(JournalError::Storage(_))
        ));
        assert_eq!(journal.snapshot().unwrap().revision(), 0);
        journal
            .connection
            .execute_batch("DROP TRIGGER reject_write")
            .unwrap();
        assert_eq!(journal.apply(issue(1, 0, 1)).unwrap().revision, 1);
    }
    #[test]
    fn damaged_decision_is_rejected() {
        let db = TestDb::new();
        let mut journal = Journal::open(&db.0).unwrap();
        journal.apply(issue(1, 0, 1)).unwrap();
        journal
            .connection
            .execute("UPDATE decisions SET decision='{}'", [])
            .unwrap();
        assert!(journal.snapshot().is_err());
        drop(journal);
        assert!(Journal::open(&db.0).is_err());
    }
    #[test]
    fn future_schema_and_foreign_database_are_preserved() {
        let db = TestDb::new();
        let connection = Connection::open(&db.0).unwrap();
        connection.execute_batch("CREATE TABLE private_data (value TEXT); INSERT INTO private_data VALUES ('keep'); PRAGMA user_version=99;").unwrap();
        assert!(matches!(
            Journal::open(&db.0),
            Err(JournalError::UnsupportedSchema)
        ));
        assert_eq!(
            connection
                .query_row("SELECT value FROM private_data", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "keep"
        );
    }

    #[test]
    fn missing_middle_record_is_rejected() {
        let db = TestDb::new();
        let mut journal = Journal::open(&db.0).unwrap();
        journal.apply(issue(1, 0, 1)).unwrap();
        journal.apply(issue(2, 1, 1)).unwrap();
        journal
            .connection
            .execute("DELETE FROM decisions WHERE revision=1", [])
            .unwrap();
        assert!(matches!(
            journal.snapshot(),
            Err(JournalError::InvalidHistory(_))
        ));
    }

    #[test]
    fn simultaneous_connections_have_one_winner() {
        let db = TestDb::new();
        Journal::open(&db.0).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = (1..=2)
            .map(|op| {
                let path = db.0.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut journal = Journal::open(path).unwrap();
                    barrier.wait();
                    journal.apply(issue(op, 0, 1))
                })
            })
            .collect();
        let results: Vec<_> = writers
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(
                    result,
                    Err(JournalError::Rejected(ApplyError::StaleRevision { .. }))
                ))
                .count(),
            1
        );
        assert_eq!(
            Journal::open(&db.0).unwrap().snapshot().unwrap().revision(),
            1
        );
    }

    #[test]
    fn backup_receipt_round_trips_and_detects_replacement() {
        let db = TestDb::new();
        let backup = db.0.with_extension("backup.sqlite");
        let mut journal = Journal::open(&db.0).unwrap();
        journal.apply(issue(1, 0, 9)).unwrap();
        let receipt = journal.backup_to(&backup).unwrap();
        assert_eq!(receipt.revision, 1);
        Journal::verify_backup(&receipt).unwrap();
        std::fs::write(&backup, b"tampered").unwrap();
        assert_eq!(
            Journal::verify_backup(&receipt),
            Err(maintenance::Error::Changed)
        );
        let _ = std::fs::remove_file(&backup);
    }

    #[test]
    #[ignore = "subprocess fixture invoked only by abrupt_process_exit_recovery"]
    fn crash_worker() {
        let path = std::env::var_os("WRP_TEST_JOURNAL_PATH").expect("test path");
        let phase = std::env::var("WRP_TEST_JOURNAL_PHASE").expect("test phase");
        let mut journal = Journal::open(path).unwrap();
        let intent = issue(1, 0, 9);
        if phase == "uncommitted" {
            let tx = journal
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let decision = WorldState::default().apply(intent.clone()).unwrap();
            tx.execute(
                "INSERT INTO decisions VALUES (?1,?2,?3)",
                rusqlite::params![
                    1,
                    serde_json::to_string(&intent).unwrap(),
                    serde_json::to_string(&decision).unwrap()
                ],
            )
            .unwrap();
            std::process::exit(89);
        }
        assert_eq!(phase, "committed");
        journal.apply(intent).unwrap();
        std::process::exit(89);
    }

    #[test]
    fn abrupt_process_exit_recovery() {
        for (phase, expected_revision) in [("uncommitted", 0), ("committed", 1)] {
            let db = TestDb::new();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::crash_worker", "--ignored"])
                .env("WRP_TEST_JOURNAL_PATH", &db.0)
                .env("WRP_TEST_JOURNAL_PHASE", phase)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(89));
            let mut journal = Journal::open(&db.0).unwrap();
            assert_eq!(journal.snapshot().unwrap().revision(), expected_revision);
            let decision = journal.apply(issue(1, 0, 9)).unwrap();
            assert_eq!(decision.replayed, expected_revision == 1);
            assert_eq!(
                journal
                    .snapshot()
                    .unwrap()
                    .total_supply(&ItemName::new("alloy").unwrap())
                    .unwrap(),
                9
            );
        }
    }
}
