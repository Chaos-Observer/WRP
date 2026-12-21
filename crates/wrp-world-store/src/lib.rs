//! Operator-local SQLite adapter for the Helios world reference profile.
//! Each accepted business state change replaces one bounded snapshot. Idle
//! ticks update only the independent durable clock. The local format is versioned
//! and uses Rust/postcard layouts. It is not a frozen cross-language schema.
//! It does not provide replication, authentication, consensus, or rollback-proof
//! checkpoints. Keep the database in an operator-private data directory.

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::{fmt, path::Path, time::Duration};
use wrp_world::{Decision, Error as WorldError, Intent, World, MAX_OPERATIONS};

const APPLICATION_ID: i64 = 0x57525731;
const SCHEMA_VERSION: i64 = 3;
const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum StoreError {
    Storage(rusqlite::Error),
    Encoding(String),
    Rejected(WorldError),
    Corrupt(String),
    UnsupportedSchema,
}
impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StoreError {}
impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}
impl From<postcard::Error> for StoreError {
    fn from(value: postcard::Error) -> Self {
        Self::Encoding(value.to_string())
    }
}
impl From<WorldError> for StoreError {
    fn from(value: WorldError) -> Self {
        Self::Rejected(value)
    }
}

pub struct WorldJournal {
    connection: Connection,
}

impl WorldJournal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let app: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let tables: i64 = tx.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |row| row.get(0))?;
            if version == 0 && app == 0 && tables == 0 {
                tx.execute_batch("CREATE TABLE world_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), schema_version INTEGER NOT NULL, revision INTEGER NOT NULL, tick INTEGER NOT NULL, state BLOB NOT NULL);")?;
                let bytes = encode(&World::default())?;
                tx.execute(
                    "INSERT INTO world_state VALUES (1,?1,0,0,?2)",
                    rusqlite::params![SCHEMA_VERSION, bytes],
                )?;
                tx.pragma_update(None, "application_id", APPLICATION_ID)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            } else if version != SCHEMA_VERSION || app != APPLICATION_ID || tables != 1 {
                return Err(StoreError::UnsupportedSchema);
            }
            validate_schema(&tx)?;
            load(&tx)?;
            tx.commit()?;
        }
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(StoreError::Corrupt("WAL unavailable".into()));
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { connection })
    }

    /// Explicit, transactional upgrade. The source schema 2 snapshot is fully
    /// verified and retained byte-for-byte. Missing files are never created.
    pub fn migrate_schema_2(path: impl AsRef<Path>) -> Result<(), StoreError> {
        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let app: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let tables: i64 = tx.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;
        if version != 2 || app != APPLICATION_ID || tables != 1 {
            return Err(StoreError::UnsupportedSchema);
        }
        validate_schema(&tx)?;
        let before = load_version(&tx, 2)?;
        let bytes: Vec<u8> = tx.query_row(
            "SELECT state FROM world_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let count = tx.execute(
            "UPDATE world_state SET schema_version=?1 WHERE singleton=1",
            [SCHEMA_VERSION],
        )?;
        if count != 1 {
            return Err(StoreError::Corrupt(
                "migration changed an unexpected row count".into(),
            ));
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let after = load(&tx)?;
        let retained: Vec<u8> = tx.query_row(
            "SELECT state FROM world_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let app: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if before != after || bytes != retained || app != APPLICATION_ID {
            return Err(StoreError::Corrupt(
                "migration changed existing world history".into(),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn snapshot(&mut self) -> Result<World, StoreError> {
        let tx = self.connection.transaction()?;
        let state = load(&tx)?;
        tx.commit()?;
        Ok(state)
    }

    /// The runtime authenticates the actor before this call. A transaction
    /// reloads the latest snapshot under SQLite's write reservation.
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, StoreError> {
        self.transact(move |state| state.apply(intent))
    }

    /// The host derives actor from authenticated enrollment. This method
    /// explicitly chooses execution-time state instead of a global revision.
    pub fn admit(
        &mut self,
        actor: wrp_core::IdentityId,
        operation: wrp_core::OperationId,
        command: wrp_world::Command,
    ) -> Result<Decision, StoreError> {
        self.transact(move |state| state.admit(actor, operation, command))
    }

    fn transact(
        &mut self,
        apply: impl FnOnce(&mut World) -> Result<Decision, WorldError>,
    ) -> Result<Decision, StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load(&tx)?;
        let decision = apply(&mut state)?;
        if !decision.replayed {
            save(&tx, &state)?;
        }
        tx.commit()?;
        Ok(decision)
    }

    /// Only the configured host loop should advance ticks. Remote clients never
    /// get this method through the user intent API.
    pub fn advance_tick(&mut self) -> Result<u64, StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load(&tx)?;
        let tick = state.advance_tick()?;
        let sql_tick =
            i64::try_from(tick).map_err(|_| StoreError::Rejected(WorldError::Capacity))?;
        let count = tx.execute(
            "UPDATE world_state SET tick=?1 WHERE singleton=1",
            [sql_tick],
        )?;
        if count != 1 || load(&tx)? != state {
            return Err(StoreError::Corrupt(
                "clock update did not preserve world state".into(),
            ));
        }
        tx.commit()?;
        Ok(tick)
    }
}

fn encode(state: &World) -> Result<Vec<u8>, StoreError> {
    if state.revision() > MAX_OPERATIONS as u64 {
        return Err(StoreError::Corrupt("revision budget exceeded".into()));
    }
    let bytes = postcard::to_stdvec(state)?;
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(StoreError::Corrupt("snapshot budget exceeded".into()));
    }
    Ok(bytes)
}

fn validate_schema(connection: &Connection) -> Result<(), StoreError> {
    let mut statement = connection.prepare("PRAGMA table_info(world_state)")?;
    let columns = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let expected = vec![
        ("singleton".into(), "INTEGER".into(), 0, 1),
        ("schema_version".into(), "INTEGER".into(), 1, 0),
        ("revision".into(), "INTEGER".into(), 1, 0),
        ("tick".into(), "INTEGER".into(), 1, 0),
        ("state".into(), "BLOB".into(), 1, 0),
    ];
    if columns != expected {
        return Err(StoreError::UnsupportedSchema);
    }
    Ok(())
}

fn load(connection: &Connection) -> Result<World, StoreError> {
    load_version(connection, SCHEMA_VERSION)
}

fn load_version(connection: &Connection, schema: i64) -> Result<World, StoreError> {
    let count: i64 =
        connection.query_row("SELECT count(*) FROM world_state", [], |row| row.get(0))?;
    if count != 1 {
        return Err(StoreError::Corrupt("expected exactly one snapshot".into()));
    }
    // Inspect SQLite storage classes and length before materializing the BLOB.
    // The caller holds a transaction, so metadata and bytes share one view.
    let metadata: (i64, i64, i64, i64, String, i64) = connection.query_row(
        "SELECT singleton,schema_version,revision,tick,typeof(state),length(state) FROM world_state",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
    )?;
    if metadata.0 != 1
        || metadata.1 != schema
        || metadata.2 < 0
        || metadata.3 < 0
        || metadata.4 != "blob"
        || metadata.5 <= 0
        || metadata.5 > MAX_SNAPSHOT_BYTES as i64
    {
        return Err(StoreError::Corrupt(
            "invalid snapshot metadata or byte budget".into(),
        ));
    }
    let bytes: Vec<u8> = connection.query_row(
        "SELECT state FROM world_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let (mut state, remainder): (World, _) = postcard::take_from_bytes(&bytes)?;
    if !remainder.is_empty() || postcard::to_stdvec(&state)? != bytes {
        return Err(StoreError::Corrupt("noncanonical snapshot".into()));
    }
    if state.revision() != metadata.2 as u64
        || state.tick() > metadata.3 as u64
        || (schema == 2 && state.tick() != metadata.3 as u64)
        || state.revision() > MAX_OPERATIONS as u64
    {
        return Err(StoreError::Corrupt("snapshot metadata mismatch".into()));
    }
    state
        .validate()
        .map_err(|error| StoreError::Corrupt(format!("invalid world state: {error:?}")))?;
    state.advance_to_tick(metadata.3 as u64)?;
    Ok(state)
}

fn save(connection: &Connection, state: &World) -> Result<(), StoreError> {
    let bytes = encode(state)?;
    let changed = connection.execute(
        "UPDATE world_state SET revision=?1,tick=?2,state=?3 WHERE singleton=1",
        rusqlite::params![
            i64::try_from(state.revision())
                .map_err(|_| StoreError::Corrupt("revision outside SQLite range".into()))?,
            i64::try_from(state.tick())
                .map_err(|_| StoreError::Corrupt("tick outside SQLite range".into()))?,
            bytes
        ],
    )?;
    if changed != 1 || load(connection)? != *state {
        return Err(StoreError::Corrupt(
            "snapshot update did not preserve the complete state".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use wrp_core::{IdentityId, OperationId};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Db(std::path::PathBuf);
    impl Db {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "wrp-world-store-{}-{}.sqlite",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }
    impl Drop for Db {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            for suffix in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }
    fn intent(actor: u8, op: u8, revision: u64, command: wrp_world::Command) -> Intent {
        Intent {
            actor: IdentityId([actor; 32]),
            operation: OperationId([op; 16]),
            expected_revision: revision,
            command,
        }
    }

    #[test]
    fn state_tick_and_retry_survive_reopen() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .unwrap();
        journal.advance_tick().unwrap();
        let request = intent(1, 2, 1, wrp_world::Command::Move { x: 1, z: 0 });
        let first = journal.apply(request.clone()).unwrap();
        drop(journal);
        let mut journal = WorldJournal::open(&db.0).unwrap();
        let state = journal.snapshot().unwrap();
        assert_eq!(state.player(IdentityId([1; 32])).unwrap().position.x, 250);
        assert_eq!(state.tick(), 1);
        assert!(journal.apply(request).unwrap().replayed);
        assert_eq!(first.revision, 2);
    }

    #[test]
    fn simultaneous_connections_serialize_revision_checks() {
        let db = Db::new();
        let mut first = WorldJournal::open(&db.0).unwrap();
        first
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .unwrap();
        first.advance_tick().unwrap();
        let mut second = WorldJournal::open(&db.0).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let one_path = db.0.clone();
        let one_barrier = barrier.clone();
        let a = std::thread::spawn(move || {
            let mut j = WorldJournal::open(one_path).unwrap();
            one_barrier.wait();
            j.apply(intent(1, 2, 1, wrp_world::Command::Move { x: 1, z: 0 }))
        });
        let two_path = db.0.clone();
        let two_barrier = barrier.clone();
        let b = std::thread::spawn(move || {
            let mut j = WorldJournal::open(two_path).unwrap();
            two_barrier.wait();
            j.apply(intent(1, 3, 1, wrp_world::Command::Move { x: -1, z: 0 }))
        });
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(StoreError::Rejected(WorldError::Stale))))
                .count(),
            1
        );
        assert_eq!(second.snapshot().unwrap().revision(), 2);
    }

    #[test]
    fn injected_storage_failure_rolls_back_tick_and_snapshot() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .unwrap();
        journal.connection.execute_batch("CREATE TRIGGER reject_world_update BEFORE UPDATE ON world_state BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        assert!(journal.advance_tick().is_err());
        assert_eq!(journal.snapshot().unwrap().tick(), 0);
    }

    #[test]
    fn corrupt_snapshot_is_rejected_without_repairing_it() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .connection
            .execute("UPDATE world_state SET state=?1", [vec![1, 2, 3]])
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Encoding(_))));
        let bytes: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |row| row.get(0))
            .unwrap();
        assert_eq!(bytes, vec![1, 2, 3]);
    }

    #[test]
    fn oversized_and_non_blob_snapshots_are_rejected_before_decoding() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .connection
            .execute(
                "UPDATE world_state SET state=zeroblob(?1)",
                [MAX_SNAPSHOT_BYTES as i64 + 1],
            )
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
        journal
            .connection
            .execute("UPDATE world_state SET state='invalid'", [])
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn extra_or_missing_singleton_rows_are_rejected() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .connection
            .pragma_update(None, "ignore_check_constraints", true)
            .unwrap();
        journal.connection.execute("INSERT INTO world_state SELECT 2,schema_version,revision,tick,state FROM world_state", []).unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
        journal
            .connection
            .execute("DELETE FROM world_state", [])
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn changed_table_shape_is_preserved_and_rejected() {
        let db = Db::new();
        let journal = WorldJournal::open(&db.0).unwrap();
        journal
            .connection
            .execute("ALTER TABLE world_state ADD COLUMN foreign_field TEXT", [])
            .unwrap();
        drop(journal);
        assert!(matches!(
            WorldJournal::open(&db.0),
            Err(StoreError::UnsupportedSchema)
        ));
        let connection = Connection::open(&db.0).unwrap();
        let columns: i64 = connection
            .query_row(
                "SELECT count(*) FROM pragma_table_info('world_state')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(columns, 6);
    }

    #[test]
    fn semantic_snapshot_corruption_is_rejected_without_repair() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .unwrap();
        let mut bytes: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        // Schema 2 starts with a postcard varint revision. Both values fit
        // one byte. Change SQL metadata too to exercise semantic validation.
        assert_eq!(bytes[0], 1);
        bytes[0] = 2;
        journal
            .connection
            .execute("UPDATE world_state SET revision=2,state=?1", [&bytes])
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
        let after: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bytes, after);
    }

    #[test]
    #[ignore = "subprocess fixture, invoked by abrupt_process_exit_preserves_atomic_state"]
    fn abrupt_exit_helper() {
        let path = std::env::var_os("WRP_WORLD_CRASH_DB").expect("fixture path");
        let mode = std::env::var("WRP_WORLD_CRASH_MODE").unwrap();
        let mut journal = WorldJournal::open(std::path::PathBuf::from(path)).unwrap();
        if mode == "committed" {
            journal
                .apply(intent(1, 1, 0, wrp_world::Command::Join))
                .unwrap();
            journal.advance_tick().unwrap();
            // Exit without running Rust destructors or connection close.
            std::process::exit(72);
        }
        let tx = journal
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut state = load(&tx).unwrap();
        state.advance_tick().unwrap();
        save(&tx, &state).unwrap();
        std::process::exit(71);
    }

    #[test]
    fn abrupt_process_exit_preserves_atomic_state() {
        let db = Db::new();
        for (mode, code) in [("committed", 72), ("uncommitted", 71)] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::abrupt_exit_helper", "--ignored"])
                .env("WRP_WORLD_CRASH_DB", &db.0)
                .env("WRP_WORLD_CRASH_MODE", mode)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(code));
            let mut recovered = WorldJournal::open(&db.0).unwrap();
            let snapshot = recovered.snapshot().unwrap();
            assert_eq!(snapshot.revision(), 1);
            assert_eq!(snapshot.tick(), 1);
            assert!(snapshot.player(IdentityId([1; 32])).is_some());
            assert!(
                recovered
                    .apply(intent(1, 1, 0, wrp_world::Command::Join))
                    .unwrap()
                    .replayed
            );
        }
    }

    #[test]
    fn old_schema_is_preserved_and_trailing_bytes_are_rejected() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        let mut bytes: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        bytes.push(0);
        journal
            .connection
            .execute("UPDATE world_state SET state=?1", [&bytes])
            .unwrap();
        assert!(matches!(journal.snapshot(), Err(StoreError::Corrupt(_))));
        journal
            .connection
            .pragma_update(None, "user_version", 1)
            .unwrap();
        drop(journal);
        assert!(matches!(
            WorldJournal::open(&db.0),
            Err(StoreError::UnsupportedSchema)
        ));
        let connection = Connection::open(&db.0).unwrap();
        assert_eq!(
            connection
                .query_row("SELECT state FROM world_state", [], |r| r
                    .get::<_, Vec<u8>>(0))
                .unwrap(),
            bytes
        );
    }

    #[test]
    fn foreign_database_is_preserved() {
        let db = Db::new();
        let connection = Connection::open(&db.0).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE owner_data(value TEXT); INSERT INTO owner_data VALUES('keep');",
            )
            .unwrap();
        drop(connection);
        assert!(matches!(
            WorldJournal::open(&db.0),
            Err(StoreError::UnsupportedSchema)
        ));
        let connection = Connection::open(&db.0).unwrap();
        let value: String = connection
            .query_row("SELECT value FROM owner_data", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "keep");
    }

    fn set_schema_2(journal: &WorldJournal) -> Vec<u8> {
        journal
            .connection
            .execute("UPDATE world_state SET schema_version=2", [])
            .unwrap();
        journal
            .connection
            .pragma_update(None, "user_version", 2)
            .unwrap();
        journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn idle_clock_preserves_blob_and_reopen_restores_latest_tick() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        let join = intent(1, 1, 0, wrp_world::Command::Join);
        journal.apply(join.clone()).unwrap();
        let before: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        // A trigger turns any accidental BLOB UPDATE into a hard test failure.
        journal.connection.execute_batch("CREATE TRIGGER forbid_idle_blob_update BEFORE UPDATE OF state ON world_state BEGIN SELECT RAISE(ABORT,'idle blob rewrite'); END;").unwrap();
        for tick in 1..=128 {
            assert_eq!(journal.advance_tick().unwrap(), tick);
        }
        let after: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(before, after);
        drop(journal);
        let mut journal = WorldJournal::open(&db.0).unwrap();
        assert_eq!(journal.snapshot().unwrap().tick(), 128);
        assert!(journal.apply(join).unwrap().replayed);
        journal
            .connection
            .execute_batch("DROP TRIGGER forbid_idle_blob_update;")
            .unwrap();
        journal
            .apply(intent(1, 2, 1, wrp_world::Command::Move { x: 1, z: 0 }))
            .unwrap();
        let blob: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        let state: World = postcard::from_bytes(&blob).unwrap();
        assert_eq!(state.tick(), 128);
        assert_eq!(state.revision(), 2);
    }

    #[test]
    fn explicit_schema_2_upgrade_preserves_history_and_bytes() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        let join = intent(1, 1, 0, wrp_world::Command::Join);
        journal.apply(join.clone()).unwrap();
        // Last business snapshot catches up to the SQL clock, as schema 2 requires.
        journal.advance_tick().unwrap();
        journal
            .apply(intent(1, 2, 1, wrp_world::Command::Move { x: 1, z: 0 }))
            .unwrap();
        let bytes = set_schema_2(&journal);
        drop(journal);
        assert!(matches!(
            WorldJournal::open(&db.0),
            Err(StoreError::UnsupportedSchema)
        ));
        WorldJournal::migrate_schema_2(&db.0).unwrap();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        let after: Vec<u8> = journal
            .connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bytes, after);
        assert_eq!(journal.snapshot().unwrap().tick(), 1);
        assert_eq!(journal.snapshot().unwrap().revision(), 2);
        assert!(journal.apply(join).unwrap().replayed);
        journal.advance_tick().unwrap();
        assert_eq!(journal.snapshot().unwrap().tick(), 2);
    }

    #[test]
    fn migration_rejects_corrupt_source_and_missing_path_without_replacing_it() {
        let db = Db::new();
        assert!(WorldJournal::migrate_schema_2(&db.0).is_err());
        assert!(!db.0.exists());
        let journal = WorldJournal::open(&db.0).unwrap();
        let bytes = set_schema_2(&journal);
        // This mismatch is legal only after schema 3 has been explicitly installed.
        journal
            .connection
            .execute("UPDATE world_state SET tick=1", [])
            .unwrap();
        drop(journal);
        assert!(WorldJournal::migrate_schema_2(&db.0).is_err());
        let connection = Connection::open(&db.0).unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        let after: Vec<u8> = connection
            .query_row("SELECT state FROM world_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bytes, after);
    }

    #[test]
    fn migration_trigger_failure_rolls_back_schema_and_history() {
        let db = Db::new();
        let journal = WorldJournal::open(&db.0).unwrap();
        let bytes = set_schema_2(&journal);
        journal.connection.execute_batch("CREATE TRIGGER alter_migration AFTER UPDATE OF schema_version ON world_state BEGIN UPDATE world_state SET tick=tick+1; END;").unwrap();
        drop(journal);
        assert!(WorldJournal::migrate_schema_2(&db.0).is_err());
        let connection = Connection::open(&db.0).unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        let (version, tick, after): (i64, i64, Vec<u8>) = connection
            .query_row(
                "SELECT schema_version,tick,state FROM world_state",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((version, tick), (2, 0));
        assert_eq!(bytes, after);
    }

    #[test]
    fn clock_rewind_and_integer_overflow_are_rejected() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .unwrap();
        journal.advance_tick().unwrap();
        journal
            .apply(intent(1, 2, 1, wrp_world::Command::Move { x: 1, z: 0 }))
            .unwrap();
        journal
            .connection
            .execute("UPDATE world_state SET tick=0", [])
            .unwrap();
        assert!(journal.snapshot().is_err());
        journal
            .connection
            .execute("UPDATE world_state SET tick=?1", [i64::MAX])
            .unwrap();
        assert_eq!(journal.snapshot().unwrap().tick(), i64::MAX as u64);
        assert!(matches!(
            journal.advance_tick(),
            Err(StoreError::Rejected(WorldError::Capacity))
        ));
        assert_eq!(journal.snapshot().unwrap().tick(), i64::MAX as u64);
    }

    #[test]
    fn successful_sql_with_changed_state_is_rejected_before_commit() {
        let db = Db::new();
        let mut journal = WorldJournal::open(&db.0).unwrap();
        journal.connection.execute_batch("CREATE TRIGGER alter_clock AFTER UPDATE OF tick ON world_state BEGIN UPDATE world_state SET tick=tick+1; END;").unwrap();
        assert!(journal.advance_tick().is_err());
        assert_eq!(journal.snapshot().unwrap().tick(), 0);
        journal.connection.execute_batch("DROP TRIGGER alter_clock; CREATE TRIGGER alter_state AFTER UPDATE OF state ON world_state BEGIN UPDATE world_state SET tick=tick+1; END;").unwrap();
        assert!(journal
            .apply(intent(1, 1, 0, wrp_world::Command::Join))
            .is_err());
        let state = journal.snapshot().unwrap();
        assert_eq!(state.tick(), 0);
        assert_eq!(state.revision(), 0);
        assert!(state.player(IdentityId([1; 32])).is_none());
    }
    #[test]
    fn simultaneous_admission_writers_both_commit_and_keep_original_keys_after_reopen() {
        let db = Db::new();
        let mut first = WorldJournal::open(&db.0).unwrap();
        first
            .admit(
                IdentityId([1; 32]),
                OperationId([1; 16]),
                wrp_world::Command::Join,
            )
            .unwrap();
        first
            .admit(
                IdentityId([2; 32]),
                OperationId([1; 16]),
                wrp_world::Command::Join,
            )
            .unwrap();
        first.advance_tick().unwrap();
        drop(first);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for actor in [1, 2] {
            let path = db.0.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let mut journal = WorldJournal::open(path).unwrap();
                barrier.wait();
                journal
                    .admit(
                        IdentityId([actor; 32]),
                        OperationId([2; 16]),
                        wrp_world::Command::Move { x: 1, z: 0 },
                    )
                    .unwrap()
            }));
        }
        let mut revisions: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().unwrap().revision)
            .collect();
        revisions.sort_unstable();
        assert_eq!(revisions, vec![3, 4]);
        let mut journal = WorldJournal::open(&db.0).unwrap();
        for actor in [1, 2] {
            let reply = journal
                .admit(
                    IdentityId([actor; 32]),
                    OperationId([2; 16]),
                    wrp_world::Command::Move { x: 1, z: 0 },
                )
                .unwrap();
            assert!(reply.replayed);
        }
        assert_eq!(journal.snapshot().unwrap().revision(), 4);
        assert!(matches!(
            journal.admit(
                IdentityId([1; 32]),
                OperationId([2; 16]),
                wrp_world::Command::Move { x: -1, z: 0 }
            ),
            Err(StoreError::Rejected(WorldError::Conflict))
        ));
    }
}
