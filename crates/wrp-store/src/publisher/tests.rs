use super::*;
use crate::testdir::TestDir;

const KEY: [u8; 32] = [42; 32];

#[test]
fn first_use_manual_migration_and_full_unsigned_range_survive_restart() {
    let dir = TestDir::new();
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    assert_eq!(
        db.current().unwrap(),
        Publication {
            sequence: 0,
            withdrawn_through: 0
        }
    );
    assert!(db.withdraw(None).is_err());
    assert!(db.start(Some(0)).is_err());
    assert_eq!(db.start(Some(11)).unwrap().sequence, 11);
    assert!(db.start(Some(11)).is_err());
    assert_eq!(db.advance(11).unwrap().sequence, 12);
    assert_eq!(db.withdraw(Some(9)).unwrap(), 9);
    assert!(db.withdraw(Some(8)).is_err());
    assert_eq!(
        db.advance(12).unwrap(),
        Publication {
            sequence: 13,
            withdrawn_through: 9
        }
    );
    drop(db);
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    assert_eq!(db.withdraw(None).unwrap(), 13);
    assert_eq!(db.withdraw(None).unwrap(), 13);
    assert!(db.advance(13).is_err());
    assert_eq!(db.withdraw(Some(u64::MAX - 1)).unwrap(), u64::MAX - 1);
    assert_eq!(db.start(None).unwrap().sequence, u64::MAX);
    assert!(db.start(None).is_err());
    assert!(db.advance(u64::MAX).is_err());
    assert_eq!(db.withdraw(None).unwrap(), u64::MAX);
    drop(db);
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    assert_eq!(db.current().unwrap().withdrawn_through, u64::MAX);
    assert!(db.start(None).is_err());
}

#[test]
fn concurrent_publishers_get_distinct_generations_and_only_latest_can_refresh() {
    let dir = TestDir::new();
    let path = dir.path();
    let db = Publisher::open(&path, KEY).unwrap();
    let barrier = std::sync::Barrier::new(8);
    let mut values = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let mut db = Publisher::open(&path, KEY).unwrap();
                    db.start(None).unwrap().sequence
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    values.sort_unstable();
    assert_eq!(values, (1..=8).collect::<Vec<_>>());
    let mut competitor = Publisher::open(&path, KEY).unwrap();
    for n in 1..8 {
        assert!(competitor.advance(n).is_err());
    }
    competitor.advance(8).unwrap();
    db.current().unwrap().ensure_current(9).unwrap();
    assert_eq!(competitor.withdraw(None).unwrap(), 9);
    assert!(db.current().unwrap().ensure_current(9).is_err());
    assert_eq!(
        competitor.start(None).unwrap(),
        Publication {
            sequence: 10,
            withdrawn_through: 9
        }
    );
}

#[test]
fn storage_failure_cannot_expose_a_number_or_erase_a_withdrawal() {
    let dir = TestDir::new();
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    db.withdraw(Some(41)).unwrap();
    db.db.execute_batch("CREATE TEMP TRIGGER fail_update AFTER UPDATE ON publisher BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(db.start(None).is_err());
    assert!(db.withdraw(Some(50)).is_err());
    drop(db);
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    assert_eq!(
        db.start(None).unwrap(),
        Publication {
            sequence: 42,
            withdrawn_through: 41
        }
    );
}

#[test]
fn key_scope_unrelated_database_and_nonpersistent_paths_are_rejected() {
    let dir = TestDir::new();
    assert!(Publisher::open(Path::new(":memory:"), KEY).is_err());
    assert!(Publisher::open(Path::new(""), KEY).is_err());
    assert!(Publisher::open(&dir.path(), [0; 32]).is_err());
    let mut db = Publisher::open(&dir.path(), KEY).unwrap();
    db.start(None).unwrap();
    drop(db);
    assert!(Publisher::open(&dir.path(), [7; 32]).is_err());
    assert!(crate::client::ClientJournal::open(dir.path(), KEY).is_err());
    let other = TestDir::new();
    crate::Journal::open(other.path()).unwrap();
    assert!(Publisher::open(&other.path(), KEY).is_err());
    assert_eq!(
        Publisher::open(&dir.path(), KEY)
            .unwrap()
            .current()
            .unwrap()
            .sequence,
        1
    );
}

#[test]
fn storage_does_not_reinitialize_a_database_with_its_state_missing() {
    let dir = TestDir::new();
    let db = Publisher::open(&dir.path(), KEY).unwrap();
    db.db.execute("DELETE FROM publisher", []).unwrap();
    drop(db);
    assert!(Publisher::open(&dir.path(), KEY).is_err());
}
