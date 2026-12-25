use super::*;
use crate::testdir::TestDir;
const A: AccountId = AccountId([1; 32]);
const B: AccountId = AccountId([2; 32]);
const KEY: OperationId = OperationId([3; 16]);
const SCOPE: [u8; 32] = [4; 32];
impl TestDir {
    fn open(&self) -> ClientJournal {
        ClientJournal::open(self.path(), SCOPE).unwrap()
    }
}

#[test]
fn same_key_is_scoped_and_confirmation_is_monotonic() {
    let dir = TestDir::new();
    let mut db = dir.open();
    assert!(db.prepare(A, KEY, b"one").unwrap());
    assert!(!db.prepare(A, KEY, b"one").unwrap());
    assert!(db.prepare(B, KEY, b"two").unwrap());
    assert!(db.prepare(A, KEY, b"changed").is_err());
    assert!(db.confirm(A, KEY, b"changed", b"done").is_err());
    db.confirm(A, KEY, b"one", b"done").unwrap();
    db.confirm(A, KEY, b"one", b"done").unwrap();
    assert!(db.confirm(A, KEY, b"one", b"replacement").is_err());
    assert!(db
        .confirm(A, OperationId([5; 16]), b"missing", b"done")
        .is_err());
    drop(db);
    let db = dir.open();
    assert_eq!(
        db.get(A, KEY).unwrap().unwrap().decision,
        Some(b"done".to_vec())
    );
    assert_eq!(db.get(B, KEY).unwrap().unwrap().decision, None);
    assert!(ClientJournal::open(dir.path(), [7; 32]).is_err());
    assert!(crate::Journal::open(dir.path()).is_err());
}

#[test]
fn imported_decisions_are_atomic_idempotent_and_cannot_overwrite_local_bindings() {
    let dir = TestDir::new();
    let mut db = dir.open();
    db.db.execute_batch("CREATE TEMP TRIGGER fail_import AFTER INSERT ON outbox BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(db
        .import_confirmed(A, KEY, b"original", b"receipt")
        .is_err());
    drop(db);
    let mut db = dir.open();
    assert_eq!(db.get(A, KEY).unwrap(), None);
    assert!(db.import_confirmed(A, KEY, b"original", &[]).is_err());
    db.import_confirmed(A, KEY, b"original", b"receipt")
        .unwrap();
    db.import_confirmed(A, KEY, b"original", b"receipt")
        .unwrap();
    assert!(!db.prepare(A, KEY, b"original").unwrap());
    assert!(db.import_confirmed(A, KEY, b"other", b"receipt").is_err());
    assert!(db
        .import_confirmed(A, KEY, b"original", b"different")
        .is_err());
    assert!(db.prepare(B, KEY, b"pending").unwrap());
    assert!(db.import_confirmed(B, KEY, b"other", b"receipt").is_err());
    assert_eq!(db.get(B, KEY).unwrap().unwrap().decision, None);
    db.import_confirmed(B, KEY, b"pending", b"other receipt")
        .unwrap();
    drop(db);
    let db = dir.open();
    assert_eq!(
        db.get(A, KEY).unwrap().unwrap().decision.as_deref(),
        Some(b"receipt".as_slice())
    );
    assert_eq!(
        db.get(B, KEY).unwrap().unwrap().decision.as_deref(),
        Some(b"other receipt".as_slice())
    );
}

#[test]
fn competing_local_process_connections_only_prepare_once() {
    let dir = TestDir::new();
    let a = dir.open();
    let b = dir.open();
    let barrier = std::sync::Barrier::new(2);
    let mut writers = [a, b].into_iter();
    let race = |mut db: ClientJournal| {
        barrier.wait();
        db.prepare(A, KEY, b"one").unwrap()
    };
    let (a, b) = std::thread::scope(|s| {
        let db = writers.next().unwrap();
        let other = writers.next().unwrap();
        let a = s.spawn(|| race(db));
        let b = s.spawn(|| race(other));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(a, b);
}

#[test]
fn duplicate_overlapping_and_failing_pages_never_skip_an_event() {
    let dir = TestDir::new();
    let mut db = dir.open();
    let page = [(1, vec![8]), (3, vec![9]), (4, vec![10])];
    assert_eq!(db.accept_page(A, 0, &page[..2]).unwrap(), 2);
    assert_eq!(db.accept_page(A, 0, &page[..2]).unwrap(), 0);
    assert_eq!(db.accept_page(A, 1, &page[1..]).unwrap(), 1);
    assert_eq!(db.accept_page(A, 4, &[]).unwrap(), 0);
    assert!(db.accept_page(A, 0, &page[1..]).is_err());
    assert!(db.accept_page(B, 1, &page[1..]).is_err());
    assert!(db.accept_page(A, 2, &page[1..]).is_err());
    assert!(db.accept_page(A, 1, &[(3, vec![0])]).is_err());
    assert!(db
        .accept_page(A, 4, &[(5, vec![11]), (5, vec![12])])
        .is_err());
    assert_eq!(db.cursor(A).unwrap(), 4);
    assert_eq!(db.cursor(B).unwrap(), 0);
    db.db.execute_batch("CREATE TEMP TRIGGER fail_second BEFORE INSERT ON inbox WHEN NEW.seq=7 BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(db
        .accept_page(A, 4, &[(6, vec![11]), (7, vec![12])])
        .is_err());
    drop(db);
    let db = dir.open();
    assert_eq!(db.cursor(A).unwrap(), 4);
    assert_eq!(db.events(A, 0, 8).unwrap(), page);
    assert_eq!(db.events(A, 1, 1).unwrap(), page[1..2]);
    assert!(db.events(B, 0, 8).unwrap().is_empty());
}

#[test]
fn foreign_files_and_invalid_records_are_rejected() {
    let dir = TestDir::new();
    crate::Journal::open(dir.path()).unwrap();
    assert!(ClientJournal::open(dir.path(), SCOPE).is_err());
    assert_eq!(
        crate::Journal::open(dir.path())
            .unwrap()
            .snapshot()
            .unwrap()
            .revision(),
        0
    );
    let dir = TestDir::new();
    let mut db = dir.open();
    assert!(db.prepare(A, KEY, &[]).is_err());
    assert!(db.prepare(A, KEY, &vec![1; MAX_BYTES + 1]).is_err());
    assert!(db.prepare(A, OperationId([0; 16]), b"no key").is_err());
    assert!(db.accept_page(A, 0, &[(u64::MAX, vec![11])]).is_err());
    assert!(db
        .accept_page(A, 0, &vec![(1, vec![1]); MAX_PAGE + 1])
        .is_err());
    assert_eq!(db.cursor(A).unwrap(), 0);
}

#[test]
#[ignore = "runs only in the child process for abrupt_exit_preserves_requests"]
fn client_crash_worker() {
    let path = std::env::var_os("WRP_CLIENT_CRASH_DB").unwrap();
    let mut db = ClientJournal::open(path, SCOPE).unwrap();
    db.prepare(A, KEY, b"original").unwrap();
    db.accept_page(A, 0, &[(1, vec![9])]).unwrap();
    let tx = db
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE outbox SET decision=x'01'", []).unwrap();
    tx.execute("INSERT INTO inbox VALUES (?1,2,x'02')", params![&A.0[..]])
        .unwrap();
    std::process::exit(83);
}

#[test]
fn abrupt_exit_preserves_requests_but_not_partial_receipts_or_cursors() {
    let dir = TestDir::new();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "client::tests::client_crash_worker", "--ignored"])
        .env("WRP_CLIENT_CRASH_DB", dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(83));
    let db = dir.open();
    assert_eq!(
        db.get(A, KEY).unwrap(),
        Some(Saved {
            request: b"original".to_vec(),
            decision: None
        })
    );
    assert_eq!(db.cursor(A).unwrap(), 1);
}

#[test]
fn compact_preserves_unconfirmed_requests_revoke_events_and_per_account_cursors() {
    let dir = TestDir::new();
    let mut store = dir.open();
    let empty = store.maintenance_anchor().unwrap();
    store.prepare(A, KEY, b"pending").unwrap();
    store
        .import_confirmed(B, KEY, b"original", b"confirmed")
        .unwrap();
    let page = [(1, b"join".to_vec()), (38, b"revoked".to_vec())];
    store.accept_page(A, 0, &page).unwrap();
    assert_eq!(store.compact(empty), Err(crate::maintenance::Error::Stale));
    let anchor = store.maintenance_anchor().unwrap();
    let report = store.compact(anchor).unwrap();
    assert_eq!(report.preserved, anchor);
    drop(store);
    let mut store = dir.open();
    assert_eq!(store.maintenance_anchor().unwrap(), anchor);
    assert!(!store.prepare(A, KEY, b"pending").unwrap());
    assert!(store.get(A, KEY).unwrap().unwrap().decision.is_none());
    assert_eq!(
        store.get(B, KEY).unwrap().unwrap().decision.unwrap(),
        b"confirmed"
    );
    assert_eq!(store.cursor(A).unwrap(), 38);
    assert_eq!(store.cursor(B).unwrap(), 0);
    assert_eq!(store.events(A, 0, 8).unwrap(), page);
    assert!(store
        .accept_page(A, 1, &[(38, b"allowed".to_vec())])
        .is_err());
    store.confirm(A, KEY, b"pending", b"done").unwrap();
    assert_eq!(store.compact(anchor), Err(crate::maintenance::Error::Stale));
}

#[test]
fn maintenance_rejects_external_changes_of_equal_length_and_busy_writers() {
    let dir = TestDir::new();
    let mut store = dir.open();
    store.prepare(A, KEY, b"task").unwrap();
    let anchor = store.maintenance_anchor().unwrap();
    let mut other = Connection::open(dir.path()).unwrap();
    store.db.busy_timeout(Duration::ZERO).unwrap();
    let tx = other
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(store.compact(anchor), Err(crate::maintenance::Error::Busy));
    tx.execute("UPDATE outbox SET request=?1", [b"edit".as_slice()])
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(store.compact(anchor), Err(crate::maintenance::Error::Stale));
    other
        .execute("UPDATE scope SET binding=?1", [[8u8; 32]])
        .unwrap();
    assert_eq!(
        store.maintenance_anchor(),
        Err(crate::maintenance::Error::Invalid)
    );
}

#[test]
fn private_backup_preserves_pending_requests_and_cursor_and_restart_never_initializes() {
    let dir = TestDir::new();
    let backup = dir.path().with_file_name("backup.db");
    assert!(ClientJournal::resume(&backup, SCOPE).is_err());
    assert!(!backup.exists());
    let empty = dir.path().with_file_name("empty.db");
    std::fs::write(&empty, []).unwrap();
    assert!(ClientJournal::resume(&empty, SCOPE).is_err());
    assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);
    let mut db = dir.open();
    let initial = db.maintenance_anchor().unwrap();
    assert!(db.prepare(A, KEY, b"unknown").unwrap());
    db.import_confirmed(B, KEY, b"other", b"decided").unwrap();
    db.accept_page(A, 0, &[(7, b"one".to_vec()), (9, b"two".to_vec())])
        .unwrap();
    let anchor = db.maintenance_anchor().unwrap();
    assert_eq!(
        db.backup_local(&backup, initial),
        Err(crate::maintenance::Error::Stale)
    );
    assert!(!backup.exists());
    assert!(db.backup_local(&dir.path(), anchor).is_err());
    db.backup_local(&backup, anchor).unwrap();
    assert!(db.backup_local(&backup, anchor).is_err());
    drop(db);
    assert!(ClientJournal::resume(&backup, [8; 32]).is_err());
    let mut copy = ClientJournal::resume(&backup, SCOPE).unwrap();
    assert_eq!(copy.maintenance_anchor().unwrap(), anchor);
    assert!(!copy.prepare(A, KEY, b"unknown").unwrap());
    assert!(copy.get(A, KEY).unwrap().unwrap().decision.is_none());
    assert_eq!(
        copy.get(B, KEY).unwrap().unwrap().decision.unwrap(),
        b"decided"
    );
    assert_eq!(copy.cursor(A).unwrap(), 9);
    assert_eq!(copy.events(A, 7, 4).unwrap(), vec![(9, b"two".to_vec())]);
}

#[test]
fn concurrent_inbox_polls_cannot_append_any_suffix_from_an_outdated_cursor() {
    let dir = TestDir::new();
    let mut first = dir.open();
    let mut second = dir.open();
    assert_eq!(second.cursor(A).unwrap(), 0);
    assert!(first.advance(A, 0, &[(2, b"first".to_vec())]).unwrap());
    assert!(!second.advance(A, 0, &[]).unwrap());
    assert!(!second
        .advance(A, 0, &[(2, b"first".to_vec()), (6, b"later".to_vec())])
        .unwrap());
    assert_eq!(first.cursor(A).unwrap(), 2);
    assert!(second.advance(A, 2, &[(6, b"later".to_vec())]).unwrap());
    assert_eq!(first.cursor(A).unwrap(), 6);
    assert!(first.advance(B, 0, &[]).unwrap());
}
