use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
const A: AccountId = AccountId([1; 32]);
const B: AccountId = AccountId([2; 32]);
const KEY: OperationId = OperationId([3; 16]);
const SCOPE: [u8; 32] = [4; 32];
static NEXT: AtomicU64 = AtomicU64::new(0);
struct TestDir(std::path::PathBuf);
impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wrp-client-log-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> std::path::PathBuf {
        self.0.join("client.sqlite")
    }
    fn open(&self) -> ClientJournal {
        ClientJournal::open(self.path(), SCOPE).unwrap()
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
