use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use wrp_core::{IdentityId, OperationId};
use wrp_social::{Command, RoomId};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct TestDb(std::path::PathBuf);
impl TestDb {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "wrp-social-journal-{}-{}.sqlite",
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
fn id(value: u8) -> IdentityId {
    IdentityId([value; 32])
}
fn intent(actor: u8, key: u8, revision: u64, command: Command) -> Intent {
    Intent {
        actor: id(actor),
        operation: OperationId([key; 16]),
        expected_revision: revision,
        command,
    }
}
fn follow() -> Intent {
    intent(2, 1, 0, Command::Follow(id(1)))
}
fn send() -> Intent {
    intent(
        1,
        1,
        1,
        Command::Direct {
            to: id(2),
            envelope: vec![7, 8, 9],
        },
    )
}

#[test]
fn reopening_preserves_consent_messages_and_actor_scoped_original_keys() {
    let db = TestDb::new();
    {
        let mut journal = SocialJournal::open(&db.0).unwrap();
        journal.apply(follow()).unwrap();
        journal.apply(send()).unwrap();
    }
    let mut journal = SocialJournal::open(&db.0).unwrap();
    assert!(journal.apply(send()).unwrap().replayed);
    assert!(journal.apply(follow()).unwrap().replayed);
    let state = journal.snapshot().unwrap();
    assert_eq!(state.revision(), 2);
    assert!(state.follows(id(2), id(1)));
    let messages = state.read(id(2), None, 0, 100).unwrap().messages;
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].envelope, vec![7, 8, 9]);
    let mut changed = send();
    changed.command = Command::Direct {
        to: id(2),
        envelope: vec![9],
    };
    assert!(matches!(
        journal.apply(changed),
        Err(JournalError::Rejected(SocialError::Conflict))
    ));
    assert_eq!(journal.snapshot().unwrap(), state);
}
#[test]
fn restored_blocks_and_latest_room_admission_still_gate_history() {
    let db = TestDb::new();
    let room = RoomId([3; 16]);
    let commands = [
        (1, Command::CreateRoom(room)),
        (
            1,
            Command::Post {
                room,
                envelope: vec![1],
            },
        ),
        (
            1,
            Command::Invite {
                room,
                member: id(2),
            },
        ),
        (2, Command::AcceptInvite(room)),
        (
            1,
            Command::Post {
                room,
                envelope: vec![2],
            },
        ),
    ];
    let mut journal = SocialJournal::open(&db.0).unwrap();
    for (revision, (actor, command)) in commands.into_iter().enumerate() {
        journal
            .apply(intent(actor, revision as u8, revision as u64, command))
            .unwrap();
    }
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    let messages = journal
        .snapshot()
        .unwrap()
        .read(id(2), Some(room), 0, 100)
        .unwrap()
        .messages;
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].envelope, vec![2]);
    journal
        .apply(intent(2, 9, 5, Command::Block(id(1))))
        .unwrap();
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    assert!(journal
        .snapshot()
        .unwrap()
        .read(id(2), Some(room), 0, 100)
        .unwrap()
        .messages
        .is_empty());
    journal
        .apply(intent(
            1,
            10,
            6,
            Command::RemoveMember {
                room,
                member: id(2),
            },
        ))
        .unwrap();
    drop(journal);
    assert_eq!(
        SocialJournal::open(&db.0)
            .unwrap()
            .snapshot()
            .unwrap()
            .read(id(2), Some(room), 0, 100),
        Err(SocialError::Forbidden)
    );
}
#[test]
fn simultaneous_writers_serialize_and_stale_writer_can_observe_the_winner() {
    let db = TestDb::new();
    SocialJournal::open(&db.0).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = (1..=2)
        .map(|actor| {
            let path = db.0.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut journal = SocialJournal::open(path).unwrap();
                barrier.wait();
                let result = journal.apply(intent(actor, 1, 0, Command::Follow(id(3))));
                let revision = journal.snapshot().unwrap().revision();
                (result, revision)
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(
        results.iter().filter(|(result, _)| result.is_ok()).count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|(result, _)| matches!(
                result,
                Err(JournalError::Rejected(SocialError::StaleRevision))
            ))
            .count(),
        1
    );
    assert!(results.iter().all(|(_, revision)| *revision == 1));
}
#[test]
fn failed_insert_and_trigger_rewrite_cannot_install_half_state() {
    let db = TestDb::new();
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.connection.execute_batch("CREATE TRIGGER reject_write BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    assert!(matches!(
        journal.apply(follow()),
        Err(JournalError::Storage(_))
    ));
    assert_eq!(journal.snapshot().unwrap().revision(), 0);
    journal.connection.execute_batch("DROP TRIGGER reject_write; CREATE TRIGGER rewrite AFTER INSERT ON decisions BEGIN UPDATE decisions SET decision='{}'; END;").unwrap();
    assert!(journal.apply(follow()).is_err());
    assert_eq!(journal.snapshot().unwrap().revision(), 0);
    journal
        .connection
        .execute_batch("DROP TRIGGER rewrite;")
        .unwrap();
    assert_eq!(journal.apply(follow()).unwrap().revision, 1);
}
#[test]
fn history_gaps_forged_decisions_and_duplicate_operations_are_rejected() {
    for sql in [
        "DELETE FROM decisions WHERE revision=1",
        "UPDATE decisions SET decision='{\"revision\":2,\"message_cursor\":99,\"replayed\":false}' WHERE revision=2",
        "UPDATE decisions SET intent=(SELECT intent FROM decisions WHERE revision=1) WHERE revision=2",
        "UPDATE decisions SET intent='{}' WHERE revision=2",
    ] {
        let db = TestDb::new();
        let mut journal = SocialJournal::open(&db.0).unwrap();
        journal.apply(follow()).unwrap();
        journal.apply(send()).unwrap();
        journal.connection.execute_batch(sql).unwrap();
        assert!(journal.snapshot().is_err());
        drop(journal);
        assert!(SocialJournal::open(&db.0).is_err());
    }
}
#[test]
fn invalid_sqlite_types_and_oversized_records_are_rejected_before_json_read() {
    for value in [
        "zeroblob(1)".to_owned(),
        format!("printf('%{}s','x')", MAX_RECORD_BYTES + 1),
    ] {
        let db = TestDb::new();
        let mut journal = SocialJournal::open(&db.0).unwrap();
        journal.apply(follow()).unwrap();
        journal
            .connection
            .execute_batch(&format!("UPDATE decisions SET intent={value}"))
            .unwrap();
        assert!(matches!(
            journal.snapshot(),
            Err(JournalError::InvalidHistory)
        ));
    }
}
#[test]
fn row_and_aggregate_budgets_are_enforced() {
    let db = TestDb::new();
    let journal = SocialJournal::open(&db.0).unwrap();
    journal.connection.execute_batch("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<4097) INSERT INTO decisions SELECT x,'{}','{}' FROM n;").unwrap();
    assert!(matches!(
        replay(&journal.connection),
        Err(JournalError::InvalidHistory)
    ));
    journal
        .connection
        .execute_batch("DELETE FROM decisions;")
        .unwrap();
    let filler = " ".repeat(MAX_RECORD_BYTES);
    let tx = journal.connection.unchecked_transaction().unwrap();
    for revision in 1..=100 {
        tx.execute(
            "INSERT INTO decisions VALUES (?1,?2,'{}')",
            rusqlite::params![revision, filler],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    assert!(matches!(
        replay(&journal.connection),
        Err(JournalError::InvalidHistory)
    ));
}
#[test]
fn maximum_envelope_roundtrips_within_local_json_budget() {
    let db = TestDb::new();
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.apply(follow()).unwrap();
    let input = intent(
        1,
        1,
        1,
        Command::Direct {
            to: id(2),
            envelope: vec![255; wrp_social::MAX_ENVELOPE_BYTES],
        },
    );
    journal.apply(input.clone()).unwrap();
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    assert!(journal.apply(input).unwrap().replayed);
    assert_eq!(
        journal
            .snapshot()
            .unwrap()
            .read(id(2), None, 0, 100)
            .unwrap()
            .bytes,
        wrp_social::MAX_ENVELOPE_BYTES
    );
}
#[test]
fn foreign_future_and_changed_schema_databases_are_preserved() {
    for setup in [
        "CREATE TABLE private_data(value TEXT); INSERT INTO private_data VALUES('keep'); PRAGMA user_version=99;",
        "PRAGMA application_id=1465013041; PRAGMA user_version=1; CREATE TABLE decisions(revision INTEGER PRIMARY KEY,intent TEXT NOT NULL,decision TEXT NOT NULL,extra TEXT);",
    ] {
        let db = TestDb::new();
        let connection = Connection::open(&db.0).unwrap();
        connection.execute_batch(setup).unwrap();
        let before: Vec<(String,String)> = connection.prepare("SELECT name,sql FROM sqlite_master ORDER BY name").unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert!(SocialJournal::open(&db.0).is_err());
        let after: Vec<(String,String)> = connection.prepare("SELECT name,sql FROM sqlite_master ORDER BY name").unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(before, after);
    }
}
#[test]
#[ignore = "subprocess fixture invoked by actual_process_exit_recovers_only_committed_records"]
fn crash_worker() {
    let path = std::env::var_os("WRP_TEST_SOCIAL_PATH").expect("fixture path");
    let phase = std::env::var("WRP_TEST_SOCIAL_PHASE").expect("fixture phase");
    let mut journal = SocialJournal::open(path).unwrap();
    journal.apply(follow()).unwrap();
    if phase == "uncommitted" {
        let tx = journal
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let decision = SocialState::default();
        let mut state = decision;
        state.apply(follow()).unwrap();
        let decision = state.apply(send()).unwrap();
        tx.execute(
            "INSERT INTO decisions VALUES (2,?1,?2)",
            rusqlite::params![
                serde_json::to_string(&send()).unwrap(),
                serde_json::to_string(&decision).unwrap()
            ],
        )
        .unwrap();
        std::process::exit(87);
    }
    assert_eq!(phase, "committed");
    journal.apply(send()).unwrap();
    std::process::exit(87);
}
#[test]
fn actual_process_exit_recovers_only_committed_records() {
    for (phase, revision) in [("uncommitted", 1), ("committed", 2)] {
        let db = TestDb::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::crash_worker", "--ignored"])
            .env("WRP_TEST_SOCIAL_PATH", &db.0)
            .env("WRP_TEST_SOCIAL_PHASE", phase)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(87));
        let mut journal = SocialJournal::open(&db.0).unwrap();
        assert_eq!(journal.snapshot().unwrap().revision(), revision);
        assert_eq!(journal.apply(send()).unwrap().replayed, revision == 2);
        let state = journal.snapshot().unwrap();
        assert_eq!(state.revision(), 2);
        assert_eq!(state.read(id(2), None, 0, 100).unwrap().messages.len(), 1);
    }
}

#[test]
fn private_mailbox_cursor_is_stable_across_reopen_and_unrelated_writes() {
    let db = TestDb::new();
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.apply(follow()).unwrap();
    journal.apply(send()).unwrap();
    let page = journal
        .read_mailbox(id(2), wrp_social::MailboxScope::Direct, None, 100)
        .unwrap();
    assert_eq!(page.cursor.position, 1);
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal
        .apply(intent(3, 1, 2, Command::Follow(id(1))))
        .unwrap();
    journal
        .apply(intent(
            1,
            2,
            3,
            Command::Direct {
                to: id(3),
                envelope: vec![9],
            },
        ))
        .unwrap();
    let next = journal
        .read_mailbox(
            id(2),
            wrp_social::MailboxScope::Direct,
            Some(&page.cursor),
            100,
        )
        .unwrap();
    assert_eq!(next.cursor, page.cursor);
    assert!(next.messages.is_empty());
}

#[test]
fn admission_ordered_submit_survives_unrelated_writes_and_reopen() {
    let db = TestDb::new();
    let mut journal = SocialJournal::open(&db.0).unwrap();
    let operation = OperationId([1; 16]);
    assert!(
        !journal
            .submit(id(1), operation, Command::Follow(id(2)))
            .unwrap()
            .replayed
    );
    journal
        .submit(id(2), operation, Command::Follow(id(1)))
        .unwrap();
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    assert!(
        journal
            .submit(id(1), operation, Command::Follow(id(2)))
            .unwrap()
            .replayed
    );
    assert!(matches!(
        journal.submit(id(1), operation, Command::Block(id(2))),
        Err(JournalError::Rejected(SocialError::Conflict))
    ));
    assert_eq!(journal.snapshot().unwrap().revision(), 2);
}
#[test]
fn admission_ordered_concurrent_writers_do_not_need_global_revision() {
    let db = TestDb::new();
    SocialJournal::open(&db.0).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = (1..=2)
        .map(|n| {
            let path = db.0.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut journal = SocialJournal::open(path).unwrap();
                barrier.wait();
                journal
                    .submit(id(n), OperationId([1; 16]), Command::Follow(id(3)))
                    .unwrap()
            })
        })
        .collect();
    let mut revisions: Vec<_> = workers
        .into_iter()
        .map(|w| w.join().unwrap().revision)
        .collect();
    revisions.sort();
    assert_eq!(revisions, vec![1, 2]);
    assert_eq!(
        SocialJournal::open(&db.0)
            .unwrap()
            .snapshot()
            .unwrap()
            .revision(),
        2
    );
}
#[test]
fn service_domain_is_durable_immutable_and_cannot_relabel_existing_history() {
    let db = TestDb::new();
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.bind_domain([5; 32]).unwrap();
    journal.apply(follow()).unwrap();
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.bind_domain([5; 32]).unwrap();
    assert!(journal.bind_domain([6; 32]).is_err());
    assert_eq!(journal.snapshot().unwrap().revision(), 1);
    let db2 = TestDb::new();
    let mut unbound = SocialJournal::open(&db2.0).unwrap();
    unbound.apply(follow()).unwrap();
    assert!(unbound.bind_domain([5; 32]).is_err());
    journal
        .connection
        .pragma_update(None, "user_version", 1)
        .unwrap();
    drop(journal);
    assert!(matches!(
        SocialJournal::open(&db.0),
        Err(JournalError::UnsupportedSchema)
    ));
    let connection = Connection::open(&db.0).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT domain FROM service_domain", [], |r| r
                .get::<_, Vec<u8>>(0))
            .unwrap(),
        vec![5; 32]
    );
}

#[test]
fn durable_history_checkpoint_preserves_private_mailbox_and_readmission() {
    use wrp_social::MailboxScope;
    let db = TestDb::new();
    let room = RoomId([11; 16]);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.bind_domain([4; 32]).unwrap();
    let commands = [
        (1, Command::CreateRoom(room)),
        (
            1,
            Command::Post {
                room,
                envelope: vec![1],
            },
        ),
        (
            1,
            Command::Invite {
                room,
                member: id(2),
            },
        ),
        (2, Command::AcceptInvite(room)),
        (
            1,
            Command::Post {
                room,
                envelope: vec![2],
            },
        ),
    ];
    for (n, (actor, command)) in commands.into_iter().enumerate() {
        journal
            .submit(id(actor), OperationId([n as u8; 16]), command)
            .unwrap();
    }
    let page = journal
        .read_mailbox(id(2), MailboxScope::Room(room), None, 10)
        .unwrap();
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.messages[0].envelope, vec![2]);
    let before = journal.snapshot().unwrap();
    let checkpoint = before.encode_checkpoint().unwrap();
    let bound_checkpoint = journal.checkpoint_bound([5; 32]).unwrap();
    assert_eq!(
        SocialState::decode_checkpoint_bound(&bound_checkpoint, [4; 32], [5; 32]).unwrap(),
        before
    );
    assert!(SocialState::decode_checkpoint_bound(&bound_checkpoint, [4; 32], [6; 32]).is_err());
    drop(journal);
    let mut journal = SocialJournal::open(&db.0).unwrap();
    journal.bind_domain([4; 32]).unwrap();
    assert_eq!(
        journal.snapshot().unwrap().encode_checkpoint().unwrap(),
        checkpoint
    );
    let mut restored = SocialState::decode_checkpoint(&checkpoint).unwrap();
    assert_eq!(restored, before);
    assert_eq!(
        restored
            .read_mailbox(id(2), MailboxScope::Room(room), None, 10)
            .unwrap(),
        page
    );
    assert!(
        restored
            .submit(
                id(1),
                OperationId([4; 16]),
                Command::Post {
                    room,
                    envelope: vec![2]
                }
            )
            .unwrap()
            .replayed
    );
    for (n, (actor, command)) in [
        (2, Command::LeaveRoom(room)),
        (
            1,
            Command::Invite {
                room,
                member: id(2),
            },
        ),
        (2, Command::AcceptInvite(room)),
        (
            1,
            Command::Post {
                room,
                envelope: vec![3],
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let operation = OperationId([20 + n as u8; 16]);
        let expected = journal
            .submit(id(actor), operation, command.clone())
            .unwrap();
        assert_eq!(
            restored.submit(id(actor), operation, command).unwrap(),
            expected
        );
    }
    let restored = SocialState::decode_checkpoint(&restored.encode_checkpoint().unwrap()).unwrap();
    assert_eq!(restored, journal.snapshot().unwrap());
    assert!(restored.extends_history(&before));
    assert_eq!(
        restored.read_mailbox(id(2), MailboxScope::Room(room), Some(&page.cursor), 10),
        Err(SocialError::InvalidCursor)
    );
    let current = restored
        .read_mailbox(id(2), MailboxScope::Room(room), None, 10)
        .unwrap();
    assert_eq!(current.messages.len(), 1);
    assert_eq!(current.messages[0].envelope, vec![3]);
    assert!(current.cursor.generation > page.cursor.generation);
}
