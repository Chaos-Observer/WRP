use super::*;
use crate::testdir::TestDir;
use wrp_core::operation::{EffectOutcome, OperationRef};

fn owner() -> Owner {
    Owner {
        executor: IdentityId([3; 32]),
        journal: [4; 32],
    }
}
fn effect() -> Effect {
    Effect {
        operation: OperationRef {
            profile: "twin/1".into(),
            domain: "海港".into(),
            subject: "operator/2".into(),
            stream: "crane".into(),
            key: "1".into(),
            body_ref: "east".into(),
        },
        executor: owner().executor,
        ordinal: 0,
        decision_ref: [5; 32],
        intent_ref: [6; 32],
    }
}
fn receipt() -> EffectReceipt {
    EffectReceipt {
        outcome: EffectOutcome::Succeeded,
        result_ref: [7; 32],
    }
}
fn resume(dir: &TestDir) -> EffectJournal {
    EffectJournal::resume(dir.path(), owner(), Progress::default()).unwrap()
}

#[test]
fn a_missing_wrong_or_older_store_never_becomes_a_fresh_executor() {
    let dir = TestDir::new();
    assert!(EffectJournal::resume(dir.path(), owner(), Progress::default()).is_err());
    assert!(!dir.path().exists());
    assert!(EffectJournal::initialize(Path::new(":memory:"), owner()).is_err());
    let mut db = EffectJournal::initialize(dir.path(), owner()).unwrap();
    assert_eq!(db.claim(&effect()).unwrap(), Claim::NewlyClaimed);
    drop(db);
    assert!(EffectJournal::initialize(dir.path(), owner()).is_err());
    for other in [
        Owner {
            journal: [10; 32],
            ..owner()
        },
        Owner {
            executor: IdentityId([11; 32]),
            ..owner()
        },
    ] {
        assert!(matches!(
            EffectJournal::resume(dir.path(), other, Progress::default()),
            Err(Error::WrongOwner)
        ));
    }
    for floor in [
        Progress {
            claimed: 2,
            resolved: 0,
        },
        Progress {
            claimed: 1,
            resolved: 1,
        },
    ] {
        assert!(matches!(
            EffectJournal::resume(dir.path(), owner(), floor),
            Err(Error::InvalidHistory)
        ));
    }
    assert_eq!(
        resume(&dir).claim(&effect()).unwrap(),
        Claim::AlreadyUnknown
    );
    let foreign = TestDir::new();
    let other = Connection::open(foreign.path()).unwrap();
    other
        .execute_batch("CREATE TABLE other(data TEXT); INSERT INTO other VALUES('keep');")
        .unwrap();
    assert!(matches!(
        EffectJournal::resume(foreign.path(), owner(), Progress::default()),
        Err(Error::Incompatible)
    ));
    assert_eq!(
        other
            .query_row("SELECT data FROM other", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "keep"
    );
}

#[test]
fn address_is_exact_but_body_decision_and_ordinal_cannot_mask_a_conflict() {
    let dir = TestDir::new();
    let mut db = EffectJournal::initialize(dir.path(), owner()).unwrap();
    let e = effect();
    assert_eq!(db.lookup(&e).unwrap(), Observation::Missing);
    assert_eq!(db.resolve(&e, receipt()), Err(Error::Missing));
    assert_eq!(db.claim(&e).unwrap(), Claim::NewlyClaimed);
    for index in 0..5 {
        let mut different = e.clone();
        match index {
            0 => different.operation.profile.push('1'),
            1 => different.operation.domain.push('1'),
            2 => different.operation.subject.push('1'),
            3 => different.operation.stream.push('1'),
            _ => different.operation.key.push('1'),
        }
        assert_eq!(db.claim(&different).unwrap(), Claim::NewlyClaimed);
    }
    for index in 0..5 {
        let mut changed = e.clone();
        match index {
            0 | 1 => changed.operation.body_ref.push('1'),
            2 | 3 => changed.decision_ref = [9; 32],
            _ => changed.intent_ref = [8; 32],
        }
        if index == 1 || index == 3 {
            changed.ordinal = 1;
        }
        assert_eq!(db.claim(&changed), Err(Error::Conflict));
        assert_eq!(db.lookup(&changed), Err(Error::Conflict));
        assert_eq!(db.resolve(&changed, receipt()), Err(Error::Conflict));
    }
    let next = Effect {
        ordinal: 1,
        intent_ref: [21; 32],
        ..e.clone()
    };
    assert_eq!(db.claim(&next).unwrap(), Claim::NewlyClaimed);
    assert_eq!(
        db.claim(&Effect {
            executor: IdentityId([8; 32]),
            ..e.clone()
        }),
        Err(Error::WrongOwner)
    );
    assert!(db.resolve(&e, receipt()).unwrap());
    assert!(!db.resolve(&e, receipt()).unwrap());
    assert_eq!(
        db.resolve(
            &e,
            EffectReceipt {
                outcome: EffectOutcome::Failed,
                ..receipt()
            }
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.resolve(
            &e,
            EffectReceipt {
                result_ref: [9; 32],
                ..receipt()
            }
        ),
        Err(Error::Conflict)
    );
    drop(db);
    let mut db = resume(&dir);
    assert_eq!(db.claim(&e).unwrap(), Claim::Resolved(receipt()));
    assert_eq!(db.lookup(&next).unwrap(), Observation::Unknown);
    assert_eq!(
        db.progress().unwrap(),
        Progress {
            claimed: 7,
            resolved: 1
        }
    );
}

#[test]
fn request_limits_are_scalar_and_byte_bounded() {
    let dir = TestDir::new();
    let mut db = EffectJournal::initialize(dir.path(), owner()).unwrap();
    for invalid in ["".to_owned(), "值".repeat(1025), "t".repeat(4097)] {
        let mut e = effect();
        e.operation.key = invalid;
        assert_eq!(db.claim(&e), Err(Error::Invalid));
    }
    for ch in ['🙂', '\0'] {
        let field = ch.to_string().repeat(1024);
        let op = OperationRef {
            profile: field.clone(),
            domain: field.clone(),
            subject: field.clone(),
            stream: field.clone(),
            key: field.clone(),
            body_ref: field,
        };
        let e = Effect {
            operation: op,
            ..effect()
        };
        assert_eq!(db.claim(&e).unwrap(), Claim::NewlyClaimed);
        assert_eq!(
            db.resolve(
                &e,
                EffectReceipt {
                    result_ref: [0; 32],
                    ..receipt()
                }
            ),
            Err(Error::Invalid)
        );
    }
    drop(db);
    assert_eq!(resume(&dir).progress().unwrap().claimed, 2);
}

#[test]
fn injected_write_failures_do_not_leak_a_claim_or_lose_a_pending_result() {
    let dir = TestDir::new();
    let mut db = EffectJournal::initialize(dir.path(), owner()).unwrap();
    db.db
        .execute_batch(
            "CREATE TEMP TRIGGER interrupt BEFORE UPDATE ON metadata
        BEGIN SELECT RAISE(ABORT,'injected'); END;",
        )
        .unwrap();
    assert_eq!(db.claim(&effect()), Err(Error::Storage));
    assert_eq!(db.lookup(&effect()).unwrap(), Observation::Missing);
    db.db.execute_batch("DROP TRIGGER interrupt").unwrap();
    assert_eq!(db.claim(&effect()).unwrap(), Claim::NewlyClaimed);
    db.db
        .execute_batch(
            "CREATE TEMP TRIGGER interrupt BEFORE UPDATE ON metadata
        BEGIN SELECT RAISE(ABORT,'injected'); END;",
        )
        .unwrap();
    assert_eq!(db.resolve(&effect(), receipt()), Err(Error::Storage));
    drop(db);
    let mut db = resume(&dir);
    assert_eq!(db.claim(&effect()).unwrap(), Claim::AlreadyUnknown);
    assert!(db.resolve(&effect(), receipt()).unwrap());
}

#[test]
fn incomplete_or_invalid_rows_block_restart() {
    for sql in [
        "DELETE FROM effects",
        "UPDATE effects SET request=x'00'",
        "UPDATE effects SET address=x'01'",
        "UPDATE effects SET receipt=x'7b7d'",
        "UPDATE effects SET receipt=NULL",
        "UPDATE metadata SET claimed=20",
    ] {
        let dir = TestDir::new();
        let mut db = EffectJournal::initialize(dir.path(), owner()).unwrap();
        db.claim(&effect()).unwrap();
        db.resolve(&effect(), receipt()).unwrap();
        db.db.execute_batch(sql).unwrap();
        drop(db);
        assert!(EffectJournal::resume(dir.path(), owner(), Progress::default()).is_err());
    }
}

#[test]
fn concurrent_connections_have_one_dispatch_winner_and_one_final_receipt() {
    use std::sync::{Arc, Barrier};
    let dir = TestDir::new();
    EffectJournal::initialize(dir.path(), owner()).unwrap();
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (1..=8)
        .map(|i| {
            let gate = barrier.clone();
            let mut db = resume(&dir);
            std::thread::spawn(move || {
                gate.wait();
                let claim = db.claim(&effect());
                gate.wait();
                (
                    claim,
                    db.resolve(
                        &effect(),
                        EffectReceipt {
                            result_ref: [i; 32],
                            ..receipt()
                        },
                    ),
                )
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(
        results
            .iter()
            .filter(|(c, _)| *c == Ok(Claim::NewlyClaimed))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|(c, _)| *c == Ok(Claim::AlreadyUnknown))
            .count(),
        7
    );
    assert_eq!(results.iter().filter(|(_, r)| *r == Ok(true)).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(_, r)| *r == Err(Error::Conflict))
            .count(),
        7
    );
    assert_eq!(
        resume(&dir).progress().unwrap(),
        Progress {
            claimed: 1,
            resolved: 1
        }
    );
}

#[test]
fn compact_reopens_unknown_and_resolved_effects_without_new_dispatch() {
    let dir = TestDir::new();
    let mut journal = EffectJournal::initialize(dir.path(), owner()).unwrap();
    let pending = effect();
    let mut settled = effect();
    settled.ordinal = 1;
    journal.claim(&pending).unwrap();
    journal.claim(&settled).unwrap();
    let before = journal.maintenance_anchor().unwrap();
    assert!(journal.resolve(&settled, receipt()).unwrap());
    assert_eq!(
        journal.compact(before),
        Err(crate::maintenance::Error::Stale)
    );
    let floor = journal.progress().unwrap();
    let anchor = journal.maintenance_anchor().unwrap();
    assert_eq!(journal.compact(anchor).unwrap().preserved, anchor);
    drop(journal);
    let mut journal = EffectJournal::resume(dir.path(), owner(), floor).unwrap();
    assert_eq!(journal.maintenance_anchor().unwrap(), anchor);
    assert_eq!(journal.claim(&pending).unwrap(), Claim::AlreadyUnknown);
    assert_eq!(journal.claim(&settled).unwrap(), Claim::Resolved(receipt()));
    assert_eq!(journal.progress().unwrap(), floor);
    journal
        .db
        .execute("UPDATE effects SET request=x'00' WHERE ordinal=0", [])
        .unwrap();
    assert_eq!(
        journal.compact(anchor),
        Err(crate::maintenance::Error::Invalid)
    );
}
