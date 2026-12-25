#[path = "support/quic.rs"]
mod quic;

use wrp_core::{
    asset_instance::DomainId,
    compute::{Command, Entry, Job, JobKey, Offer, Receipt, Refusal, Reply, Stage, MAX_ATTEMPTS},
    IdentityId, OperationId,
};
use wrp_replication::{
    self as runtime,
    application::Application,
    compute::{package, PelagosJobs as App},
};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn entry(actor: u8, order: u8, at: u64, command: Command) -> Entry {
    Entry {
        key: JobKey {
            domain: DomainId([8; 32]),
            job: op(1),
            decision: [9; 32],
        },
        actor: id(actor),
        operation: op(order),
        at,
        command,
    }
}
fn offer() -> Offer {
    Offer {
        owner: id(1),
        coordinator: id(2),
        workers: [id(3), id(4)],
        seed: 303,
        budget: 10,
        per_attempt: 5,
        lease_secs: 5,
        deadline: 60,
    }
}
fn open() -> Entry {
    entry(2, 1, 10, Command::Submit(offer()))
}
fn claim(actor: u8, op: u8, at: u64, expected: u64) -> Entry {
    entry(actor, op, at, Command::Claim { expected })
}
fn report(actor: u8, attempt: u8, at: u64) -> Entry {
    let manifest = package(offer().seed).unwrap().0.digest().unwrap();
    entry(
        actor,
        9,
        at,
        Command::Report {
            attempt: op(attempt),
            manifest,
        },
    )
}
fn cancel(expected: u64) -> Entry {
    entry(1, 11, 45, Command::Cancel { expected })
}
fn record(state: &mut Job, entry: Entry) -> Receipt {
    let Reply::Recorded {
        receipt,
        replayed: false,
    } = App::apply(state, entry)
    else {
        panic!("failed to record {entry:?}")
    };
    receipt
}
fn reject(state: &mut Job, entry: Entry, refusal: Refusal) {
    let old = state.clone();
    assert_eq!(App::apply(state, entry), Reply::Refused(refusal));
    assert_eq!(state, &old);
}

#[test]
fn jobs_bind_one_decision_two_enrolled_workers_and_the_profile_result() {
    use Refusal::*;
    let mut state = Job::default();
    reject(&mut state, claim(3, 2, 12, 1), WrongJob);
    for o in [
        Offer {
            workers: [id(4), id(3)],
            ..offer()
        },
        Offer {
            workers: [id(1), id(4)],
            ..offer()
        },
        Offer {
            lease_secs: 0,
            ..offer()
        },
        Offer {
            per_attempt: 0,
            ..offer()
        },
        Offer {
            deadline: 10,
            ..offer()
        },
    ] {
        reject(&mut state, entry(2, 1, 10, Command::Submit(o)), Invalid);
    }
    reject(
        &mut state,
        Entry {
            actor: id(1),
            ..open()
        },
        Unauthorized,
    );
    record(&mut state, open());
    reject(
        &mut state,
        Entry {
            command: Command::Submit(Offer {
                seed: 42,
                ..offer()
            }),
            ..open()
        },
        Conflict,
    );
    let mut wrong = claim(3, 2, 10, 1);
    wrong.key.decision = [19; 32];
    reject(&mut state, wrong, WrongJob);
    reject(&mut state, claim(6, 2, 11, 1), Unauthorized);
    let lease = record(&mut state, claim(3, 2, 11, 1));
    reject(&mut state, claim(4, 3, 11, 2), Leased);
    reject(&mut state, claim(4, 3, 16, 1), Stale);
    reject(
        &mut state,
        Entry {
            actor: id(4),
            ..cancel(2)
        },
        Unauthorized,
    );
    reject(&mut state, report(3, 2, 10), Stale);
    reject(&mut state, report(4, 2, 13), WrongAttempt);
    reject(&mut state, report(3, 3, 13), WrongAttempt);
    let bogus = package(886).unwrap().0.digest().unwrap();
    reject(
        &mut state,
        entry(
            3,
            9,
            12,
            Command::Report {
                attempt: op(2),
                manifest: bogus,
            },
        ),
        InvalidResult,
    );
    reject(&mut state, report(3, 2, 16), Expired);
    assert_eq!(state.active_attempt(id(3), op(2), 15), Some(offer()));
    assert_eq!(state.active_attempt(id(3), op(2), 16), None);
    let accepted = record(&mut state, report(3, 2, 15));
    assert_eq!(accepted.spent, 5);
    assert_eq!(state.active_attempt(id(3), op(2), 15), None);
    assert_eq!(
        App::apply(&mut state, claim(3, 2, 27, 1)),
        Reply::Recorded {
            receipt: lease,
            replayed: true
        }
    );
    assert_eq!(state.current(), Some(accepted));
    reject(&mut state, cancel(3), Closed);
}

#[test]
fn budget_overflow_time_and_capacity_never_block_owner_cancellation() {
    use Refusal::*;
    for (budget, price, attempts) in [
        (10, 5, 2),
        (u64::MAX, u64::MAX, 1),
        (u64::MAX, 1, MAX_ATTEMPTS),
    ] {
        let mut state = Job::default();
        record(
            &mut state,
            entry(
                2,
                1,
                10,
                Command::Submit(Offer {
                    budget,
                    per_attempt: price,
                    lease_secs: 1,
                    ..offer()
                }),
            ),
        );
        for i in 0..attempts {
            record(
                &mut state,
                claim(3, 2 + i as u8, 10 + i as u64, 1 + i as u64),
            );
        }
        let rev = 1 + attempts as u64;
        reject(&mut state, claim(3, 22, 32, rev), Exhausted);
        reject(&mut state, claim(3, 22, 60, rev), Expired);
        reject(&mut state, cancel(1), Stale);
        let receipt = record(
            &mut state,
            Entry {
                at: 98,
                ..cancel(rev)
            },
        );
        assert_eq!(receipt.stage, Stage::Cancelled);
        assert_eq!(receipt.spent, price * attempts as u64);
        if attempts == MAX_ATTEMPTS {
            // Attempt eight already consumed operation 9 under this actor.
            reject(&mut state, report(3, 2, 99), Conflict);
        }
        reject(
            &mut state,
            Entry {
                operation: op(70),
                ..report(3, 2, 99)
            },
            Closed,
        );
        let bytes = App::encode(&state).unwrap();
        assert_eq!(App::decode_validate(&bytes).unwrap(), state);
    }
}

#[test]
fn snapshot_requires_canonical_order_reverification_and_no_duplicates() {
    let mut state = Job::default();
    record(&mut state, open());
    let prefix = state.clone();
    record(&mut state, claim(3, 2, 10, 1));
    record(&mut state, report(3, 2, 12));
    let bytes = App::encode(&state).unwrap();
    assert!(App::extends_history(&state, &prefix));
    assert!(!App::extends_history(&prefix, &state));
    let mut duplicate = state.history().to_vec();
    duplicate.push(report(3, 2, 12));
    let mut corrupt = state.history().to_vec();
    corrupt[2].command = Command::Report {
        attempt: op(2),
        manifest: [88; 32],
    };
    let mut unordered = state.history().to_vec();
    unordered.swap(1, 2);
    for invalid in [
        postcard::to_stdvec(&(App::PROFILE, duplicate)).unwrap(),
        postcard::to_stdvec(&(App::PROFILE, corrupt)).unwrap(),
        postcard::to_stdvec(&(App::PROFILE, unordered)).unwrap(),
        [bytes.as_slice(), &[1]].concat(),
        bytes[..bytes.len() - 1].to_vec(),
    ] {
        assert!(App::decode_validate(&invalid).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn quorum_orders_racing_attempts_reassignment_and_one_recoverable_result() {
    let results = quic::exercise_batches::<App>(vec![
        vec![open()],
        vec![claim(3, 2, 11, 1), claim(4, 3, 11, 1)],
        vec![claim(4, 4, 16, 2)],
        vec![report(3, 2, 17), report(4, 3, 17)],
        vec![report(4, 4, 18), report(4, 4, 18)],
        vec![cancel(4)],
    ])
    .await;
    assert!(matches!(
        results[1],
        Reply::Recorded {
            receipt: Receipt { spent: 5, .. },
            replayed: false
        }
    ));
    assert_eq!(results[2], Reply::Refused(Refusal::Stale));
    assert_eq!(results[4], Reply::Refused(Refusal::WrongAttempt));
    assert_eq!(results[5], Reply::Refused(Refusal::WrongAttempt));
    let Reply::Recorded {
        receipt,
        replayed: false,
    } = results[6]
    else {
        panic!()
    };
    assert_eq!(receipt.spent, 10);
    assert!(matches!(receipt.stage,Stage::Accepted{attempt,..} if attempt.operation==op(4)));
    assert_eq!(
        results[7],
        Reply::Recorded {
            receipt,
            replayed: true
        }
    );
    assert_eq!(results[8], Reply::Refused(Refusal::Closed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn cancelled_job_cannot_accept_a_late_result_or_a_replayed_lease() {
    quic::exercise::<App>(vec![
        open(),
        claim(3, 2, 42, 1),
        cancel(2),
        report(3, 2, 46),
        claim(3, 2, 46, 1),
        claim(4, 3, 48, 3),
    ])
    .await;
}
