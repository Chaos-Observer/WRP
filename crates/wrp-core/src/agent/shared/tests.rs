use super::*;
use AgentError as E;
use Outcome as O;

fn who(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn agent(n: u8) -> AgentId {
    AgentId([n; 32])
}
fn key(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn task(n: u8) -> TaskId {
    TaskId([n; 32])
}
fn grant() -> Grant {
    Grant {
        scope: Scope {
            domain: DomainId([1; 32]),
            account: AccountId([2; 32]),
            epoch: 4,
            root: key(3),
        },
        controller: who(1),
        executor: who(2),
        agents: vec![agent(3), agent(4)],
        capability: ToolCapability("sample.analyze/1".into()),
        not_before: 10,
        expires: 100,
        max_calls: 2,
        max_budget: 10,
        per_call: 10,
        require_approval: false,
    }
}
fn submit(n: u8, k: u8, command: Command) -> Entry {
    Entry::Submit {
        actor: who(n),
        at: 10,
        intent: Intent {
            scope: grant().scope,
            operation: key(k),
            command,
        },
    }
}
fn at(mut entry: Entry, t: u64) -> Entry {
    if let Entry::Submit { at, .. } = &mut entry {
        *at = t;
    }
    entry
}
fn install(s: &mut SharedTasks, entry: Entry) -> Outcome {
    let n = s.history().len() as u64 + 1;
    let Reply::Decided {
        position,
        outcome,
        replayed: false,
    } = s.apply(entry)
    else {
        panic!("expected a new decision")
    };
    assert_eq!(n, position);
    outcome
}
fn reject(s: &mut SharedTasks, entry: Entry, error: E) {
    let before = s.clone();
    assert_eq!(s.apply(entry), Reply::Refused(error));
    assert_eq!(*s, before);
}
fn setup(g: Grant, second: u8) -> SharedTasks {
    let mut s = SharedTasks::default();
    assert_eq!(s.apply(Entry::Open(g)), Reply::Opened);
    for (n, a) in [(1, 3), (2, second)] {
        assert_eq!(
            install(
                &mut s,
                submit(
                    1,
                    n,
                    Command::Create {
                        agent: agent(a),
                        task: task(n),
                        input_digest: [n; 32]
                    }
                )
            ),
            O::Created
        );
        // Same raw operation as the owner in a different caller scope.
        assert_eq!(
            install(&mut s, submit(a, n, Command::Start { task: task(n) })),
            O::Started
        );
    }
    s
}
fn call(n: u8, op: u8, cost: u64) -> Call {
    Call {
        task: task(n),
        sequence: 0,
        operation: key(op),
        action_digest: [9; 32],
        cost,
    }
}
fn authorize(a: u8, k: u8, call: Call, approval: Option<u8>) -> Entry {
    submit(
        a,
        k,
        Command::Authorize {
            call,
            approval: approval.map(key),
        },
    )
}
fn settle(a: u8, operation: u8, k: u8) -> Entry {
    submit(
        2,
        k,
        Command::Settle {
            agent: agent(a),
            authorization: key(operation),
            result_digest: [8; 32],
        },
    )
}

#[test]
fn shared_budget_and_count_do_not_multiply_by_tasks_or_agents() {
    for second in [3, 4] {
        for reverse in [true, false] {
            for by_count in [true, false] {
                let mut g = grant();
                if by_count {
                    g.max_calls = 1;
                }
                let mut s = setup(g, second);
                let mut pair = [(1, 3, 5), (2, second, 6)];
                if reverse {
                    pair.reverse();
                }
                let [(first, a, k), (last, b, l)] = pair;
                let one = authorize(a, k, call(first, k, 7), None);
                let two = authorize(b, l, call(last, l, 7), None);
                let left = u32::from(!by_count);
                let result = O::Authorized {
                    budget_left: 3,
                    calls_left: left,
                };
                assert_eq!(install(&mut s, one.clone()), result);
                assert_eq!(install(&mut s, two.clone()), O::Exhausted);
                assert_eq!(
                    s.task_state(task(first)),
                    Some(AgentTaskState::AwaitingResult)
                );
                assert_eq!(s.task_state(task(last)), Some(AgentTaskState::Running));
                assert!(s.tool_record(agent(b), key(l)).is_none());
                assert_eq!(
                    s.apply(one),
                    Reply::Decided {
                        position: 6,
                        outcome: result,
                        replayed: true
                    }
                );
                assert_eq!(
                    s.apply(two),
                    Reply::Decided {
                        position: 7,
                        outcome: O::Exhausted,
                        replayed: true
                    }
                );
                assert_eq!(install(&mut s, settle(a, k, 7)), O::Settled);
                assert_eq!(s.remaining(), Some((3, left)));
                assert_eq!(s.task_state(task(first)), Some(AgentTaskState::Running));
            }
        }
    }
}

#[test]
fn approval_cannot_be_substituted_or_created_by_an_agent() {
    let mut s = setup(
        Grant {
            require_approval: true,
            ..grant()
        },
        4,
    );
    let valid = call(1, 5, 7);
    let approve = Command::Approve(valid);
    reject(&mut s, submit(3, 4, approve.clone()), E::Forbidden);
    reject(&mut s, authorize(3, 5, valid, None), E::Forbidden);
    assert_eq!(install(&mut s, submit(1, 4, approve)), O::Approved);
    for (a, k, c) in [
        (
            3,
            5,
            Call {
                action_digest: [11; 32],
                ..valid
            },
        ),
        (3, 5, Call { cost: 6, ..valid }),
        (
            3,
            8,
            Call {
                operation: key(8),
                ..valid
            },
        ),
        (
            4,
            5,
            Call {
                task: task(2),
                ..valid
            },
        ),
    ] {
        reject(&mut s, authorize(a, k, c, Some(4)), E::Forbidden);
    }
    reject(&mut s, authorize(4, 5, valid, Some(4)), E::Forbidden);
    reject(
        &mut s,
        authorize(3, 8, valid, Some(4)),
        E::OperationConflict,
    );
    let original = authorize(3, 5, valid, Some(4));
    let Entry::Submit { intent, .. } = &original else {
        unreachable!()
    };
    assert_eq!(s.lookup(who(3), intent), None);
    assert_eq!(
        install(&mut s, original.clone()),
        O::Authorized {
            budget_left: 3,
            calls_left: 1
        }
    );
    let changed = authorize(3, 5, Call { cost: 1, ..valid }, Some(4));
    reject(&mut s, changed, E::OperationConflict);
    assert!(s.lookup(who(3), intent).is_some());
    assert_eq!(s.lookup(who(4), intent), None);
    assert_eq!(
        s.tool_record(agent(3), key(5)).unwrap().approval,
        Some(key(4))
    );
}

#[test]
fn unconfirmed_tool_work_stays_charged_and_only_the_executor_can_resolve() {
    let mut s = setup(grant(), 4);
    let request = authorize(3, 5, call(1, 5, 6), None);
    install(&mut s, request.clone());
    reject(
        &mut s,
        authorize(3, 6, call(1, 6, 1), None),
        E::InvalidState,
    );
    reject(
        &mut s,
        submit(
            3,
            7,
            Command::Complete {
                task: task(1),
                result_digest: [7; 32],
            },
        ),
        E::InvalidState,
    );
    let mut spoof = settle(3, 5, 9);
    if let Entry::Submit { actor, .. } = &mut spoof {
        *actor = who(3);
    }
    reject(&mut s, spoof, E::Forbidden);
    reject(&mut s, settle(4, 5, 9), E::InvalidResult);
    assert_eq!(install(&mut s, settle(3, 5, 9)), O::Settled);
    assert_eq!(
        s.apply(settle(3, 5, 9)),
        Reply::Decided {
            position: 7,
            outcome: O::Settled,
            replayed: true
        }
    );
    reject(&mut s, settle(3, 5, 10), E::DuplicateCall);
    assert!(matches!(
        s.apply(request),
        Reply::Decided { replayed: true, .. }
    ));
    assert_eq!(s.remaining(), Some((4, 1)));
    reject(
        &mut s,
        authorize(3, 11, call(1, 11, 4), None),
        E::CallSequence,
    );
    let next = Call {
        sequence: 1,
        ..call(1, 11, 4)
    };
    assert_eq!(
        install(&mut s, authorize(3, 11, next, None)),
        O::Authorized {
            budget_left: 0,
            calls_left: 0
        }
    );
    assert_eq!(install(&mut s, settle(3, 11, 12)), O::Settled);
    assert_eq!(
        install(
            &mut s,
            submit(
                3,
                13,
                Command::Complete {
                    task: task(1),
                    result_digest: [4; 32]
                }
            )
        ),
        O::Completed
    );
}

#[test]
fn revocation_orders_authorization_and_late_receipts_do_not_resume_stopped_tasks() {
    let first = authorize(3, 5, call(1, 5, 6), None);
    let second = authorize(4, 9, call(2, 9, 2), None);
    let cancel = submit(1, 6, Command::Cancel { task: task(1) });
    let revoke = submit(1, 7, Command::Revoke);
    let mut s = setup(grant(), 4);
    reject(&mut s, submit(3, 8, Command::Revoke), E::Forbidden);
    install(&mut s, revoke.clone());
    reject(&mut s, first.clone(), E::Forbidden);
    reject(&mut s, second.clone(), E::Forbidden);
    for (stop, status, time) in [
        (Some(revoke), AgentTaskState::Revoked, 11),
        (Some(cancel), AgentTaskState::Cancelled, 11),
        (None, AgentTaskState::Failed, 100),
    ] {
        let mut s = setup(grant(), 4);
        install(&mut s, first.clone());
        if let Some(entry) = stop {
            install(&mut s, entry);
        }
        if s.revoked() {
            reject(&mut s, first.clone(), E::Forbidden);
            reject(&mut s, second.clone(), E::Forbidden);
            assert_eq!(s.task_state(task(2)), Some(AgentTaskState::Revoked));
        }
        assert_eq!(
            install(&mut s, at(settle(3, 5, 5), time)),
            O::SettledAfterStop
        );
        assert_eq!(s.task_state(task(1)), Some(status));
        assert_eq!(s.remaining(), Some((4, 1)));
        assert_eq!(
            s.tool_record(agent(3), key(5)).unwrap().result_digest,
            Some([8; 32])
        );
        reject(&mut s, at(settle(3, 5, 6), time), E::DuplicateCall);
    }
}

#[test]
fn invalid_scopes_principals_times_and_costs_change_nothing() {
    let mut s = SharedTasks::default();
    for invalid in [
        Grant {
            agents: vec![agent(1)],
            ..grant()
        },
        Grant {
            agents: vec![agent(4), agent(3)],
            ..grant()
        },
        Grant {
            agents: vec![agent(3); 2],
            ..grant()
        },
        Grant {
            executor: who(1),
            ..grant()
        },
        Grant {
            max_calls: 0,
            ..grant()
        },
        Grant {
            per_call: 11,
            ..grant()
        },
    ] {
        reject(&mut s, Entry::Open(invalid), E::InvalidDelegation);
    }
    let mut s = setup(grant(), 4);
    reject(&mut s, Entry::Open(grant()), E::InvalidState);
    let request = authorize(3, 5, call(1, 5, 6), None);
    for scope in [
        Scope {
            domain: DomainId([6; 32]),
            ..grant().scope
        },
        Scope {
            account: AccountId([7; 32]),
            ..grant().scope
        },
        Scope {
            epoch: 5,
            ..grant().scope
        },
        Scope {
            root: key(7),
            ..grant().scope
        },
    ] {
        let mut altered = request.clone();
        if let Entry::Submit { intent, .. } = &mut altered {
            intent.scope = scope;
        }
        reject(&mut s, altered, E::InvalidDelegation);
    }
    reject(&mut s, at(request.clone(), 9), E::TimeRegression);
    reject(&mut s, at(request.clone(), 100), E::Expired);
    for cost in [0, 11, u64::MAX] {
        reject(
            &mut s,
            authorize(3, 5, call(1, 5, cost), None),
            E::BudgetExceeded,
        );
    }
    assert_eq!(
        install(&mut s, request),
        O::Authorized {
            budget_left: 4,
            calls_left: 1
        }
    );
}

#[test]
fn saturated_history_preserves_revocation_and_multiple_pending_receipts() {
    let mut s = setup(
        Grant {
            max_calls: 10,
            ..grant()
        },
        4,
    );
    for (a, k, n) in [(3, 5, 1), (4, 5, 2)] {
        install(&mut s, authorize(a, k, call(n, k, 3), None));
    }
    // Same actor ticket number on different agents. Fill history with tasks.
    for n in 10..=150 {
        let e = submit(
            1,
            n,
            Command::Create {
                agent: agent(3),
                task: task(n),
                input_digest: [n; 32],
            },
        );
        if s.history().len() == MAX_ENTRIES - 3 {
            reject(&mut s, e, E::TaskLimit);
            break;
        }
        install(&mut s, e);
    }
    assert_eq!(install(&mut s, submit(1, 200, Command::Revoke)), O::Revoked);
    for a in [3, 4] {
        assert_eq!(install(&mut s, settle(a, 5, a)), O::SettledAfterStop);
    }
    assert_eq!(s.history().len(), MAX_ENTRIES);
    assert_eq!(s.remaining(), Some((4, 8)));
    assert!(matches!(
        s.apply(settle(4, 5, 4)),
        Reply::Decided { replayed: true, .. }
    ));
}

#[test]
fn aggregate_matches_all_two_task_costs_including_integer_boundaries() {
    // Independent integer oracle. The agents intentionally share the same raw key.
    for cap in [1, 2, 7, 10, u64::MAX] {
        let values = [1, cap.div_ceil(2), cap];
        for a in values {
            for b in values {
                let mut s = setup(
                    Grant {
                        max_budget: cap,
                        per_call: cap,
                        ..grant()
                    },
                    4,
                );
                let mut charged = 0u128;
                let mut count = 0;
                for (n, cost) in [(1, a), (2, b)] {
                    let actor = n + 2;
                    let req = authorize(actor, 10, call(n, 10, cost), None);
                    let got = install(&mut s, req.clone());
                    let can_pay = charged + u128::from(cost) <= u128::from(cap);
                    if can_pay {
                        charged += u128::from(cost);
                        count += 1;
                        assert_eq!(
                            got,
                            O::Authorized {
                                budget_left: cap - charged as u64,
                                calls_left: 2 - count
                            }
                        );
                    } else {
                        assert_eq!(got, O::Exhausted);
                    }
                    assert_eq!(s.tool_record(agent(actor), key(10)).is_some(), can_pay);
                    assert!(matches!(
                        s.apply(req),
                        Reply::Decided { replayed: true, .. }
                    ));
                    assert_eq!(s.remaining(), Some((cap - charged as u64, 2 - count)));
                }
            }
        }
    }
}

#[test]
fn approving_a_call_does_not_spend_or_survive_parent_revocation() {
    let mut s = setup(
        Grant {
            require_approval: true,
            ..grant()
        },
        4,
    );
    let valid = call(1, 8, 7);
    install(&mut s, submit(1, 4, Command::Approve(valid)));
    assert_eq!(s.remaining(), Some((10, 2)));
    install(&mut s, submit(1, 5, Command::Revoke));
    reject(&mut s, authorize(3, 8, valid, Some(4)), E::Forbidden);
    assert_eq!(s.remaining(), Some((10, 2)));
    assert!(s.tool_record(agent(3), key(8)).is_none());
}
