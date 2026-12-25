//! Current host views in one process. Real bounded scene generation, role
//! admissions, separate application checkpoints and two local repositories.
use std::{fs, path::Path, process::Command as Process};
use wrp_core::{
    account::AccountId,
    agent::{
        shared::{Command, Entry, Grant, Intent, Outcome, Reply, Scope, SharedTasks},
        AgentId, TaskId, ToolCapability,
    },
    asset_instance::DomainId,
    compute::{self, Job},
    IdentityId, OperationId,
};
use wrp_node::services::creation::*;
use wrp_replication::{
    agent::shared::SharedAgents, application::Application, compute::PelagosJobs,
    publication::Publications,
};
use wrp_world::{
    pelagos,
    publication::{self, RegionHistory},
};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn grant() -> Grant {
    Grant {
        scope: Scope {
            domain: DomainId([1; 32]),
            account: AccountId([2; 32]),
            epoch: 8,
            root: op(16),
        },
        controller: id(1),
        executor: id(2),
        agents: vec![AgentId(id(3).0)],
        capability: ToolCapability(CAPABILITY.into()),
        not_before: 10,
        expires: 100,
        max_calls: 2,
        max_budget: 12,
        per_call: 6,
        require_approval: true,
    }
}
fn goal() -> Goal {
    Goal {
        input: [1; 32],
        model: [2; 32],
        seeds: [42, 53],
        agent: grant().agents[0],
        task: TaskId([1; 32]),
        compute: DomainId([2; 32]),
        world: DomainId([3; 32]),
        rules: [4; 32],
        workers: [id(4), id(5)],
        per_attempt: 3,
        lease_secs: 10,
        deadline: 60,
        create: op(1),
        start: op(2),
        approval: op(3),
        job: op(4),
        settle: op(5),
        complete: op(6),
    }
}
fn proposal() -> Proposal {
    Proposal {
        seed: 42,
        attempts: 2,
    }
}
fn draft() -> Draft {
    Draft::new(&grant(), goal(), proposal()).unwrap()
}
fn open() -> SharedTasks {
    let mut tasks = SharedTasks::default();
    assert_eq!(
        SharedAgents::apply(&mut tasks, Entry::Open(grant())),
        Reply::Opened
    );
    tasks
}
fn action(tasks: &mut SharedTasks, actor: u8, at: u64, intent: Intent) -> Outcome {
    let r = SharedAgents::apply(
        tasks,
        Entry::Submit {
            actor: id(actor),
            at,
            intent,
        },
    );
    let Reply::Decided {
        outcome,
        replayed: false,
        ..
    } = r
    else {
        panic!("{r:?}")
    };
    outcome
}
fn revoke(tasks: &mut SharedTasks, at: u64) {
    let i = Intent {
        scope: grant().scope,
        operation: op(20),
        command: Command::Revoke,
    };
    assert_eq!(action(tasks, 1, at, i), Outcome::Revoked);
}
fn record(job: &mut Job, entry: compute::Entry) {
    assert!(matches!(
        PelagosJobs::apply(job, entry),
        compute::Reply::Recorded {
            replayed: false,
            ..
        }
    ));
}
fn active() -> (Draft, SharedTasks, Job) {
    let mut tasks = open();
    let d = draft();
    let create = d.submit(&tasks, id(1), d.digest(), 10).unwrap();
    assert!(matches!(
        SharedAgents::apply(&mut tasks, create),
        Reply::Decided {
            outcome: Outcome::Created,
            ..
        }
    ));
    action(&mut tasks, 3, 11, d.start());
    action(&mut tasks, 1, 12, d.approve());
    assert_eq!(d.dispatch(&tasks, id(2), 13), Err(Error::Denied));
    action(&mut tasks, 3, 13, d.authorize());
    let mut job = Job::default();
    record(&mut job, d.dispatch(&tasks, id(2), 14).unwrap());
    let claim = d.claim(&tasks, &job, id(4), op(14), 15).unwrap();
    record(&mut job, claim);
    (d, tasks, job)
}

#[test]
fn offline_proposal_cannot_replace_user_inputs_budget_grant_or_approval() {
    for raw in [
        r#"{"seed":42,"attempts":2,"worker":"other"}"#,
        r#"{"seed":42,"attempts":2,"cost":0}"#,
    ] {
        assert!(serde_json::from_str::<Proposal>(raw).is_err());
    }
    let entry = proposal();
    for p in [
        Proposal { seed: 8, ..entry },
        Proposal {
            attempts: 3,
            ..entry
        },
        Proposal {
            attempts: 0,
            ..entry
        },
    ] {
        assert!(Draft::new(&grant(), goal(), p).is_err());
    }
    let mut g = grant();
    g.require_approval = false;
    assert!(Draft::new(&g, goal(), entry).is_err());
    let d = draft();
    let mut tasks = open();
    for altered in [
        Goal {
            world: DomainId([11; 32]),
            ..goal()
        },
        Goal {
            input: [55; 32],
            ..goal()
        },
        Goal {
            model: [1; 32],
            ..goal()
        },
        Goal {
            per_attempt: 1,
            ..goal()
        },
    ] {
        let other = Draft::new(&grant(), altered, entry).unwrap();
        assert_eq!(
            other.submit(&tasks, id(1), d.digest(), 10),
            Err(Error::Denied)
        );
    }
    g = grant();
    g.scope.epoch += 1;
    let other = Draft::new(&g, goal(), entry).unwrap();
    assert_eq!(
        other.submit(&tasks, id(1), other.digest(), 10),
        Err(Error::Denied)
    );
    assert_eq!(d.submit(&tasks, id(3), d.digest(), 10), Err(Error::Denied));
    let create = d.submit(&tasks, id(1), d.digest(), 10).unwrap();
    assert!(matches!(
        SharedAgents::apply(&mut tasks, create.clone()),
        Reply::Decided {
            outcome: Outcome::Created,
            ..
        }
    ));
    assert!(matches!(
        SharedAgents::apply(&mut tasks, create),
        Reply::Decided { replayed: true, .. }
    ));
    assert_eq!(tasks.remaining(), Some((12, 2)));
    assert_eq!(d.dispatch(&tasks, id(2), 10), Err(Error::Denied));
    let altered = Draft::new(&grant(), goal(), Proposal { seed: 53, ..entry }).unwrap();
    action(&mut tasks, 3, 11, altered.start());
    action(&mut tasks, 1, 12, altered.approve());
    action(&mut tasks, 3, 13, altered.authorize());
    // Approval under a different plan does not match the recorded create.
    assert_eq!(altered.dispatch(&tasks, id(2), 14), Err(Error::Denied));
    assert_eq!(d.dispatch(&tasks, id(2), 14), Err(Error::Denied));
}

#[test]
fn dispatch_checks_fresh_authorization_attempt_identity_and_expiry() {
    let (d, mut tasks, mut job) = active();
    assert_eq!(tasks.remaining(), Some((6, 1)));
    assert_eq!(d.dispatch(&tasks, id(1), 15), Err(Error::Denied));
    assert_eq!(d.run(&tasks, &job, id(5), op(14), 16), Err(Error::Stale));
    let work = d.run(&tasks, &job, id(4), op(14), 16).unwrap();
    assert_eq!(work.report(&d, &tasks, &job, op(15), 25), Err(Error::Stale));
    let claim = d.claim(&tasks, &job, id(5), op(17), 25).unwrap();
    record(&mut job, claim);
    assert_eq!(work.report(&d, &tasks, &job, op(15), 26), Err(Error::Stale));
    let second = d.run(&tasks, &job, id(5), op(17), 26).unwrap();
    assert_eq!(work.content(), second.content());
    let report = second.report(&d, &tasks, &job, op(15), 27).unwrap();
    record(&mut job, report);
    revoke(&mut tasks, 28);
    assert_eq!(d.claim(&tasks, &job, id(5), op(18), 29), Err(Error::Denied));
    let settle = d.settle(&tasks, &job).unwrap();
    assert_eq!(action(&mut tasks, 2, 29, settle), Outcome::SettledAfterStop);
    assert_eq!(d.complete(&tasks, &job), Err(Error::Denied));
    assert_eq!(d.candidate(&tasks, &job, 30), Err(Error::Denied));
}

struct Policy {
    current: Lease,
    blocked: Option<IdentityId>,
}
impl Custody for Policy {
    fn permits(&self, lease: &Lease, holder: IdentityId, _: IdentityId, _: Access, _: u64) -> bool {
        self.current == *lease && self.blocked != Some(holder)
    }
}
fn ready() -> (Draft, SharedTasks, Job, Work, Lease, RegionHistory) {
    let (d, mut tasks, mut job) = active();
    let work = d.run(&tasks, &job, id(4), op(14), 16).unwrap();
    let report = work.report(&d, &tasks, &job, op(15), 17).unwrap();
    record(&mut job, report);
    let settle = d.settle(&tasks, &job).unwrap();
    assert_eq!(action(&mut tasks, 2, 18, settle), Outcome::Settled);
    assert_eq!(d.candidate(&tasks, &job, 19), Err(Error::NotReady));
    let complete = d.complete(&tasks, &job).unwrap();
    assert_eq!(action(&mut tasks, 3, 19, complete), Outcome::Completed);
    let tasks =
        SharedAgents::decode_checkpoint(&SharedAgents::encode_checkpoint(&tasks).unwrap()).unwrap();
    let job =
        PelagosJobs::decode_checkpoint(&PelagosJobs::encode_checkpoint(&job).unwrap()).unwrap();
    let candidate = d.candidate(&tasks, &job, 20).unwrap();
    let lease = Lease {
        id: op(41),
        job: candidate.job(),
        world: goal().world,
        publisher: id(1),
        reader: id(6),
        holders: [id(7), id(8)],
        manifest: candidate.manifest(),
        starts: 20,
        until: 120,
    };
    let mut world = RegionHistory::default();
    assert!(matches!(
        Publications::apply(&mut world, publication::Entry::Open(d.region())),
        publication::Reply::Recorded { .. }
    ));
    (d, tasks, job, work, lease, world)
}
fn stores(dir: &Path) -> [Custodian; 2] {
    [
        Custodian::create(&dir.join("a"), id(7)).unwrap(),
        Custodian::create(&dir.join("b"), id(8)).unwrap(),
    ]
}
fn block(dir: &Path) -> std::path::PathBuf {
    fs::read_dir(dir)
        .unwrap()
        .map(|r| r.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "block"))
        .unwrap()
}
fn access(policy: &Policy, actor: u8) -> Fetch<'_> {
    Fetch {
        actor: id(actor),
        now: 21,
        limit: MAX_BYTES,
        policy,
    }
}

#[test]
fn retained_blocks_survive_reopen_and_never_relax_scope_budget_or_expiry() {
    let (_, _, _, work, lease, _) = ready();
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = stores(dir.path());
    let policy = Policy {
        current: lease,
        blocked: None,
    };
    let write = access(&policy, 1);
    let read = access(&policy, 6);
    let (manifest, data) = work.content();
    assert_eq!(a.retain(&lease, manifest, data, read), Err(Error::Denied));
    assert_eq!(
        a.retain(&lease, manifest, &data[..20], write),
        Err(Error::Corrupt)
    );
    assert_eq!(a.get(&lease, manifest, read), Err(Error::Missing));
    let receipt = a.retain(&lease, manifest, data, write).unwrap();
    assert_eq!(receipt, a.retain(&lease, manifest, data, write).unwrap());
    assert_eq!(receipt.bytes, data.len());
    drop(a);
    assert!(matches!(
        Custodian::open(&dir.path().join("a"), id(8)),
        Err(Error::Conflict)
    ));
    let a = Custodian::open(&dir.path().join("a"), id(7)).unwrap();
    assert_eq!(a.get(&lease, manifest, read).unwrap(), data);
    assert_eq!(
        a.get_range(&lease, manifest, 2..12, read).unwrap(),
        &data[2..12]
    );
    assert_eq!(
        a.get_range(&lease, manifest, 0..data.len() + 1, read),
        Err(Error::Limit)
    );
    assert_eq!(a.get(&lease, manifest, write), Err(Error::Denied));
    for now in [19, 120] {
        assert_eq!(
            a.get(&lease, manifest, Fetch { now, ..read }),
            Err(Error::Stale)
        );
    }
    assert_eq!(
        a.get(&lease, manifest, Fetch { limit: 50, ..read }),
        Err(Error::Limit)
    );
    let changed = Lease {
        until: 200,
        ..lease
    };
    let renewed = Policy {
        current: changed,
        blocked: None,
    };
    assert_eq!(
        a.get(&changed, manifest, access(&renewed, 6)),
        Err(Error::Conflict)
    );
    assert_eq!(
        a.retain(&changed, manifest, data, access(&renewed, 1)),
        Err(Error::Conflict)
    );
    assert_eq!(
        a.get(&lease, manifest, access(&renewed, 6)),
        Err(Error::Denied)
    );
    assert_eq!(
        fetch_block(&lease, manifest, [&a, &a], read),
        Err(Error::Denied)
    );
    assert_eq!(b.get(&lease, manifest, read), Err(Error::Missing));
}

#[test]
fn authorized_fallback_skips_a_damaged_or_revoked_holder_and_fails_closed() {
    let (_, _, _, work, lease, _) = ready();
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = stores(dir.path());
    let policy = Policy {
        current: lease,
        blocked: None,
    };
    let (manifest, data) = work.content();
    for store in [&a, &b] {
        store
            .retain(&lease, manifest, data, access(&policy, 1))
            .unwrap();
    }
    let one = Policy {
        current: lease,
        blocked: Some(id(7)),
    };
    assert_eq!(
        fetch_block(&lease, manifest, [&a, &b], access(&one, 6)).unwrap(),
        (id(8), data.to_vec())
    );
    let file = block(&dir.path().join("a"));
    let mut broken = fs::read(&file).unwrap();
    *broken.last_mut().unwrap() ^= 1;
    fs::write(&file, &broken).unwrap();
    assert_eq!(
        a.get(&lease, manifest, access(&policy, 6)),
        Err(Error::Corrupt)
    );
    assert_eq!(
        a.retain(&lease, manifest, data, access(&policy, 1)),
        Err(Error::Corrupt)
    );
    assert_eq!(fs::read(file).unwrap(), broken);
    assert_eq!(
        fetch_block(&lease, manifest, [&a, &b], access(&policy, 6)).unwrap(),
        (id(8), data.to_vec())
    );
    let blocked = Policy {
        current: lease,
        blocked: Some(id(8)),
    };
    assert_eq!(
        fetch_block(&lease, manifest, [&a, &b], access(&blocked, 6)),
        Err(Error::Corrupt)
    );
    fs::remove_file(block(&dir.path().join("b"))).unwrap();
    assert!(fetch_block(&lease, manifest, [&a, &b], access(&policy, 6)).is_err());
}

#[test]
fn publish_needs_fresh_task_content_and_separate_current_world_approval() {
    let (d, tasks, job, work, lease, mut world) = ready();
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = stores(dir.path());
    let policy = Policy {
        current: lease,
        blocked: None,
    };
    let (manifest, data) = work.content();
    let proposal = d
        .candidate(&tasks, &job, 20)
        .unwrap()
        .propose(&world, &lease, op(42))
        .unwrap();
    let approval = Approval {
        publisher: id(1),
        decision: [80; 32],
        version: proposal,
        from: 20,
        until: 35,
    };
    let publish = |world: &RegionHistory,
                   tasks: &SharedTasks,
                   lease: &Lease,
                   stores: [&Custodian; 2],
                   approval: &Approval| {
        Admission {
            tasks,
            job: &job,
            world,
            lease,
            stores,
            manifest,
            fetch: access(&policy, 6),
        }
        .publish(&d, approval)
    };
    a.retain(&lease, manifest, data, access(&policy, 1))
        .unwrap();
    assert_eq!(
        publish(&world, &tasks, &lease, [&a, &b], &approval),
        Err(Error::Missing)
    );
    assert_eq!(
        publish(&world, &tasks, &lease, [&a, &a], &approval),
        Err(Error::Conflict)
    );
    b.retain(&lease, manifest, data, access(&policy, 1))
        .unwrap();
    for bad in [
        Approval {
            from: 22,
            ..approval
        },
        Approval {
            until: 21,
            ..approval
        },
        Approval {
            publisher: id(6),
            ..approval
        },
    ] {
        assert_eq!(
            publish(&world, &tasks, &lease, [&a, &b], &bad),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        publish(
            &world,
            &tasks,
            &Lease {
                reader: id(2),
                ..lease
            },
            [&a, &b],
            &approval
        ),
        Err(Error::Conflict)
    );
    let mut revoked = tasks.clone();
    revoke(&mut revoked, 21);
    assert_eq!(
        publish(&world, &revoked, &lease, [&a, &b], &approval),
        Err(Error::Denied)
    );
    let early = publish(&world, &tasks, &lease, [&a, &b], &approval).unwrap();
    let change = publication::Entry::Change(pelagos::Intent {
        actor: id(9),
        operation: op(43),
        seed: 42,
        expected_revision: 0,
        site: 0,
        action: pelagos::Action::Sample,
    });
    assert!(matches!(
        Publications::apply(&mut world, change),
        publication::Reply::Recorded { position: 2, .. }
    ));
    assert_eq!(
        Publications::apply(&mut world, early),
        publication::Reply::Refused(publication::Error::Stale)
    );
    assert_eq!(
        publish(&world, &tasks, &lease, [&a, &b], &approval),
        Err(Error::Conflict)
    );
    let approved = Approval {
        version: d
            .candidate(&tasks, &job, 21)
            .unwrap()
            .propose(&world, &lease, op(45))
            .unwrap(),
        decision: [81; 32],
        ..approval
    };
    let release = publish(&world, &tasks, &lease, [&a, &b], &approved).unwrap();
    assert_eq!(
        Publications::apply(&mut world, release.clone()),
        publication::Reply::Recorded {
            position: 3,
            replayed: false
        }
    );
    let mut recovered =
        Publications::decode_checkpoint(&Publications::encode_checkpoint(&world).unwrap()).unwrap();
    assert_eq!(
        Publications::apply(&mut recovered, release),
        publication::Reply::Recorded {
            position: 3,
            replayed: true
        }
    );
    assert_eq!(recovered.survey().unwrap().history().len(), 1);
}

#[test]
fn create_trial_matches_every_independent_pelagos_vector_without_a_portal() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../specs/content/pelagos-v1.json")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for row in rows {
        let seed = row["seed"].to_string();
        let generate = |bin: &str, command: &str| {
            let output = Process::new(bin)
                .current_dir(dir.path())
                .args([command, &seed])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let report = generate(env!("CARGO_BIN_EXE_wrp-trial"), "create");
        let client = generate(env!("CARGO_BIN_EXE_wrp-pelagos"), "generate");
        assert_eq!(report["scope"], "single_process_synthetic");
        assert_eq!(report["digest"], row["digest"]);
        assert_eq!(report["manifest"], client["manifest"]);
        assert_eq!(report["digest"], client["digest"]);
        assert_eq!(report["spent"], 6);
        assert_eq!(report["activation"], 3);
        assert_eq!(report["recovered_from_second"], true);
        assert_eq!(report["prior_player_changes"], 1);
    }
    for bad in [
        vec![],
        vec!["042"],
        vec!["-1"],
        vec!["4294967296"],
        vec!["1", "extra"],
    ] {
        let out = Process::new(env!("CARGO_BIN_EXE_wrp-trial"))
            .current_dir(dir.path())
            .arg("create")
            .args(bad)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

fn run_in(folder: &Path, args: &[&str]) -> std::process::Output {
    Process::new(env!("CARGO_BIN_EXE_wrp-trial"))
        .current_dir(folder)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn three_quic_groups_finish_creation_after_the_compute_leader_stops() {
    let dir = tempfile::tempdir().unwrap();
    let mut previous = None;
    for family in ["ipv4", "ipv6"] {
        let report = format!("{family}.json");
        let run = run_in(
            dir.path(),
            &[
                "create",
                "42",
                &format!("--quorum-{family}"),
                "--report",
                &report,
            ],
        );
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let body: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(body["scope"], "single_process_loopback_quorums");
        assert_eq!(body["physical_hosts"], 1);
        assert_eq!(body["public_reachability_tested"], false);
        assert_eq!(
            body["replication"],
            serde_json::json!({
                "domains":3,"voters":9,"family":family,"transport":"QUIC",
                "compute_leader_replaced":true,"stores_reopened":9
            })
        );
        assert_eq!(body["spent"], 6);
        assert_eq!(body["recovered_from_second"], true);
        if let Some(first) = previous {
            assert_eq!(body["digest"], first);
        }
        previous = Some(body["digest"].clone());
        let replay = run_in(dir.path(), &["replay-create", &report]);
        assert!(
            replay.status.success(),
            "{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        let checked: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(checked["digest"], body["digest"]);
        assert_eq!(checked["outcome_matches"], true);
        for key in ["network_started", "topology_verified", "origin_verified"] {
            assert_eq!(checked[key], false);
        }
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn report_is_opt_in_bounded_never_overwritten_and_replay_rejects_extra_fields() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("private-name.json");
    let run = || {
        run_in(
            dir.path(),
            &["create", "0", "--report", "private-name.json"],
        )
    };
    assert!(run().status.success());
    let original = fs::read(&output).unwrap();
    assert!(original.len() < 8192);
    let text = std::str::from_utf8(&original).unwrap();
    for field in [
        "private-name",
        "localhost",
        "identity",
        "secret",
        "password",
        "executor",
        "127.0.0.1",
        "::1",
        "address",
        "controller",
    ] {
        assert!(!text.contains(field), "{field}");
    }
    assert!(!run().status.success());
    assert_eq!(fs::read(&output).unwrap(), original);
    let replay = || run_in(dir.path(), &["replay-create", "private-name.json"]);
    assert!(replay().status.success());
    let body: serde_json::Value = serde_json::from_slice(&original).unwrap();
    for key in [
        "spent",
        "operators",
        "seed",
        "portal_required",
        "unknown_secret",
    ] {
        let mut bad = body.clone();
        bad[key] = serde_json::json!(777);
        let mut raw = serde_json::to_vec(&bad).unwrap();
        raw.push(b'\n');
        fs::write(&output, raw).unwrap();
        let reply = replay();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("private-name"));
    }
    fs::write(&output, vec![b' '; 8193]).unwrap();
    assert!(!replay().status.success());
}
