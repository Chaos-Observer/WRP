//! Single-process demonstration of typed, separately admitted decisions.
//! This is an example caller. It has no operator keys or real authorities.
mod report;
use super::quorum::Decisions;
use std::{
    ffi::OsString,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use wrp_core::{
    account::AccountId,
    agent::{
        shared::{Entry, Grant, Intent, Reply, Scope},
        AgentId, TaskId, ToolCapability,
    },
    asset_instance::DomainId,
    compute, IdentityId, OperationId,
};
use wrp_node::{services::creation::*, Result};
use wrp_replication::{
    agent::shared::SharedAgents, compute::PelagosJobs, publication::Publications,
};
use wrp_world::{pelagos, publication};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
async fn submit(
    tasks: &mut Decisions<SharedAgents>,
    who: u8,
    at: u64,
    intent: Intent,
) -> Result<()> {
    match tasks
        .apply(Entry::Submit {
            actor: id(who),
            at,
            intent,
        })
        .await?
    {
        Reply::Decided {
            replayed: false, ..
        } => Ok(()),
        _ => Err("task_refused".into()),
    }
}
async fn record(job: &mut Decisions<PelagosJobs>, entry: compute::Entry) -> Result<()> {
    match job.apply(entry).await? {
        compute::Reply::Recorded {
            replayed: false, ..
        } => Ok(()),
        _ => Err("job_refused".into()),
    }
}
async fn change(world: &mut Decisions<Publications>, entry: publication::Entry) -> Result<()> {
    match world.apply(entry).await? {
        publication::Reply::Recorded {
            replayed: false, ..
        } => Ok(()),
        _ => Err("world_refused".into()),
    }
}

struct SyntheticPolicy(Lease);
impl Custody for SyntheticPolicy {
    fn permits(&self, lease: &Lease, _: IdentityId, _: IdentityId, _: Access, _: u64) -> bool {
        *lease == self.0
    }
}

pub(super) async fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let raw = args.next().ok_or("seed_required")?;
    let text = raw.to_str().ok_or("invalid_seed")?;
    let seed = text.parse::<u32>().map_err(|_| "invalid_seed")?;
    let mut options = args.peekable();
    let family = match options.peek() {
        None => None,
        Some(arg) if arg == "--report" => None,
        Some(arg) if arg == "--quorum-ipv4" => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(arg) if arg == "--quorum-ipv6" => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => return Err("invalid_options".into()),
    };
    if family.is_some() {
        options.next();
    }
    let report_path = match options.next() {
        None => None,
        Some(arg) if arg == "--report" => Some(options.next().ok_or("report_required")?),
        _ => return Err("invalid_options".into()),
    };
    if text != seed.to_string() || options.next().is_some() {
        return Err("invalid_options".into());
    }

    let body = tokio::time::timeout(Duration::from_secs(120), Box::pin(exercise(seed, family)))
        .await
        .map_err(|_| "creation_timeout")??;
    if let Some(path) = report_path {
        report::save(&body, std::path::Path::new(&path))?;
    }
    println!("{body}");
    Ok(())
}

pub(super) async fn replay(args: impl Iterator<Item = OsString>) -> Result<()> {
    report::replay(args).await
}

async fn exercise(seed: u32, family: Option<IpAddr>) -> Result<serde_json::Value> {
    let bind = family
        .map(|ip| super::cluster::choose_interface(Some(ip)))
        .transpose()?;
    let grant = Grant {
        scope: Scope {
            domain: DomainId([1; 32]),
            account: AccountId([2; 32]),
            epoch: 1,
            root: op(16),
        },
        controller: id(1),
        executor: id(2),
        agents: vec![AgentId(id(3).0)],
        capability: ToolCapability(CAPABILITY.into()),
        not_before: 10,
        expires: 100,
        max_calls: 1,
        max_budget: 6,
        per_call: 6,
        require_approval: true,
    };
    let mut seeds = [seed, seed ^ 1];
    seeds.sort();
    let goal = Goal {
        input: [1; 32],
        model: [2; 32],
        seeds,
        agent: grant.agents[0],
        task: TaskId([1; 32]),
        compute: DomainId([2; 32]),
        world: DomainId([3; 32]),
        rules: [4; 32],
        workers: [id(4), id(5)],
        per_attempt: 3,
        lease_secs: 3,
        deadline: 60,
        create: op(1),
        start: op(2),
        approval: op(3),
        job: op(4),
        settle: op(5),
        complete: op(6),
    };
    let draft = Draft::new(&grant, goal, Proposal { seed, attempts: 2 })?;
    let temp = super::workspace("wrp-creation-")?;
    let mut tasks =
        Decisions::<SharedAgents>::open(bind, grant.scope.domain.0, temp.path()).await?;
    let mut job = Decisions::<PelagosJobs>::open(bind, goal.compute.0, temp.path()).await?;
    let mut world = Decisions::<Publications>::open(bind, goal.world.0, temp.path()).await?;
    if tasks.apply(Entry::Open(grant)).await? != Reply::Opened {
        return Err("grant_refused".into());
    }
    let create = draft.submit(&tasks.state, id(1), draft.digest(), 10)?;
    if !matches!(
        tasks.apply(create).await?,
        Reply::Decided {
            replayed: false,
            ..
        }
    ) {
        return Err("plan_refused".into());
    }
    submit(&mut tasks, 3, 11, draft.start()).await?;
    submit(&mut tasks, 1, 12, draft.approve()).await?;
    submit(&mut tasks, 3, 13, draft.authorize()).await?;

    record(&mut job, draft.dispatch(&tasks.state, id(2), 14)?).await?;
    // A worker disappears. The second claim starts exactly at lease expiry.
    for (who, at) in [(4, 15), (5, 18)] {
        let claim = draft.claim(&tasks.state, &job.state, id(who), op(who + 8), at)?;
        record(&mut job, claim).await?;
    }
    let work = draft.run(&tasks.state, &job.state, id(5), op(13), 19)?;
    let report = work.report(&draft, &tasks.state, &job.state, op(14), 20)?;
    record(&mut job, report).await?;
    // After committing the candidate, exercise a fresh ReadIndex on
    // the surviving majority. No local or remote compute retry is issued.
    job.replace_leader().await?;
    job.checkpoint()?;
    tasks.refresh().await?;
    let settle = draft.settle(&tasks.state, &job.state)?;
    submit(&mut tasks, 2, 21, settle).await?;
    let complete = draft.complete(&tasks.state, &job.state)?;
    submit(&mut tasks, 3, 22, complete).await?;
    tasks.checkpoint()?;
    let candidate = draft.candidate(&tasks.state, &job.state, 23)?;

    let lease = Lease {
        id: op(17),
        job: candidate.job(),
        world: goal.world,
        publisher: id(1),
        reader: id(6),
        holders: [id(7), id(8)],
        manifest: candidate.manifest(),
        starts: 23,
        until: 500,
    };
    let policy = SyntheticPolicy(lease);
    let left = temp.path().join("first");
    let right = temp.path().join("second");
    let (manifest, data) = work.content();
    let write = Fetch {
        actor: id(1),
        now: 23,
        limit: MAX_BYTES,
        policy: &policy,
    };
    for (path, holder) in [(&left, id(7)), (&right, id(8))] {
        Custodian::create(path, holder)?.retain(&lease, manifest, data, write)?;
    }
    let first = Custodian::open(&left, id(7))?;
    let second = Custodian::open(&right, id(8))?;
    change(&mut world, publication::Entry::Open(draft.region())).await?;
    change(
        &mut world,
        publication::Entry::Change(pelagos::Intent {
            seed,
            actor: id(9),
            operation: op(15),
            site: 0,
            expected_revision: 0,
            action: pelagos::Action::Sample,
        }),
    )
    .await?;
    tasks.refresh().await?;
    job.refresh().await?;
    let version = candidate.propose(&world.state, &lease, op(18))?;
    let approval = Approval {
        publisher: id(1),
        decision: [19; 32],
        version,
        from: 23,
        until: 30,
    };
    let fetch = Fetch {
        actor: lease.reader,
        now: 24,
        ..write
    };
    let release = Admission {
        tasks: &tasks.state,
        job: &job.state,
        world: &world.state,
        manifest,
        stores: [&first, &second],
        lease: &lease,
        fetch,
    }
    .publish(&draft, &approval)?;
    change(&mut world, release).await?;
    world.checkpoint()?;
    let restored = &world.state;
    if restored.head().map(|h| h.version) != Some(version)
        || restored.survey().is_none_or(|s| s.history().len() != 1)
    {
        return Err("restore_failed".into());
    }
    // Only the throwaway trial directory is affected.
    std::fs::rename(&left, temp.path().join("offline"))?;
    let (holder, bytes) = fetch_block(&lease, manifest, [&first, &second], fetch)?;
    if holder != id(8) || bytes != data {
        return Err("fallback_failed".into());
    }
    let mut digest = String::new();
    for b in candidate.manifest() {
        write!(digest, "{b:02x}")?;
    }
    let spent = job.state.current().ok_or("job_missing")?.spent;
    tasks.finish().await?;
    job.finish().await?;
    world.finish().await?;
    temp.close().map_err(|_| "cleanup_failed")?;
    if spent != draft.budget() {
        return Err("budget_mismatch".into());
    }
    Ok(report::topology(
        serde_json::json!({
            "schema":"wrp-creation-trial/1-candidate","physical_hosts":1,"operators":1,
            "portal_required":false,"public_reachability_tested":false,
            "seed":seed,"profile":pelagos::PROFILE,"manifest":manifest,"digest":digest,
            "attempts":2,"budget":draft.budget(),"spent":spent,
            "activation":version.activate_at,"retained_copies":2,"recovered_from_second":true,
            "prior_player_changes":1,"checkpoint_roundtrips":3
        }),
        family,
    ))
}
