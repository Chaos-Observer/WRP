use super::{reference, Candidate, Error};
use crate::runtime::effects::ToolEffect;
use serde::{Deserialize, Serialize};
use wrp_core::{
    agent::{
        shared::{Call, Command, Entry, Grant, Intent, Outcome, Reply, SharedTasks},
        AgentId, TaskId,
    },
    asset_instance::DomainId,
    compute::{self, Job, JobKey, Offer, Stage, MAX_ATTEMPTS},
    IdentityId, OperationId,
};
use wrp_protocol::content::Manifest;
use wrp_replication::compute::package;
use wrp_world::publication::Region;

pub const CAPABILITY: &str = "pelagos.generate/1";

/// Only this narrow object is accepted from a model. Model provenance is
/// attached by the adapter. The grant, recipients, rates and keys are fixed
/// by the controller, never copied from model text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub seed: u32,
    pub attempts: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Goal {
    pub input: [u8; 32],
    pub model: [u8; 32],
    pub seeds: [u32; 2],
    pub agent: AgentId,
    pub task: TaskId,
    pub compute: DomainId,
    pub world: DomainId,
    pub rules: [u8; 32],
    pub workers: [IdentityId; 2],
    pub per_attempt: u64,
    pub lease_secs: u64,
    pub deadline: u64,
    pub create: OperationId,
    pub start: OperationId,
    pub approval: OperationId,
    pub job: OperationId,
    pub settle: OperationId,
    pub complete: OperationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Draft {
    grant: Grant,
    goal: Goal,
    offer: Offer,
    digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Work {
    key: JobKey,
    actor: IdentityId,
    attempt: OperationId,
    manifest: Manifest,
    bytes: Vec<u8>,
}
impl Work {
    pub fn content(&self) -> (&Manifest, &[u8]) {
        (&self.manifest, &self.bytes)
    }
    /// The actor is authenticated by the ingress again. A delayed result
    /// cannot revive a stopped task or an expired lease.
    pub fn report(
        &self,
        draft: &Draft,
        tasks: &SharedTasks,
        job: &Job,
        operation: OperationId,
        at: u64,
    ) -> Result<compute::Entry, Error> {
        let key = draft.current_attempt(tasks, job, self.actor, self.attempt, at)?;
        if key != self.key {
            return Err(Error::Conflict);
        }
        Ok(compute::Entry {
            key,
            actor: self.actor,
            operation,
            at,
            command: compute::Command::Report {
                attempt: self.attempt,
                manifest: self.manifest.digest().map_err(|_| Error::Invalid)?,
            },
        })
    }
}

impl Draft {
    /// Offline. A proposal only selects a permitted seed and number of
    /// attempts. It never authenticates an actor or submits a command.
    pub fn new(grant: &Grant, goal: Goal, proposal: Proposal) -> Result<Self, Error> {
        let keys = [
            goal.create,
            goal.start,
            goal.approval,
            goal.job,
            goal.settle,
            goal.complete,
        ];
        if grant.capability.0 != CAPABILITY
            || !grant.require_approval
            || !grant.agents.contains(&goal.agent)
            || goal.input == [0; 32]
            || goal.model == [0; 32]
            || goal.task.0 == [0; 32]
            || goal.rules == [0; 32]
            || goal.world.0 == [0; 32]
            || goal.compute.0 == [0; 32]
            || goal.workers.contains(&IdentityId(goal.agent.0))
            || goal.seeds[0] >= goal.seeds[1]
            || !goal.seeds.contains(&proposal.seed)
            || !(1..=MAX_ATTEMPTS).contains(&usize::from(proposal.attempts))
            || goal.deadline > grant.expires
            || keys
                .iter()
                .enumerate()
                .any(|(i, k)| k.0 == [0; 16] || keys[..i].contains(k))
            || SharedTasks::default().apply(Entry::Open(grant.clone())) != Reply::Opened
        {
            return Err(Error::Invalid);
        }
        let budget = goal
            .per_attempt
            .checked_mul(u64::from(proposal.attempts))
            .filter(|n| *n <= grant.per_call)
            .ok_or(Error::Limit)?;
        let offer = Offer {
            owner: grant.controller,
            coordinator: grant.executor,
            workers: goal.workers,
            seed: proposal.seed,
            budget,
            per_attempt: goal.per_attempt,
            lease_secs: goal.lease_secs,
            deadline: goal.deadline,
        };
        if !offer.valid_at(grant.not_before.max(1)) {
            return Err(Error::Invalid);
        }
        let digest = reference(
            "wrp-local-pelagos-plan/1",
            (grant, goal, offer, wrp_world::pelagos::PROFILE),
        )?;
        Ok(Self {
            grant: grant.clone(),
            goal,
            offer,
            digest,
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn budget(&self) -> u64 {
        self.offer.budget
    }
    pub fn region(&self) -> Region {
        Region {
            world: self.goal.world,
            seed: self.offer.seed,
            rules: self.goal.rules,
            publisher: self.grant.controller,
        }
    }

    fn intent(&self, operation: OperationId, command: Command) -> Intent {
        Intent {
            scope: self.grant.scope,
            operation,
            command,
        }
    }
    fn create(&self) -> Intent {
        self.intent(
            self.goal.create,
            Command::Create {
                agent: self.goal.agent,
                task: self.goal.task,
                input_digest: self.digest,
            },
        )
    }
    fn call(&self) -> Call {
        Call {
            task: self.goal.task,
            sequence: 0,
            operation: self.goal.job,
            action_digest: self.digest,
            cost: self.offer.budget,
        }
    }
    fn check_grant(&self, tasks: &SharedTasks) -> Result<(), Error> {
        match tasks.history().first() {
            Some(Entry::Open(g)) if g == &self.grant => Ok(()),
            _ => Err(Error::Denied),
        }
    }

    /// The supplied approval must be read from trusted controller state.
    /// The plan alone is not consent. The action requires its own approval.
    pub fn submit(
        &self,
        tasks: &SharedTasks,
        controller: IdentityId,
        approved: [u8; 32],
        at: u64,
    ) -> Result<Entry, Error> {
        self.check_grant(tasks)?;
        if controller != self.grant.controller || self.digest != approved || tasks.revoked() {
            return Err(Error::Denied);
        }
        if at < self.grant.not_before || at >= self.offer.deadline {
            return Err(Error::Stale);
        }
        Ok(Entry::Submit {
            actor: controller,
            at,
            intent: self.create(),
        })
    }
    /// The following methods build *unsigned intents*. They do not impersonate
    /// the signer, change task state, or bypass the shared domain's checks.
    pub fn start(&self) -> Intent {
        self.intent(
            self.goal.start,
            Command::Start {
                task: self.goal.task,
            },
        )
    }
    pub fn approve(&self) -> Intent {
        self.intent(self.goal.approval, Command::Approve(self.call()))
    }
    pub fn authorize(&self) -> Intent {
        self.intent(
            self.goal.job,
            Command::Authorize {
                call: self.call(),
                approval: Some(self.goal.approval),
            },
        )
    }

    fn binding(&self, tasks: &SharedTasks) -> Result<(ToolEffect, JobKey), Error> {
        self.check_grant(tasks)?;
        if !matches!(
            tasks.lookup(self.grant.controller, &self.create()),
            Some((_, Outcome::Created))
        ) {
            return Err(Error::Denied);
        }
        let tool = ToolEffect::from_authorization(tasks, self.goal.agent, &self.authorize())
            .ok_or(Error::Denied)?;
        let key = JobKey {
            domain: self.goal.compute,
            job: self.goal.job,
            decision: tool.effect().decision_ref,
        };
        Ok((tool, key))
    }

    pub fn dispatch(
        &self,
        tasks: &SharedTasks,
        coordinator: IdentityId,
        at: u64,
    ) -> Result<compute::Entry, Error> {
        let (tool, key) = self.binding(tasks)?;
        if coordinator != self.offer.coordinator || !tool.pending(tasks, at) {
            return Err(Error::Denied);
        }
        if !self.offer.valid_at(at) {
            return Err(Error::Stale);
        }
        Ok(compute::Entry {
            key,
            actor: coordinator,
            at,
            operation: key.job,
            command: compute::Command::Submit(self.offer),
        })
    }
    fn pending_job(&self, tasks: &SharedTasks, job: &Job, at: u64) -> Result<JobKey, Error> {
        let (tool, key) = self.binding(tasks)?;
        if !tool.pending(tasks, at) || job.offer() != Some((key, self.offer)) {
            return Err(Error::Denied);
        }
        if !self.offer.valid_at(at) {
            return Err(Error::Stale);
        }
        Ok(key)
    }
    pub fn claim(
        &self,
        tasks: &SharedTasks,
        job: &Job,
        worker: IdentityId,
        attempt: OperationId,
        at: u64,
    ) -> Result<compute::Entry, Error> {
        let key = self.pending_job(tasks, job, at)?;
        let expected = job.current().ok_or(Error::NotReady)?.revision;
        Ok(compute::Entry {
            key,
            actor: worker,
            at,
            operation: attempt,
            command: compute::Command::Claim { expected },
        })
    }
    fn current_attempt(
        &self,
        tasks: &SharedTasks,
        job: &Job,
        worker: IdentityId,
        attempt: OperationId,
        at: u64,
    ) -> Result<JobKey, Error> {
        let key = self.pending_job(tasks, job, at)?;
        if job.active_attempt(worker, attempt, at) != Some(self.offer) {
            return Err(Error::Stale);
        }
        Ok(key)
    }
    /// A pure deterministic worker. No arbitrary tool dispatch, payment or
    /// reusable execution token. A retry regenerates the same bounded data.
    pub fn run(
        &self,
        tasks: &SharedTasks,
        job: &Job,
        worker: IdentityId,
        attempt: OperationId,
        at: u64,
    ) -> Result<Work, Error> {
        let key = self.current_attempt(tasks, job, worker, attempt, at)?;
        let (manifest, bytes) = package(self.offer.seed).map_err(|_| Error::Invalid)?;
        Ok(Work {
            key,
            actor: worker,
            attempt,
            manifest,
            bytes,
        })
    }

    fn result(&self, tasks: &SharedTasks, job: &Job) -> Result<(JobKey, [u8; 32]), Error> {
        let (_, key) = self.binding(tasks)?;
        if job.offer() != Some((key, self.offer)) {
            return Err(Error::Conflict);
        }
        let Stage::Accepted { manifest, .. } = job.current().ok_or(Error::NotReady)?.stage else {
            return Err(Error::NotReady);
        };
        if !package(self.offer.seed).is_ok_and(|(m, _)| m.digest() == Ok(manifest)) {
            return Err(Error::Corrupt);
        }
        Ok((key, manifest))
    }
    /// Reconcile even after revocation. This cannot start or publish work.
    pub fn settle(&self, tasks: &SharedTasks, job: &Job) -> Result<Intent, Error> {
        let (_, result_digest) = self.result(tasks, job)?;
        Ok(self.intent(
            self.goal.settle,
            Command::Settle {
                agent: self.goal.agent,
                authorization: self.goal.job,
                result_digest,
            },
        ))
    }
    pub fn complete(&self, tasks: &SharedTasks, job: &Job) -> Result<Intent, Error> {
        let (_, result_digest) = self.result(tasks, job)?;
        if tasks.revoked()
            || !matches!(
                tasks.lookup(self.grant.executor, &self.settle(tasks, job)?),
                Some((_, Outcome::Settled))
            )
        {
            return Err(Error::Denied);
        }
        Ok(self.intent(
            self.goal.complete,
            Command::Complete {
                task: self.goal.task,
                result_digest,
            },
        ))
    }

    /// Rebuild from the current task and job views, including after a crash.
    /// This grants no release permission. Publication checks separate consent.
    pub fn candidate(&self, tasks: &SharedTasks, job: &Job, at: u64) -> Result<Candidate, Error> {
        let (key, manifest) = self.result(tasks, job)?;
        if at >= self.grant.expires
            || matches!(tasks.history().last(),Some(Entry::Submit{at:latest,..}) if *latest>at)
            || job.history().last().is_some_and(|e| e.at > at)
        {
            return Err(Error::Stale);
        }
        if !matches!(
            tasks.lookup(IdentityId(self.goal.agent.0), &self.complete(tasks, job)?),
            Some((_, Outcome::Completed))
        ) {
            return Err(Error::NotReady);
        }
        Ok(Candidate {
            job: key,
            region: self.region(),
            manifest,
        })
    }
}
