use super::{Custodian, Draft, Error, Fetch, Lease};
use wrp_core::{
    agent::shared::SharedTasks,
    compute::{Job, JobKey},
    IdentityId, OperationId,
};
use wrp_protocol::content::Manifest;
use wrp_world::publication::{AuthorizedVersion, Entry, Generator, Region, RegionHistory, Version};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub(super) job: JobKey,
    pub(super) region: Region,
    pub(super) manifest: [u8; 32],
}

impl Candidate {
    pub fn job(&self) -> JobKey {
        self.job
    }
    pub fn manifest(&self) -> [u8; 32] {
        self.manifest
    }

    pub fn propose(
        &self,
        world: &RegionHistory,
        lease: &Lease,
        operation: OperationId,
    ) -> Result<Version, Error> {
        if self.region.world != lease.world
            || self.region.publisher != lease.publisher
            || self.job != lease.job
            || self.manifest != lease.manifest
            || world.region() != Some(self.region)
            || operation.0 == [0; 16]
        {
            return Err(Error::Conflict);
        }
        Ok(Version {
            region: self.region,
            generator: Generator::PelagosAtollV1,
            job: self.job,
            manifest: self.manifest,
            holders: lease.holders,
            lease: lease.id,
            lease_terms: super::reference("wrp-local-lease/1", lease)?,
            retained_until: lease.until,
            operation,
            parent: world.head().map(|p| p.version.operation),
            activate_at: world.next_position(),
        })
    }
}

/// A separately authenticated, current publisher decision over exactly one
/// proposed version. In this example the publisher is the region steward.
/// The decision reference is not sufficient to authenticate this record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Approval {
    pub publisher: IdentityId,
    pub decision: [u8; 32],
    pub version: Version,
    pub from: u64,
    pub until: u64,
}

/// All views must be current at admission. This profile records the evidence
/// available at that boundary, not a perpetual guarantee of availability.
pub struct Admission<'a> {
    pub tasks: &'a SharedTasks,
    pub job: &'a Job,
    pub world: &'a RegionHistory,
    pub manifest: &'a Manifest,
    pub stores: [&'a Custodian; 2],
    pub lease: &'a Lease,
    pub fetch: Fetch<'a>,
}
impl Admission<'_> {
    pub fn publish(&self, draft: &Draft, approval: &Approval) -> Result<Entry, Error> {
        let now = self.fetch.now;
        if approval.from == 0
            || approval.from > now
            || approval.until <= now
            || approval.decision == [0; 32]
            || approval.publisher != self.lease.publisher
        {
            return Err(Error::Denied);
        }
        let candidate = draft.candidate(self.tasks, self.job, now)?;
        let version = candidate.propose(self.world, self.lease, approval.version.operation)?;
        if version != approval.version || self.stores.map(Custodian::id) != version.holders {
            return Err(Error::Conflict);
        }
        // Publication needs two live reads. Ordinary readers may fail over
        // to one. Neither a stale retain receipt nor a second read of the
        // same provider can pass this admission policy.
        for holder in self.stores {
            holder.get(self.lease, self.manifest, self.fetch)?;
        }
        Ok(Entry::Publish(Box::new(AuthorizedVersion {
            version,
            approval: approval.decision,
            admitted_at: now,
        })))
    }
}
