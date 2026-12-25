//! Candidate publication for one Pelagos region. Trusted ingress resolves
//! the publish permission, rules approval and two live custody checks. Replay
//! never calls a storage service. Terrain and player changes remain distinct.
use crate::pelagos::{self, Intent, Survey};
use serde::{Deserialize, Serialize};
use wrp_core::{asset_instance::DomainId, compute::JobKey, IdentityId, OperationId};

pub const MAX_VERSIONS: usize = 16;
pub const MAX_ENTRIES: usize = 1 + MAX_VERSIONS + pelagos::MAX_ACTIONS;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    pub world: DomainId,
    pub publisher: IdentityId,
    pub seed: u32,
    pub rules: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Generator {
    PelagosAtollV1,
}
impl Generator {
    pub fn profile(self) -> &'static str {
        match self {
            Self::PelagosAtollV1 => "pelagos-atoll/1",
        }
    }
}

/// The manifest digest includes the license. The agreed rules reference
/// and exact activation position are mandatory even for a content refresh.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub region: Region,
    pub generator: Generator,
    pub job: JobKey,
    pub manifest: [u8; 32],
    pub holders: [IdentityId; 2],
    pub lease: OperationId,
    pub lease_terms: [u8; 32],
    pub retained_until: u64,
    pub operation: OperationId,
    pub parent: Option<OperationId>,
    pub activate_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedVersion {
    pub version: Version,
    pub approval: [u8; 32],
    pub admitted_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Entry {
    Open(Region),
    Change(Intent),
    Publish(Box<AuthorizedVersion>),
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("region publication")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    Mismatch,
    Conflict,
    Stale,
    VersionLimit,
    Survey(pelagos::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Recorded { position: u64, replayed: bool },
    Refused(Error),
    Noop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegionHistory {
    history: Vec<Entry>,
    survey: Option<Survey>,
    head: Option<AuthorizedVersion>,
    versions: usize,
}

impl RegionHistory {
    pub fn history(&self) -> &[Entry] {
        &self.history
    }
    pub fn head(&self) -> Option<AuthorizedVersion> {
        self.head
    }
    pub fn region(&self) -> Option<Region> {
        match self.history.first()? {
            Entry::Open(region) => Some(*region),
            _ => None,
        }
    }
    pub fn survey(&self) -> Option<&Survey> {
        self.survey.as_ref()
    }
    pub fn next_position(&self) -> u64 {
        self.history.len() as u64 + 1
    }

    /// Operation ids share a stream only within their kind. Publisher
    /// retries and player retries both return their original log position.
    fn lookup(&self, entry: &Entry) -> Option<Reply> {
        let (index, prior) =
            self.history
                .iter()
                .enumerate()
                .find(|(_, old)| match (old, entry) {
                    (Entry::Open(_), Entry::Open(_)) => true,
                    (Entry::Change(a), Entry::Change(b)) => a.operation == b.operation,
                    (Entry::Publish(a), Entry::Publish(b)) => {
                        a.version.operation == b.version.operation
                    }
                    _ => false,
                })?;
        let same = match (prior, entry) {
            // The admitting clock is not part of the caller's intent.
            (Entry::Publish(a), Entry::Publish(b)) => {
                a.version == b.version && a.approval == b.approval
            }
            _ => prior == entry,
        };
        Some(if same {
            Reply::Recorded {
                position: index as u64 + 1,
                replayed: true,
            }
        } else {
            Reply::Refused(Error::Conflict)
        })
    }

    pub fn apply(&mut self, entry: Entry, verify: impl FnOnce(u32, [u8; 32]) -> bool) -> Reply {
        if let Some(reply) = self.lookup(&entry) {
            return reply;
        }
        if let Err(e) = self.transition(&entry, verify) {
            return Reply::Refused(e);
        }
        let position = self.next_position();
        self.history.push(entry);
        Reply::Recorded {
            position,
            replayed: false,
        }
    }
    fn transition(
        &mut self,
        entry: &Entry,
        verify: impl FnOnce(u32, [u8; 32]) -> bool,
    ) -> Result<(), Error> {
        match entry {
            Entry::Open(region) => {
                if region.world.0 == [0; 32]
                    || region.publisher.0 == [0; 32]
                    || region.rules == [0; 32]
                {
                    return Err(Error::Invalid);
                }
                self.survey = Some(Survey::new(region.seed));
            }
            Entry::Change(intent) => {
                self.survey
                    .as_mut()
                    .ok_or(Error::Mismatch)?
                    .apply(*intent)
                    .map_err(Error::Survey)?;
            }
            Entry::Publish(authorized) => {
                let v = authorized.version;
                if self.region() != Some(v.region) || v.generator.profile() != pelagos::PROFILE {
                    return Err(Error::Mismatch);
                }
                if v.operation.0 == [0; 16]
                    || v.job.job.0 == [0; 16]
                    || v.job.domain.0 == [0; 32]
                    || v.job.decision == [0; 32]
                    || v.lease.0 == [0; 16]
                    || v.lease_terms == [0; 32]
                    || v.holders[0].0 == [0; 32]
                    || v.holders[0] >= v.holders[1]
                    || v.holders.contains(&v.region.publisher)
                    || authorized.approval == [0; 32]
                    || authorized.admitted_at == 0
                    || v.manifest == [0; 32]
                {
                    return Err(Error::Invalid);
                }
                if v.activate_at != self.next_position()
                    || v.parent != self.head.map(|p| p.version.operation)
                    || authorized.admitted_at >= v.retained_until
                    || self
                        .head
                        .is_some_and(|p| p.admitted_at > authorized.admitted_at)
                {
                    return Err(Error::Stale);
                }
                if self.versions >= MAX_VERSIONS {
                    return Err(Error::VersionLimit);
                }
                if self.history.iter().any(|e| {
                    matches!(e,Entry::Publish(old) if
                    old.approval==authorized.approval || old.version.job==v.job)
                }) {
                    return Err(Error::Conflict);
                }
                if !verify(v.region.seed, v.manifest) {
                    return Err(Error::Mismatch);
                }
                self.head = Some(**authorized);
                self.versions += 1;
            }
        }
        Ok(())
    }
}
