//! Offline conversion of canonical Application state into its versioned
//! checkpoint envelope. No live database, network or effect executor. This is
//! one concrete shadow migration, not a generic Raft database upgrader.
use ring::digest::{digest, SHA256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    marker::PhantomData,
    path::Path,
};
use wrp_framework::evolution::{
    Action, Activation, Image, Rehearsed, Rejection, Staged, Support, Verifier,
};
use wrp_framework::Role;
use wrp_replication::{
    agent::shared::SharedAgents, application::Application, arbitration::Arbitration,
};

/// Bind the raw state to its actual domain and contract before using the
/// framework's version-independent comparisons. Third-party applications
/// require their own reviewed reader. Never infer a domain from a filename.
pub trait BoundApplication: Application {
    const ROLE: (&'static str, &'static str);
    fn domain(state: &Self::State) -> Option<[u8; 32]>;

    fn matches(state: &Self::State, image: &Image) -> bool {
        image.role == Role::new(Self::ROLE.0, Self::ROLE.1)
            && Self::domain(state) == Some(image.release.scope.domain)
    }
}

impl BoundApplication for SharedAgents {
    const ROLE: (&'static str, &'static str) = ("Agent", "domain_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        let wrp_core::agent::shared::Entry::Open(grant) = state.history().first()? else {
            return None;
        };
        Some(grant.scope.domain.0)
    }
}

impl BoundApplication for Arbitration {
    const ROLE: (&'static str, &'static str) = ("Arbitration", "case_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        let wrp_core::arbitration::Entry::Register(m) = state.history().first()? else {
            return None;
        };
        Some(m.scope.review_domain.0)
    }
}

impl BoundApplication for wrp_replication::compute::PelagosJobs {
    const ROLE: (&'static str, &'static str) = ("Compute", "coordinator");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        Some(state.history().first()?.key.domain.0)
    }
}

impl BoundApplication for wrp_replication::publication::Publications {
    const ROLE: (&'static str, &'static str) = ("World", "region_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        let wrp_world::publication::Entry::Open(region) = state.history().first()? else {
            return None;
        };
        Some(region.world.0)
    }
}

impl BoundApplication for wrp_replication::things::Things {
    const ROLE: (&'static str, &'static str) = ("Things", "domain_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        Some(state.genesis()?.domain.0)
    }
}

impl BoundApplication for wrp_replication::community::Boards {
    const ROLE: (&'static str, &'static str) = ("Social", "domain_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        Some(state.board()?.domain.0)
    }
}

impl BoundApplication for wrp_replication::seam::Regions {
    const ROLE: (&'static str, &'static str) = ("World", "region_service");
    fn domain(state: &Self::State) -> Option<[u8; 32]> {
        let (layout, side) = state.layout()?;
        Some(layout.region(side).domain.0)
    }
}

const MAX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Storage,
    Conflict,
    Size,
    Source,
    Checkpoint,
    DifferentState,
    InvalidImage,
    Policy(Rejection),
}

impl From<Rejection> for Error {
    fn from(error: Rejection) -> Self {
        Self::Policy(error)
    }
}

type Result<T> = std::result::Result<T, Error>;

fn read(path: &Path) -> Result<Vec<u8>> {
    if !path.is_absolute() || !path.is_file() {
        return Err(Error::Storage);
    }
    let file = std::fs::File::open(path).map_err(|_| Error::Storage)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::Size);
    }
    Ok(bytes)
}

/// The caller obtains position, scope, membership and other commitments from
/// trusted offline readers. Derive the business commitment here on both sides
/// from the canonical application state, never the envelope's file bytes.
pub fn business<A: Application>(state: &A::State) -> Result<[u8; 32]> {
    let bytes = A::encode(state).map_err(|_| Error::Source)?;
    Ok(digest(&SHA256, &bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length"))
}

fn source<A: Application>(bytes: &[u8]) -> Result<A::State> {
    let state = A::decode_validate(bytes).map_err(|_| Error::Source)?;
    if A::encode(&state).map_err(|_| Error::Source)? != bytes {
        return Err(Error::Source);
    }
    Ok(state)
}

/// Write a separate, private operator-selected file. Never overwrite an old
/// reader or an interrupted candidate. Quarantine any partial file on failure.
pub fn export<A: Application>(original: &Path, candidate: &Path) -> Result<()> {
    if !candidate.is_absolute() {
        return Err(Error::Storage);
    }
    let bytes = read(original)?;
    let state = source::<A>(&bytes)?;
    let checkpoint = A::encode_checkpoint(&state).map_err(|_| Error::Checkpoint)?;
    if checkpoint.len() as u64 > MAX_BYTES {
        return Err(Error::Size);
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(candidate)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Conflict
            } else {
                Error::Storage
            }
        })?;
    file.write_all(&checkpoint)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    drop(file);
    if read(candidate)? != checkpoint {
        return Err(Error::Checkpoint);
    }
    compare::<A>(&bytes, &checkpoint)?;
    Ok(())
}

fn compare<A: Application>(raw: &[u8], packed: &[u8]) -> Result<A::State> {
    let old = source::<A>(raw)?;
    let new = A::decode_checkpoint(packed).map_err(|_| Error::Checkpoint)?;
    if A::encode_checkpoint(&new).map_err(|_| Error::Checkpoint)? != packed {
        return Err(Error::Checkpoint);
    }
    if old != new || !A::extends_history(&new, &old) || !A::extends_history(&old, &new) {
        return Err(Error::DifferentState);
    }
    Ok(new)
}

/// Reopen both files even after a successful rehearsal. Reader evidence must
/// represent an externally frozen snapshot of the same domain, including the
/// effects journal, outbox and authorization data outside the application.
pub struct Readers<'a> {
    pub original: &'a Path,
    pub candidate: &'a Path,
    pub before: &'a Image,
    pub after: &'a Image,
}

impl Readers<'_> {
    pub fn inspect<A: BoundApplication>(&self) -> Result<A::State> {
        let state = compare::<A>(&read(self.original)?, &read(self.candidate)?)?;
        let expected = business::<A>(&state)?;
        if !self.before.release.scope.is_bound()
            || !self.after.release.scope.is_bound()
            || !A::matches(&state, self.before)
            || !A::matches(&state, self.after)
            || self.before.retained.business != expected
            || self.after.retained.business != expected
        {
            return Err(Error::InvalidImage);
        }
        Ok(state)
    }
}

pub struct Rehearsal<A: Application> {
    prepared: Rehearsed,
    application: PhantomData<A>,
}

impl<A: BoundApplication> Rehearsal<A> {
    pub fn open(staged: Staged, readers: &Readers<'_>) -> Result<Self> {
        readers.inspect::<A>()?;
        Ok(Self {
            prepared: staged.rehearse(readers.before, readers.after)?,
            application: PhantomData,
        })
    }

    /// Returns a proposed compare-and-switch record for the domain. The
    /// operator still owns the freeze, atomic switch, and rollback protection.
    pub fn check(
        &self,
        readers: &Readers<'_>,
        prior: Option<&Activation>,
        support: &Support,
        now: u64,
        verifier: &dyn Verifier,
    ) -> Result<Action> {
        readers.inspect::<A>()?;
        Ok(self.prepared.activation(
            readers.before,
            readers.after,
            prior,
            support,
            now,
            verifier,
        )?)
    }
}
