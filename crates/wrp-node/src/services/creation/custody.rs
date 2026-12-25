//! Immutable, single-block scene custody in dedicated, operator-owned
//! directories. The access policy must recheck the complete lease and current
//! revocations for each operation. Filesystem access is trusted and private.
use super::{reference, Error};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
};
use wrp_core::{asset_instance::DomainId, compute::JobKey, IdentityId, OperationId};
use wrp_protocol::content::{Kind, Manifest};

pub const MAX_BYTES: usize = 16 * 1024;
const HEADER: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Lease {
    pub id: OperationId,
    pub job: JobKey,
    pub world: DomainId,
    pub publisher: IdentityId,
    pub reader: IdentityId,
    pub holders: [IdentityId; 2],
    pub manifest: [u8; 32],
    pub starts: u64,
    pub until: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Retain,
    Read,
}

/// Trusted host boundary. Fail closed if policy, time, or revocation status
/// is unavailable. An identifier or content digest is never a credential.
pub trait Custody {
    fn permits(
        &self,
        lease: &Lease,
        holder: IdentityId,
        actor: IdentityId,
        access: Access,
        now: u64,
    ) -> bool;
}

#[derive(Clone, Copy)]
pub struct Fetch<'a> {
    pub actor: IdentityId,
    pub now: u64,
    pub limit: usize,
    pub policy: &'a dyn Custody,
}

impl Lease {
    fn authorize(&self, holder: IdentityId, access: Access, f: Fetch<'_>) -> Result<(), Error> {
        if self.id.0 == [0; 16]
            || self.world.0 == [0; 32]
            || self.job.domain.0 == [0; 32]
            || self.job.job.0 == [0; 16]
            || self.job.decision == [0; 32]
            || self.manifest == [0; 32]
            || self.reader.0 == [0; 32]
            || self.publisher.0 == [0; 32]
            || self.holders[0].0 == [0; 32]
            || self.holders[0] >= self.holders[1]
            || self.holders.contains(&self.publisher)
            || self.starts == 0
            || self.starts >= self.until
        {
            return Err(Error::Invalid);
        }
        if f.now < self.starts || f.now >= self.until {
            return Err(Error::Stale);
        }
        if !self.holders.contains(&holder)
            || f.actor
                != match access {
                    Access::Read => self.reader,
                    Access::Retain => self.publisher,
                }
            || !f.policy.permits(self, holder, f.actor, access, f.now)
        {
            return Err(Error::Denied);
        }
        if f.limit == 0 || f.limit > MAX_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn check(&self, manifest: &Manifest, bytes: &[u8], limit: usize) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > limit {
            return Err(Error::Limit);
        }
        if manifest.files.len() != 1
            || manifest.files[0].kind != Kind::SceneJson
            || manifest.digest() != Ok(self.manifest)
            || manifest.verify_package(&[("scene.json", bytes)]).is_err()
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retained {
    pub holder: IdentityId,
    pub lease: Lease,
    pub bytes: usize,
}

#[derive(Debug)]
pub struct Custodian {
    root: PathBuf,
    id: IdentityId,
}

fn io_error(e: std::io::Error) -> Error {
    match e.kind() {
        ErrorKind::NotFound => Error::Missing,
        ErrorKind::AlreadyExists => Error::Conflict,
        _ => Error::Storage,
    }
}

fn bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let metadata = fs::symlink_metadata(path).map_err(io_error)?;
    if !metadata.file_type().is_file() {
        return Err(Error::Storage);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io_error)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

fn sync_directory(root: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(io_error)?;
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

impl Custodian {
    /// Explicit initialization. Never initialize on a missing store during
    /// recovery. Use a private, trusted parent with one directory per holder.
    pub fn create(root: &Path, id: IdentityId) -> Result<Self, Error> {
        if id.0 == [0; 32] {
            return Err(Error::Invalid);
        }
        fs::create_dir(root).map_err(io_error)?;
        let mut file = File::create_new(root.join("holder")).map_err(io_error)?;
        file.write_all(&id.0)
            .and_then(|_| file.sync_all())
            .map_err(io_error)?;
        sync_directory(root)?;
        Self::open(root, id)
    }
    pub fn open(root: &Path, id: IdentityId) -> Result<Self, Error> {
        if !fs::symlink_metadata(root).map_err(io_error)?.is_dir() || id.0 == [0; 32] {
            return Err(Error::Invalid);
        }
        let store = Self {
            root: root.canonicalize().map_err(io_error)?,
            id,
        };
        store.check_identity()?;
        Ok(store)
    }

    pub fn id(&self) -> IdentityId {
        self.id
    }

    fn check_identity(&self) -> Result<(), Error> {
        if bounded_file(&self.root.join("holder"), 32)? != self.id.0 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn path(&self, lease: &Lease) -> PathBuf {
        // A lease id is unique under a publisher in this store. The header
        // covers the full body so reusing a key with changed terms fails.
        use std::fmt::Write as _;
        let mut name = String::new();
        for b in lease.publisher.0.iter().chain(&lease.id.0) {
            write!(name, "{b:02x}").expect("write string");
        }
        self.root.join(format!("{name}.block"))
    }
    fn read_verified(&self, lease: &Lease, m: &Manifest, limit: usize) -> Result<Vec<u8>, Error> {
        self.check_identity()?;
        let mut bytes = bounded_file(&self.path(lease), HEADER + limit)?;
        if bytes.len() <= HEADER {
            return Err(Error::Corrupt);
        }
        if bytes[..HEADER] != reference("wrp-local-block/1", (self.id, lease))? {
            return Err(Error::Conflict);
        }
        let data = bytes.split_off(HEADER);
        lease.check(m, &data, limit)?;
        Ok(data)
    }

    /// Sync a new file before publishing its name. Retries must match the
    /// exact lease and the actual bytes. Never overwrite an unexpected file.
    pub fn retain(
        &self,
        lease: &Lease,
        m: &Manifest,
        bytes: &[u8],
        f: Fetch<'_>,
    ) -> Result<Retained, Error> {
        lease.authorize(self.id, Access::Retain, f)?;
        lease.check(m, bytes, f.limit)?;
        self.check_identity()?;
        let path = self.path(lease);
        if !path.try_exists().map_err(io_error)? {
            let mut file = tempfile::NamedTempFile::new_in(&self.root).map_err(io_error)?;
            file.write_all(&reference("wrp-local-block/1", (self.id, lease))?)
                .and_then(|_| file.write_all(bytes))
                .and_then(|_| file.as_file().sync_all())
                .map_err(io_error)?;
            match file.persist_noclobber(path) {
                Ok(_) => {}
                Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_error(e.error)),
            }
        }
        sync_directory(&self.root)?;
        if self.read_verified(lease, m, f.limit)? != bytes {
            return Err(Error::Corrupt);
        }
        Ok(Retained {
            holder: self.id,
            lease: *lease,
            bytes: bytes.len(),
        })
    }

    pub fn get(&self, lease: &Lease, m: &Manifest, f: Fetch<'_>) -> Result<Vec<u8>, Error> {
        lease.authorize(self.id, Access::Read, f)?;
        self.read_verified(lease, m, f.limit)
    }
    /// The budget covers the whole verified block, not just the returned slice.
    pub fn get_range(
        &self,
        lease: &Lease,
        m: &Manifest,
        range: Range<usize>,
        f: Fetch<'_>,
    ) -> Result<Vec<u8>, Error> {
        let block = self.get(lease, m, f)?;
        if range.is_empty() {
            return Err(Error::Limit);
        }
        block.get(range).map(|s| s.to_vec()).ok_or(Error::Limit)
    }
}

/// No arbitrary fallback URLs or unlisted holders. Both may be unavailable.
/// Failure of a selected provider never relaxes the reader's authorization.
pub fn fetch_block(
    lease: &Lease,
    m: &Manifest,
    stores: [&Custodian; 2],
    f: Fetch<'_>,
) -> Result<(IdentityId, Vec<u8>), Error> {
    if stores.map(Custodian::id) != lease.holders {
        return Err(Error::Denied);
    }
    let mut failure = Error::Denied;
    for store in stores {
        match store.get(lease, m, f) {
            Ok(bytes) => return Ok((store.id, bytes)),
            Err(Error::Denied) => {}
            Err(Error::Stale) => return Err(Error::Stale),
            Err(e) => failure = e,
        }
    }
    Err(failure)
}
