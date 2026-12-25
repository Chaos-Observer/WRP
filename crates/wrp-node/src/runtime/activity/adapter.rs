use super::{commit, instance, Refusal, Stream};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use wrp_framework::lifecycle::{
    AdapterFailure, AdapterResult, Budget, DomainBinding, Installation, ModuleLifecycle,
    RecoveryReport, HOST_INTERFACE,
};
use wrp_store::{client::ClientJournal, maintenance::Anchor};

/// The client journal owns each outbox and inbox. One adapter can host
/// several independently scoped, explicitly enrolled local namespaces.
#[derive(Clone)]
pub struct Namespace {
    pub stream: Stream,
    pub path: PathBuf,
    /// Optional exact seal for a clean, quiescent shutdown. A durable
    /// external floor is required for protection against offline rollback.
    pub expected: Option<Anchor>,
}
impl Stream {
    pub fn binding(&self) -> [u8; 32] {
        let mut data = b"wrp-local-activity-scope/1-candidate\0".to_vec();
        data.extend(self.topic.profile().as_bytes());
        data.push(0);
        data.extend(self.authority.domain);
        data.extend(self.authority.configuration_epoch.to_be_bytes());
        data.extend(self.authority.rules_version.to_be_bytes());
        data.extend(self.authority.storage_version.to_be_bytes());
        data.extend(self.account.0);
        data.extend(self.reader.0);
        commit(&data)
    }
}

impl Namespace {
    /// Explicit enrollment in an operator-controlled private directory.
    /// Resume never goes through this path, even for a missing journal.
    pub fn enroll(stream: Stream, path: &Path) -> Result<Self, Refusal> {
        if !stream.valid() || !path.is_absolute() {
            return Err(Refusal::Scope);
        }
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(path).map_err(|_| Refusal::Storage)?);
        ClientJournal::open(path, stream.binding()).map_err(|_| Refusal::Storage)?;
        Ok(Self {
            stream,
            path: path.to_owned(),
            expected: None,
        })
    }
}

pub struct JournalAdapter {
    config: Vec<Namespace>,
    budget: Budget,
    journals: BTreeMap<[u8; 32], ClientJournal>,
}
impl JournalAdapter {
    pub fn new(config: Vec<Namespace>, budget: Budget) -> Self {
        Self {
            config,
            budget,
            journals: BTreeMap::new(),
        }
    }
    pub(super) fn journal(&mut self, stream: &Stream) -> Result<&mut ClientJournal, Refusal> {
        self.journals
            .get_mut(&stream.binding())
            .ok_or(Refusal::Scope)
    }
}

impl ModuleLifecycle for JournalAdapter {
    fn installation(&self) -> Installation {
        Installation {
            instance: instance("Store", "client_journal"),
            requested: self.budget,
            host_interface: HOST_INTERFACE,
        }
    }
    fn validate(&self, domain: Option<&DomainBinding>) -> AdapterResult<()> {
        if domain.is_some()
            || !(1..=16).contains(&self.config.len())
            || self.budget.tasks == 0
            || self.budget.queued_items == 0
            || self.budget.memory_bytes < 65536
        {
            return Err(AdapterFailure);
        }
        let mut paths = BTreeSet::new();
        let mut scopes = BTreeSet::new();
        for n in &self.config {
            if !n.stream.valid()
                || !n.path.is_absolute()
                || !n.path.is_file()
                || !paths.insert(n.path.canonicalize().map_err(|_| AdapterFailure)?)
                || !scopes.insert(n.stream.binding())
            {
                return Err(AdapterFailure);
            }
        }
        Ok(())
    }
    fn start(&mut self) -> AdapterResult<()> {
        let mut journals = BTreeMap::new();
        for n in &self.config {
            let binding = n.stream.binding();
            let mut db = ClientJournal::resume(&n.path, binding).map_err(|_| AdapterFailure)?;
            let actual = db.maintenance_anchor().map_err(|_| AdapterFailure)?;
            if n.expected.is_some_and(|expected| expected != actual) {
                return Err(AdapterFailure);
            }
            journals.insert(binding, db);
        }
        self.journals = journals;
        Ok(())
    }
    fn healthy(&self) -> bool {
        !self.journals.is_empty() && self.journals.len() == self.config.len()
    }
    fn restore(&mut self, _: &DomainBinding) -> AdapterResult<RecoveryReport> {
        Err(AdapterFailure)
    }
    fn drain(&mut self) -> AdapterResult<()> {
        for db in self.journals.values_mut() {
            db.maintenance_anchor().map_err(|_| AdapterFailure)?;
        }
        Ok(())
    }
    fn stop(&mut self) {
        self.journals.clear();
    }
}
