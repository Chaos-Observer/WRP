//! Reusable, side-effect-free planning for a locally approved WRP contract catalog.
//!
//! A plan describes the roles a host would need. It cannot start a service,
//! authorize an operation, approve a remote identity or certify a quorum.
//! The crate has no dependency on the reference node, network, store or portal.

mod catalog;
pub mod evolution;
pub mod lifecycle;
mod operation;
mod plan;
mod profile;
mod workflow;
pub use workflow::{DomainAssignment, DomainSlot, Workflow, WorkflowCall, WorkflowStep};

pub use catalog::{
    Catalog, Dependency, Exposure, ModuleDescriptor, Placement, Requirement, RoleContract,
    RoleScope,
};
pub use operation::{Boundary, CallRequirements, GateMode, Mode, Operation, OperationGate};
pub use plan::{AssemblyPlan, Binding, Instance, Target};
pub use profile::Role;
use std::fmt;

/// Maximum size of a single operator-supplied template, excluding the trusted catalog.
pub const MAX_PROFILE_BYTES: usize = 65_536;

/// Stable, non-sensitive failures. No input strings, paths or credentials are echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidCatalog,
    InvalidTemplate,
    InvalidIdentifier,
    Duplicate,
    UnknownModule,
    UnknownRole,
    UnknownTemplate,
    InheritanceCycle,
    InheritedIdentity,
    RoleSelection,
    MissingHost,
    DomainBinding,
    ReplicationSeat,
    RemoteBinding,
    AmbiguousRemote,
    UnsatisfiedLocal,
    UnsatisfiedDomain,
    UnsatisfiedRemote,
    UnconfiguredCapability,
    UnknownOperation,
    CatalogMismatch,
    LocalCycle,
}

impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Limit => "composition_limit",
            Self::InvalidCatalog => "invalid_catalog",
            Self::InvalidTemplate => "invalid_template",
            Self::InvalidIdentifier => "invalid_identifier",
            Self::Duplicate => "duplicate_declaration",
            Self::UnknownModule => "unknown_module",
            Self::UnknownRole => "unknown_role",
            Self::UnknownTemplate => "unknown_template",
            Self::InheritanceCycle => "inheritance_cycle",
            Self::InheritedIdentity => "inherited_binding_identity",
            Self::RoleSelection => "invalid_role_selection",
            Self::MissingHost => "missing_local_host",
            Self::DomainBinding => "invalid_domain_binding",
            Self::ReplicationSeat => "invalid_replication_seat",
            Self::RemoteBinding => "invalid_remote_binding",
            Self::AmbiguousRemote => "ambiguous_remote_binding",
            Self::UnsatisfiedLocal => "missing_local_provider",
            Self::UnsatisfiedDomain => "missing_same_domain_provider",
            Self::UnsatisfiedRemote => "missing_remote_provider",
            Self::UnconfiguredCapability => "capability_not_configured",
            Self::UnknownOperation => "unknown_role_operation",
            Self::CatalogMismatch => "plan_catalog_mismatch",
            Self::LocalCycle => "local_dependency_cycle",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

fn check_id(id: &str) -> Result<()> {
    if id.len() <= 96
        && id.starts_with(|c: char| c.is_ascii_alphabetic())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(Error::InvalidIdentifier)
    }
}

fn unique<T: Ord>(values: &[T]) -> Result<()> {
    if values
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != values.len()
    {
        Err(Error::Duplicate)
    } else {
        Ok(())
    }
}
