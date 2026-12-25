//! Logical operations, separate from wire encoding and runtime authorization.
use crate::{check_id, unique, Error, ModuleDescriptor, Result, RoleScope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Command,
    Query,
    Subscription,
    Pure,
    LocalControl,
    Verification,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    None,
    Session,
    Local,
    Domain,
    External,
}

/// Exactly which logical operations need a binding. Conditional activation must
/// come from a trusted handler decision, never a caller-supplied skip flag.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CallRequirements {
    pub required: Vec<String>,
    pub conditional: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    Required,
    Conditional,
}

/// A static target descriptor. This does not contain live authorization or proof.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OperationGate {
    pub operation: String,
    pub dependency: String,
    pub provider_module: String,
    pub provider_roles: Vec<String>,
    pub mode: GateMode,
    pub activation: Option<String>,
    pub target: crate::Target,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub name: String,
    pub mode: Mode,
    pub boundary: Boundary,
    pub inputs: Vec<String>,
    pub handler_roles: Vec<String>,
    pub result: String,
}

impl ModuleDescriptor {
    /// An operation describes a local interface. Client submission confers no authority.
    pub fn operations_for<'a>(&'a self, role: &'a str) -> impl Iterator<Item = &'a Operation> {
        self.operations
            .iter()
            .filter(move |op| op.handler_roles.iter().any(|r| r == role))
    }

    pub(crate) fn validate_operations(&self) -> Result<()> {
        let mut covered = BTreeSet::new();
        unique(
            &self
                .operations
                .iter()
                .map(|op| &op.name)
                .collect::<Vec<_>>(),
        )?;
        for op in &self.operations {
            check_id(&op.name)?;
            if op.inputs.is_empty()
                || op.handler_roles.is_empty()
                || op.result.trim().is_empty()
                || (op.mode == Mode::Pure && op.boundary != Boundary::None)
            {
                return Err(Error::InvalidCatalog);
            }
            unique(&op.inputs)?;
            unique(&op.handler_roles)?;
            for input in &op.inputs {
                check_id(input)?;
            }
            for id in &op.handler_roles {
                let role = self
                    .role_contracts
                    .iter()
                    .find(|r| r.id == *id)
                    .ok_or(Error::UnknownRole)?;
                let submit = self.id == "SDK" && id == "client_library" && op.name == "submit";
                if op.mode == Mode::Command
                    && ((op.boundary == Boundary::Domain
                        && role.scope != RoleScope::Domain
                        && !submit)
                        || (op.boundary == Boundary::External && role.scope != RoleScope::Node))
                {
                    return Err(Error::InvalidCatalog);
                }
                covered.insert(id);
            }
        }
        if covered.len() != self.roles.len() {
            return Err(Error::InvalidCatalog);
        }
        Ok(())
    }
}
