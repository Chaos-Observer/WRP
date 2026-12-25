//! Deterministic, domain-scoped role catalog governance.
//!
//! A role catalog is a versioned input to [`authorization`](crate::authorization),
//! not a global administrator registry. Role identifiers are immutable after
//! publication. A catalog update may add new identifiers or retire existing
//! ones, but it never edits the capability or data-class semantics of a role
//! that already has history. Existing grants remain evaluable because the old
//! definition is retained as a tombstone.

use crate::authorization::{
    AuthorizationCommand, AuthorizationError, AuthorizationIntent, AuthorizationPolicy,
    AuthorizationState, Principal, RoleDefinition, RoleId,
};
use crate::{IdentityId, OperationId, MAX_OPERATION_ID_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CATALOG_ROLES: usize = 128;
pub const MAX_PROPOSALS: usize = 1_024;
pub const MAX_AUDIT_EVENTS: usize = 65_536;
pub const MAX_PAGE: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRole {
    pub definition: RoleDefinition,
    pub retired: bool,
    pub introduced_epoch: u64,
    pub retired_epoch: Option<u64>,
}

impl CatalogRole {
    fn validate(&self, current_epoch: u64) -> Result<(), RoleDirectoryError> {
        if self.definition.role.as_str().is_empty()
            || self.definition.capabilities.is_empty()
            || self.introduced_epoch == 0
            || self.introduced_epoch > current_epoch
            || (self.retired != self.retired_epoch.is_some())
            || self
                .retired_epoch
                .is_some_and(|epoch| epoch <= self.introduced_epoch || epoch > current_epoch)
        {
            return Err(RoleDirectoryError::InvalidCatalog);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleCatalog {
    pub policy: AuthorizationPolicy,
    pub governors: BTreeSet<IdentityId>,
    pub approval_threshold: u16,
    pub roles: BTreeMap<RoleId, CatalogRole>,
}

impl RoleCatalog {
    pub fn from_policy(
        policy: AuthorizationPolicy,
        governors: BTreeSet<IdentityId>,
        approval_threshold: u16,
    ) -> Result<Self, RoleDirectoryError> {
        let roles = policy
            .roles
            .iter()
            .map(|(role, definition)| {
                (
                    role.clone(),
                    CatalogRole {
                        definition: definition.clone(),
                        retired: false,
                        introduced_epoch: policy.epoch,
                        retired_epoch: None,
                    },
                )
            })
            .collect();
        let catalog = Self {
            policy,
            governors,
            approval_threshold,
            roles,
        };
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<(), RoleDirectoryError> {
        self.policy
            .validate()
            .map_err(|_| RoleDirectoryError::InvalidCatalog)?;
        if self.roles.len() > MAX_CATALOG_ROLES
            || self.governors.is_empty()
            || self.governors.contains(&IdentityId([0; 32]))
            || !self.governors.contains(&self.policy.owner.id)
            || self.approval_threshold == 0
            || usize::from(self.approval_threshold) > self.governors.len()
            || self.roles.len() != self.policy.roles.len()
            || self.roles.iter().any(|(role, entry)| {
                role != &entry.definition.role
                    || self.policy.roles.get(role) != Some(&entry.definition)
                    || entry.validate(self.policy.epoch).is_err()
            })
        {
            return Err(RoleDirectoryError::InvalidCatalog);
        }
        Ok(())
    }

    fn next_policy(
        &self,
        additions: &[RoleDefinition],
        new_epoch: u64,
    ) -> Result<AuthorizationPolicy, RoleDirectoryError> {
        let mut policy = self.policy.clone();
        policy.epoch = new_epoch;
        for definition in additions {
            if policy.roles.contains_key(&definition.role) {
                return Err(RoleDirectoryError::RoleConflict);
            }
            policy
                .registered_capabilities
                .extend(definition.capabilities.iter().cloned());
            policy
                .roles
                .insert(definition.role.clone(), definition.clone());
        }
        if policy.roles.len() > MAX_CATALOG_ROLES {
            return Err(RoleDirectoryError::Capacity);
        }
        policy
            .validate()
            .map_err(|_| RoleDirectoryError::InvalidCatalog)?;
        Ok(policy)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleCatalogProposal {
    pub proposal: OperationId,
    pub base_epoch: u64,
    pub additions: Vec<RoleDefinition>,
    pub retire_roles: BTreeSet<RoleId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProposal {
    proposal: RoleCatalogProposal,
    proposer: Principal,
    approvals: BTreeSet<IdentityId>,
    activated_epoch: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RoleDirectoryCommand {
    Propose { proposal: RoleCatalogProposal },
    Approve { proposal: OperationId },
    Activate { proposal: OperationId },
    Grant { authorization: AuthorizationIntent },
    Revoke { authorization: AuthorizationIntent },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDirectoryIntent {
    pub operation: OperationId,
    pub expected_epoch: u64,
    pub effective_at_unix: u64,
    pub command: RoleDirectoryCommand,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RoleDirectoryOutcome {
    Proposed,
    Approved,
    Activated,
    Granted,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDirectoryDecision {
    pub operation: OperationId,
    pub catalog_epoch: u64,
    pub authorization_revision: u64,
    pub outcome: RoleDirectoryOutcome,
    pub authorization: Option<crate::authorization::AuthorizationDecision>,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDirectoryAudit {
    pub sequence: u64,
    pub operation: OperationId,
    pub actor: Principal,
    pub outcome: RoleDirectoryOutcome,
    pub catalog_epoch: u64,
    pub authorization_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RoleDirectoryError {
    InvalidOperation,
    InvalidCatalog,
    InvalidProposal,
    StaleEpoch { expected: u64, actual: u64 },
    ProposalConflict,
    ProposalNotFound,
    ProposalAlreadyActivated,
    RoleConflict,
    RoleNotFound,
    RoleRetired,
    NotGovernor,
    ApprovalThreshold,
    Capacity,
    RevisionExhausted,
    Authorization(AuthorizationError),
}

impl std::fmt::Display for RoleDirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RoleDirectoryError {}

impl From<AuthorizationError> for RoleDirectoryError {
    fn from(value: AuthorizationError) -> Self {
        Self::Authorization(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct AppliedOperation {
    actor: Principal,
    intent: RoleDirectoryIntent,
    decision: RoleDirectoryDecision,
}

/// One role-directory authority and its associated authorization ledger.
///
/// The caller supplies an authenticated principal. Transport, signatures,
/// quorum proofs and durable storage belong to the node layer. This state
/// machine is safe to replay because every mutation has an operation key,
/// exact catalog epoch and bounded history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDirectory {
    catalog: RoleCatalog,
    authorization: AuthorizationState,
    proposals: BTreeMap<OperationId, StoredProposal>,
    operations: BTreeMap<OperationId, AppliedOperation>,
    audit: Vec<RoleDirectoryAudit>,
    sequence: u64,
}

impl RoleDirectory {
    pub fn new(catalog: RoleCatalog) -> Result<Self, RoleDirectoryError> {
        catalog.validate()?;
        let authorization = AuthorizationState::new(catalog.policy.clone())?;
        Ok(Self {
            catalog,
            authorization,
            proposals: BTreeMap::new(),
            operations: BTreeMap::new(),
            audit: Vec::new(),
            sequence: 0,
        })
    }

    pub fn catalog(&self) -> &RoleCatalog {
        &self.catalog
    }
    pub fn authorization(&self) -> &AuthorizationState {
        &self.authorization
    }
    pub fn is_governor(&self, principal: Principal) -> bool {
        // The v1 governor set contains account IDs. Its single explicitly
        // typed exception is the policy owner. An identical ID presented by
        // a different kind of principal must not inherit governance rights.
        if principal.id == self.catalog.policy.owner.id {
            return principal == self.catalog.policy.owner;
        }
        principal == Principal::account(principal.id)
            && self.catalog.governors.contains(&principal.id)
    }
    pub fn lookup(
        &self,
        actor: Principal,
        operation: OperationId,
    ) -> Option<&RoleDirectoryDecision> {
        let row = self.operations.get(&operation)?;
        (row.actor == actor).then_some(&row.decision)
    }

    /// Wire clients use zero for both times. On replay preserve the original
    /// committed instant, even if a different leader now receives the request.
    pub fn apply_at(
        &mut self,
        actor: Principal,
        mut intent: RoleDirectoryIntent,
        now: u64,
    ) -> Result<RoleDirectoryDecision, RoleDirectoryError> {
        if now == 0 || intent.effective_at_unix != 0 {
            return Err(RoleDirectoryError::InvalidOperation);
        }
        let instant = self
            .operations
            .get(&intent.operation)
            .map_or(now, |previous| previous.intent.effective_at_unix);
        if let RoleDirectoryCommand::Grant { authorization }
        | RoleDirectoryCommand::Revoke { authorization } = &mut intent.command
        {
            if authorization.effective_at_unix != 0 {
                return Err(RoleDirectoryError::InvalidOperation);
            }
            authorization.effective_at_unix = instant;
        }
        intent.effective_at_unix = instant;
        self.apply(actor, intent)
    }

    pub fn proposal(&self, id: OperationId) -> Option<&RoleCatalogProposal> {
        self.proposals.get(&id).map(|proposal| &proposal.proposal)
    }
    pub fn audit_page(&self, start_after: Option<u64>, limit: usize) -> Vec<RoleDirectoryAudit> {
        let limit = limit.min(MAX_PAGE);
        self.audit
            .iter()
            .filter(|event| start_after.is_none_or(|cursor| event.sequence > cursor))
            .take(limit)
            .cloned()
            .collect()
    }
    pub fn roles_page(
        &self,
        start_after: Option<RoleId>,
        include_retired: bool,
        limit: usize,
    ) -> Vec<CatalogRole> {
        let limit = limit.min(MAX_PAGE);
        self.catalog
            .roles
            .iter()
            .filter(|(role, entry)| {
                start_after.as_ref().is_none_or(|cursor| *role > cursor)
                    && (include_retired || !entry.retired)
            })
            .take(limit)
            .map(|(_, entry)| entry.clone())
            .collect()
    }
    pub fn grants_page(
        &self,
        start_after: Option<OperationId>,
        limit: usize,
    ) -> Vec<crate::authorization::StoredGrant> {
        self.authorization.grants_page(start_after, limit)
    }

    pub fn apply(
        &mut self,
        actor: Principal,
        intent: RoleDirectoryIntent,
    ) -> Result<RoleDirectoryDecision, RoleDirectoryError> {
        if let Some(previous) = self.operations.get(&intent.operation) {
            if previous.actor == actor && previous.intent == intent {
                let mut replayed = previous.decision.clone();
                replayed.replayed = true;
                if let Some(auth) = &mut replayed.authorization {
                    auth.replayed = true;
                }
                return Ok(replayed);
            }
            return Err(RoleDirectoryError::ProposalConflict);
        }
        if intent.operation == OperationId([0; MAX_OPERATION_ID_BYTES]) || actor.id.0 == [0; 32] {
            return Err(RoleDirectoryError::InvalidOperation);
        }
        if intent.expected_epoch != self.catalog.policy.epoch {
            return Err(RoleDirectoryError::StaleEpoch {
                expected: intent.expected_epoch,
                actual: self.catalog.policy.epoch,
            });
        }
        if self.operations.len() >= MAX_AUDIT_EVENTS || self.audit.len() >= MAX_AUDIT_EVENTS {
            return Err(RoleDirectoryError::Capacity);
        }

        if intent.effective_at_unix == 0
            || self.audit.last().is_some_and(|last| {
                self.operations.get(&last.operation).is_none_or(|previous| {
                    intent.effective_at_unix < previous.intent.effective_at_unix
                })
            })
        {
            return Err(RoleDirectoryError::Authorization(
                AuthorizationError::ClockRegression,
            ));
        }
        let next_sequence = self
            .sequence
            .checked_add(1)
            .ok_or(RoleDirectoryError::RevisionExhausted)?;
        let (outcome, authorization) = match &intent.command {
            RoleDirectoryCommand::Propose { proposal } => {
                self.apply_propose(actor, proposal)?;
                (RoleDirectoryOutcome::Proposed, None)
            }
            RoleDirectoryCommand::Approve { proposal } => {
                self.apply_approve(actor, *proposal)?;
                (RoleDirectoryOutcome::Approved, None)
            }
            RoleDirectoryCommand::Activate { proposal } => {
                self.apply_activate(actor, *proposal)?;
                (RoleDirectoryOutcome::Activated, None)
            }
            RoleDirectoryCommand::Grant { authorization }
            | RoleDirectoryCommand::Revoke { authorization } => {
                if authorization.operation != intent.operation
                    || authorization.effective_at_unix != intent.effective_at_unix
                {
                    return Err(RoleDirectoryError::InvalidOperation);
                }
                let outcome = match (&intent.command, &authorization.command) {
                    (RoleDirectoryCommand::Grant { .. }, AuthorizationCommand::Grant(request)) => {
                        self.ensure_grant_role(&request.role)?;
                        RoleDirectoryOutcome::Granted
                    }
                    (RoleDirectoryCommand::Revoke { .. }, AuthorizationCommand::Revoke { .. }) => {
                        RoleDirectoryOutcome::Revoked
                    }
                    _ => return Err(RoleDirectoryError::InvalidOperation),
                };
                let decision = self.authorization.apply(actor, authorization.clone())?;
                (outcome, Some(decision))
            }
        };

        self.sequence = next_sequence;
        let decision = RoleDirectoryDecision {
            operation: intent.operation,
            catalog_epoch: self.catalog.policy.epoch,
            authorization_revision: self.authorization.revision(),
            outcome: outcome.clone(),
            authorization,
            replayed: false,
        };
        self.operations.insert(
            intent.operation,
            AppliedOperation {
                actor,
                intent,
                decision: decision.clone(),
            },
        );
        self.audit.push(RoleDirectoryAudit {
            sequence: self.sequence,
            operation: decision.operation,
            actor,
            outcome,
            catalog_epoch: decision.catalog_epoch,
            authorization_revision: decision.authorization_revision,
        });
        Ok(decision)
    }

    fn apply_propose(
        &mut self,
        actor: Principal,
        proposal: &RoleCatalogProposal,
    ) -> Result<(), RoleDirectoryError> {
        if !self.is_governor(actor)
            || proposal.proposal == OperationId([0; MAX_OPERATION_ID_BYTES])
            || proposal.base_epoch != self.catalog.policy.epoch
            || proposal.additions.is_empty() && proposal.retire_roles.is_empty()
            || self.proposals.len() >= MAX_PROPOSALS
            || self.proposals.contains_key(&proposal.proposal)
        {
            return Err(RoleDirectoryError::InvalidProposal);
        }
        if proposal.additions.len() + self.catalog.roles.len() > MAX_CATALOG_ROLES {
            return Err(RoleDirectoryError::Capacity);
        }
        let mut seen = BTreeSet::new();
        for definition in &proposal.additions {
            if definition.capabilities.is_empty()
                || self.catalog.roles.contains_key(&definition.role)
                || !seen.insert(definition.role.clone())
            {
                return Err(RoleDirectoryError::RoleConflict);
            }
        }
        for role in &proposal.retire_roles {
            let entry = self
                .catalog
                .roles
                .get(role)
                .ok_or(RoleDirectoryError::RoleNotFound)?;
            if entry.retired {
                return Err(RoleDirectoryError::RoleRetired);
            }
        }
        let approvals = BTreeSet::from([actor.id]);
        self.proposals.insert(
            proposal.proposal,
            StoredProposal {
                proposal: proposal.clone(),
                proposer: actor,
                approvals,
                activated_epoch: None,
            },
        );
        Ok(())
    }

    fn apply_approve(
        &mut self,
        actor: Principal,
        proposal: OperationId,
    ) -> Result<(), RoleDirectoryError> {
        if !self.is_governor(actor) {
            return Err(RoleDirectoryError::NotGovernor);
        }
        let stored = self
            .proposals
            .get_mut(&proposal)
            .ok_or(RoleDirectoryError::ProposalNotFound)?;
        if stored.activated_epoch.is_some() {
            return Err(RoleDirectoryError::ProposalAlreadyActivated);
        }
        if stored.proposal.base_epoch != self.catalog.policy.epoch {
            return Err(RoleDirectoryError::StaleEpoch {
                expected: stored.proposal.base_epoch,
                actual: self.catalog.policy.epoch,
            });
        }
        stored.approvals.insert(actor.id);
        Ok(())
    }

    fn apply_activate(
        &mut self,
        actor: Principal,
        proposal: OperationId,
    ) -> Result<(), RoleDirectoryError> {
        if !self.is_governor(actor) {
            return Err(RoleDirectoryError::NotGovernor);
        }
        let stored = self
            .proposals
            .get(&proposal)
            .cloned()
            .ok_or(RoleDirectoryError::ProposalNotFound)?;
        if stored.activated_epoch.is_some() {
            return Err(RoleDirectoryError::ProposalAlreadyActivated);
        }
        if stored.proposal.base_epoch != self.catalog.policy.epoch {
            return Err(RoleDirectoryError::StaleEpoch {
                expected: stored.proposal.base_epoch,
                actual: self.catalog.policy.epoch,
            });
        }
        if stored.approvals.len() < usize::from(self.catalog.approval_threshold) {
            return Err(RoleDirectoryError::ApprovalThreshold);
        }
        let new_epoch = self
            .catalog
            .policy
            .epoch
            .checked_add(1)
            .ok_or(RoleDirectoryError::RevisionExhausted)?;
        let next_policy = self
            .catalog
            .next_policy(&stored.proposal.additions, new_epoch)?;
        let history = self.authorization.history_snapshot();
        let mut next_authorization = AuthorizationState::new(next_policy.clone())?;
        for (history_actor, history_intent, _) in history {
            next_authorization.apply(history_actor, history_intent)?;
        }
        for role in &stored.proposal.retire_roles {
            let entry = self
                .catalog
                .roles
                .get(role)
                .ok_or(RoleDirectoryError::RoleNotFound)?;
            if entry.retired {
                return Err(RoleDirectoryError::RoleRetired);
            }
        }
        let mut next_roles = self.catalog.roles.clone();
        for definition in &stored.proposal.additions {
            next_roles.insert(
                definition.role.clone(),
                CatalogRole {
                    definition: definition.clone(),
                    retired: false,
                    introduced_epoch: new_epoch,
                    retired_epoch: None,
                },
            );
        }
        for role in &stored.proposal.retire_roles {
            let entry = next_roles
                .get_mut(role)
                .ok_or(RoleDirectoryError::RoleNotFound)?;
            entry.retired = true;
            entry.retired_epoch = Some(new_epoch);
        }
        let next_catalog = RoleCatalog {
            policy: next_policy,
            governors: self.catalog.governors.clone(),
            approval_threshold: self.catalog.approval_threshold,
            roles: next_roles,
        };
        next_catalog.validate()?;
        self.catalog = next_catalog;
        self.authorization = next_authorization;
        self.proposals
            .get_mut(&proposal)
            .expect("proposal checked above")
            .activated_epoch = Some(new_epoch);
        Ok(())
    }

    fn ensure_grant_role(&self, id: &RoleId) -> Result<(), RoleDirectoryError> {
        let role = self
            .catalog
            .roles
            .get(id)
            .ok_or(RoleDirectoryError::RoleNotFound)?;
        if role.retired {
            return Err(RoleDirectoryError::RoleRetired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::{
        AuthorizationDomain, CapabilityId, DataClass, GrantRequest, GrantScope, PrincipalKind,
        PurposeId,
    };

    fn id(value: u8) -> IdentityId {
        IdentityId([value; 32])
    }
    fn principal(value: u8) -> Principal {
        Principal {
            kind: PrincipalKind::Account,
            id: id(value),
        }
    }
    fn op(value: u8) -> OperationId {
        OperationId([value; MAX_OPERATION_ID_BYTES])
    }
    fn role(value: &str) -> RoleId {
        RoleId::new(value).unwrap()
    }
    fn cap(value: &str) -> CapabilityId {
        CapabilityId::new(value).unwrap()
    }
    fn policy() -> AuthorizationPolicy {
        let manage = cap("wrp.authz.manage");
        let read = cap("wrp.world.read");
        let roles = [(
            role("member"),
            RoleDefinition {
                role: role("member"),
                capabilities: [read.clone()].into(),
                maximum_data_class: DataClass::Community,
                delegable: true,
            },
        )]
        .into();
        AuthorizationPolicy {
            domain: AuthorizationDomain([7; 32]),
            epoch: 1,
            owner: principal(1),
            owner_capabilities: [manage.clone(), read.clone()].into(),
            registered_capabilities: [manage, read].into(),
            roles,
        }
    }
    fn directory() -> RoleDirectory {
        RoleDirectory::new(
            RoleCatalog::from_policy(policy(), [id(1), id(2), id(3)].into(), 2).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn proposal_requires_threshold_and_activation_keeps_old_definition() {
        let mut directory = directory();
        let proposal = RoleCatalogProposal {
            proposal: op(10),
            base_epoch: 1,
            additions: vec![RoleDefinition {
                role: role("builder"),
                capabilities: [cap("wrp.world.read")].into(),
                maximum_data_class: DataClass::Community,
                delegable: false,
            }],
            retire_roles: [role("member")].into(),
        };
        directory
            .apply(
                principal(1),
                RoleDirectoryIntent {
                    operation: op(1),
                    expected_epoch: 1,
                    effective_at_unix: 10,
                    command: RoleDirectoryCommand::Propose { proposal },
                },
            )
            .unwrap();
        assert_eq!(
            directory
                .apply(
                    principal(2),
                    RoleDirectoryIntent {
                        operation: op(2),
                        expected_epoch: 1,
                        effective_at_unix: 10,
                        command: RoleDirectoryCommand::Approve { proposal: op(10) },
                    },
                )
                .unwrap()
                .outcome,
            RoleDirectoryOutcome::Approved
        );
        directory
            .apply(
                principal(1),
                RoleDirectoryIntent {
                    operation: op(3),
                    expected_epoch: 1,
                    effective_at_unix: 10,
                    command: RoleDirectoryCommand::Activate { proposal: op(10) },
                },
            )
            .unwrap();
        assert_eq!(directory.catalog().policy.epoch, 2);
        assert!(directory.catalog().roles[&role("member")].retired);
        assert!(directory.catalog().roles.contains_key(&role("builder")));

        let request = AuthorizationIntent {
            operation: op(4),
            expected_revision: 0,
            effective_at_unix: 10,
            command: AuthorizationCommand::Grant(GrantRequest {
                grant_id: op(11),
                subject: principal(4),
                role: role("member"),
                scope: GrantScope::Domain,
                purposes: [PurposeId::new("wrp.world.view").unwrap()].into(),
                not_before_unix: 10,
                expires_at_unix: 0,
                maximum_budget: 0,
            }),
        };
        assert!(matches!(
            directory.apply(
                principal(1),
                RoleDirectoryIntent {
                    operation: op(4),
                    expected_epoch: 2,
                    effective_at_unix: 10,
                    command: RoleDirectoryCommand::Grant {
                        authorization: request
                    },
                }
            ),
            Err(RoleDirectoryError::RoleRetired)
        ));
    }

    #[test]
    fn governors_are_typed_and_stale_proposals_cannot_collect_approvals() {
        let mut directory = directory();
        let intent = |operation, epoch, command| RoleDirectoryIntent {
            operation: op(operation),
            expected_epoch: epoch,
            effective_at_unix: 10,
            command,
        };
        let propose = |id| RoleDirectoryCommand::Propose {
            proposal: RoleCatalogProposal {
                proposal: op(id),
                base_epoch: 1,
                additions: vec![],
                retire_roles: [role("member")].into(),
            },
        };
        for actor in [
            Principal::agent(id(1)),
            Principal::device(id(2)),
            Principal::service(id(3)),
        ] {
            let before = directory.clone();
            assert!(!directory.is_governor(actor));
            assert!(directory.apply(actor, intent(1, 1, propose(10))).is_err());
            assert_eq!(directory, before);
        }
        directory
            .apply(principal(1), intent(1, 1, propose(10)))
            .unwrap();
        directory
            .apply(principal(1), intent(2, 1, propose(11)))
            .unwrap();
        let approve = |id| RoleDirectoryCommand::Approve { proposal: op(id) };
        let before = directory.clone();
        assert_eq!(
            directory.apply(Principal::device(id(2)), intent(3, 1, approve(10))),
            Err(RoleDirectoryError::NotGovernor)
        );
        assert_eq!(directory, before);
        directory
            .apply(principal(2), intent(3, 1, approve(10)))
            .unwrap();
        directory
            .apply(
                principal(1),
                intent(4, 1, RoleDirectoryCommand::Activate { proposal: op(10) }),
            )
            .unwrap();
        let before = directory.clone();
        assert_eq!(
            directory.apply(principal(2), intent(5, 2, approve(11))),
            Err(RoleDirectoryError::StaleEpoch {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(directory, before);
    }

    #[test]
    fn catalog_rejects_mismatched_policy_role_and_hidden_retirement() {
        let mut catalog = directory().catalog().clone();
        catalog
            .roles
            .get_mut(&role("member"))
            .unwrap()
            .definition
            .delegable = false;
        assert_eq!(catalog.validate(), Err(RoleDirectoryError::InvalidCatalog));
        let mut catalog = directory().catalog().clone();
        catalog.policy.epoch = 2;
        catalog
            .roles
            .get_mut(&role("member"))
            .unwrap()
            .retired_epoch = Some(2);
        assert_eq!(catalog.validate(), Err(RoleDirectoryError::InvalidCatalog));
    }

    #[test]
    fn authorization_kind_operation_and_time_must_match_the_audit_record() {
        let mut directory = directory();
        let grant = AuthorizationIntent {
            operation: op(1),
            expected_revision: 0,
            effective_at_unix: 10,
            command: AuthorizationCommand::Grant(GrantRequest {
                grant_id: op(12),
                subject: principal(4),
                role: role("member"),
                scope: GrantScope::Domain,
                purposes: BTreeSet::new(),
                not_before_unix: 10,
                expires_at_unix: 0,
                maximum_budget: 0,
            }),
        };
        let wrap = |command| RoleDirectoryIntent {
            operation: op(1),
            expected_epoch: 1,
            effective_at_unix: 10,
            command,
        };
        for command in [
            RoleDirectoryCommand::Revoke {
                authorization: grant.clone(),
            },
            RoleDirectoryCommand::Grant {
                authorization: AuthorizationIntent {
                    operation: op(2),
                    ..grant.clone()
                },
            },
            RoleDirectoryCommand::Grant {
                authorization: AuthorizationIntent {
                    effective_at_unix: 11,
                    ..grant.clone()
                },
            },
            RoleDirectoryCommand::Grant {
                authorization: AuthorizationIntent {
                    command: AuthorizationCommand::Revoke { grant_id: op(12) },
                    ..grant.clone()
                },
            },
        ] {
            let before = directory.clone();
            assert_eq!(
                directory.apply(principal(1), wrap(command)),
                Err(RoleDirectoryError::InvalidOperation)
            );
            assert_eq!(directory, before);
        }
        directory
            .apply(
                principal(1),
                wrap(RoleDirectoryCommand::Grant {
                    authorization: grant,
                }),
            )
            .unwrap();
        let before = directory.clone();
        assert_eq!(
            directory.apply(
                principal(1),
                RoleDirectoryIntent {
                    operation: op(2),
                    expected_epoch: 1,
                    effective_at_unix: 9,
                    command: RoleDirectoryCommand::Approve { proposal: op(8) }
                }
            ),
            Err(RoleDirectoryError::Authorization(
                AuthorizationError::ClockRegression
            ))
        );
        assert_eq!(directory, before);
        let result = directory
            .apply(
                principal(1),
                RoleDirectoryIntent {
                    operation: op(2),
                    expected_epoch: 1,
                    effective_at_unix: 11,
                    command: RoleDirectoryCommand::Revoke {
                        authorization: AuthorizationIntent {
                            operation: op(2),
                            expected_revision: 1,
                            effective_at_unix: 11,
                            command: AuthorizationCommand::Revoke { grant_id: op(12) },
                        },
                    },
                },
            )
            .unwrap();
        assert_eq!(result.outcome, RoleDirectoryOutcome::Revoked);
        assert!(result.authorization.unwrap().revoked);
        assert_eq!(
            directory.grants_page(None, 1)[0].revoked_at_revision,
            Some(2)
        );
    }

    #[test]
    fn grants_are_idempotent_and_catalog_pages_are_bounded() {
        let mut directory = directory();
        let request = AuthorizationIntent {
            operation: op(9),
            expected_revision: 0,
            effective_at_unix: 10,
            command: AuthorizationCommand::Grant(GrantRequest {
                grant_id: op(12),
                subject: principal(4),
                role: role("member"),
                scope: GrantScope::Domain,
                purposes: BTreeSet::new(),
                not_before_unix: 10,
                expires_at_unix: 0,
                maximum_budget: 0,
            }),
        };
        let intent = RoleDirectoryIntent {
            operation: op(9),
            expected_epoch: 1,
            effective_at_unix: 10,
            command: RoleDirectoryCommand::Grant {
                authorization: request,
            },
        };
        let first = directory.apply(principal(1), intent.clone()).unwrap();
        let retry = directory.apply(principal(1), intent).unwrap();
        assert!(!first.replayed);
        assert!(retry.replayed);
        assert_eq!(directory.roles_page(None, false, MAX_PAGE + 1).len(), 1);
        assert_eq!(directory.grants_page(None, MAX_PAGE + 1).len(), 1);
        assert_eq!(directory.audit_page(None, MAX_PAGE + 1).len(), 1);
    }
}
