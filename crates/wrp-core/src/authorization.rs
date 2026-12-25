//! Deterministic domain-scoped authorization policy and grant state.
//!
//! This module evaluates grants and their durable revocations. It does not
//! authenticate a signature, establish a domain quorum, or persist state.
//! A host must bind the authenticated principal and call `apply` only at the
//! decision boundary, then atomically persist the returned state and receipt.

use crate::{IdentityId, OperationId, MAX_OPERATION_ID_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ROLES: usize = 128;
pub const MAX_ROLE_CAPABILITIES: usize = 128;
pub const MAX_PURPOSES: usize = 32;
pub const MAX_GRANTS: usize = 65_536;
pub const MAX_OPERATIONS: usize = 131_072;
pub const MAX_IDENTIFIER_BYTES: usize = 128;
pub const MANAGE_CAPABILITY: &str = "wrp.authz.manage";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AuthorizationDomain(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ResourceId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum PrincipalKind {
    Account,
    Device,
    Agent,
    Service,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub kind: PrincipalKind,
    pub id: IdentityId,
}

impl Principal {
    pub fn account(id: IdentityId) -> Self {
        Self {
            kind: PrincipalKind::Account,
            id,
        }
    }

    pub fn device(id: IdentityId) -> Self {
        Self {
            kind: PrincipalKind::Device,
            id,
        }
    }

    pub fn agent(id: IdentityId) -> Self {
        Self {
            kind: PrincipalKind::Agent,
            id,
        }
    }

    pub fn service(id: IdentityId) -> Self {
        Self {
            kind: PrincipalKind::Service,
            id,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RoleId(String);

impl RoleId {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();
        if !valid_identifier(&value) || value.len() > MAX_IDENTIFIER_BYTES {
            return Err(AuthorizationError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RoleId {
    type Error = AuthorizationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<RoleId> for String {
    fn from(value: RoleId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CapabilityId(String);

impl CapabilityId {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();
        if !valid_identifier(&value) || value.len() > MAX_IDENTIFIER_BYTES {
            return Err(AuthorizationError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for CapabilityId {
    type Error = AuthorizationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<CapabilityId> for String {
    fn from(value: CapabilityId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PurposeId(String);

impl PurposeId {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();
        if !valid_identifier(&value) || value.len() > MAX_IDENTIFIER_BYTES {
            return Err(AuthorizationError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for PurposeId {
    type Error = AuthorizationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<PurposeId> for String {
    fn from(value: PurposeId) -> Self {
        value.0
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-' | b'_' | b'/')
        })
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum DataClass {
    Public,
    Community,
    Personal,
    Sensitive,
    Restricted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GrantScope {
    Domain,
    Resource(ResourceId),
}

impl GrantScope {
    fn contains(self, requested: Self) -> bool {
        match (self, requested) {
            (Self::Domain, _) => true,
            (Self::Resource(a), Self::Resource(b)) => a == b,
            (Self::Resource(_), Self::Domain) => false,
        }
    }

    fn matches_resource(self, resource: ResourceId) -> bool {
        match self {
            Self::Domain => true,
            Self::Resource(id) => id == resource,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDefinition {
    pub role: RoleId,
    pub capabilities: BTreeSet<CapabilityId>,
    pub maximum_data_class: DataClass,
    /// A non-owner manager may grant this role only when this flag is true.
    pub delegable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationPolicy {
    pub domain: AuthorizationDomain,
    pub epoch: u64,
    pub owner: Principal,
    pub owner_capabilities: BTreeSet<CapabilityId>,
    pub registered_capabilities: BTreeSet<CapabilityId>,
    pub roles: BTreeMap<RoleId, RoleDefinition>,
}

impl AuthorizationPolicy {
    pub fn validate(&self) -> Result<(), AuthorizationError> {
        if self.domain.0 == [0; 32]
            || self.owner.id.0 == [0; 32]
            || self.registered_capabilities.is_empty()
            || self.roles.is_empty()
            || self.roles.len() > MAX_ROLES
            || self.owner_capabilities.len() > MAX_ROLE_CAPABILITIES
            || !self
                .owner_capabilities
                .is_subset(&self.registered_capabilities)
            || !self
                .registered_capabilities
                .iter()
                .any(|cap| cap.as_str() == MANAGE_CAPABILITY)
            || self.roles.iter().any(|(key, role)| {
                key != &role.role
                    || role.capabilities.is_empty()
                    || role.capabilities.len() > MAX_ROLE_CAPABILITIES
                    || !role.capabilities.is_subset(&self.registered_capabilities)
            })
        {
            return Err(AuthorizationError::InvalidPolicy);
        }
        if !self
            .owner_capabilities
            .contains(&CapabilityId::new(MANAGE_CAPABILITY)?)
        {
            return Err(AuthorizationError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub grant_id: OperationId,
    pub subject: Principal,
    pub role: RoleId,
    pub scope: GrantScope,
    /// An empty set grants every purpose allowed by the role. Nonempty sets are exact.
    pub purposes: BTreeSet<PurposeId>,
    pub not_before_unix: u64,
    /// Zero means no expiry. The caller supplies committed time.
    pub expires_at_unix: u64,
    /// Zero means no additional budget ceiling. The host still enforces global limits.
    pub maximum_budget: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuthorizationCommand {
    Grant(GrantRequest),
    Revoke { grant_id: OperationId },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationIntent {
    pub operation: OperationId,
    pub expected_revision: u64,
    /// Trusted, monotonically nondecreasing time committed with the decision.
    pub effective_at_unix: u64,
    pub command: AuthorizationCommand,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredGrant {
    pub grant: GrantRequest,
    pub issuer: Principal,
    pub issued_revision: u64,
    pub revoked_at_revision: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationDecision {
    pub operation: OperationId,
    pub revision: u64,
    pub grant_id: OperationId,
    pub revoked: bool,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationQuery {
    pub domain: AuthorizationDomain,
    pub subject: Principal,
    pub resource: ResourceId,
    pub capability: CapabilityId,
    pub purpose: PurposeId,
    pub data_class: DataClass,
    pub effective_at_unix: u64,
    pub requested_budget: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationReceipt {
    pub domain: AuthorizationDomain,
    pub epoch: u64,
    pub revision: u64,
    pub roles: BTreeSet<RoleId>,
    pub capabilities: BTreeSet<CapabilityId>,
    pub matching_grants: BTreeSet<OperationId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuthorizationError {
    InvalidIdentifier,
    InvalidPolicy,
    InvalidGrant,
    UnknownRole,
    UnknownCapability,
    InvalidPrincipal,
    StaleRevision { expected: u64, actual: u64 },
    OperationConflict,
    GrantConflict,
    GrantNotFound,
    NotAuthorized,
    ScopeEscalation,
    CapabilityEscalation,
    RoleNotDelegable,
    PurposeNotAllowed,
    DataClassDenied,
    GrantExpired,
    BudgetExceeded,
    Capacity,
    RevisionExhausted,
    ClockRegression,
    InvalidRecoveredState,
}

impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AuthorizationError {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationState {
    policy: AuthorizationPolicy,
    revision: u64,
    last_decision_time_unix: u64,
    grants: BTreeMap<OperationId, StoredGrant>,
    operations: BTreeMap<OperationId, (Principal, AuthorizationIntent, AuthorizationDecision)>,
    history: Vec<(Principal, AuthorizationIntent, AuthorizationDecision)>,
}

impl AuthorizationState {
    pub fn new(policy: AuthorizationPolicy) -> Result<Self, AuthorizationError> {
        policy.validate()?;
        Ok(Self {
            policy,
            revision: 0,
            last_decision_time_unix: 0,
            grants: BTreeMap::new(),
            operations: BTreeMap::new(),
            history: Vec::new(),
        })
    }

    pub fn domain(&self) -> AuthorizationDomain {
        self.policy.domain
    }
    pub fn epoch(&self) -> u64 {
        self.policy.epoch
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Returns a copyable view of the policy that was active at the latest
    /// committed catalog epoch. Callers must treat it as immutable and use a
    /// domain decision to install a replacement policy.
    pub fn policy_snapshot(&self) -> AuthorizationPolicy {
        self.policy.clone()
    }
    pub fn grant(&self, id: OperationId) -> Option<&StoredGrant> {
        self.grants.get(&id)
    }

    /// Stable grant order for a bounded audit page. The cursor is an
    /// OperationId, so a reconnect does not depend on a mutable row offset.
    pub fn grants_page(
        &self,
        start_after: Option<OperationId>,
        limit: usize,
    ) -> Vec<StoredGrant> {
        let limit = limit.min(256);
        match start_after {
            Some(id) => self
                .grants
                .range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                .take(limit)
                .map(|(_, grant)| grant.clone())
                .collect(),
            None => self.grants.values().take(limit).cloned().collect(),
        }
    }

    /// Returns the committed authorization history in replay order. A domain
    /// service can use this to rebuild a new policy epoch without inventing a
    /// new decision or changing an existing grant's operation identity.
    pub fn history_snapshot(&self) -> Vec<(Principal, AuthorizationIntent, AuthorizationDecision)> {
        self.history.clone()
    }

    pub fn validate(&self) -> Result<(), AuthorizationError> {
        self.policy.validate()?;
        if self.history.len() > MAX_OPERATIONS || self.grants.len() > MAX_GRANTS {
            return Err(AuthorizationError::Capacity);
        }
        let mut rebuilt = Self::new(self.policy.clone())?;
        for (actor, intent, decision) in &self.history {
            let applied = rebuilt.apply(*actor, intent.clone())?;
            if applied != *decision {
                return Err(AuthorizationError::InvalidRecoveredState);
            }
        }
        if rebuilt != *self {
            return Err(AuthorizationError::InvalidRecoveredState);
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        actor: Principal,
        intent: AuthorizationIntent,
    ) -> Result<AuthorizationDecision, AuthorizationError> {
        if let Some((old_actor, old_intent, old_decision)) = self.operations.get(&intent.operation)
        {
            if *old_actor == actor && *old_intent == intent {
                return Ok(AuthorizationDecision {
                    replayed: true,
                    ..old_decision.clone()
                });
            }
            return Err(AuthorizationError::OperationConflict);
        }
        if intent.operation == OperationId([0; MAX_OPERATION_ID_BYTES]) || actor.id.0 == [0; 32] {
            return Err(AuthorizationError::InvalidPrincipal);
        }
        if intent.expected_revision != self.revision {
            return Err(AuthorizationError::StaleRevision {
                expected: intent.expected_revision,
                actual: self.revision,
            });
        }
        if self.history.len() >= MAX_OPERATIONS
            || (matches!(&intent.command, AuthorizationCommand::Grant(_))
                && self.grants.len() >= MAX_GRANTS)
        {
            return Err(AuthorizationError::Capacity);
        }
        if intent.effective_at_unix == 0 || intent.effective_at_unix < self.last_decision_time_unix
        {
            return Err(AuthorizationError::ClockRegression);
        }
        let now = intent.effective_at_unix;
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(AuthorizationError::RevisionExhausted)?;
        let (grant_id, revoked) = match &intent.command {
            AuthorizationCommand::Grant(request) => {
                self.validate_grant_request(actor, request, now)?;
                (request.grant_id, false)
            }
            AuthorizationCommand::Revoke { grant_id } => {
                let stored = self
                    .grants
                    .get(grant_id)
                    .ok_or(AuthorizationError::GrantNotFound)?;
                if stored.revoked_at_revision.is_some() {
                    return Err(AuthorizationError::GrantNotFound);
                }
                self.require_management(actor, stored.grant.scope, now)?;
                (*grant_id, true)
            }
        };
        if let AuthorizationCommand::Grant(request) = &intent.command {
            if self.grants.contains_key(&request.grant_id) {
                return Err(AuthorizationError::GrantConflict);
            }
        }
        let decision = AuthorizationDecision {
            operation: intent.operation,
            revision: next_revision,
            grant_id,
            revoked,
            replayed: false,
        };
        match &intent.command {
            AuthorizationCommand::Grant(request) => {
                self.grants.insert(
                    request.grant_id,
                    StoredGrant {
                        grant: request.clone(),
                        issuer: actor,
                        issued_revision: next_revision,
                        revoked_at_revision: None,
                    },
                );
            }
            AuthorizationCommand::Revoke { grant_id } => {
                self.grants
                    .get_mut(grant_id)
                    .expect("checked above")
                    .revoked_at_revision = Some(next_revision);
            }
        }
        self.revision = next_revision;
        self.last_decision_time_unix = now;
        self.history.push((actor, intent.clone(), decision.clone()));
        self.operations
            .insert(intent.operation, (actor, intent, decision.clone()));
        Ok(decision)
    }

    fn validate_grant_request(
        &self,
        actor: Principal,
        request: &GrantRequest,
        now: u64,
    ) -> Result<(), AuthorizationError> {
        if request.grant_id == OperationId([0; MAX_OPERATION_ID_BYTES])
            || request.subject.id.0 == [0; 32]
            || request.subject.id == actor.id
            || request.purposes.len() > MAX_PURPOSES
            || request.not_before_unix == 0
            || (request.expires_at_unix != 0 && request.expires_at_unix <= request.not_before_unix)
            || (request.expires_at_unix != 0 && request.expires_at_unix <= now)
        {
            return Err(AuthorizationError::InvalidGrant);
        }
        let role = self
            .policy
            .roles
            .get(&request.role)
            .ok_or(AuthorizationError::UnknownRole)?;
        if actor != self.policy.owner && !role.delegable {
            return Err(AuthorizationError::RoleNotDelegable);
        }
        if !self
            .policy
            .owner_capabilities
            .contains(&CapabilityId::new(MANAGE_CAPABILITY)?)
        {
            return Err(AuthorizationError::InvalidPolicy);
        }
        self.require_management(actor, request.scope, now)?;
        if actor != self.policy.owner {
            let held = self.capabilities_at(
                actor,
                request.scope,
                "wrp.authz.manage",
                DataClass::Public,
                now,
            );
            if !held.contains(&CapabilityId::new(MANAGE_CAPABILITY)?) {
                return Err(AuthorizationError::NotAuthorized);
            }
            if !role.capabilities.is_subset(&held) {
                return Err(AuthorizationError::CapabilityEscalation);
            }
        }
        Ok(())
    }

    fn require_management(
        &self,
        actor: Principal,
        requested_scope: GrantScope,
        now: u64,
    ) -> Result<(), AuthorizationError> {
        if actor == self.policy.owner {
            return Ok(());
        }
        let manage = CapabilityId::new(MANAGE_CAPABILITY)?;
        let active_management: Vec<_> = self
            .grants
            .values()
            .filter(|stored| {
                stored.grant.subject == actor
                    && stored.revoked_at_revision.is_none()
                    && stored.grant.not_before_unix <= now
                    && (stored.grant.expires_at_unix == 0 || now < stored.grant.expires_at_unix)
                    && (stored.grant.purposes.is_empty()
                        || stored
                            .grant
                            .purposes
                            .iter()
                            .any(|purpose| purpose.as_str() == "wrp.authz.manage"))
                    && self
                        .policy
                        .roles
                        .get(&stored.grant.role)
                        .is_some_and(|role| role.capabilities.contains(&manage))
            })
            .collect();
        if active_management
            .iter()
            .any(|stored| stored.grant.scope.contains(requested_scope))
        {
            Ok(())
        } else if active_management.is_empty() {
            Err(AuthorizationError::NotAuthorized)
        } else {
            Err(AuthorizationError::ScopeEscalation)
        }
    }

    fn capabilities_at(
        &self,
        actor: Principal,
        scope: GrantScope,
        purpose: &str,
        class: DataClass,
        now: u64,
    ) -> BTreeSet<CapabilityId> {
        let mut capabilities = BTreeSet::new();
        if actor == self.policy.owner {
            return self.policy.owner_capabilities.clone();
        }
        for stored in self.grants.values() {
            let grant = &stored.grant;
            if grant.subject != actor
                || stored.revoked_at_revision.is_some()
                || !grant.scope.contains(scope)
                || (grant.not_before_unix > now)
                || (grant.expires_at_unix != 0 && now >= grant.expires_at_unix)
                || (!grant.purposes.is_empty()
                    && !grant
                        .purposes
                        .iter()
                        .any(|allowed| allowed.as_str() == purpose))
            {
                continue;
            }
            if let Some(role) = self.policy.roles.get(&grant.role) {
                if class <= role.maximum_data_class {
                    capabilities.extend(role.capabilities.iter().cloned());
                }
            }
        }
        capabilities
    }

    pub fn authorize(
        &self,
        query: AuthorizationQuery,
    ) -> Result<AuthorizationReceipt, AuthorizationError> {
        let AuthorizationQuery {
            domain,
            subject,
            resource,
            capability,
            purpose,
            data_class,
            effective_at_unix: now_unix,
            requested_budget,
        } = query;
        if domain != self.policy.domain {
            return Err(AuthorizationError::NotAuthorized);
        }
        if subject.id.0 == [0; 32] || resource.0 == [0; 32] || now_unix == 0 {
            return Err(AuthorizationError::InvalidPrincipal);
        }
        if now_unix < self.last_decision_time_unix {
            return Err(AuthorizationError::ClockRegression);
        }
        if !self.policy.registered_capabilities.contains(&capability) {
            return Err(AuthorizationError::UnknownCapability);
        }
        if subject == self.policy.owner {
            if !self.policy.owner_capabilities.contains(&capability) {
                return Err(AuthorizationError::NotAuthorized);
            }
            return Ok(AuthorizationReceipt {
                domain,
                epoch: self.policy.epoch,
                revision: self.revision,
                roles: BTreeSet::new(),
                capabilities: self.policy.owner_capabilities.clone(),
                matching_grants: BTreeSet::new(),
            });
        }
        let mut roles = BTreeSet::new();
        let mut capabilities = BTreeSet::new();
        let mut matching_grants = BTreeSet::new();
        let mut capability_grant_found = false;
        for (id, stored) in &self.grants {
            let grant = &stored.grant;
            if grant.subject != subject
                || stored.revoked_at_revision.is_some()
                || !grant.scope.matches_resource(resource)
                || grant.not_before_unix > now_unix
                || (grant.expires_at_unix != 0 && now_unix >= grant.expires_at_unix)
                || (!grant.purposes.is_empty() && !grant.purposes.contains(&purpose))
            {
                continue;
            }
            let role = self
                .policy
                .roles
                .get(&grant.role)
                .ok_or(AuthorizationError::InvalidRecoveredState)?;
            if data_class > role.maximum_data_class {
                continue;
            }
            if role.capabilities.contains(&capability) {
                capability_grant_found = true;
                if grant.maximum_budget != 0 && requested_budget > grant.maximum_budget {
                    continue;
                }
                roles.insert(role.role.clone());
                capabilities.extend(role.capabilities.iter().cloned());
                matching_grants.insert(*id);
            }
        }
        if !capabilities.contains(&capability) {
            if capability_grant_found {
                return Err(AuthorizationError::BudgetExceeded);
            }
            return Err(AuthorizationError::NotAuthorized);
        }
        Ok(AuthorizationReceipt {
            domain,
            epoch: self.policy.epoch,
            revision: self.revision,
            roles,
            capabilities,
            matching_grants,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn principal(kind: PrincipalKind, n: u8) -> Principal {
        Principal { kind, id: id(n) }
    }
    fn op(n: u8) -> OperationId {
        OperationId([n; MAX_OPERATION_ID_BYTES])
    }
    fn domain() -> AuthorizationDomain {
        AuthorizationDomain([9; 32])
    }
    fn resource(n: u8) -> ResourceId {
        ResourceId([n; 32])
    }
    fn cap(s: &str) -> CapabilityId {
        CapabilityId::new(s).unwrap()
    }
    fn role(s: &str) -> RoleId {
        RoleId::new(s).unwrap()
    }
    fn purpose(s: &str) -> PurposeId {
        PurposeId::new(s).unwrap()
    }

    fn state() -> AuthorizationState {
        let manage = cap(MANAGE_CAPABILITY);
        let read = cap("wrp.world.read");
        let move_item = cap("wrp.world.move-item");
        let moderate = cap("wrp.community.moderate");
        let owner_caps: BTreeSet<CapabilityId> = [
            manage.clone(),
            read.clone(),
            move_item.clone(),
            moderate.clone(),
        ]
        .into();
        let registered = owner_caps.clone();
        let roles = [
            (
                role("member"),
                RoleDefinition {
                    role: role("member"),
                    capabilities: [read.clone()].into(),
                    maximum_data_class: DataClass::Community,
                    delegable: true,
                },
            ),
            (
                role("worker"),
                RoleDefinition {
                    role: role("worker"),
                    capabilities: [read.clone(), move_item.clone()].into(),
                    maximum_data_class: DataClass::Personal,
                    delegable: true,
                },
            ),
            (
                role("moderator"),
                RoleDefinition {
                    role: role("moderator"),
                    capabilities: [moderate.clone()].into(),
                    maximum_data_class: DataClass::Community,
                    delegable: true,
                },
            ),
            (
                role("administrator"),
                RoleDefinition {
                    role: role("administrator"),
                    capabilities: [manage.clone(), read.clone()].into(),
                    maximum_data_class: DataClass::Sensitive,
                    delegable: false,
                },
            ),
        ]
        .into();
        AuthorizationState::new(AuthorizationPolicy {
            domain: domain(),
            epoch: 3,
            owner: principal(PrincipalKind::Account, 1),
            owner_capabilities: owner_caps,
            registered_capabilities: registered,
            roles,
        })
        .unwrap()
    }

    struct TestGrant {
        operation: u8,
        grant_id: u8,
        subject: Principal,
        role: &'static str,
        scope: GrantScope,
        purposes: BTreeSet<PurposeId>,
        expires: u64,
        budget: u64,
    }

    fn apply_test_grant(
        state: &mut AuthorizationState,
        request: TestGrant,
    ) -> AuthorizationDecision {
        state
            .apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(request.operation),
                    expected_revision: state.revision(),
                    effective_at_unix: 10,
                    command: AuthorizationCommand::Grant(GrantRequest {
                        grant_id: op(request.grant_id),
                        subject: request.subject,
                        role: role(request.role),
                        scope: request.scope,
                        purposes: request.purposes,
                        not_before_unix: 1,
                        expires_at_unix: request.expires,
                        maximum_budget: request.budget,
                    }),
                },
            )
            .unwrap()
    }

    macro_rules! grant {
        (
            $state:expr, $operation:expr, $grant_id:expr, $subject:expr, $role:expr,
            $scope:expr, $purposes:expr, $expires:expr, $budget:expr $(,)?
        ) => {
            apply_test_grant(
                $state,
                TestGrant {
                    operation: $operation,
                    grant_id: $grant_id,
                    subject: $subject,
                    role: $role,
                    scope: $scope,
                    purposes: $purposes,
                    expires: $expires,
                    budget: $budget,
                },
            )
        };
    }

    #[test]
    fn owner_grant_and_read_produce_domain_bound_receipt() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let receipt = state
            .authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Community,
                effective_at_unix: 10,
                requested_budget: 0,
            })
            .unwrap();
        assert_eq!(receipt.domain, domain());
        assert_eq!(receipt.epoch, 3);
        assert_eq!(receipt.revision, 1);
        assert_eq!(receipt.roles, [role("member")].into());
    }

    #[test]
    fn another_domain_never_uses_this_domains_role() {
        let state = state();
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: AuthorizationDomain([8; 32]),
                subject: principal(PrincipalKind::Account, 2),
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Public,
                effective_at_unix: 10,
                requested_budget: 0
            }),
            Err(AuthorizationError::NotAuthorized)
        );
    }

    #[test]
    fn resource_scope_does_not_escape_to_sibling_resource() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Resource(resource(7)),
            BTreeSet::new(),
            0,
            0,
        );
        assert!(state
            .authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(8),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Community,
                effective_at_unix: 10,
                requested_budget: 0
            })
            .is_err());
    }

    #[test]
    fn purpose_and_data_class_are_checked() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            [purpose("wrp.world.view")].into(),
            0,
            0,
        );
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.assets.export"),
                data_class: DataClass::Community,
                effective_at_unix: 10,
                requested_budget: 0
            }),
            Err(AuthorizationError::NotAuthorized)
        );
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Sensitive,
                effective_at_unix: 10,
                requested_budget: 0
            }),
            Err(AuthorizationError::NotAuthorized)
        );
    }

    #[test]
    fn expiry_is_checked_at_every_authorization() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            BTreeSet::new(),
            20,
            0,
        );
        assert!(state
            .authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Community,
                effective_at_unix: 19,
                requested_budget: 0
            })
            .is_ok());
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Community,
                effective_at_unix: 20,
                requested_budget: 0
            }),
            Err(AuthorizationError::NotAuthorized)
        );
    }

    #[test]
    fn already_expired_grants_cannot_be_created() {
        let mut state = state();
        let request = GrantRequest {
            grant_id: op(11),
            subject: principal(PrincipalKind::Account, 2),
            role: role("member"),
            scope: GrantScope::Domain,
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 10,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(1),
                    expected_revision: 0,
                    effective_at_unix: 10,
                    command: AuthorizationCommand::Grant(request),
                },
            ),
            Err(AuthorizationError::InvalidGrant)
        );
    }

    #[test]
    fn manager_cannot_grant_capabilities_it_does_not_hold() {
        let mut state = state();
        let admin = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            admin,
            "administrator",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: principal(PrincipalKind::Account, 3),
            role: role("worker"),
            scope: GrantScope::Domain,
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                admin,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(request)
                }
            ),
            Err(AuthorizationError::CapabilityEscalation)
        );
    }

    #[test]
    fn manager_cannot_expand_resource_scope() {
        let mut state = state();
        let admin = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            admin,
            "administrator",
            GrantScope::Resource(resource(7)),
            BTreeSet::new(),
            0,
            0,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: principal(PrincipalKind::Account, 3),
            role: role("member"),
            scope: GrantScope::Resource(resource(8)),
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                admin,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(request)
                }
            ),
            Err(AuthorizationError::ScopeEscalation)
        );
    }

    #[test]
    fn non_delegable_roles_cannot_be_granted_by_administrator() {
        let mut state = state();
        let admin = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            admin,
            "administrator",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: principal(PrincipalKind::Account, 3),
            role: role("administrator"),
            scope: GrantScope::Domain,
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                admin,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(request)
                }
            ),
            Err(AuthorizationError::RoleNotDelegable)
        );
    }

    #[test]
    fn revocation_is_immediate_and_replay_is_idempotent() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let revoke = AuthorizationIntent {
            operation: op(2),
            expected_revision: 1,
            effective_at_unix: 11,
            command: AuthorizationCommand::Revoke { grant_id: op(11) },
        };
        let decision = state.apply(state.policy.owner, revoke.clone()).unwrap();
        assert!(decision.revoked);
        assert_eq!(
            state
                .authorize(AuthorizationQuery {
                    domain: domain(),
                    subject: member,
                    resource: resource(7),
                    capability: cap("wrp.world.read"),
                    purpose: purpose("wrp.world.view"),
                    data_class: DataClass::Community,
                    effective_at_unix: 10,
                    requested_budget: 0
                })
                .unwrap_err(),
            AuthorizationError::ClockRegression
        );
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.read"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Community,
                effective_at_unix: 11,
                requested_budget: 0
            }),
            Err(AuthorizationError::NotAuthorized)
        );
        assert!(state.apply(state.policy.owner, revoke).unwrap().replayed);
    }

    #[test]
    fn purpose_limited_manager_cannot_use_a_different_purpose_to_delegate() {
        let mut state = state();
        let admin = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            admin,
            "administrator",
            GrantScope::Domain,
            [purpose("wrp.world.view")].into(),
            0,
            0,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: principal(PrincipalKind::Account, 3),
            role: role("member"),
            scope: GrantScope::Domain,
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                admin,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(request),
                },
            ),
            Err(AuthorizationError::NotAuthorized)
        );
    }

    #[test]
    fn receipt_excludes_matching_grants_that_fail_the_budget_check() {
        let mut state = state();
        let worker = principal(PrincipalKind::Agent, 2);
        grant!(
            &mut state,
            1,
            11,
            worker,
            "worker",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            10,
        );
        state
            .apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(GrantRequest {
                        grant_id: op(12),
                        subject: worker,
                        role: role("worker"),
                        scope: GrantScope::Domain,
                        purposes: BTreeSet::new(),
                        not_before_unix: 1,
                        expires_at_unix: 0,
                        maximum_budget: 100,
                    }),
                },
            )
            .unwrap();
        let receipt = state
            .authorize(AuthorizationQuery {
                domain: domain(),
                subject: worker,
                resource: resource(7),
                capability: cap("wrp.world.move-item"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Personal,
                effective_at_unix: 11,
                requested_budget: 50,
            })
            .unwrap();
        assert_eq!(receipt.matching_grants, [op(12)].into());
    }

    #[test]
    fn same_operation_id_with_different_body_is_rejected() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let changed = AuthorizationIntent {
            operation: op(1),
            expected_revision: 0,
            effective_at_unix: 10,
            command: AuthorizationCommand::Revoke { grant_id: op(11) },
        };
        assert_eq!(
            state.apply(state.policy.owner, changed),
            Err(AuthorizationError::OperationConflict)
        );
    }

    #[test]
    fn stale_revision_and_unknown_capability_fail_closed() {
        let mut state = state();
        assert!(matches!(
            state.apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(1),
                    expected_revision: 2,
                    effective_at_unix: 10,
                    command: AuthorizationCommand::Revoke { grant_id: op(11) }
                }
            ),
            Err(AuthorizationError::StaleRevision { .. })
        ));
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: principal(PrincipalKind::Account, 2),
                resource: resource(7),
                capability: cap("wrp.unknown.execute"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Public,
                effective_at_unix: 10,
                requested_budget: 0
            }),
            Err(AuthorizationError::UnknownCapability)
        );
    }

    #[test]
    fn manager_authority_expires_before_later_grant() {
        let mut state = state();
        let admin = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            admin,
            "administrator",
            GrantScope::Domain,
            BTreeSet::new(),
            20,
            0,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: principal(PrincipalKind::Account, 3),
            role: role("member"),
            scope: GrantScope::Resource(resource(7)),
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 0,
        };
        assert_eq!(
            state.apply(
                admin,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 20,
                    command: AuthorizationCommand::Grant(request)
                }
            ),
            Err(AuthorizationError::NotAuthorized)
        );
    }

    #[test]
    fn overlapping_grants_do_not_add_budget_and_unlimited_grant_is_independent() {
        let mut state = state();
        let member = principal(PrincipalKind::Account, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "worker",
            GrantScope::Resource(resource(7)),
            BTreeSet::new(),
            0,
            8,
        );
        let request = GrantRequest {
            grant_id: op(12),
            subject: member,
            role: role("worker"),
            scope: GrantScope::Resource(resource(7)),
            purposes: BTreeSet::new(),
            not_before_unix: 1,
            expires_at_unix: 0,
            maximum_budget: 8,
        };
        state
            .apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Grant(request),
                },
            )
            .unwrap();
        assert_eq!(
            state.authorize(AuthorizationQuery {
                domain: domain(),
                subject: member,
                resource: resource(7),
                capability: cap("wrp.world.move-item"),
                purpose: purpose("wrp.world.view"),
                data_class: DataClass::Personal,
                effective_at_unix: 12,
                requested_budget: 9
            }),
            Err(AuthorizationError::BudgetExceeded)
        );
    }

    #[test]
    fn committed_authorization_time_cannot_regress() {
        let mut state = state();
        grant!(
            &mut state,
            1,
            11,
            principal(PrincipalKind::Account, 2),
            "member",
            GrantScope::Domain,
            BTreeSet::new(),
            0,
            0,
        );
        let intent = AuthorizationIntent {
            operation: op(2),
            expected_revision: 1,
            effective_at_unix: 9,
            command: AuthorizationCommand::Revoke { grant_id: op(11) },
        };
        assert_eq!(
            state.apply(state.policy.owner, intent),
            Err(AuthorizationError::ClockRegression)
        );
    }

    #[test]
    fn recovered_history_replays_to_same_grant_and_revocation_state() {
        let mut state = state();
        let member = principal(PrincipalKind::Agent, 2);
        grant!(
            &mut state,
            1,
            11,
            member,
            "member",
            GrantScope::Domain,
            [purpose("wrp.world.view")].into(),
            50,
            8,
        );
        state
            .apply(
                state.policy.owner,
                AuthorizationIntent {
                    operation: op(2),
                    expected_revision: 1,
                    effective_at_unix: 11,
                    command: AuthorizationCommand::Revoke { grant_id: op(11) },
                },
            )
            .unwrap();
        state.validate().unwrap();
        let mut damaged = state.clone();
        damaged.revision += 1;
        assert_eq!(
            damaged.validate(),
            Err(AuthorizationError::InvalidRecoveredState)
        );
    }
}
