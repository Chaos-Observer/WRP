//! Bounded JSON service for a domain role directory.
//!
//! The authenticated principal is supplied by the connection/session layer.
//! It is intentionally absent from [`Request`], so a portal or relay cannot
//! replace the actor by editing a payload. Durable signatures, quorum proofs
//! and transport framing remain responsibilities of the node adapter.

use serde::{Deserialize, Serialize};
use wrp_protocol::{Frame, MessageKind};
use wrp_core::{
    authorization::{Principal, StoredGrant},
    role_directory::{
        CatalogRole, RoleCatalogProposal, RoleDirectory, RoleDirectoryAudit,
        RoleDirectoryDecision, RoleDirectoryError, RoleDirectoryIntent,
    },
    IdentityId,
};

pub const PROFILE: &str = "wrp.identity.role-directory/1.0.0";
pub const MAX_INPUT: usize = 32 * 1024;
pub const MAX_OUTPUT: usize = 64 * 1024;
pub const MAX_PAGE: u16 = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub profile: String,
    pub request: Request,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Probe,
    Roles {
        after: Option<String>,
        include_retired: bool,
        limit: u16,
    },
    Grants {
        after: Option<[u8; 16]>,
        limit: u16,
    },
    Audit {
        after: Option<u64>,
        limit: u16,
    },
    Proposal {
        proposal: [u8; 16],
    },
    Apply {
        intent: RoleDirectoryIntent,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Ready {
        profile: String,
        domain: [u8; 32],
        epoch: u64,
        authorization_revision: u64,
    },
    Roles {
        epoch: u64,
        records: Vec<CatalogRole>,
        next_after: Option<String>,
    },
    Grants {
        epoch: u64,
        authorization_revision: u64,
        records: Vec<StoredGrant>,
        next_after: Option<[u8; 16]>,
    },
    Audit {
        epoch: u64,
        records: Vec<RoleDirectoryAudit>,
        next_after: Option<u64>,
    },
    Proposal {
        epoch: u64,
        proposal: Option<RoleCatalogProposal>,
    },
    Decision(RoleDirectoryDecision),
    Rejected { code: ErrorCode },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    InvalidProfile,
    Oversized,
    InvalidPage,
    InvalidRole,
    NotFound,
    InvalidOperation,
    InvalidCatalog,
    InvalidProposal,
    StaleEpoch,
    ProposalConflict,
    ProposalAlreadyActivated,
    RoleConflict,
    RoleNotFound,
    RoleRetired,
    NotGovernor,
    ApprovalThreshold,
    Capacity,
    RevisionExhausted,
    Authorization,
}

impl From<RoleDirectoryError> for ErrorCode {
    fn from(value: RoleDirectoryError) -> Self {
        match value {
            RoleDirectoryError::InvalidOperation => Self::InvalidOperation,
            RoleDirectoryError::InvalidCatalog => Self::InvalidCatalog,
            RoleDirectoryError::InvalidProposal => Self::InvalidProposal,
            RoleDirectoryError::StaleEpoch { .. } => Self::StaleEpoch,
            RoleDirectoryError::ProposalConflict => Self::ProposalConflict,
            RoleDirectoryError::ProposalNotFound => Self::NotFound,
            RoleDirectoryError::ProposalAlreadyActivated => Self::ProposalAlreadyActivated,
            RoleDirectoryError::RoleConflict => Self::RoleConflict,
            RoleDirectoryError::RoleNotFound => Self::RoleNotFound,
            RoleDirectoryError::RoleRetired => Self::RoleRetired,
            RoleDirectoryError::NotGovernor => Self::NotGovernor,
            RoleDirectoryError::ApprovalThreshold => Self::ApprovalThreshold,
            RoleDirectoryError::Capacity => Self::Capacity,
            RoleDirectoryError::RevisionExhausted => Self::RevisionExhausted,
            RoleDirectoryError::Authorization(_) => Self::Authorization,
        }
    }
}

pub fn decode(bytes: &[u8]) -> Result<Envelope, ErrorCode> {
    if bytes.len() > MAX_INPUT {
        return Err(ErrorCode::Oversized);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| ErrorCode::InvalidRequest)?;
    if envelope.profile != PROFILE {
        return Err(ErrorCode::InvalidProfile);
    }
    let original: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| ErrorCode::InvalidRequest)?;
    let canonical = serde_json::to_value(&envelope).map_err(|_| ErrorCode::InvalidRequest)?;
    if original != canonical {
        return Err(ErrorCode::InvalidRequest);
    }
    Ok(envelope)
}

pub fn encode(response: &Response) -> Result<Vec<u8>, ErrorCode> {
    let bytes = serde_json::to_vec(response).map_err(|_| ErrorCode::InvalidRequest)?;
    if bytes.len() > MAX_OUTPUT {
        return Err(ErrorCode::Oversized);
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Service {
    directory: RoleDirectory,
}

impl Service {
    pub fn new(directory: RoleDirectory) -> Self {
        Self { directory }
    }

    pub fn directory(&self) -> &RoleDirectory {
        &self.directory
    }

    pub fn into_directory(self) -> RoleDirectory {
        self.directory
    }

    pub fn handle(&mut self, actor: Principal, request: Request) -> Response {
        match request {
            Request::Probe => Response::Ready {
                profile: PROFILE.to_owned(),
                domain: self.directory.catalog().policy.domain.0,
                epoch: self.directory.catalog().policy.epoch,
                authorization_revision: self.directory.authorization().revision(),
            },
            Request::Roles {
                after,
                include_retired,
                limit,
            } => {
                if !(1..=MAX_PAGE).contains(&limit) {
                    return Response::Rejected { code: ErrorCode::InvalidPage };
                }
                let after = match after {
                    Some(value) => match wrp_core::authorization::RoleId::new(value) {
                        Ok(role) => Some(role),
                        Err(_) => return Response::Rejected { code: ErrorCode::InvalidRole },
                    },
                    None => None,
                };
                let records = self
                    .directory
                    .roles_page(after, include_retired, limit as usize);
                let next_after = records
                    .last()
                    .map(|record| record.definition.role.as_str().to_owned());
                Response::Roles {
                    epoch: self.directory.catalog().policy.epoch,
                    records,
                    next_after,
                }
            }
            Request::Grants { after, limit } => {
                if !self.directory.is_governor(actor) {
                    return Response::Rejected { code: ErrorCode::NotGovernor };
                }
                if !(1..=MAX_PAGE).contains(&limit) {
                    return Response::Rejected { code: ErrorCode::InvalidPage };
                }
                let after = after.map(wrp_core::OperationId);
                let records = self.directory.grants_page(after, limit as usize);
                let next_after = records.last().map(|record| record.grant.grant_id.0);
                Response::Grants {
                    epoch: self.directory.catalog().policy.epoch,
                    authorization_revision: self.directory.authorization().revision(),
                    records,
                    next_after,
                }
            }
            Request::Audit { after, limit } => {
                if !self.directory.is_governor(actor) {
                    return Response::Rejected { code: ErrorCode::NotGovernor };
                }
                if !(1..=MAX_PAGE).contains(&limit) {
                    return Response::Rejected { code: ErrorCode::InvalidPage };
                }
                let records = self.directory.audit_page(after, limit as usize);
                let next_after = records.last().map(|record| record.sequence);
                Response::Audit {
                    epoch: self.directory.catalog().policy.epoch,
                    records,
                    next_after,
                }
            }
            Request::Proposal { proposal } => {
                if !self.directory.is_governor(actor) {
                    return Response::Rejected { code: ErrorCode::NotGovernor };
                }
                let proposal = self.directory.proposal(wrp_core::OperationId(proposal)).cloned();
                Response::Proposal {
                    epoch: self.directory.catalog().policy.epoch,
                    proposal,
                }
            }
            Request::Apply { intent } => match self.directory.apply(actor, intent) {
                Ok(decision) => Response::Decision(decision),
                Err(error) => Response::Rejected { code: error.into() },
            },
        }
    }

    pub fn handle_json(
        &mut self,
        actor: IdentityId,
        request: &[u8],
    ) -> Result<Vec<u8>, ErrorCode> {
        self.handle_json_principal(Principal::account(actor), request)
    }

    /// Mount point for a transport/session adapter that already authenticated
    /// an account, device, agent or service principal. The principal is never
    /// decoded from the JSON body.
    pub fn handle_json_principal(
        &mut self,
        actor: Principal,
        request: &[u8],
    ) -> Result<Vec<u8>, ErrorCode> {
        let envelope = decode(request)?;
        encode(&self.handle(actor, envelope.request))
    }

    /// Adapter boundary for an authenticated node session. The caller must
    /// verify the frame sender against the transport peer and resolve the
    /// authenticated account/device/agent/service principal before invoking
    /// this method. A request body never supplies the principal.
    pub fn handle_authenticated_frame(
        &mut self,
        actor: Principal,
        frame: &Frame,
    ) -> Result<Response, ErrorCode> {
        if frame.header.kind != MessageKind::Intent || frame.payload.len() > MAX_INPUT {
            return Err(ErrorCode::InvalidRequest);
        }
        let envelope = decode(&frame.payload)?;
        Ok(self.handle(actor, envelope.request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::authorization::{
        AuthorizationDomain, AuthorizationPolicy, CapabilityId, DataClass, PrincipalKind,
        RoleDefinition, RoleId,
    };
    use wrp_core::role_directory::RoleCatalog;
    use wrp_protocol::{FrameHeader, NodeId, ProtocolVersion, WorldId};

    fn id(value: u8) -> IdentityId {
        IdentityId([value; 32])
    }
    fn directory() -> RoleDirectory {
        let manage = CapabilityId::new("wrp.authz.manage").unwrap();
        let read = CapabilityId::new("wrp.world.read").unwrap();
        let owner = Principal {
            kind: PrincipalKind::Account,
            id: id(1),
        };
        let role = RoleId::new("member").unwrap();
        RoleDirectory::new(
            RoleCatalog::from_policy(
                AuthorizationPolicy {
                    domain: AuthorizationDomain([7; 32]),
                    epoch: 1,
                    owner,
                    owner_capabilities: [manage.clone(), read.clone()].into(),
                    registered_capabilities: [manage, read.clone()].into(),
                    roles: [(
                        role.clone(),
                        RoleDefinition {
                            role,
                            capabilities: [read].into(),
                            maximum_data_class: DataClass::Community,
                            delegable: true,
                        },
                    )]
                    .into(),
                },
                [id(1)].into(),
                1,
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn frame(payload: Vec<u8>) -> Frame {
        Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: wrp_core::OperationId([9; 16]),
                sender: NodeId([7; 32]),
                world: WorldId([8; 32]),
                hop: 0,
                ttl_seconds: 30,
            },
            payload,
        )
        .unwrap()
    }

    #[test]
    fn bounded_probe_and_pages_are_available_without_actor_in_payload() {
        let mut service = Service::new(directory());
        let response = service.handle(Principal::account(id(9)), Request::Probe);
        assert!(matches!(response, Response::Ready { epoch: 1, .. }));
        assert!(matches!(
            service.handle(
                Principal::account(id(9)),
                Request::Roles {
                    after: None,
                    include_retired: false,
                    limit: 1,
                }
            ),
            Response::Roles { records, .. } if records.len() == 1
        ));
    }

    #[test]
    fn json_rejects_unknown_fields_wrong_profile_and_page_overflow() {
        let mut service = Service::new(directory());
        let valid = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Probe,
        })
        .unwrap();
        assert!(decode(&valid).is_ok());
        assert_eq!(
            decode(br#"{"profile":"wrp-role-directory/1","extra":1,"request":"Probe"}"#),
            Err(ErrorCode::InvalidRequest)
        );
        assert_eq!(
            decode(br#"{"profile":"other","request":"Probe"}"#),
            Err(ErrorCode::InvalidProfile)
        );
        assert!(matches!(
            service.handle(Principal::account(id(1)), Request::Audit { after: None, limit: 0 }),
            Response::Rejected { code: ErrorCode::InvalidPage }
        ));
        assert!(matches!(
            service.handle(
                Principal::account(id(9)),
                Request::Audit { after: None, limit: 1 },
            ),
            Response::Rejected { code: ErrorCode::NotGovernor }
        ));
    }

    #[test]
    fn authenticated_frame_adapter_rejects_non_intent_before_decoding() {
        let mut service = Service::new(directory());
        let mut frame = frame(serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Probe,
        }).unwrap());
        frame.header.kind = MessageKind::Decision;
        assert_eq!(
            service.handle_authenticated_frame(Principal::account(id(1)), &frame),
            Err(ErrorCode::InvalidRequest)
        );
    }
}
