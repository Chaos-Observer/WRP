//! Bounded account-directory wire service.
//!
//! Transport authentication must provide the `actor` argument. The JSON request
//! never accepts an actor field, so a browser or relay cannot replace the
//! authenticated controller. This module is deliberately transport-neutral and
//! can be mounted by QUIC, loopback or another WRP connection adapter.
use serde::{Deserialize, Serialize};
use wrp_protocol::{Frame, MessageKind};
use wrp_core::{
    account::AccountId,
    account_directory::{AccountDirectory, AccountRecord, DirectoryDecision, DirectoryError, DirectoryIntent},
    IdentityId,
};

pub const PROFILE: &str = "wrp.identity.account-directory/1.0.0";
pub const MAX_INPUT: usize = 16 * 1024;
pub const MAX_OUTPUT: usize = 32 * 1024;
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
    Get { account: AccountId },
    Page { after: Option<AccountId>, limit: u16 },
    Apply { intent: DirectoryIntent },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Ready { profile: String, revision: u64 },
    Account { record: AccountRecord },
    Page { revision: u64, records: Vec<AccountRecord>, next_after: Option<AccountId> },
    Decision(DirectoryDecision),
    NotFound,
    Rejected { code: ErrorCode },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    InvalidProfile,
    Oversized,
    InvalidPage,
    InvalidAccount,
    InvalidController,
    InvalidDisplayName,
    DuplicateAccount,
    AccountNotFound,
    AccountClosed,
    NotController,
    StaleRevision,
    StaleControlEpoch,
    OperationConflict,
    OperationHistoryLimit,
    AccountLimit,
    RevisionExhausted,
    EpochExhausted,
    InvariantViolation,
}

impl From<DirectoryError> for ErrorCode {
    fn from(value: DirectoryError) -> Self {
        match value {
            DirectoryError::InvalidAccount => Self::InvalidAccount,
            DirectoryError::InvalidController => Self::InvalidController,
            DirectoryError::InvalidDisplayName => Self::InvalidDisplayName,
            DirectoryError::DuplicateAccount => Self::DuplicateAccount,
            DirectoryError::AccountNotFound => Self::AccountNotFound,
            DirectoryError::AccountClosed => Self::AccountClosed,
            DirectoryError::NotController => Self::NotController,
            DirectoryError::StaleRevision { .. } => Self::StaleRevision,
            DirectoryError::StaleControlEpoch { .. } => Self::StaleControlEpoch,
            DirectoryError::OperationConflict => Self::OperationConflict,
            DirectoryError::OperationHistoryLimit => Self::OperationHistoryLimit,
            DirectoryError::AccountLimit => Self::AccountLimit,
            DirectoryError::RevisionExhausted => Self::RevisionExhausted,
            DirectoryError::EpochExhausted => Self::EpochExhausted,
            DirectoryError::InvariantViolation => Self::InvariantViolation,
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
    if serde_json::from_slice::<serde_json::Value>(bytes).map_err(|_| ErrorCode::InvalidRequest)?
        != serde_json::to_value(&envelope).map_err(|_| ErrorCode::InvalidRequest)?
    {
        return Err(ErrorCode::InvalidRequest);
    }
    Ok(envelope)
}

pub fn encode(response: &Response) -> Result<Vec<u8>, ErrorCode> {
    let bytes = serde_json::to_vec(response).map_err(|_| ErrorCode::InvalidRequest)?;
    if bytes.len() > MAX_OUTPUT { return Err(ErrorCode::Oversized); }
    Ok(bytes)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Service {
    directory: AccountDirectory,
}

impl Service {
    pub fn revision(&self) -> u64 { self.directory.revision() }
    pub fn directory(&self) -> &AccountDirectory { &self.directory }

    pub fn handle(&mut self, actor: IdentityId, request: Request) -> Response {
        match request {
            Request::Probe => Response::Ready { profile: PROFILE.to_owned(), revision: self.directory.revision() },
            Request::Get { account } => self.directory.get(account)
                .cloned().map(|record| Response::Account { record }).unwrap_or(Response::NotFound),
            Request::Page { after, limit } => {
                if !(1..=MAX_PAGE).contains(&limit) { return Response::Rejected { code: ErrorCode::InvalidPage }; }
                let page = self.directory.page(after, limit as usize).into_iter().cloned().collect::<Vec<_>>();
                let next_after = page.last().map(|record| record.account);
                Response::Page { revision: self.directory.revision(), records: page, next_after }
            }
            Request::Apply { intent } => match self.directory.apply(actor, intent) {
                Ok(decision) => Response::Decision(decision),
                Err(error) => Response::Rejected { code: error.into() },
            },
        }
    }

    pub fn handle_json(&mut self, actor: IdentityId, bytes: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let envelope = decode(bytes)?;
        encode(&self.handle(actor, envelope.request))
    }

    /// Adapter boundary for an authenticated node session. The caller must
    /// verify the frame sender against the QUIC/TLS peer and map that peer to
    /// `actor` before calling this method. The frame payload cannot replace
    /// that mapping.
    pub fn handle_authenticated_frame(
        &mut self,
        actor: IdentityId,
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
    use wrp_core::{account::AccountId, account_directory::DirectoryCommand, OperationId};
    use wrp_protocol::{FrameHeader, NodeId, ProtocolVersion, WorldId};

    fn id(byte: u8) -> IdentityId { IdentityId([byte; 32]) }
    fn account(byte: u8) -> AccountId { AccountId([byte; 32]) }
    fn operation(byte: u8) -> OperationId { OperationId([byte; 16]) }
    fn frame(payload: Vec<u8>) -> Frame {
        Frame::new(
            FrameHeader {
                protocol: ProtocolVersion::CURRENT,
                kind: MessageKind::Intent,
                request: operation(99),
                sender: NodeId([7; 32]),
                world: WorldId([8; 32]),
                hop: 0,
                ttl_seconds: 30,
            },
            payload,
        )
        .unwrap()
    }
    fn create(op: u8, revision: u64, byte: u8) -> DirectoryIntent {
        DirectoryIntent { operation: operation(op), expected_revision: revision, command: DirectoryCommand::Create { account: account(byte), controller: id(byte), display_name: format!("Account {byte}") } }
    }

    #[test]
    fn wire_create_read_page_update_and_close_are_controller_bound() {
        let mut service = Service::default();
        assert_eq!(service.handle(id(1), Request::Probe), Response::Ready { profile: PROFILE.to_owned(), revision: 0 });
        assert!(matches!(service.handle(id(1), Request::Apply { intent: create(1, 0, 1) }), Response::Decision(_)));
        assert!(matches!(service.handle(id(9), Request::Apply { intent: DirectoryIntent { operation: operation(2), expected_revision: 1, command: DirectoryCommand::Update { account: account(1), expected_control_epoch: 0, display_name: "tamper".to_owned() } } }), Response::Rejected { code: ErrorCode::NotController }));
        let page = service.handle(id(9), Request::Page { after: None, limit: 10 });
        assert!(matches!(page, Response::Page { records, next_after: Some(_), .. } if records.len() == 1));
        assert!(matches!(service.handle(id(1), Request::Apply { intent: DirectoryIntent { operation: operation(3), expected_revision: 1, command: DirectoryCommand::Close { account: account(1), expected_control_epoch: 0 } } }), Response::Decision(_)));
        assert!(matches!(service.handle(id(1), Request::Get { account: account(1) }), Response::Account { record } if record.status == wrp_core::account_directory::AccountStatus::Closed));
    }

    #[test]
    fn json_wire_rejects_unknown_fields_wrong_profile_and_oversized_input() {
        let mut service = Service::default();
        let valid = serde_json::to_vec(&Envelope { profile: PROFILE.to_owned(), request: Request::Probe }).unwrap();
        let response: Response = serde_json::from_slice(&service.handle_json(id(1), &valid).unwrap()).unwrap();
        assert!(matches!(response, Response::Ready { .. }));
        assert_eq!(decode(br#"{"profile":"wrp-account-directory/1","extra":1,"request":"Probe"}"#), Err(ErrorCode::InvalidRequest));
        assert_eq!(decode(br#"{"profile":"other","request":"Probe"}"#), Err(ErrorCode::InvalidProfile));
        assert_eq!(decode(&vec![b' '; MAX_INPUT + 1]), Err(ErrorCode::Oversized));
    }

    #[test]
    fn page_limit_is_bounded_and_original_operation_is_idempotent() {
        let mut service = Service::default();
        let intent = create(7, 0, 7);
        let first = service.handle(id(7), Request::Apply { intent: intent.clone() });
        let retry = service.handle(id(7), Request::Apply { intent });
        assert!(matches!(first, Response::Decision(DirectoryDecision { replayed: false, .. })));
        assert!(matches!(retry, Response::Decision(DirectoryDecision { replayed: true, .. })));
        assert!(matches!(service.handle(id(7), Request::Page { after: None, limit: 0 }), Response::Rejected { code: ErrorCode::InvalidPage }));
        assert!(matches!(service.handle(id(7), Request::Page { after: None, limit: MAX_PAGE + 1 }), Response::Rejected { code: ErrorCode::InvalidPage }));
    }

    #[test]
    fn authenticated_frame_adapter_uses_session_actor_and_requires_intent_kind() {
        let mut service = Service::default();
        let payload = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Apply { intent: create(8, 0, 8) },
        })
        .unwrap();
        assert!(matches!(
            service.handle_authenticated_frame(id(8), &frame(payload)),
            Ok(Response::Decision(_))
        ));
        let mut bad = frame(serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Probe,
        }).unwrap());
        bad.header.kind = MessageKind::Hello;
        assert_eq!(
            service.handle_authenticated_frame(id(8), &bad),
            Err(ErrorCode::InvalidRequest)
        );
    }
}
