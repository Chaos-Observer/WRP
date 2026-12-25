//! Bounded account-directory wire service.
//!
//! Transport authentication must provide the `actor` argument. The JSON request
//! never accepts an actor field, so a browser or relay cannot replace the
//! authenticated controller. This bounded profile adapter handles basic account
//! directory reads and profile changes. High-risk closure and control-epoch
//! changes are rejected here and belong to the replicated lifecycle service.
use ring::{
    digest::{digest, SHA256},
    signature::Ed25519KeyPair,
};
use serde::{Deserialize, Serialize};
use wrp_core::{
    account::AccountId,
    account_directory::{
        AccountDirectory, AccountRecord, DirectoryDecision, DirectoryError, DirectoryIntent,
    },
    asset_instance::DomainId,
    IdentityId, OperationId,
};
use wrp_protocol::{identity_document::SignedAccountDocument, Frame, MessageKind};
use zeroize::Zeroizing;

pub const PROFILE: &str = "wrp.identity.account-directory/1.0.0";
pub const MAX_INPUT: usize = 16 * 1024;
pub const MAX_OUTPUT: usize = 32 * 1024;
pub const MAX_PAGE: u16 = 256;

/// Transport adapters create this value only after authenticating a device
/// enrollment. The directory service uses it to keep one QUIC session scoped
/// to one stable account and control epoch. It does not accept these fields
/// from the JSON request body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionBinding {
    pub actor: IdentityId,
    pub account: AccountId,
    pub control_epoch: u64,
    pub enrollment: OperationId,
}

/// A checkpoint already confirmed by the account-control replication host.
/// The account-directory service never derives this value for a remote
/// publication. The host must install it after durable quorum confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableCheckpoint {
    pub revision: u64,
    pub digest: [u8; 32],
}

impl DurableCheckpoint {
    pub fn new(revision: u64, digest: [u8; 32]) -> Result<Self, ErrorCode> {
        if digest == [0; 32] {
            return Err(ErrorCode::CheckpointUnavailable);
        }
        Ok(Self { revision, digest })
    }
}

impl SessionBinding {
    pub fn new(
        actor: IdentityId,
        account: AccountId,
        control_epoch: u64,
        enrollment: OperationId,
    ) -> Result<Self, ErrorCode> {
        if actor.0 == [0; 32] || account.0 == [0; 32] || enrollment.0 == [0; 16] {
            return Err(ErrorCode::SessionBinding);
        }
        Ok(Self {
            actor,
            account,
            control_epoch,
            enrollment,
        })
    }
}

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
    Get {
        account: AccountId,
    },
    /// Return a signed public document. The checkpoint is derived from the
    /// complete local directory and the private key stays inside this adapter.
    GetSigned {
        account: AccountId,
    },
    Page {
        after: Option<AccountId>,
        limit: u16,
    },
    Apply {
        intent: DirectoryIntent,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Ready {
        profile: String,
        revision: u64,
    },
    Account {
        record: AccountRecord,
    },
    SignedAccount {
        document: SignedAccountDocument,
    },
    Page {
        revision: u64,
        records: Vec<AccountRecord>,
        next_after: Option<AccountId>,
    },
    Decision(DirectoryDecision),
    NotFound,
    Rejected {
        code: ErrorCode,
    },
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
    DocumentUnavailable,
    InvalidSigner,
    SessionBinding,
    CheckpointUnavailable,
}

impl From<DirectoryError> for ErrorCode {
    fn from(value: DirectoryError) -> Self {
        match value {
            DirectoryError::InvalidOperation => Self::InvalidRequest,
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
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| ErrorCode::InvalidRequest)?;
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
    if bytes.len() > MAX_OUTPUT {
        return Err(ErrorCode::Oversized);
    }
    Ok(bytes)
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct Service {
    directory: AccountDirectory,
    document_domain: Option<DomainId>,
    document_key_pkcs8: Option<Zeroizing<Vec<u8>>>,
    durable_checkpoint: Option<DurableCheckpoint>,
    require_durable_checkpoint: bool,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Service")
            .field("revision", &self.revision())
            .field("document_domain", &self.document_domain)
            .field("has_signer", &self.document_key_pkcs8.is_some())
            .field(
                "require_durable_checkpoint",
                &self.require_durable_checkpoint,
            )
            .finish_non_exhaustive()
    }
}

impl Service {
    /// Read-only projection used by the replicated host. The state and
    /// checkpoint are acquired from the same typed Raft barrier.
    pub(super) fn committed_view(
        snapshot: &wrp_replication::quic::Committed<wrp_replication::directory::Directories>,
    ) -> Result<Self, ErrorCode> {
        let directory = snapshot
            .state()
            .accounts()
            .ok_or(ErrorCode::CheckpointUnavailable)?;
        let mut service = Self {
            directory: directory.clone(),
            ..Self::default()
        }
        .require_durable_checkpoint();
        service.install_durable_checkpoint(directory.revision(), snapshot.digest())?;
        Ok(service)
    }

    pub fn revision(&self) -> u64 {
        self.directory.revision()
    }
    pub fn directory(&self) -> &AccountDirectory {
        &self.directory
    }

    /// Require an explicitly installed replicated checkpoint before a signed
    /// account document can be published. This is the mode a node host must
    /// use for any document that can leave the local account-control domain.
    pub fn require_durable_checkpoint(mut self) -> Self {
        self.require_durable_checkpoint = true;
        self
    }

    /// Install the checkpoint that the replication host has durably confirmed.
    /// The revision must describe the service's current directory state. A
    /// later local mutation makes the installed checkpoint unusable until the
    /// host installs the next confirmed checkpoint.
    pub fn install_durable_checkpoint(
        &mut self,
        revision: u64,
        digest: [u8; 32],
    ) -> Result<(), ErrorCode> {
        if revision != self.directory.revision() {
            return Err(ErrorCode::CheckpointUnavailable);
        }
        self.durable_checkpoint = Some(DurableCheckpoint::new(revision, digest)?);
        Ok(())
    }

    /// Configure the account-control signing key from an operator-owned key
    /// store. The key is only retained in memory by this service instance.
    /// A production host must load it from protected storage and rotate it via
    /// the account-control domain's enrollment protocol.
    pub fn with_document_signer(
        mut self,
        domain: DomainId,
        pkcs8: &[u8],
    ) -> Result<Self, ErrorCode> {
        if domain.0 == [0; 32] || Ed25519KeyPair::from_pkcs8(pkcs8).is_err() {
            return Err(ErrorCode::InvalidSigner);
        }
        self.document_domain = Some(domain);
        self.document_key_pkcs8 = Some(Zeroizing::new(pkcs8.to_vec()));
        Ok(self)
    }

    /// Hash the complete sorted directory at its current revision. This is a
    /// local checkpoint commitment, not a quorum certificate. The replicated
    /// host must replace it with its verified durable checkpoint before
    /// exposing this profile outside the local domain.
    pub fn checkpoint(&self) -> [u8; 32] {
        #[derive(Serialize)]
        struct Checkpoint<'a> {
            profile: &'static str,
            revision: u64,
            records: Vec<&'a AccountRecord>,
        }
        let bytes = serde_json::to_vec(&Checkpoint {
            profile: PROFILE,
            revision: self.directory.revision(),
            records: self.directory.records().collect(),
        })
        .expect("account directory checkpoint is serializable");
        digest(&SHA256, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA-256 length")
    }

    fn signed_account(&self, account: AccountId) -> Result<Response, ErrorCode> {
        let record = self
            .directory
            .get(account)
            .cloned()
            .ok_or(ErrorCode::AccountNotFound)?;
        let domain = self.document_domain.ok_or(ErrorCode::DocumentUnavailable)?;
        let pkcs8 = self
            .document_key_pkcs8
            .as_deref()
            .ok_or(ErrorCode::DocumentUnavailable)?;
        let checkpoint = match self.durable_checkpoint {
            Some(checkpoint) if checkpoint.revision == self.directory.revision() => {
                checkpoint.digest
            }
            Some(_) => return Err(ErrorCode::CheckpointUnavailable),
            None if self.require_durable_checkpoint => {
                return Err(ErrorCode::CheckpointUnavailable)
            }
            None => self.checkpoint(),
        };
        let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| ErrorCode::InvalidSigner)?;
        let document = SignedAccountDocument::sign(record, domain, checkpoint, &key)
            .map_err(|_| ErrorCode::InvalidSigner)?;
        Ok(Response::SignedAccount { document })
    }

    pub fn handle(&mut self, actor: IdentityId, request: Request) -> Response {
        match request {
            Request::Probe => Response::Ready {
                profile: PROFILE.to_owned(),
                revision: self.directory.revision(),
            },
            Request::Get { account } => self
                .directory
                .get(account)
                .cloned()
                .map(|record| Response::Account { record })
                .unwrap_or(Response::NotFound),
            Request::GetSigned { account } => self
                .signed_account(account)
                .unwrap_or_else(|code| Response::Rejected { code }),
            Request::Page { after, limit } => {
                if !(1..=MAX_PAGE).contains(&limit) {
                    return Response::Rejected {
                        code: ErrorCode::InvalidPage,
                    };
                }
                let page = self
                    .directory
                    .page(after, limit as usize)
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>();
                let next_after = page.last().map(|record| record.account);
                Response::Page {
                    revision: self.directory.revision(),
                    records: page,
                    next_after,
                }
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

    /// Serve a request through a session that has already been authenticated
    /// by the QUIC/TLS adapter and account-control enrollment layer. Account
    /// references in the payload must match the bound account. For writes,
    /// the expected control epoch must also match the session epoch, so a
    /// replaced or revoked device cannot continue an old session silently.
    pub fn handle_bound_session(
        &mut self,
        binding: SessionBinding,
        frame: &Frame,
    ) -> Result<Response, ErrorCode> {
        if frame.header.kind != MessageKind::Intent || frame.payload.len() > MAX_INPUT {
            return Err(ErrorCode::InvalidRequest);
        }
        let envelope = decode(&frame.payload)?;
        SessionBinding::new(
            binding.actor,
            binding.account,
            binding.control_epoch,
            binding.enrollment,
        )?;
        if frame.header.request.0 == [0; 16]
            || self
                .directory
                .get(binding.account)
                .map_or(binding.control_epoch != 0, |record| {
                    record.control_epoch != binding.control_epoch
                        || record.controller != binding.actor
                })
        {
            return Err(ErrorCode::SessionBinding);
        }
        match &envelope.request {
            Request::Get { account } | Request::GetSigned { account }
                if *account != binding.account =>
            {
                return Err(ErrorCode::SessionBinding);
            }
            Request::Get { .. } | Request::GetSigned { .. } => {}
            Request::Apply { intent } => {
                if intent.command.account() != binding.account
                    || intent.operation != frame.header.request
                {
                    return Err(ErrorCode::SessionBinding);
                }
                let epoch = intent.command.expected_control_epoch();
                if epoch != binding.control_epoch {
                    return Err(ErrorCode::SessionBinding);
                }
            }
            Request::Page { .. } => return Err(ErrorCode::SessionBinding),
            Request::Probe => {}
        }
        Ok(self.handle(binding.actor, envelope.request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use wrp_core::{account::AccountId, account_directory::DirectoryCommand, OperationId};
    use wrp_protocol::{FrameHeader, NodeId, ProtocolVersion, WorldId};

    fn id(byte: u8) -> IdentityId {
        IdentityId([byte; 32])
    }
    fn account(byte: u8) -> AccountId {
        AccountId([byte; 32])
    }
    fn operation(byte: u8) -> OperationId {
        OperationId([byte; 16])
    }
    fn domain(byte: u8) -> DomainId {
        DomainId([byte; 32])
    }
    fn binding(byte: u8, epoch: u64) -> SessionBinding {
        SessionBinding::new(id(byte), account(byte), epoch, operation(byte)).unwrap()
    }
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
        DirectoryIntent {
            operation: operation(op),
            expected_revision: revision,
            command: DirectoryCommand::Create {
                account: account(byte),
                controller: id(byte),
                display_name: format!("Account {byte}"),
            },
        }
    }

    #[test]
    fn wire_create_read_page_and_update_are_controller_bound() {
        let mut service = Service::default();
        assert_eq!(
            service.handle(id(1), Request::Probe),
            Response::Ready {
                profile: PROFILE.to_owned(),
                revision: 0
            }
        );
        assert!(matches!(
            service.handle(
                id(1),
                Request::Apply {
                    intent: create(1, 0, 1)
                }
            ),
            Response::Decision(_)
        ));
        assert!(matches!(
            service.handle(
                id(9),
                Request::Apply {
                    intent: DirectoryIntent {
                        operation: operation(2),
                        expected_revision: 1,
                        command: DirectoryCommand::Update {
                            account: account(1),
                            expected_control_epoch: 0,
                            display_name: "tamper".to_owned()
                        }
                    }
                }
            ),
            Response::Rejected {
                code: ErrorCode::NotController
            }
        ));
        let page = service.handle(
            id(9),
            Request::Page {
                after: None,
                limit: 10,
            },
        );
        assert!(
            matches!(page, Response::Page { records, next_after: Some(_), .. } if records.len() == 1)
        );
        assert_eq!(
            service.handle(
                id(1),
                Request::Apply {
                    intent: DirectoryIntent {
                        operation: operation(3),
                        expected_revision: 1,
                        command: DirectoryCommand::Close {
                            account: account(1),
                            expected_control_epoch: 0
                        }
                    }
                }
            ),
            Response::Rejected {
                code: ErrorCode::InvalidRequest
            }
        );
        assert!(matches!(
            service.handle(id(1), Request::Get { account: account(1) }),
            Response::Account { record }
                if record.status == wrp_core::account_directory::AccountStatus::Active
                    && record.control_epoch == 0
        ));
    }

    #[test]
    fn json_wire_rejects_unknown_fields_wrong_profile_and_oversized_input() {
        let mut service = Service::default();
        let valid = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Probe,
        })
        .unwrap();
        let response: Response =
            serde_json::from_slice(&service.handle_json(id(1), &valid).unwrap()).unwrap();
        assert!(matches!(response, Response::Ready { .. }));
        assert_eq!(
            decode(br#"{"profile":"wrp-account-directory/1","extra":1,"request":"Probe"}"#),
            Err(ErrorCode::InvalidRequest)
        );
        assert_eq!(
            decode(br#"{"profile":"other","request":"Probe"}"#),
            Err(ErrorCode::InvalidProfile)
        );
        assert_eq!(
            decode(&vec![b' '; MAX_INPUT + 1]),
            Err(ErrorCode::Oversized)
        );
    }

    #[test]
    fn page_limit_is_bounded_and_original_operation_is_idempotent() {
        let mut service = Service::default();
        let intent = create(7, 0, 7);
        let first = service.handle(
            id(7),
            Request::Apply {
                intent: intent.clone(),
            },
        );
        let retry = service.handle(id(7), Request::Apply { intent });
        assert!(matches!(
            first,
            Response::Decision(DirectoryDecision {
                replayed: false,
                ..
            })
        ));
        assert!(matches!(
            retry,
            Response::Decision(DirectoryDecision { replayed: true, .. })
        ));
        assert!(matches!(
            service.handle(
                id(7),
                Request::Page {
                    after: None,
                    limit: 0
                }
            ),
            Response::Rejected {
                code: ErrorCode::InvalidPage
            }
        ));
        assert!(matches!(
            service.handle(
                id(7),
                Request::Page {
                    after: None,
                    limit: MAX_PAGE + 1
                }
            ),
            Response::Rejected {
                code: ErrorCode::InvalidPage
            }
        ));
    }

    #[test]
    fn authenticated_frame_adapter_uses_session_actor_and_requires_intent_kind() {
        let mut service = Service::default();
        let payload = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Apply {
                intent: create(8, 0, 8),
            },
        })
        .unwrap();
        assert!(matches!(
            service.handle_authenticated_frame(id(8), &frame(payload)),
            Ok(Response::Decision(_))
        ));
        let mut bad = frame(
            serde_json::to_vec(&Envelope {
                profile: PROFILE.to_owned(),
                request: Request::Probe,
            })
            .unwrap(),
        );
        bad.header.kind = MessageKind::Hello;
        assert_eq!(
            service.handle_authenticated_frame(id(8), &bad),
            Err(ErrorCode::InvalidRequest)
        );
    }

    #[test]
    fn durable_checkpoint_mode_requires_host_confirmation_and_fences_stale_state() {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let mut service = Service::default()
            .with_document_signer(domain(7), key.as_ref())
            .unwrap()
            .require_durable_checkpoint();
        service.handle(
            id(7),
            Request::Apply {
                intent: create(10, 0, 7),
            },
        );
        assert_eq!(
            service.handle(
                id(99),
                Request::GetSigned {
                    account: account(7)
                },
            ),
            Response::Rejected {
                code: ErrorCode::CheckpointUnavailable,
            }
        );
        let local_digest = service.checkpoint();
        service
            .install_durable_checkpoint(service.revision(), local_digest)
            .unwrap();
        assert!(matches!(
            service.handle(
                id(99),
                Request::GetSigned {
                    account: account(7)
                },
            ),
            Response::SignedAccount { .. }
        ));
        service.handle(
            id(7),
            Request::Apply {
                intent: DirectoryIntent {
                    operation: operation(11),
                    expected_revision: 1,
                    command: wrp_core::account_directory::DirectoryCommand::Update {
                        account: account(7),
                        expected_control_epoch: 0,
                        display_name: "Changed".into(),
                    },
                },
            },
        );
        assert_eq!(
            service.handle(
                id(99),
                Request::GetSigned {
                    account: account(7)
                },
            ),
            Response::Rejected {
                code: ErrorCode::CheckpointUnavailable,
            }
        );
    }

    #[test]
    fn signed_account_read_is_bound_to_current_directory_checkpoint() {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key_pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let public_key: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
        let mut service = Service::default()
            .with_document_signer(domain(7), key.as_ref())
            .unwrap();
        service.handle(
            id(7),
            Request::Apply {
                intent: create(11, 0, 7),
            },
        );
        let Response::SignedAccount { document } = service.handle(
            id(99),
            Request::GetSigned {
                account: account(7),
            },
        ) else {
            panic!("expected signed account document");
        };
        let anchor =
            wrp_protocol::identity_document::AccountDocumentTrustAnchor::new(domain(7), public_key)
                .unwrap();
        document.verify(&anchor, service.checkpoint()).unwrap();
        let old_checkpoint = document.checkpoint;
        service.handle(
            id(7),
            Request::Apply {
                intent: DirectoryIntent {
                    operation: operation(12),
                    expected_revision: 1,
                    command: wrp_core::account_directory::DirectoryCommand::Update {
                        account: account(7),
                        expected_control_epoch: 0,
                        display_name: "Updated".into(),
                    },
                },
            },
        );
        assert_ne!(old_checkpoint, service.checkpoint());
        let Response::SignedAccount { document: next } = service.handle(
            id(99),
            Request::GetSigned {
                account: account(7),
            },
        ) else {
            panic!("expected refreshed signed account document");
        };
        assert_ne!(old_checkpoint, next.checkpoint);
        next.verify(&anchor, service.checkpoint()).unwrap();
    }

    #[test]
    fn signed_account_read_fails_closed_without_a_publisher_key() {
        let mut service = Service::default();
        service.handle(
            id(4),
            Request::Apply {
                intent: create(13, 0, 4),
            },
        );
        assert_eq!(
            service.handle(
                id(4),
                Request::GetSigned {
                    account: account(4)
                }
            ),
            Response::Rejected {
                code: ErrorCode::DocumentUnavailable
            }
        );
    }

    #[test]
    fn bound_session_fences_account_scope_and_control_epoch() {
        let mut service = Service::default();
        let valid = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Apply {
                intent: create(14, 0, 6),
            },
        })
        .unwrap();
        let mut write = frame(valid);
        assert_eq!(
            service.handle_bound_session(binding(6, 0), &write),
            Err(ErrorCode::SessionBinding)
        );
        write.header.request = operation(14);
        assert!(matches!(
            service.handle_bound_session(binding(6, 0), &write),
            Ok(Response::Decision(_))
        ));
        let read = |request| {
            frame(
                serde_json::to_vec(&Envelope {
                    profile: PROFILE.to_owned(),
                    request,
                })
                .unwrap(),
            )
        };
        assert_eq!(
            service.handle_bound_session(
                binding(6, 0),
                &read(Request::Page {
                    after: None,
                    limit: 2
                })
            ),
            Err(ErrorCode::SessionBinding)
        );
        assert_eq!(
            service.handle_bound_session(
                binding(6, 1),
                &read(Request::Get {
                    account: account(6)
                })
            ),
            Err(ErrorCode::SessionBinding)
        );
        assert_eq!(
            service.handle_bound_session(
                SessionBinding {
                    actor: id(1),
                    ..binding(6, 0)
                },
                &read(Request::Get {
                    account: account(6)
                })
            ),
            Err(ErrorCode::SessionBinding)
        );
        assert_eq!(service.revision(), 1);
        let wrong_account = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Get {
                account: account(7),
            },
        })
        .unwrap();
        assert_eq!(
            service.handle_bound_session(binding(6, 0), &frame(wrong_account)),
            Err(ErrorCode::SessionBinding)
        );
        let stale_write = serde_json::to_vec(&Envelope {
            profile: PROFILE.to_owned(),
            request: Request::Apply {
                intent: DirectoryIntent {
                    operation: operation(15),
                    expected_revision: 1,
                    command: wrp_core::account_directory::DirectoryCommand::Close {
                        account: account(6),
                        expected_control_epoch: 1,
                    },
                },
            },
        })
        .unwrap();
        let mut stale = frame(stale_write);
        stale.header.request = operation(15);
        assert_eq!(
            service.handle_bound_session(binding(6, 0), &stale),
            Err(ErrorCode::SessionBinding)
        );
    }
}
