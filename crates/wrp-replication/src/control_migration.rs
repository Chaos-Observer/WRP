//! Replicated application adapter for bilateral account-control migration.
//!
//! The core state machine remains transport-neutral. This adapter gives it the
//! same crash-safe checkpoint and OpenRaft application boundary as the other
//! replicated WRP domains. Network-facing callers must first turn a signed
//! receipt into a local command with [`ControlMigrationApplication::authenticated_command`].

pub mod host;

use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    asset_instance::DomainId,
    control_migration::{Command, ControlMigration, Error, Receipt},
};
use wrp_protocol::control_migration_proof::{
    ControlReceiptTrustAnchor, SignedControlMigrationReceipt,
};

pub const MAX_CONTROL_MIGRATION_STATE_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Initialize { domain: DomainId },
    Apply(Box<Command>),
}

impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account control migration transition")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Initialized,
    Applied(Box<Receipt>),
    Rejected(Error),
    Noop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    InvalidProof,
    InvalidCommand,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct ControlMigrationApplication;

impl Application for ControlMigrationApplication {
    type Request = Request;
    type Response = Response;
    type State = ControlMigration;
    const PROFILE: &'static str = "wrp-control-migration-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-control-migration-raft-quic-alpha/2";
    const DATABASE_ID: i64 = 0x5752_5245;

    fn apply(state: &mut ControlMigration, request: Request) -> Response {
        let mut candidate = state.clone();
        let response = match request {
            Request::Initialize { domain } => {
                if domain.0 == [0; 32] || candidate != ControlMigration::default() {
                    return Response::Rejected(Error::Conflict);
                }
                candidate = ControlMigration::new(domain);
                Response::Initialized
            }
            Request::Apply(command) => match candidate.apply(*command) {
                Ok(receipt) => Response::Applied(Box::new(receipt)),
                Err(error) => return Response::Rejected(error),
            },
        };
        if Self::encode(&candidate).is_err() {
            return Response::Rejected(Error::Capacity);
        }
        *state = candidate;
        response
    }

    fn noop() -> Response {
        Response::Noop
    }

    fn encode(state: &ControlMigration) -> io::Result<Vec<u8>> {
        let bytes =
            postcard::to_stdvec(state).map_err(|_| invalid("control migration encoding"))?;
        if bytes.len() > MAX_CONTROL_MIGRATION_STATE_BYTES {
            return Err(invalid("control migration state budget"));
        }
        Ok(bytes)
    }

    fn decode_validate(bytes: &[u8]) -> io::Result<ControlMigration> {
        if bytes.len() > MAX_CONTROL_MIGRATION_STATE_BYTES {
            return Err(invalid("control migration state budget"));
        }
        let (state, rest): (ControlMigration, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| invalid("control migration encoding"))?;
        // OpenRaft persists an empty state before the first Initialize.
        // No other zero-domain value (including a populated journal) is legal.
        if !rest.is_empty()
            || (state != ControlMigration::default() && state.validate().is_err())
            || Self::encode(&state)? != bytes
        {
            return Err(invalid("invalid control migration history"));
        }
        Ok(state)
    }

    fn extends_history(state: &ControlMigration, previous: &ControlMigration) -> bool {
        (previous == &ControlMigration::default()
            && (state == previous || state.validate().is_ok()))
            || state.extends_history(previous)
    }
}

impl ControlMigrationApplication {
    /// Verify a remote signed receipt against the host's trust anchor and map
    /// it to exactly one legal local predecessor command. The anchor is never
    /// accepted from the serialized request.
    pub fn authenticated_command(
        proof: &SignedControlMigrationReceipt,
        enrollment: &ControlReceiptTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<Request, AdmissionError> {
        proof
            .verify(enrollment, expected_checkpoint)
            .map_err(|_| AdmissionError::InvalidProof)?;
        let command = match proof.receipt.phase {
            wrp_core::control_migration::Phase::Locked => Command::Accept(proof.receipt.clone()),
            wrp_core::control_migration::Phase::Accepted => {
                Command::Relinquish(proof.receipt.clone())
            }
            wrp_core::control_migration::Phase::Relinquished => {
                Command::Activate(proof.receipt.clone())
            }
            wrp_core::control_migration::Phase::Cancelled => {
                Command::Release(proof.receipt.clone())
            }
            wrp_core::control_migration::Phase::Active
            | wrp_core::control_migration::Phase::Released => {
                return Err(AdmissionError::InvalidCommand)
            }
        };
        Ok(Request::Apply(Box::new(command)))
    }

    /// Verify remote evidence and apply the one phase transition it permits.
    ///
    /// This helper is intentionally small so a QUIC/OpenRaft host can keep
    /// proof verification and state-machine admission in one call boundary.
    /// A failed proof or phase mapping cannot mutate `state`. The returned
    /// [`Response::Rejected`] remains a deterministic application result and
    /// must be persisted by the caller using its normal replication path.
    pub fn authenticated_apply(
        state: &mut ControlMigration,
        proof: &SignedControlMigrationReceipt,
        enrollment: &ControlReceiptTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<Response, AdmissionError> {
        let request = Self::authenticated_command(proof, enrollment, expected_checkpoint)?;
        Ok(Self::apply(state, request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::BTreeSet;
    use wrp_core::{
        account::AccountId,
        control_migration::{Contract, Phase},
        IdentityId, OperationId,
    };

    fn domain(byte: u8) -> DomainId {
        DomainId([byte; 32])
    }
    fn contract() -> Contract {
        Contract {
            migration: OperationId([1; 16]),
            account: AccountId([7; 32]),
            source: domain(2),
            target: domain(3),
            generation: 1,
            controllers: BTreeSet::from([IdentityId([4; 32])]),
            checkpoint: [5; 32],
            terms: [6; 32],
        }
    }

    #[test]
    fn pristine_sqlite_reopens_but_unbound_history_and_rollback_fail() {
        use crate::store::ApplicationStore;
        type App = ControlMigrationApplication;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("migration.db");
        drop(ApplicationStore::<App>::open(&db).unwrap());
        drop(ApplicationStore::<App>::open(&db).unwrap());
        let empty = ControlMigration::default();
        let canonical = App::encode(&empty).unwrap();
        assert_eq!(App::decode_validate(&canonical).unwrap(), empty);
        let mut trailing = canonical;
        trailing.push(0);
        assert!(App::decode_validate(&trailing).is_err());
        let mut initialized = ControlMigration::new(domain(2));
        initialized.apply(Command::Lock(contract())).unwrap();
        assert!(App::extends_history(&empty, &empty));
        assert!(App::extends_history(&initialized, &empty));
        assert!(!App::extends_history(&empty, &initialized));
        initialized.domain = domain(0);
        assert!(App::decode_validate(&App::encode(&initialized).unwrap()).is_err());
        assert!(!App::extends_history(&initialized, &empty));
        assert_eq!(
            App::apply(&mut initialized, Request::Initialize { domain: domain(2) }),
            Response::Rejected(Error::Conflict)
        );
    }

    #[test]
    fn replicated_application_initializes_replays_and_restores_exactly() {
        let mut state = ControlMigration::default();
        assert_eq!(
            ControlMigrationApplication::apply(
                &mut state,
                Request::Initialize { domain: domain(2) }
            ),
            Response::Initialized
        );
        let locked = match ControlMigrationApplication::apply(
            &mut state,
            Request::Apply(Box::new(Command::Lock(contract()))),
        ) {
            Response::Applied(receipt) => *receipt,
            other => panic!("unexpected response {other:?}"),
        };
        let before = state.clone();
        assert_eq!(
            ControlMigrationApplication::apply(
                &mut state,
                Request::Apply(Box::new(Command::Lock(contract()))),
            ),
            Response::Applied(Box::new(locked.clone()))
        );
        assert_eq!(state, before);
        let bytes = ControlMigrationApplication::encode(&state).unwrap();
        assert_eq!(
            ControlMigrationApplication::decode_validate(&bytes).unwrap(),
            state
        );
        assert!(
            ControlMigrationApplication::apply(
                &mut state,
                Request::Initialize { domain: domain(3) }
            ) == Response::Rejected(Error::Conflict)
        );
    }

    #[test]
    fn boxed_wire_variants_keep_the_existing_serde_representation() {
        // These test-only legacy enums intentionally retain the former
        // in-memory layout while pinning its unchanged serialized bytes.
        #[allow(clippy::large_enum_variant)]
        #[derive(Serialize)]
        enum UnboxedRequest {
            Initialize { domain: DomainId },
            Apply(Command),
        }
        #[allow(clippy::large_enum_variant)]
        #[derive(Serialize)]
        enum UnboxedResponse {
            Initialized,
            Applied(Receipt),
            Rejected(Error),
            Noop,
        }

        let command = Command::Lock(contract());
        let request = Request::Apply(Box::new(command.clone()));
        let legacy_request = UnboxedRequest::Apply(command);
        assert_eq!(
            postcard::to_stdvec(&request).unwrap(),
            postcard::to_stdvec(&legacy_request).unwrap()
        );

        let receipt = Receipt {
            contract: contract(),
            phase: Phase::Locked,
            domain: domain(2),
            revision: 1,
        };
        let response = Response::Applied(Box::new(receipt.clone()));
        let legacy_response = UnboxedResponse::Applied(receipt);
        assert_eq!(
            postcard::to_stdvec(&response).unwrap(),
            postcard::to_stdvec(&legacy_response).unwrap()
        );

        assert!(std::mem::size_of::<Request>() < std::mem::size_of::<UnboxedRequest>());
        assert!(std::mem::size_of::<Response>() < std::mem::size_of::<UnboxedResponse>());

        assert_eq!(
            postcard::to_stdvec(&UnboxedRequest::Initialize { domain: domain(3) }).unwrap(),
            postcard::to_stdvec(&Request::Initialize { domain: domain(3) }).unwrap()
        );
        let initialized_response = UnboxedResponse::Initialized;
        assert_eq!(
            postcard::to_stdvec(&initialized_response).unwrap(),
            postcard::to_stdvec(&Response::Initialized).unwrap()
        );
        let rejected = UnboxedResponse::Rejected(Error::Conflict);
        assert_eq!(
            postcard::to_stdvec(&rejected).unwrap(),
            postcard::to_stdvec(&Response::Rejected(Error::Conflict)).unwrap()
        );
        let noop = UnboxedResponse::Noop;
        assert_eq!(
            postcard::to_stdvec(&noop).unwrap(),
            postcard::to_stdvec(&Response::Noop).unwrap()
        );
    }

    #[test]
    fn signed_remote_receipt_maps_only_to_matching_next_phase() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let receipt = wrp_core::control_migration::Receipt {
            contract: contract(),
            phase: Phase::Locked,
            domain: domain(2),
            revision: 1,
        };
        let proof =
            SignedControlMigrationReceipt::sign(receipt, domain(2), [10; 32], &key).unwrap();
        let anchor = ControlReceiptTrustAnchor::new(
            domain(2),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(
            ControlMigrationApplication::authenticated_command(&proof, &anchor, [10; 32]),
            Ok(Request::Apply(Box::new(Command::Accept(
                proof.receipt.clone()
            ))))
        );
        assert_eq!(
            ControlMigrationApplication::authenticated_command(&proof, &anchor, [11; 32]),
            Err(AdmissionError::InvalidProof)
        );
        let mut active = proof;
        active.receipt.phase = Phase::Active;
        assert_eq!(
            ControlMigrationApplication::authenticated_command(&active, &anchor, [10; 32]),
            Err(AdmissionError::InvalidProof)
        );
    }

    #[test]
    fn authenticated_apply_fences_invalid_proof_before_state_mutation() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let receipt = wrp_core::control_migration::Receipt {
            contract: contract(),
            phase: Phase::Locked,
            domain: domain(2),
            revision: 1,
        };
        let proof =
            SignedControlMigrationReceipt::sign(receipt, domain(2), [10; 32], &key).unwrap();
        let anchor = ControlReceiptTrustAnchor::new(
            domain(2),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap();
        let mut state = ControlMigration::new(domain(3));
        let before = state.clone();
        assert_eq!(
            ControlMigrationApplication::authenticated_apply(&mut state, &proof, &anchor, [11; 32]),
            Err(AdmissionError::InvalidProof)
        );
        assert_eq!(state, before);
        assert!(matches!(
            ControlMigrationApplication::authenticated_apply(&mut state, &proof, &anchor, [10; 32]),
            Ok(Response::Applied(_))
        ));
    }
}
