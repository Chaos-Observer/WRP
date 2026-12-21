//! Internal source-final coordinator adapter. No public user admission surface.
//! Hosts must authenticate remote evidence and atomically bind inventory/capacity.
use crate::{application::Application, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use wrp_core::{
    asset_instance::DomainId,
    transfer::{Command, Error, Receipt, Transfers},
};
use wrp_protocol::transfer_proof::{ReceiptTrustAnchor, SignedTransferReceipt};

pub const MAX_TRANSFER_STATE_BYTES: usize = 384 * 1024;
// Fixed-size contract fields bound one terminal event below 600 postcard bytes,
// including revision growth and collection length prefixes. Reserve 1024 bytes
// per pending record so new admissions cannot consume its completion space.
pub const RESERVED_TERMINAL_BYTES: usize = 1024;
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct TransferApplication;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // Keep the owned command payload explicit in the alpha application request.
pub enum Request {
    Initialize { domain: DomainId },
    Apply(Command),
}
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("internal transfer coordinator transition")
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // A receipt is the deterministic state-machine result and serialized response.
pub enum Response {
    Initialized,
    Applied(Receipt),
    Rejected(Error),
    Noop,
}
impl Application for TransferApplication {
    type Request = Request;
    type Response = Response;
    type State = Transfers;
    const PROFILE: &'static str = "wrp-transfer-coordinator-application/1";
    const REPLICATION_PROFILE: &'static str = "wrp-transfer-coordinator-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525238;
    fn apply(state: &mut Transfers, request: Request) -> Response {
        let mut candidate = state.clone();
        let response = match request {
            Request::Initialize { domain } => {
                if candidate.domain().is_some() {
                    return Response::Rejected(Error::Conflict);
                }
                candidate = Transfers::new(domain);
                Response::Initialized
            }
            Request::Apply(command) => match candidate.apply(command) {
                Ok(receipt) => Response::Applied(receipt),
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
    fn encode(state: &Transfers) -> io::Result<Vec<u8>> {
        let bytes = postcard::to_stdvec(state).map_err(|_| invalid("transfer state encoding"))?;
        if bytes.len() + state.pending_finalizations() * RESERVED_TERMINAL_BYTES
            > MAX_TRANSFER_STATE_BYTES
        {
            return Err(invalid("transfer state budget"));
        }
        Ok(bytes)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Transfers> {
        if bytes.len() > MAX_TRANSFER_STATE_BYTES {
            return Err(invalid("transfer state budget"));
        }
        let (state, rest): (Transfers, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| invalid("transfer state encoding"))?;
        if !rest.is_empty() || state.validate().is_err() || Self::encode(&state)? != bytes {
            return Err(invalid("invalid transfer history"));
        }
        Ok(state)
    }
    fn extends_history(state: &Transfers, previous: &Transfers) -> bool {
        (previous == &Transfers::default() && state.validate().is_ok())
            || state.extends_history(previous)
    }
}

impl TransferApplication {
    /// Convert a host-verified signed receipt into the only command that its
    /// phase can authorize. Bare receipts remain available to the internal
    /// deterministic adapter, while network-facing hosts should require this
    /// path and bind `expected_checkpoint` to their durable domain checkpoint.
    pub fn authenticated_command(
        proof: &SignedTransferReceipt,
        enrollment: &ReceiptTrustAnchor,
        expected_checkpoint: [u8; 32],
    ) -> Result<Request, Error> {
        proof
            .verify(enrollment, expected_checkpoint)
            .map_err(|_| Error::InvalidProof)?;
        let command = match proof.receipt.phase {
            wrp_core::transfer::Phase::Locked => Command::Prepare(proof.receipt.clone()),
            wrp_core::transfer::Phase::Prepared => Command::Export(proof.receipt.clone()),
            wrp_core::transfer::Phase::Exported => Command::Activate(proof.receipt.clone()),
            wrp_core::transfer::Phase::Aborted => Command::Release(proof.receipt.clone()),
            wrp_core::transfer::Phase::Active | wrp_core::transfer::Phase::Released => {
                return Err(Error::InvalidProof)
            }
        };
        Ok(Request::Apply(command))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_core::{
        asset_instance::AssetInstanceId,
        transfer::{Contract, Phase},
        IdentityId, OperationId,
    };
    #[test]
    fn capacity_refusal_preserves_space_for_every_accepted_terminal_and_replay() {
        for target_side in [false, true] {
            let source = DomainId([1; 32]);
            let target = DomainId([2; 32]);
            let mut state = Transfers::new(if target_side { target } else { source });
            let mut accepted = Vec::new();
            let mut refused = false;
            for index in 0_u64..1024 {
                let mut id = [0; 16];
                id[..8].copy_from_slice(&index.to_le_bytes());
                let mut asset = [0; 32];
                asset[..8].copy_from_slice(&index.to_le_bytes());
                let c = Contract {
                    transfer: OperationId(id),
                    source,
                    target,
                    asset: AssetInstanceId(asset),
                    generation: 0,
                    beneficiary: IdentityId([3; 32]),
                    terms: [4; 32],
                    source_configuration: [5; 32],
                    target_configuration: [6; 32],
                };
                let command = if target_side {
                    Command::Prepare(Receipt {
                        contract: c.clone(),
                        domain: source,
                        phase: Phase::Locked,
                        revision: index + 1,
                    })
                } else {
                    Command::Lock(c.clone())
                };
                let before = state.clone();
                match TransferApplication::apply(&mut state, Request::Apply(command.clone())) {
                    Response::Applied(receipt) => accepted.push((c, command, receipt)),
                    Response::Rejected(Error::Capacity) => {
                        assert_eq!(state, before);
                        refused = true;
                        break;
                    }
                    response => panic!("unexpected admission result {response:?}"),
                }
            }
            assert!(refused && !accepted.is_empty());
            for (index, (contract, command, original)) in accepted.iter().enumerate() {
                let terminal = if target_side {
                    let phase = if index % 2 == 0 {
                        Phase::Exported
                    } else {
                        Phase::Aborted
                    };
                    let receipt = Receipt {
                        contract: contract.clone(),
                        domain: source,
                        phase,
                        revision: 2048 + index as u64,
                    };
                    if phase == Phase::Exported {
                        Command::Activate(receipt)
                    } else {
                        Command::Release(receipt)
                    }
                } else if index % 2 == 0 {
                    Command::Export(Receipt {
                        contract: contract.clone(),
                        domain: target,
                        phase: Phase::Prepared,
                        revision: 2048 + index as u64,
                    })
                } else {
                    Command::Abort {
                        transfer: contract.transfer,
                    }
                };
                assert!(matches!(
                    TransferApplication::apply(&mut state, Request::Apply(terminal)),
                    Response::Applied(_)
                ));
                let before = state.clone();
                assert_eq!(
                    TransferApplication::apply(&mut state, Request::Apply(command.clone())),
                    Response::Applied(original.clone())
                );
                assert_eq!(state, before);
                let bytes = TransferApplication::encode(&state).unwrap();
                assert!(bytes.len() <= MAX_TRANSFER_STATE_BYTES);
            }
            assert_eq!(state.pending_finalizations(), 0);
            state.validate().unwrap();
            let bytes = TransferApplication::encode(&state).unwrap();
            assert_eq!(TransferApplication::decode_validate(&bytes).unwrap(), state);
        }
    }
    #[test]
    fn initialization_is_immutable_and_profile_and_trailing_bytes_are_checked() {
        let mut state = Transfers::default();
        assert_eq!(
            TransferApplication::apply(
                &mut state,
                Request::Initialize {
                    domain: DomainId([1; 32])
                }
            ),
            Response::Initialized
        );
        let before = state.clone();
        assert_eq!(
            TransferApplication::apply(
                &mut state,
                Request::Initialize {
                    domain: DomainId([2; 32])
                }
            ),
            Response::Rejected(Error::Conflict)
        );
        assert_eq!(state, before);
        let bytes = TransferApplication::encode(&state).unwrap();
        assert_eq!(TransferApplication::decode_validate(&bytes).unwrap(), state);
        let mut corrupt = bytes;
        corrupt.push(0);
        assert!(TransferApplication::decode_validate(&corrupt).is_err());
        let checkpoint = TransferApplication::encode_checkpoint(&state).unwrap();
        assert!(crate::accounts::Accounts::decode_checkpoint(&checkpoint).is_err());
    }

    #[test]
    fn unauthenticated_receipts_cannot_be_promoted_to_network_commands() {
        use wrp_core::{
            asset_instance::{AssetInstanceId, DomainId},
            transfer::{Contract, Phase, Receipt},
            IdentityId, OperationId,
        };
        let source = DomainId([1; 32]);
        let target = DomainId([2; 32]);
        let proof = SignedTransferReceipt {
            receipt: Receipt {
                contract: Contract {
                    transfer: OperationId([3; 16]),
                    source,
                    target,
                    asset: AssetInstanceId([4; 32]),
                    generation: 0,
                    beneficiary: IdentityId([5; 32]),
                    terms: [6; 32],
                    source_configuration: [7; 32],
                    target_configuration: [8; 32],
                },
                domain: source,
                phase: Phase::Locked,
                revision: 1,
            },
            signer_domain: source,
            checkpoint: [9; 32],
            public_key: [10; 32],
            signature: vec![11; 64],
        };
        assert_eq!(
            TransferApplication::authenticated_command(
                &proof,
                &ReceiptTrustAnchor::new(source, [7; 32], [10; 32]).unwrap(),
                [9; 32]
            ),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn enrolled_receipts_map_to_only_the_matching_remote_transition() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../specs/transfers/receipt-v1-vectors.json"
        ))
        .unwrap();
        for row in fixture["vectors"].as_array().unwrap() {
            let proof =
                SignedTransferReceipt::decode_json(&serde_json::to_vec(&row["proof"]).unwrap())
                    .unwrap();
            let e = &row["enrollment"];
            let anchor = ReceiptTrustAnchor::new(
                serde_json::from_value(e["domain"].clone()).unwrap(),
                serde_json::from_value(e["configuration"].clone()).unwrap(),
                serde_json::from_value(e["public_key"].clone()).unwrap(),
            )
            .unwrap();
            let checkpoint = serde_json::from_value(row["checkpoint"].clone()).unwrap();
            let request = TransferApplication::authenticated_command(&proof, &anchor, checkpoint);
            let r = proof.receipt.clone();
            let expected = match r.phase {
                Phase::Locked => Ok(Request::Apply(Command::Prepare(r))),
                Phase::Prepared => Ok(Request::Apply(Command::Export(r))),
                Phase::Exported => Ok(Request::Apply(Command::Activate(r))),
                Phase::Aborted => Ok(Request::Apply(Command::Release(r))),
                Phase::Active | Phase::Released => Err(Error::InvalidProof),
            };
            assert_eq!(request, expected);
        }
    }
}
