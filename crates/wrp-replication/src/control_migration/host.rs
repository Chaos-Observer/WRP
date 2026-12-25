//! Trusted operator API for one control-domain replica group. The caller
//! authenticates local controllers and selects policy, keys and checkpoints.
//! Only the bounded receipt body is supplied by the other domain.
use super::{ControlMigrationApplication as App, Request, Response};
use crate::quic::{read_committed, ApplicationNode};
use ring::signature::Ed25519KeyPair;
use std::time::Duration;
use wrp_core::{
    asset_instance::DomainId,
    control_migration::{Command, Contract},
    OperationId,
};
use wrp_protocol::control_migration_proof::{
    ControlReceiptTrustAnchor, SignedControlMigrationReceipt,
    MAX_CONTROL_MIGRATION_RECEIPT_JSON_BYTES,
};

/// At most 32 controllers even at worst-case JSON byte-array expansion.
/// The local limit ensures a new lock can be exported through the 8 KiB profile.
pub const MAX_HOST_CONTROLLERS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostError {
    Policy,
    Proof,
    Missing,
    LocalTombstone,
    Unavailable,
    /// The write may have committed. Re-read its operation or replay exactly.
    Unknown,
}

/// Not deserializable. The trust anchor, approved terms and independent
/// checkpoint must come from local policy, never from the receipt body.
pub struct RemotePermit<'a> {
    pub enrollment: &'a ControlReceiptTrustAnchor,
    pub contract: &'a Contract,
    pub checkpoint: [u8; 32],
}

pub struct MigrationHost<'a> {
    node: &'a ApplicationNode<App>,
    domain: DomainId,
    signer: &'a Ed25519KeyPair,
}

impl<'a> MigrationHost<'a> {
    pub fn new(
        node: &'a ApplicationNode<App>,
        domain: DomainId,
        signer: &'a Ed25519KeyPair,
    ) -> Result<Self, HostError> {
        if domain.0 == [0; 32] {
            return Err(HostError::Policy);
        }
        Ok(Self {
            node,
            domain,
            signer,
        })
    }

    /// Bootstrap only. A second initialization is a replicated conflict.
    pub async fn initialize(&self) -> Result<Response, HostError> {
        self.write(Request::Initialize {
            domain: self.domain,
        })
        .await
    }

    /// Local controller authorization and account epoch fencing precede this call.
    pub async fn lock_authorized(&self, contract: Contract) -> Result<Response, HostError> {
        if contract.source != self.domain || contract.controllers.len() > MAX_HOST_CONTROLLERS {
            return Err(HostError::Policy);
        }
        self.write(Request::Apply(Box::new(Command::Lock(contract))))
            .await
    }

    pub async fn cancel_authorized(&self, migration: OperationId) -> Result<Response, HostError> {
        // Cancel carries no domain on the wire. Check the actual, immutable
        // domain before submission so a misrouted host cannot cancel a lock.
        let observed = read_committed(self.node)
            .await
            .map_err(|_| HostError::Unavailable)?;
        if observed.state().domain != self.domain {
            return Err(HostError::Policy);
        }
        self.write(Request::Apply(Box::new(Command::Cancel { migration })))
            .await
    }

    /// Fail before Raft admission on invalid evidence. A valid command may
    /// still lose a race to another committed command (notably cancellation).
    pub async fn receive(
        &self,
        body: &[u8],
        permit: RemotePermit<'_>,
    ) -> Result<Response, HostError> {
        let proof =
            SignedControlMigrationReceipt::decode_json(body).map_err(|_| HostError::Proof)?;
        if &proof.receipt.contract != permit.contract
            || permit.contract.controllers.len() > MAX_HOST_CONTROLLERS
            || proof.signer_domain == self.domain
            || (permit.contract.source != self.domain && permit.contract.target != self.domain)
        {
            return Err(HostError::Policy);
        }
        let request = App::authenticated_command(&proof, permit.enrollment, permit.checkpoint)
            .map_err(|_| HostError::Proof)?;
        self.write(request).await
    }

    /// Only attest to the current phase in a quorum-confirmed state. Never
    /// sign an earlier receipt returned by replay or a caller-provided digest.
    pub async fn publish(&self, migration: OperationId) -> Result<Vec<u8>, HostError> {
        let observed = read_committed(self.node)
            .await
            .map_err(|_| HostError::Unavailable)?;
        if observed.state().domain != self.domain {
            return Err(HostError::Policy);
        }
        let receipt = observed.state().get(migration).ok_or(HostError::Missing)?;
        if receipt.phase == wrp_core::control_migration::Phase::Released {
            return Err(HostError::LocalTombstone);
        }
        let signed = SignedControlMigrationReceipt::sign(
            receipt.clone(),
            self.domain,
            observed.digest(),
            self.signer,
        )
        .map_err(|_| HostError::Proof)?;
        let bytes = serde_json::to_vec(&signed).map_err(|_| HostError::Proof)?;
        if bytes.len() > MAX_CONTROL_MIGRATION_RECEIPT_JSON_BYTES {
            return Err(HostError::Proof);
        }
        Ok(bytes)
    }

    async fn write(&self, request: Request) -> Result<Response, HostError> {
        tokio::time::timeout(Duration::from_secs(5), self.node.client_write(request))
            .await
            .map_err(|_| HostError::Unknown)?
            .map(|reply| reply.data)
            .map_err(|_| HostError::Unknown)
    }
}
