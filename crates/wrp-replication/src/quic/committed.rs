//! A quorum barrier and the corresponding applied SQLite state from a single
//! Raft handle. Callers cannot accidentally supply a different member's store.
use super::ApplicationNode;
use crate::{application::Application, io_error};
use openraft::raft::ReadPolicy;
use sha2::{Digest, Sha256};
use std::{io, time::Duration};

/// Immutable state at a successful ReadIndex, or a later applied revision.
/// The digest covers the profile-bound application checkpoint. It is not a
/// quorum certificate, proof of inclusion or portable membership assertion.
pub struct Committed<A: Application> {
    state: A::State,
    digest: [u8; 32],
}

impl<A: Application> Committed<A> {
    pub fn state(&self) -> &A::State {
        &self.state
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

pub async fn read_committed<A: Application>(node: &ApplicationNode<A>) -> io::Result<Committed<A>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        node.ensure_linearizable(ReadPolicy::ReadIndex)
            .await
            .map_err(io_error)?;
        let state = node
            .with_state_machine(|store| Box::pin(async move { store.local_state().await }))
            .await
            .map_err(io_error)??;
        if !node.is_leader() {
            return Err(io_error("leadership changed during checkpoint read"));
        }
        let digest = Sha256::digest(A::encode_checkpoint(&state)?).into();
        Ok(Committed { state, digest })
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quorum read unavailable"))?
}
