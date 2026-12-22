//! In-memory index derived exclusively from accepted account events. Profiles
//! choose their own capability names, role separation and transport bindings.
use std::collections::BTreeMap;
use wrp_core::{
    account::{
        AccountCommand, AccountDecision, AccountId, AccountIntent, AccountState, DeviceId,
        DeviceStatus, RecoveryPolicy,
    },
    IdentityId, OperationId,
};
use wrp_protocol::NodeId;

pub(crate) const MAX_ACCOUNTS: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Directory {
    accounts: BTreeMap<AccountId, AccountState>,
    enrollments: BTreeMap<(AccountId, DeviceId), OperationId>,
    proposals: BTreeMap<(AccountId, OperationId), OperationId>,
}

impl Directory {
    pub fn account(&self, id: AccountId) -> Option<&AccountState> {
        self.accounts.get(&id)
    }

    pub fn register(
        &mut self,
        id: AccountId,
        controller: NodeId,
        recovery: RecoveryPolicy,
    ) -> Option<()> {
        if self.accounts.len() >= MAX_ACCOUNTS || self.accounts.contains_key(&id) {
            return None;
        }
        let state = AccountState::new(id, [IdentityId(controller.0)].into(), recovery).ok()?;
        self.accounts.insert(id, state);
        Some(())
    }

    pub fn control(
        &mut self,
        id: AccountId,
        peer: NodeId,
        intent: &AccountIntent,
    ) -> Option<AccountDecision> {
        if intent.operation.0 == [0; 16] || peer.0 == [0; 32] {
            return None;
        }
        // An approval refers only to a proposal key. Once used that key must
        // never name a different proposal, even after a cancellation.
        if let AccountCommand::ProposeRecovery { proposal } = &intent.command {
            if self
                .proposals
                .get(&(id, proposal.proposal))
                .is_some_and(|op| *op != intent.operation)
            {
                return None;
            }
        }
        let decision = self
            .accounts
            .get_mut(&id)?
            .apply(IdentityId(peer.0), intent.clone())
            .ok()?;
        // A replay of a past grant must not replace the latest enrollment key.
        if !decision.replayed {
            match &intent.command {
                AccountCommand::AddDevice { device, .. } => {
                    self.enrollments.insert((id, *device), intent.operation);
                }
                AccountCommand::ProposeRecovery { proposal } => {
                    self.proposals
                        .insert((id, proposal.proposal), intent.operation);
                }
                _ => {}
            }
        }
        Some(decision)
    }

    pub fn enrollment(&self, id: AccountId, device: DeviceId) -> Option<OperationId> {
        self.enrollments.get(&(id, device)).copied()
    }

    pub fn active_devices(&self) -> usize {
        self.accounts
            .values()
            .flat_map(|a| a.devices.values())
            .filter(|d| d.status == DeviceStatus::Active)
            .count()
    }

    /// A certificate with multiple eligible bindings cannot select one implicitly.
    pub fn access(
        &self,
        id: AccountId,
        peer: NodeId,
        now: u64,
        capability: &str,
    ) -> Option<(DeviceId, u64, OperationId)> {
        let account = self.account(id)?;
        let mut active = account.devices.keys().copied().filter(|device| {
            account
                .authorize_device(*device, peer.0, account.control_epoch, capability, now)
                .is_ok()
        });
        let device = active.next()?;
        if active.next().is_some() {
            return None;
        }
        Some((device, account.control_epoch, self.enrollment(id, device)?))
    }
}
