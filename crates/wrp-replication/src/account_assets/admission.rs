//! Authorization is replayed in log order, not cached on a network session.
use super::*;
use crate::{
    assets::{Assets, Proposal, Reply as AssetReply},
    registry::MAX_ACCOUNTS,
};
use wrp_core::{
    account::{AccountCommand, DeviceStatus},
    Command, IdentityId,
};

impl Genesis {
    pub(super) fn enrolled(&self, account: AccountId, peer: NodeId) -> bool {
        self.principals
            .binary_search_by_key(&peer, |(pin, _)| *pin)
            .is_ok_and(|i| self.principals[i].1 == account)
    }

    fn initial_directory(&self) -> Option<Directory> {
        if self.world.0 == [0; 32]
            || self.accounts.is_empty()
            || self.accounts.len() > MAX_ACCOUNTS
            || self.principals.is_empty()
            || self.principals.len() > 64
            || self.issuers.is_empty()
            || !self
                .accounts
                .windows(2)
                .all(|p| p[0].account < p[1].account)
            || !self.principals.windows(2).all(|p| p[0].0 < p[1].0)
            || !self.issuers.windows(2).all(|p| p[0] < p[1])
        {
            return None;
        }
        let mut directory = Directory::default();
        for row in &self.accounts {
            if !self.enrolled(row.account, row.controller)
                || row.recovery.members.contains(&IdentityId(row.controller.0))
                || !row
                    .recovery
                    .members
                    .iter()
                    .all(|id| self.enrolled(row.account, NodeId(id.0)))
            {
                return None;
            }
            directory.register(row.account, row.controller, row.recovery.clone())?;
        }
        if self
            .principals
            .iter()
            .any(|(pin, id)| pin.0 == [0; 32] || directory.account(*id).is_none())
            || self
                .issuers
                .iter()
                .any(|id| directory.account(*id).is_none())
        {
            return None;
        }
        Some(directory)
    }
}

impl State {
    fn control_allowed(&self, account: AccountId, peer: NodeId, command: &AccountCommand) -> bool {
        let (Some(genesis), Some(a)) = (self.genesis(), self.directory.account(account)) else {
            return false;
        };
        let actor = IdentityId(peer.0);
        let controller = a.controllers.contains(&actor);
        let guardian = a.recovery.members.contains(&actor);
        let enrolled = |id: &IdentityId| genesis.enrolled(account, NodeId(id.0));
        match command {
            AccountCommand::AddDevice {
                device,
                key,
                capabilities,
                expires_at_unix,
            } => {
                let pin = IdentityId(*key);
                controller
                    && enrolled(&pin)
                    && !a.controllers.contains(&pin)
                    && !a.recovery.members.contains(&pin)
                    && !a.devices.values().any(|d| {
                        d.device != *device && d.key == *key && d.status == DeviceStatus::Active
                    })
                    && *expires_at_unix <= 253_402_300_799
                    && capabilities
                        .iter()
                        .all(|cap| matches!(cap.as_str(), READ | ISSUE | SPEND))
            }
            AccountCommand::ProposeRecovery { proposal } => {
                (controller || guardian)
                    && proposal
                        .new_controllers
                        .is_disjoint(&proposal.new_recovery.members)
                    && proposal
                        .new_controllers
                        .iter()
                        .chain(&proposal.new_recovery.members)
                        .all(enrolled)
            }
            AccountCommand::ApproveRecovery { .. } => guardian,
            AccountCommand::CommitRecovery { .. } => controller || guardian,
            AccountCommand::RevokeDevice { .. } | AccountCommand::CancelRecovery { .. } => {
                controller
            }
        }
    }

    fn authorize_change(&self, peer: NodeId, now: u64, change: &Change) -> Result<(), Error> {
        let access = self
            .access(change.account, peer, now)
            .ok_or(Error::Forbidden)?;
        if access.grant != change.grant || change.intent.operation.0 == [0; 16] {
            return Err(Error::Forbidden);
        }
        let recipient = |to: IdentityId| self.directory.account(AccountId(to.0)).is_some();
        let allowed = match &change.intent.command {
            Command::Issue { to, .. } => access.issue && recipient(*to),
            Command::Transfer { from, to, .. } => {
                access.spend && from.0 == change.account.0 && recipient(*to)
            }
            Command::Reserve { owner, .. } | Command::Release { owner, .. } => {
                access.spend && owner.0 == change.account.0
            }
        };
        if !allowed {
            return Err(Error::Forbidden);
        }
        // The actor may have received a new grant since this key was used.
        // No new grant can replace the one attached to an accepted original.
        self.check_original(change)?;
        Ok(())
    }

    pub(super) fn check_original(&self, change: &Change) -> Result<Option<Decision>, Error> {
        let decision = self
            .ledger
            .lookup_intent(IdentityId(change.account.0), &change.intent)?;
        if decision.is_some()
            && !self
                .log
                .iter()
                .any(|e| matches!(e, Entry::Submit { change: original, .. } if original == change))
        {
            return Err(Error::KeyConflict);
        }
        Ok(decision)
    }

    pub(super) fn transition(&mut self, entry: &Entry) -> Result<Reply, Error> {
        match entry {
            Entry::Bootstrap(g) if self.log.is_empty() => {
                self.directory = g.initial_directory().ok_or(Error::Forbidden)?;
                let issuers = g.issuers.iter().map(|id| IdentityId(id.0)).collect();
                match Assets::apply(&mut self.ledger, Proposal::Initialize { issuers }) {
                    AssetReply::Initialized { replayed: false } => Ok(Reply::Ready),
                    _ => Err(Error::InvalidIssuers),
                }
            }
            Entry::Control {
                world,
                account,
                peer,
                intent,
            } if self
                .genesis()
                .is_some_and(|g| g.world == *world && g.enrolled(*account, *peer))
                && self.control_allowed(*account, *peer, &intent.command) =>
            {
                self.directory
                    .control(*account, *peer, intent)
                    .map(Reply::Controlled)
                    .ok_or(Error::Forbidden)
            }
            Entry::Submit {
                world,
                peer,
                now_unix,
                change,
            } if self.genesis().is_some_and(|g| g.world == *world) => {
                self.authorize_change(*peer, *now_unix, change)?;
                let request = Proposal::Submit {
                    actor: IdentityId(change.account.0),
                    intent: change.intent.clone(),
                };
                match Assets::apply(&mut self.ledger, request) {
                    AssetReply::Applied(decision) => {
                        if !decision.replayed {
                            self.last_accepted_unix = *now_unix;
                        }
                        Ok(Reply::Applied(decision))
                    }
                    AssetReply::Rejected(e) => Err(e),
                    _ => Err(Error::InvariantViolation),
                }
            }
            _ => Err(Error::Forbidden),
        }
    }
}
