use super::*;

impl Genesis {
    pub(super) fn directory(&self) -> Result<Directory> {
        if self.channel.domain == [0; 32]
            || self.channel.room == [0; 16]
            || self.accounts.is_empty()
            || self.accounts.len() > MAX_DEVICES
            || !(2..=MAX_DEVICES).contains(&self.pins.len())
            || !self.pins.windows(2).all(|p| p[0].device < p[1].device)
            || !self
                .accounts
                .windows(2)
                .all(|p| p[0].account < p[1].account)
        {
            return Err(Rejection::Invalid);
        }
        let mut directory = Directory::default();
        let mut peers = BTreeSet::new();
        for row in &self.accounts {
            if !peers.insert(row.controller.0)
                || !self.pins.iter().any(|p| p.account == row.account)
                || row.recovery.members.iter().any(|g| !peers.insert(g.0))
            {
                return Err(Rejection::Invalid);
            }
            directory
                .register(row.account, row.controller, row.recovery.clone())
                .ok_or(Rejection::Invalid)?;
        }
        for pin in &self.pins {
            if !peers.insert(pin.peer.0)
                || pin.peer.0 == [0; 32]
                || pin.device.0 == [0; 32]
                || directory.account(pin.account).is_none()
            {
                return Err(Rejection::Invalid);
            }
        }
        self.pin(self.channel.controller)?;
        Ok(directory)
    }

    fn pin(&self, device: DeviceId) -> Result<&Pin> {
        self.pins
            .iter()
            .find(|p| p.device == device)
            .ok_or(Rejection::Forbidden)
    }
}

impl State {
    fn configuration(&self) -> Result<&Genesis> {
        self.genesis().ok_or(Rejection::Invalid)
    }

    pub(super) fn grant(&self, peer: NodeId, now: u64) -> Result<DeviceGrant> {
        if now < self.clock {
            return Err(Rejection::Clock);
        }
        let pin = self
            .configuration()?
            .pins
            .iter()
            .find(|p| p.peer == peer)
            .ok_or(Rejection::Forbidden)?;
        let account = self
            .directory
            .account(pin.account)
            .ok_or(Rejection::Forbidden)?;
        DeviceGrant::from_committed(account, pin.device, now).map_err(|_| Rejection::Forbidden)
    }

    fn controller(&self, peer: NodeId, account: AccountId) -> Result<()> {
        if !self
            .configuration()?
            .accounts
            .iter()
            .any(|a| a.account == account && a.controller == peer)
        {
            return Err(Rejection::Forbidden);
        }
        Ok(())
    }

    fn aligned(&self, peer: NodeId, now: u64, change: &Change) -> Result<()> {
        match &change.action {
            Action::Control { account, .. } if change.enrollment.is_none() => {
                self.controller(peer, *account)
            }
            Action::Control { .. } => Err(Rejection::Forbidden),
            _ if Some(self.grant(peer, now)?.enrollment()) == change.enrollment => Ok(()),
            _ => Err(Rejection::Forbidden),
        }
    }

    /// Recovery returns a receipt only for the exact action, peer and enrollment.
    pub fn resolve(&self, peer: NodeId, now: u64, original: &Change) -> Result<Option<Reply>> {
        if now < self.clock {
            return Err(Rejection::Clock);
        }
        self.aligned(peer, now, original)?;
        let Some(&index) = self.decisions.get(&(peer, original.operation)) else {
            return Ok(None);
        };
        match self.log.get(index) {
            Some(Entry::Commit { change, .. }) if change.as_ref() == original => {
                Ok(Some(Reply::Accepted {
                    sequence: index as u32,
                    replayed: true,
                }))
            }
            _ => Err(Rejection::Conflict),
        }
    }

    /// Consent always names the precise incarnation of every participating device.
    fn proposed(&self, epoch: u32, members: &[Member], now: u64) -> Result<Roster> {
        if self.active.as_ref().map_or(0, Roster::epoch).checked_add(1) != Some(epoch) {
            return Err(Rejection::Epoch);
        }
        if !(2..=MAX_DEVICES).contains(&members.len())
            || !members.windows(2).all(|m| m[0].device < m[1].device)
        {
            return Err(Rejection::Invalid);
        }
        let g = self.configuration()?;
        let mut selected = Vec::new();
        for member in members {
            let pin = g.pin(member.device)?;
            let state = self
                .directory
                .account(pin.account)
                .ok_or(Rejection::Invalid)?;
            if state.active_enrollment(member.device) != Some(member.enrollment) {
                return Err(Rejection::Forbidden);
            }
            selected.push((state, member.device));
        }
        let next = Roster::from_committed(g.channel, epoch, &selected, now)
            .map_err(|_| Rejection::Forbidden)?;
        if let Some(previous) = &self.active {
            previous.successor(&next).map_err(|_| Rejection::Epoch)?;
        }
        Ok(next)
    }

    pub(super) fn current(&self, peer: NodeId, now: u64) -> Result<(&Roster, DeviceGrant)> {
        let local = self.grant(peer, now)?;
        let active = self.active.as_ref().ok_or(Rejection::Epoch)?;
        if active.device(local.device()).ok() != Some(local) {
            return Err(Rejection::Forbidden);
        }
        for member in active.members() {
            if self.withdrawn.contains(&member.device())
                || self.grant(self.configuration()?.pin(member.device())?.peer, now)? != member
            {
                return Err(Rejection::Forbidden);
            }
        }
        Ok((active, local))
    }

    pub(super) fn execute(&mut self, peer: NodeId, now: u64, change: &Change) -> Result<()> {
        self.aligned(peer, now, change)?;
        if let Action::Control { account, intent } = &change.action {
            if intent.operation != change.operation {
                return Err(Rejection::Invalid);
            }
            let device = match &intent.command {
                AccountCommand::AddDevice {
                    device,
                    capabilities,
                    key,
                    expires_at_unix,
                    ..
                } if capabilities.len() == 1
                    && capabilities[0] == CAPABILITY
                    && *key != [0; 32]
                    && *expires_at_unix > now =>
                {
                    *device
                }
                AccountCommand::RevokeDevice { device }
                    if self
                        .directory
                        .account(*account)
                        .and_then(|a| a.active_enrollment(*device))
                        .is_some() =>
                {
                    *device
                }
                _ => return Err(Rejection::Invalid),
            };
            if self.configuration()?.pin(device)?.account != *account {
                return Err(Rejection::Forbidden);
            }
            self.directory
                .control(*account, peer, intent)
                .ok_or(Rejection::Forbidden)?;
            self.consent.remove(&device);
            return Ok(());
        }
        let grant = self.grant(peer, now)?;
        let device = grant.device();
        match &change.action {
            Action::Control { .. } => Err(Rejection::Invalid),
            Action::Consent { epoch, members } => {
                let next = self.proposed(*epoch, members, now)?;
                if next.device(device).ok() != Some(grant) {
                    return Err(Rejection::Forbidden);
                }
                self.consent.insert(device, next);
                Ok(())
            }
            Action::Withdraw => {
                let future = self.consent.remove(&device).is_some();
                let current = self.active.as_ref().and_then(|r| r.device(device).ok())
                    == Some(grant)
                    && self.withdrawn.insert(device);
                if !future && !current {
                    return Err(Rejection::Invalid);
                }
                Ok(())
            }
            Action::Install {
                members,
                change: epoch,
            } => {
                if self.configuration()?.channel.controller != device
                    || change.operation != epoch.operation
                {
                    return Err(Rejection::Forbidden);
                }
                let next = self.proposed(epoch.epoch, members, now)?;
                if !next
                    .members()
                    .all(|g| self.consent.get(&g.device()) == Some(&next))
                {
                    return Err(Rejection::Forbidden);
                }
                let additions = next
                    .members()
                    .filter(|g| {
                        self.active
                            .as_ref()
                            .is_none_or(|old| old.device(g.device()).is_err())
                    })
                    .count();
                // Only the founder pre-exists the initial commit.
                let additions = additions - usize::from(self.active.is_none());
                epoch
                    .check_route(&next, additions)
                    .map_err(|_| Rejection::Invalid)?;
                self.active = Some(next);
                self.consent.clear();
                self.withdrawn.clear();
                self.messages.clear();
                self.latest_epoch_index = Some(self.log.len());
                Ok(())
            }
            Action::Send(packet) => {
                let (roster, _) = self.current(peer, now)?;
                if packet.sender != device || packet.operation != change.operation {
                    return Err(Rejection::Forbidden);
                }
                packet.check_route(roster).map_err(|_| Rejection::Invalid)?;
                self.messages.push(self.log.len());
                Ok(())
            }
        }
    }
}
