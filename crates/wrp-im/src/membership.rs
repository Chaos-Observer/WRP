//! A change must match both an MLS commit and the externally approved epoch.
//! The application never infers authority from a welcome or a display name.
use super::{
    client::{PrivateGroup, Session, SUITE},
    wire::{authenticated, Body, Profile},
    DeviceGrant, EpochChange, Error, OperationId, Package, Result, Roster, MAX_DEVICES,
};
use mls_rs::{
    group::{CommitEffect, ReceivedMessage},
    ProtocolVersion, WireFormat,
};
use std::collections::BTreeSet;

pub(crate) struct Transition {
    candidate: PrivateGroup,
    roster: Roster,
    change: EpochChange,
}

pub(crate) fn check_member(group: &PrivateGroup, index: u32, expected: DeviceGrant) -> Result<()> {
    let member = group.member_at_index(index).ok_or(Error::Roster)?;
    if member.signing_identity != expected.identity() {
        return Err(Error::Authorization);
    }
    Ok(())
}

pub(crate) fn check_group(
    group: &PrivateGroup,
    roster: &Roster,
    local: DeviceGrant,
    change: &EpochChange,
) -> Result<()> {
    if group.protocol_version() != ProtocolVersion::MLS_10
        || group.cipher_suite() != SUITE
        || group.group_id() != roster.channel.group_id()
        || group.current_epoch() != u64::from(roster.epoch)
        || group.context().confirmed_transcript_hash.as_slice() != change.transcript
        || roster.device(local.device)? != local
    {
        return Err(Error::Epoch);
    }
    check_member(group, group.current_member_index(), local)?;
    let mut seen = BTreeSet::new();
    for identity in group.roster().member_identities_iter() {
        let grant = roster
            .members
            .values()
            .find(|p| p.identity() == *identity)
            .ok_or(Error::Roster)?;
        if !seen.insert(grant.device) {
            return Err(Error::Roster);
        }
    }
    if seen.len() != roster.len() {
        return Err(Error::Roster);
    }
    Ok(())
}

impl Session {
    pub fn pending_change(&self) -> Option<&EpochChange> {
        self.transition.as_ref().map(|pending| &pending.change)
    }

    pub fn propose(
        &mut self,
        next: &Roster,
        operation: OperationId,
        packages: &[Package],
    ) -> Result<EpochChange> {
        if self.transition.is_some() {
            return Err(Error::Pending);
        }
        self.roster.successor(next)?;
        self.stage(next, operation, packages)
    }

    pub(crate) fn stage(
        &mut self,
        next: &Roster,
        operation: OperationId,
        packages: &[Package],
    ) -> Result<EpochChange> {
        if next.channel.controller != self.device() || next.device(self.device())? != self.local {
            return Err(Error::Authorization);
        }
        if packages.len() >= MAX_DEVICES {
            return Err(Error::Capacity);
        }
        let mut missing: BTreeSet<_> = next.members.keys().copied().collect();
        let mut remove = Vec::new();
        for member in self.group.roster().members_iter() {
            let registered = self
                .roster
                .members
                .values()
                .find(|p| p.identity() == member.signing_identity)
                .ok_or(Error::Roster)?;
            if !missing.remove(&registered.device) {
                remove.push(member.index);
            }
        }
        if missing.len() != packages.len() {
            return Err(Error::Roster);
        }
        let aad = authenticated(next.channel, next.epoch, self.device(), operation, true)?;
        let mut candidate = self.group.clone();
        let mut builder = candidate.commit_builder().authenticated_data(aad);
        for index in remove {
            builder = builder.remove_member(index)?;
        }
        for package in packages {
            if !missing.remove(&package.device) {
                return Err(Error::Roster);
            }
            let message = package.key_package.decode()?;
            let kp = message.as_key_package().ok_or(Error::InvalidMessage)?;
            if message.cipher_suite() != Some(SUITE)
                || kp.signing_identity() != &next.device(package.device)?.identity()
            {
                return Err(Error::Authorization);
            }
            builder = builder.add_member(message)?;
        }
        let output = builder.build()?;
        if output.welcome_messages.len() != usize::from(!packages.is_empty())
            || output.commit_message.wire_format() != WireFormat::PublicMessage
        {
            return Err(Error::InvalidMessage);
        }
        candidate.apply_pending_commit()?;
        let change = EpochChange {
            profile: Profile::Mls,
            channel: next.channel,
            epoch: next.epoch,
            operation,
            transcript: candidate
                .context()
                .confirmed_transcript_hash
                .as_slice()
                .try_into()
                .map_err(|_| Error::Mls)?,
            commit: Body::encode(&output.commit_message)?,
            welcome: output
                .welcome_messages
                .first()
                .map(Body::encode)
                .transpose()?,
        };
        change.validate(next)?;
        check_group(&candidate, next, self.local, &change)?;
        self.transition = Some(Transition {
            candidate,
            roster: next.clone(),
            change: change.clone(),
        });
        Ok(change)
    }

    /// Called with the ordered group decision. Reject unsolicited approvals,
    /// external commits, skipped epochs and any changes to pinned identities.
    pub fn install(&mut self, approved: &Roster, change: &EpochChange) -> Result<()> {
        // An outstanding old application message remains recoverable by
        // lookup, but must never prevent an authorized removal.
        if let Some(pending) = &self.transition {
            if pending.change != *change || pending.roster != *approved {
                return Err(Error::Pending);
            }
            let pending = self.transition.take().ok_or(Error::Pending)?;
            self.group = pending.candidate;
            self.roster = pending.roster;
            return Ok(());
        }
        self.roster.successor(approved)?;
        if approved.device(self.device())? != self.local {
            return Err(Error::Authorization);
        }
        let commit = change.validate(approved)?;
        let mut candidate = self.group.clone();
        let ReceivedMessage::Commit(description) = candidate.process_incoming_message(commit)?
        else {
            return Err(Error::InvalidMessage);
        };
        if description.is_external
            || !matches!(description.effect, CommitEffect::NewEpoch(_))
            || description.authenticated_data != change.authenticated_data()?
        {
            return Err(Error::Authorization);
        }
        check_member(
            &self.group,
            description.committer,
            self.roster.device(self.roster.channel.controller)?,
        )?;
        check_group(&candidate, approved, self.local, change)?;
        self.group = candidate;
        self.roster = approved.clone();
        Ok(())
    }
}
