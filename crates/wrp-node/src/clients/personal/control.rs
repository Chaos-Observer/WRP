use std::sync::{Arc, OnceLock};
use wrp_core::{account::AccountId, IdentityId};
use wrp_framework::lifecycle::{DomainScope, Position};
use wrp_protocol::NodeId;
use wrp_replication::account_assets::{Grant, State};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    DeviceLost,
    Retired,
    SuspectedDisclosure,
}

/// Local reference to the operator's authenticated device handle, never a
/// private key. All clients of the same handle share irreversible isolation.
/// Persist the operator's disposition before re-enabling credentials on boot.
#[derive(Clone)]
pub struct Credential {
    peer: NodeId,
    operator: IdentityId,
    isolated: Arc<OnceLock<Isolation>>,
}
impl Credential {
    pub fn enrolled(peer: NodeId, operator: IdentityId) -> Option<Self> {
        (peer.0 != [0; 32] && operator.0 != [0; 32]).then(|| Self {
            peer,
            operator,
            isolated: Arc::default(),
        })
    }
    /// Operator identity is from the local administration channel.
    pub fn isolate_local_credential(
        &self,
        operator: IdentityId,
        peer: NodeId,
        reason: Isolation,
    ) -> bool {
        operator == self.operator
            && peer == self.peer
            && *self.isolated.get_or_init(|| reason) == reason
    }
    pub fn isolation(&self) -> Option<Isolation> {
        self.isolated.get().copied()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subject {
    pub authority: DomainScope,
    pub account: AccountId,
    pub peer: NodeId,
    pub enrollment: Grant,
}

/// Read supplied by a trusted adapter after authenticating the selected domain,
/// completing its read barrier and sampling its current admission clock.
pub struct Observation<'a> {
    pub authority: DomainScope,
    pub state: &'a State,
    pub at: u64,
}

pub trait Source {
    fn current(&self, authority: DomainScope) -> Option<Observation<'_>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    Binding,
    Unavailable,
    History,
    Control,
    Policy,
    Changed,
    Invalid,
}

/// The floor is a locally retained commitment to the application journal,
/// not a remotely supplied cursor or a Raft log id. Even denied reads can
/// advance the floor, in particular when observing a device revocation.
pub struct ControlVerifier {
    subject: Subject,
    credential: Credential,
    floor: Position,
    last_time: u64,
}

pub struct VerifiedControl<'a> {
    pub(super) subject: Subject,
    pub(super) state: &'a State,
    pub(super) position: Position,
    pub(super) at: u64,
    pub(super) credential: &'a Credential,
}
impl VerifiedControl<'_> {
    pub fn position(&self) -> Position {
        self.position
    }
    pub fn subject(&self) -> Subject {
        self.subject
    }
}

impl ControlVerifier {
    /// Pin a user-selected, independently authenticated enrollment and prefix.
    /// A fresh operator session must restore its time floor as well.
    pub fn new(
        subject: Subject,
        credential: Credential,
        floor: Position,
        last_time: u64,
    ) -> Result<Self, Denied> {
        if !subject.authority.is_bound()
            || subject.peer != credential.peer
            || subject.account.0 == [0; 32]
            || subject.enrollment.device.0 == [0; 32]
            || subject.enrollment.enrollment.0 == [0; 16]
            || floor.index == 0
            || floor.head == [0; 32]
            || credential.isolation().is_some()
        {
            return Err(Denied::Binding);
        }
        Ok(Self {
            subject,
            credential,
            floor,
            last_time,
        })
    }
    pub fn retained(&self) -> (Position, u64) {
        (self.floor, self.last_time)
    }

    pub fn fetch_control<'a>(
        &'a mut self,
        source: &'a dyn Source,
    ) -> Result<VerifiedControl<'a>, Denied> {
        if self.credential.isolation().is_some() {
            return Err(Denied::Control);
        }
        let read = source
            .current(self.subject.authority)
            .ok_or(Denied::Unavailable)?;
        self.verify_control(read)
    }

    pub fn verify_control<'a>(
        &'a mut self,
        read: Observation<'a>,
    ) -> Result<VerifiedControl<'a>, Denied> {
        let subject = self.subject;
        let state = read.state;
        if read.authority != subject.authority
            || state
                .genesis()
                .is_none_or(|g| g.world.0 != subject.authority.domain)
        {
            return Err(Denied::Binding);
        }
        if read.at == 0
            || read.at < self.last_time
            || state.prefix_at(self.floor.index) != Some(self.floor.head)
        {
            return Err(Denied::History);
        }
        let index = state.recorded_entries();
        self.floor = Position {
            index,
            head: state.prefix_at(index).ok_or(Denied::History)?,
        };
        self.last_time = read.at;
        let access = state
            .access(subject.account, subject.peer, read.at)
            .ok_or(Denied::Control)?;
        if !access.read
            || access.grant != subject.enrollment
            || self.credential.isolation().is_some()
        {
            return Err(Denied::Control);
        }
        Ok(VerifiedControl {
            subject,
            state,
            position: self.floor,
            at: read.at,
            credential: &self.credential,
        })
    }
}

/// Typed, deny-by-default local disclosure profile. No remote spend,
/// revocation or vote is authorized here. The resource is the exact source
/// inventory, a selected set of references, or one protected import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Inventory,
    ExportReferences([u8; 32]),
    ImportReferences([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disclosure {
    pub subject: Subject,
    pub recipient: IdentityId,
    pub purpose: Purpose,
}

/// A local grant from the trusted policy provider. The current revision is
/// supplied independently, never selected by the data being displayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub allowed: Disclosure,
    pub version: u64,
    pub not_before: u64,
    pub expires: u64,
    pub minimum_position: u64,
}

impl Policy {
    pub fn evaluate_policy(
        &self,
        current_version: u64,
        request: Disclosure,
        control: &VerifiedControl<'_>,
    ) -> bool {
        let valid_resource = match request.purpose {
            Purpose::Inventory => true,
            Purpose::ExportReferences(key) | Purpose::ImportReferences(key) => key != [0; 32],
        };
        valid_resource
            && self.allowed == request
            && request.subject == control.subject
            && request.recipient.0 != [0; 32]
            && self.version > 0
            && self.version == current_version
            && self.minimum_position > 0
            && self.minimum_position <= control.position.index
            && self.not_before > 0
            && self.not_before <= control.at
            && control.at < self.expires
            && control.credential.isolation().is_none()
    }
}

#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub policy: &'a Policy,
    pub current_version: u64,
    pub recipient: IdentityId,
}

impl Approval<'_> {
    pub fn allow_disclosure(
        &self,
        control: &VerifiedControl<'_>,
        purpose: Purpose,
    ) -> Result<(), Denied> {
        let request = Disclosure {
            subject: control.subject,
            recipient: self.recipient,
            purpose,
        };
        self.policy
            .evaluate_policy(self.current_version, request, control)
            .then_some(())
            .ok_or(Denied::Policy)
    }
}
