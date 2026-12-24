//! Endpoint state is deliberately not serializable or cloneable. One instance
//! represents one enrollment in one conversation.
use super::{
    admission::{DeviceGrant, Roster},
    membership,
    wire::{authenticated, Body, Profile},
    Ciphertext, DeviceId, EpochChange, Error, OperationId, Package, Result, MAX_MESSAGES, MAX_TEXT,
};
use mls_rs::{
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    crypto::SignatureSecretKey,
    group::ReceivedMessage,
    identity::basic::BasicIdentityProvider,
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Group, WireFormat,
};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub(crate) const SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;
type Config =
    WithIdentityProvider<BasicIdentityProvider, WithCryptoProvider<RustCryptoProvider, BaseConfig>>;
pub(crate) type PrivateGroup = Group<Config>;

pub struct DeviceKey {
    secret: SignatureSecretKey,
    public: [u8; 32],
}

fn provider() -> RustCryptoProvider {
    RustCryptoProvider::with_enabled_cipher_suites(vec![SUITE])
}

impl DeviceKey {
    /// Register only the public verification key in the account domain.
    pub fn generate() -> Result<Self> {
        let suite = provider().cipher_suite_provider(SUITE).ok_or(Error::Mls)?;
        let (secret, public) = suite.signature_key_generate().map_err(|_| Error::Mls)?;
        let public = public.as_ref().try_into().map_err(|_| Error::Mls)?;
        Ok(Self { secret, public })
    }

    pub fn verification_key(&self) -> [u8; 32] {
        self.public
    }

    /// Encrypt this signing key for offline backup under the exact approved
    /// enrollment. MLS group state and pending operations are excluded.
    pub fn create_backup(
        &self,
        grant: DeviceGrant,
        passphrase: &[u8],
    ) -> Result<super::DeviceKeyBackup> {
        super::DeviceKeyBackup::seal(&self.secret, self.public, grant, passphrase)
    }

    pub(super) fn from_backup_secret(
        secret: SignatureSecretKey,
        grant: DeviceGrant,
    ) -> Result<Self> {
        let suite = provider()
            .cipher_suite_provider(SUITE)
            .ok_or(Error::Backup)?;
        let public = suite
            .signature_key_derive_public(&secret)
            .map_err(|_| Error::InvalidMessage)?;
        let public: [u8; 32] = public
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidMessage)?;
        if public != grant.verification_key {
            return Err(Error::InvalidMessage);
        }
        Ok(Self { secret, public })
    }

    pub fn activate(self, grant: DeviceGrant) -> Result<Device> {
        if self.public != grant.verification_key {
            return Err(Error::Authorization);
        }
        let client = Client::builder()
            .crypto_provider(provider())
            .identity_provider(BasicIdentityProvider)
            .signing_identity(grant.identity(), self.secret, SUITE)
            .build();
        Ok(Device {
            client,
            grant,
            offered: None,
        })
    }
}

pub struct Device {
    client: Client<Config>,
    grant: DeviceGrant,
    offered: Option<Package>,
}

impl Device {
    pub fn key_package(&mut self) -> Result<Package> {
        if let Some(package) = &self.offered {
            return Ok(package.clone());
        }
        let message = self.client.generate_key_package_message(
            Default::default(),
            Default::default(),
            None,
        )?;
        let package = Package {
            profile: Profile::Mls,
            device: self.grant.device,
            key_package: Body::encode(&message)?,
        };
        self.offered = Some(package.clone());
        Ok(package)
    }

    /// Creation freezes application traffic until the controller sees the exact
    /// epoch change in the ordered, authenticated mailbox.
    pub fn create(
        self,
        approved: &Roster,
        operation: OperationId,
        packages: &[Package],
    ) -> Result<Session> {
        if self.offered.is_some()
            || approved.epoch != 1
            || approved.channel.controller != self.grant.device
            || approved.device(self.grant.device)? != self.grant
        {
            return Err(Error::Authorization);
        }
        let group = self
            .client
            .group_builder()?
            .with_group_id(approved.channel.group_id())
            .build()?;
        let mut session = Session::new(self.grant, approved.clone(), group);
        session.stage(approved, operation, packages)?;
        Ok(session)
    }

    /// Consume the device and its single-use key package. The caller supplies
    /// the change from a confirmed epoch and an independently approved roster.
    pub fn join(self, approved: &Roster, change: &EpochChange) -> Result<Session> {
        if self.offered.is_none()
            || approved.device(self.grant.device)? != self.grant
            || self.grant.device == approved.channel.controller
        {
            return Err(Error::Authorization);
        }
        change.validate(approved)?;
        let welcome = change
            .welcome
            .as_ref()
            .ok_or(Error::InvalidMessage)?
            .decode()?;
        if welcome.wire_format() != WireFormat::Welcome || welcome.cipher_suite() != Some(SUITE) {
            return Err(Error::InvalidMessage);
        }
        let (group, info) = self.client.join_group(None, &welcome, None)?;
        membership::check_group(&group, approved, self.grant, change)?;
        membership::check_member(
            &group,
            info.sender,
            approved.device(approved.channel.controller)?,
        )?;
        Ok(Session::new(self.grant, approved.clone(), group))
    }
}

pub struct Session {
    pub(crate) group: PrivateGroup,
    pub(crate) roster: Roster,
    pub(crate) local: DeviceGrant,
    pub(crate) transition: Option<membership::Transition>,
    pub(crate) outgoing: Option<Ciphertext>,
    seen: BTreeSet<(DeviceId, OperationId)>,
}

impl Session {
    fn new(local: DeviceGrant, roster: Roster, group: PrivateGroup) -> Self {
        Self {
            local,
            roster,
            group,
            transition: None,
            outgoing: None,
            seen: BTreeSet::new(),
        }
    }

    pub fn device(&self) -> DeviceId {
        self.local.device
    }
    pub fn current_epoch(&self) -> u64 {
        self.group.current_epoch()
    }

    fn allowed(&self, current: &Roster) -> Result<()> {
        if self.transition.is_some() {
            return Err(Error::Pending);
        }
        if &self.roster != current || current.device(self.device())? != self.local {
            return Err(Error::Authorization);
        }
        Ok(())
    }

    fn unseen(&self, sender: DeviceId, operation: OperationId) -> Result<()> {
        if self.seen.contains(&(sender, operation)) {
            return Err(Error::Duplicate);
        }
        if self.seen.len() >= MAX_MESSAGES {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    /// One original per sender at a time. An uncertain send is resolved by
    /// looking up its original id or retransmitting the retained ciphertext.
    pub fn prepare(
        &mut self,
        current: &Roster,
        operation: OperationId,
        plaintext: &[u8],
    ) -> Result<Ciphertext> {
        self.allowed(current)?;
        if self.outgoing.is_some() {
            return Err(Error::Pending);
        }
        if plaintext.is_empty() || plaintext.len() > MAX_TEXT {
            return Err(Error::Capacity);
        }
        let sender = self.device();
        self.unseen(sender, operation)?;
        let aad = authenticated(current.channel, current.epoch, sender, operation, false)?;
        let mut candidate = self.group.clone();
        let message = candidate.encrypt_application_message(plaintext, aad)?;
        let packet = Ciphertext {
            profile: Profile::Mls,
            channel: current.channel,
            epoch: current.epoch,
            sender,
            operation,
            message: Body::encode(&message)?,
        };
        packet.check_route(current)?;
        self.outgoing = Some(packet.clone());
        self.group = candidate;
        self.seen.insert((sender, operation));
        Ok(packet)
    }

    /// Return the original for a read-only receipt lookup, including after an
    /// epoch change. It may be used as a submission only through `retry`.
    pub fn pending_original(&self) -> Option<&Ciphertext> {
        self.outgoing.as_ref()
    }

    pub fn retry(&self, current: &Roster) -> Result<&Ciphertext> {
        self.allowed(current)?;
        let packet = self.pending_original().ok_or(Error::Pending)?;
        if packet.epoch != current.epoch {
            return Err(Error::Epoch);
        }
        Ok(packet)
    }

    /// The caller must have completed a quorum lookup *after* installing the
    /// next epoch. The log now fences the old submission even if it is in
    /// flight. Never let a timeout or an empty same-epoch lookup retire it.
    pub fn retire_absent(&mut self, original: &Ciphertext, checked: &Roster) -> Result<()> {
        self.allowed(checked)?;
        if self.pending_original() != Some(original) {
            return Err(Error::Pending);
        }
        if original.epoch >= checked.epoch {
            return Err(Error::Epoch);
        }
        self.outgoing = None;
        Ok(())
    }

    /// Call only after an authenticated lookup or a confirmed submit receipt.
    pub fn confirm(&mut self, accepted: &Ciphertext) -> Result<()> {
        if self.outgoing.as_ref() != Some(accepted) {
            return Err(Error::Pending);
        }
        self.outgoing = None;
        Ok(())
    }

    /// MLS state is advanced only after the authenticated sender, delivery
    /// operation, scope and application data have all been accepted.
    pub fn receive(&mut self, current: &Roster, packet: &Ciphertext) -> Result<Zeroizing<Vec<u8>>> {
        self.allowed(current)?;
        if packet.sender == self.device() {
            return Err(Error::Authorization);
        }
        if packet.channel != current.channel || packet.epoch != current.epoch {
            return Err(Error::Epoch);
        }
        let grant = current.device(packet.sender)?;
        self.unseen(packet.sender, packet.operation)?;
        let aad = packet.authenticated_data()?;
        let message = packet.application()?;
        let mut candidate = self.group.clone();
        let ReceivedMessage::ApplicationMessage(clear) =
            candidate.process_incoming_message(message)?
        else {
            return Err(Error::InvalidMessage);
        };
        membership::check_member(&candidate, clear.sender_index, grant)?;
        if clear.authenticated_data != aad
            || clear.data().is_empty()
            || clear.data().len() > MAX_TEXT
        {
            return Err(Error::InvalidMessage);
        }
        self.group = candidate;
        self.seen.insert((packet.sender, packet.operation));
        Ok(Zeroizing::new(clear.data().to_vec()))
    }
}
