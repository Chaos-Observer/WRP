//! Public routing data and TLS-encoded MLS messages only. JSON adapters use
//! canonical, padded Base64. Only a recipient can authenticate a sender.
use super::{Channel, DeviceId, Error, OperationId, Result, MAX_CIPHERTEXT, MAX_CONTROL, PROFILE};
use base64::{engine::general_purpose::STANDARD, Engine};
use mls_rs::{group::ContentType, MlsMessage, MlsMessageDescription};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    #[serde(rename = "wrp-im-mls/1")]
    Mls,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Body<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> Body<MAX> {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX {
            return Err(Error::Capacity);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn encode(message: &MlsMessage) -> Result<Self> {
        Self::from_bytes(message.to_bytes()?)
    }

    pub(crate) fn decode(&self) -> Result<MlsMessage> {
        let message = MlsMessage::from_bytes(&self.0)?;
        if message.to_bytes()? != self.0 {
            return Err(Error::InvalidMessage);
        }
        Ok(message)
    }
}

impl<const MAX: usize> Serialize for Body<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for Body<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        let data = String::deserialize(deserializer)?;
        if data.len() > MAX.div_ceil(3) * 4 {
            return Err(D::Error::custom("oversized MLS body"));
        }
        let bytes = STANDARD
            .decode(&data)
            .map_err(|_| D::Error::custom("invalid base64"))?;
        if STANDARD.encode(&bytes) != data {
            return Err(D::Error::custom("noncanonical base64"));
        }
        Self::from_bytes(bytes).map_err(|_| D::Error::custom("invalid MLS body length"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub profile: Profile,
    pub device: DeviceId,
    pub key_package: Body<MAX_CONTROL>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochChange {
    pub profile: Profile,
    pub channel: Channel,
    /// Epoch after the transition.
    pub epoch: u32,
    pub operation: OperationId,
    pub transcript: [u8; 32],
    pub commit: Body<MAX_CONTROL>,
    pub welcome: Option<Body<MAX_CONTROL>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ciphertext {
    pub profile: Profile,
    pub channel: Channel,
    pub epoch: u32,
    pub sender: DeviceId,
    pub operation: OperationId,
    pub message: Body<MAX_CIPHERTEXT>,
}

pub(crate) fn authenticated(
    channel: Channel,
    epoch: u32,
    sender: DeviceId,
    operation: OperationId,
    commit: bool,
) -> Result<Vec<u8>> {
    if epoch == 0 || operation.0 == [0; 16] || sender.0 == [0; 32] {
        return Err(Error::InvalidMessage);
    }
    let mut bytes = PROFILE.as_bytes().to_vec();
    bytes.push(if commit { 1 } else { 2 });
    bytes.extend(channel.group_id());
    bytes.extend(epoch.to_be_bytes());
    bytes.extend(sender.0);
    bytes.extend(operation.0);
    Ok(bytes)
}

impl Ciphertext {
    pub fn authenticated_data(&self) -> Result<Vec<u8>> {
        authenticated(self.channel, self.epoch, self.sender, self.operation, false)
    }

    /// Routing validation does not prove origin or permit decryption.
    pub fn check_route(&self, roster: &super::Roster) -> Result<()> {
        if self.channel != roster.channel() || self.epoch != roster.epoch() {
            return Err(Error::Epoch);
        }
        roster.device(self.sender)?;
        self.authenticated_data()?;
        self.application()?;
        Ok(())
    }

    pub(crate) fn application(&self) -> Result<MlsMessage> {
        let message = self.message.decode()?;
        match message.description() {
            MlsMessageDescription::PrivateProtocolMessage {
                group_id,
                epoch_id,
                content_type: ContentType::Application,
            } if group_id == self.channel.group_id() && epoch_id == u64::from(self.epoch) => {
                Ok(message)
            }
            _ => Err(Error::InvalidMessage),
        }
    }
}

impl EpochChange {
    pub fn authenticated_data(&self) -> Result<Vec<u8>> {
        authenticated(
            self.channel,
            self.epoch,
            self.channel.controller,
            self.operation,
            true,
        )
    }

    /// An authenticated relay can check the public route. Only recipients can
    /// validate the committed transcript, decrypt the welcome and inspect keys.
    pub fn check_route(&self, approved: &super::Roster, additions: usize) -> Result<()> {
        self.validate(approved)?;
        if let Some(body) = &self.welcome {
            let welcome = body.decode()?;
            if additions == 0
                || welcome.wire_format() != mls_rs::WireFormat::Welcome
                || welcome.cipher_suite() != Some(super::client::SUITE)
                || welcome.welcome_key_package_references().len() != additions
            {
                return Err(Error::InvalidMessage);
            }
        } else if additions != 0 {
            return Err(Error::InvalidMessage);
        }
        Ok(())
    }

    pub(crate) fn validate(&self, approved: &super::Roster) -> Result<MlsMessage> {
        if self.channel != approved.channel() || self.epoch != approved.epoch() {
            return Err(Error::Epoch);
        }
        let commit = self.commit.decode()?;
        match commit.description() {
            MlsMessageDescription::PublicProtocolMessage {
                group_id,
                epoch_id,
                content_type: ContentType::Commit,
                authenticated_data,
                ..
            } if group_id == self.channel.group_id()
                && epoch_id.checked_add(1) == Some(u64::from(self.epoch))
                && authenticated_data == self.authenticated_data()? =>
            {
                Ok(commit)
            }
            _ => Err(Error::InvalidMessage),
        }
    }
}
