//! Validate all profile-specific settings before opening listeners or durable state.
use crate::{config, Result};
use serde::Deserialize;
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};
use wrp_core::IdentityId;
use wrp_protocol::{NodeId, WorldId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub id: u64,
    pub certificate: PathBuf,
    pub address: SocketAddr,
    pub server_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    #[serde(default)]
    pub host_profile: Option<String>,
    #[serde(default)]
    pub asset_issuers: Option<Vec<IdentityId>>,
    #[serde(default)]
    pub account_genesis: Option<crate::account_region::Genesis>,
    #[serde(default)]
    pub workshop_genesis: Option<wrp_world::workshop::Genesis>,
    #[serde(default)]
    pub account_assets_genesis: Option<crate::services::account_assets::GenesisConfig>,
    #[serde(default)]
    pub directory_genesis: Option<crate::services::directory::GenesisConfig>,
    pub member: u64,
    pub world: WorldId,
    pub replica_bind: SocketAddr,
    pub client_bind: SocketAddr,
    pub database: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub members: Vec<Member>,
    pub clients: Vec<config::Enrollment>,
}

/// One configuration per domain. Encodings of existing policy IDs are stable.
pub(crate) enum Genesis {
    None,
    Issuers(Vec<IdentityId>),
    Accounts(Vec<wrp_replication::account_region::Entry>),
    Workshop(wrp_world::workshop::Genesis),
    AccountAssets(wrp_replication::account_assets::Genesis),
    Directory(Box<crate::services::directory::Installed>),
}

impl Genesis {
    pub fn validate(
        c: &mut HostConfig,
        profile: &str,
        base: &std::path::Path,
        clients: &BTreeMap<NodeId, IdentityId>,
    ) -> Result<Self> {
        let value = match profile {
            crate::services::directory::PROFILE => {
                let configured = c
                    .directory_genesis
                    .take()
                    .ok_or("directory genesis required")?;
                Self::Directory(Box::new(configured.validate(base, c.world, clients)?))
            }
            crate::asset_service::PROFILE => {
                let mut issuers = c
                    .asset_issuers
                    .take()
                    .ok_or("asset issuer configuration required")?;
                if issuers.is_empty() || issuers.len() > wrp_replication::assets::MAX_ISSUERS {
                    return Err("asset issuer configuration budget".into());
                }
                issuers.sort();
                if issuers.windows(2).any(|p| p[0] == p[1])
                    || issuers
                        .iter()
                        .any(|id| !clients.values().any(|actor| actor == id))
                {
                    return Err("asset issuers must be unique enrolled actors".into());
                }
                Self::Issuers(issuers)
            }
            crate::account_region::PROFILE => match c.account_genesis.take() {
                Some(g) => Self::Accounts(g.validate(c.world, clients)?),
                // The in-process account test API permits operator-driven registration.
                None => Self::None,
            },
            crate::workshop::PROFILE => {
                let g = c
                    .workshop_genesis
                    .take()
                    .ok_or("workshop genesis and host profile must agree")?;
                Self::Workshop(crate::workshop::validate_genesis(g, c.world, clients)?)
            }
            crate::services::account_assets::PROFILE => {
                let g = c
                    .account_assets_genesis
                    .take()
                    .ok_or("account assets genesis required")?;
                Self::AccountAssets(g.validate(c.world, clients)?)
            }
            crate::replicated_world::PROFILE
            | crate::replicated_social::PROFILE
            | crate::alpine::PROFILE => Self::None,
            _ => return Err("unknown trusted application profile".into()),
        };
        if c.asset_issuers.is_some()
            || c.account_genesis.is_some()
            || c.workshop_genesis.is_some()
            || c.account_assets_genesis.is_some()
            || c.directory_genesis.is_some()
        {
            return Err("conflicting application genesis settings".into());
        }
        Ok(value)
    }

    /// The workshop and account asset genesis may exceed the raw policy byte
    /// budget. Bind the typed, sorted configuration with purpose separation.
    pub fn policy(&self) -> Result<Option<Vec<u8>>> {
        let hash = |bytes: Vec<u8>| {
            ring::digest::digest(&ring::digest::SHA256, &bytes)
                .as_ref()
                .to_vec()
        };
        Ok(Some(match self {
            Self::None => return Ok(None),
            Self::Directory(directory) => hash(serde_json::to_vec(&(
                "wrp-directory-genesis/1",
                &directory.genesis,
            ))?),
            Self::Issuers(ids) => serde_json::to_vec(&("wrp-asset-issuers/1", ids))?,
            Self::Accounts(entries) => serde_json::to_vec(&("wrp-account-genesis/1", entries))?,
            Self::Workshop(g) => hash(serde_json::to_vec(&("wrp-workshop-genesis/1", g))?),
            Self::AccountAssets(g) => {
                hash(serde_json::to_vec(&("wrp-account-assets-genesis/1", g))?)
            }
        }))
    }

    pub fn issuers(&self) -> Option<&[IdentityId]> {
        match self {
            Self::Issuers(ids) => Some(ids),
            _ => None,
        }
    }

    pub fn accounts(&self) -> Option<&[wrp_replication::account_region::Entry]> {
        match self {
            Self::Accounts(events) => Some(events),
            _ => None,
        }
    }

    pub fn workshop(&self) -> Option<&wrp_world::workshop::Genesis> {
        match self {
            Self::Workshop(g) => Some(g),
            _ => None,
        }
    }

    pub fn account_assets(&self) -> Option<&wrp_replication::account_assets::Genesis> {
        match self {
            Self::AccountAssets(g) => Some(g),
            _ => None,
        }
    }
}
