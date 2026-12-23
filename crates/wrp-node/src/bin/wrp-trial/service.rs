//! Explicit mappings for the disposable multi-service preview.
//! Only node clients hold domain credentials. Browser sessions never receive
//! controller, guardian or voter keys.
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::{fs, path::Path};
use wrp_node::Result;
use wrp_replication::application::Application;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Service {
    Helios,
    Alpine,
    Pelagos,
    Assets,
    Social,
}

pub const SUITE: [Service; 5] = [
    Service::Helios,
    Service::Alpine,
    Service::Pelagos,
    Service::Assets,
    Service::Social,
];

pub fn identity(dir: &Path, name: &str) -> Result<()> {
    let material = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    fs::write(dir.join(format!("{name}.cert.der")), material.cert.der())?;
    fs::write(
        dir.join(format!("{name}.key.der")),
        material.key_pair.serialize_der(),
    )?;
    Ok(())
}

fn pin(folder: &Path, name: &str) -> Result<Vec<u8>> {
    let der = fs::read(folder.join(format!("{name}.cert.der")))?;
    Ok(digest(&SHA256, &der).as_ref().to_vec())
}

impl Service {
    pub fn name(self) -> &'static str {
        match self {
            Self::Helios => "helios",
            Self::Alpine => "alpine",
            Self::Pelagos => "pelagos",
            Self::Assets => "assets",
            Self::Social => "social",
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            Self::Helios => "world",
            Self::Alpine => "alpine",
            Self::Pelagos => "account",
            Self::Assets => "account-assets",
            Self::Social => "social",
        }
    }

    pub fn profiles(self) -> (&'static str, &'static str) {
        match self {
            Self::Helios => (
                wrp_node::replicated_world::PROFILE,
                wrp_replication::quic::PROFILE,
            ),
            Self::Alpine => (
                wrp_node::alpine::PROFILE,
                wrp_replication::alpine::Alpine::REPLICATION_PROFILE,
            ),
            Self::Pelagos => (
                wrp_node::account_region::PROFILE,
                wrp_replication::account_region::AccountRegion::REPLICATION_PROFILE,
            ),
            Self::Assets => (
                wrp_node::services::account_assets::PROFILE,
                wrp_replication::account_assets::AccountAssets::REPLICATION_PROFILE,
            ),
            Self::Social => (
                wrp_node::replicated_social::PROFILE,
                wrp_replication::application::SocialApplication::REPLICATION_PROFILE,
            ),
        }
    }

    pub fn configure(self, folder: &Path, world: [u8; 32]) -> Result<Value> {
        let mut common = json!({"world":world});
        if self == Self::Social {
            common = json!({"domain":world});
        } else if self != Self::Helios {
            common["host_profile"] = json!(self.profiles().0);
        }
        let mut clients = Vec::new();
        let mut accounts = Vec::new();
        for actor in 1..=2_u8 {
            let name = format!("user-{actor}");
            identity(folder, &name)?;
            clients.push(json!({"certificate":format!("{name}.cert.der"),"actor":vec![actor;32]}));
            if matches!(self, Self::Pelagos | Self::Assets) {
                for role in ["controller", "guardian"] {
                    let principal = format!("{name}-{role}");
                    identity(folder, &principal)?;
                    clients.push(json!({"certificate":format!("{principal}.cert.der"),"actor":vec![actor;32]}));
                }
                accounts.push(json!({
                    "account":vec![actor;32],
                    "controller":pin(folder,&format!("{name}-controller"))?,
                    "recovery":{"threshold":1,"members":[pin(folder,&format!("{name}-guardian"))?]}
                }));
            }
        }
        common["clients"] = json!(clients);
        if self == Self::Assets {
            common["account_assets_genesis"] =
                json!({"accounts":accounts, "issuers":[vec![1; 32]]});
        } else if self == Self::Pelagos {
            common["account_genesis"] = json!({"seed":42,"accounts":accounts});
        }
        Ok(common)
    }

    pub fn probe(self) -> Value {
        let request = match self {
            Self::Helios | Self::Alpine => json!("Snapshot"),
            Self::Social => json!({"Lookup":{"profile":self.profiles().0,"operation":vec![1;16]}}),
            Self::Assets | Self::Pelagos => return json!("Probe"),
        };
        json!({"operation":vec![200;16],"request":request})
    }

    pub fn ready(self, reply: &Value) -> bool {
        match self {
            Self::Helios | Self::Alpine => reply["Snapshot"].is_object(),
            Self::Assets => reply["Leader"]["profile"] == self.profiles().0,
            Self::Social => {
                reply["profile"] == self.profiles().0 && reply["reply"]["Found"] == false
            }
            Self::Pelagos => reply["Leader"].is_object(),
        }
    }
}

pub fn enroll_device(service: Service, folder: &Path, actor: u8) -> Result<Value> {
    use wrp_replication::account_assets::{ISSUE, READ, SPEND};
    let capabilities = match (service, actor) {
        (Service::Pelagos, 1 | 2) => vec!["pelagos.submit"],
        (Service::Assets, 1) => vec![READ, SPEND, ISSUE],
        (Service::Assets, 2) => vec![READ, SPEND],
        _ => return Err("invalid trial enrollment".into()),
    };
    let key = pin(folder, &format!("user-{actor}"))?;
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        + wrp_node::companion::SESSION_SECONDS
        + 120;
    Ok(json!({"Control":{"account":vec![actor;32],"intent":{
        "operation":vec![actor;16],"expected_epoch":0,
        "command":{"AddDevice":{"device":vec![actor;32],"key":key,
                      "capabilities":capabilities,"expires_at_unix":expires}}
    }}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn social_bootstrap_requires_an_authenticated_negative_lookup() {
        let service = Service::Social;
        let response =
            |found: Value| json!({"profile":service.profiles().0,"reply":{"Found":found}});
        assert!(service.ready(&response(json!(false))));
        assert!(!service.ready(&response(json!(true))));
        assert!(!service.ready(&response(Value::Null)));
        assert!(!service.ready(&json!({"reply":{"Found":false}})));
    }

    #[test]
    fn services_and_authorities_are_separate() {
        let mut names = BTreeSet::new();
        let mut host_profiles = BTreeSet::new();
        let mut replication_profiles = BTreeSet::new();
        for service in SUITE {
            assert!(names.insert(service.name()));
            assert!(host_profiles.insert(service.profiles().0));
            assert!(replication_profiles.insert(service.profiles().1));
            assert!(!service.ready(&json!({"readiness":"listeners_bound"})));
            assert!(!service.ready(&json!("Unavailable")));
            let root = tempfile::tempdir().unwrap();
            let cfg = service.configure(root.path(), [6; 32]).unwrap();
            let region = service == Service::Pelagos;
            assert_eq!(service == Service::Social, cfg.get("domain").is_some());
            assert_eq!(
                service == Service::Assets,
                cfg.get("account_assets_genesis").is_some()
            );
            assert_eq!(region, cfg.get("account_genesis").is_some());
            assert_eq!(
                cfg["clients"].as_array().unwrap().len(),
                if region || service == Service::Assets {
                    6
                } else {
                    2
                }
            );
            if service == Service::Assets {
                let genesis = &cfg["account_assets_genesis"];
                assert_eq!(genesis["issuers"], json!([vec![1; 32]]));
                for actor in [1, 2] {
                    let grant = enroll_device(service, root.path(), actor).unwrap();
                    let device = &grant["Control"]["intent"]["command"]["AddDevice"];
                    let expected = if actor == 1 {
                        json!(["assets.read", "assets.spend", "assets.issue"])
                    } else {
                        json!(["assets.read", "assets.spend"])
                    };
                    assert_eq!(device["capabilities"], expected);
                    let account = &genesis["accounts"][usize::from(actor - 1)];
                    assert_ne!(device["key"], account["controller"]);
                    assert_ne!(device["key"], account["recovery"]["members"][0]);
                }
            }
            if region {
                let grant = enroll_device(service, root.path(), 1).unwrap();
                let device = &grant["Control"]["intent"]["command"]["AddDevice"];
                assert_eq!(device["capabilities"], json!(["pelagos.submit"]));
                assert_ne!(
                    device["key"],
                    cfg["account_genesis"]["accounts"][0]["controller"]
                );
            }
        }
    }
}
