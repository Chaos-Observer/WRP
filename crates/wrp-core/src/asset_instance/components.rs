//! Typed, data-only decorations of unique objects. This profile composes
//! the existing instance engine without changing its original wire layout.
//! A single domain log orders both custody and presentation changes.
use super::{
    AssetAction, AssetError, AssetInstanceId, AssetInstanceState, AssetIntent, AssetLocation,
    DomainId,
};
use crate::{IdentityId, OperationId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Light {
    Percent { level: u8, rgb: [u8; 3] },
    Permille { level: u16, rgb: [u8; 3] },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Components {
    pub label: Option<String>,
    pub light: Option<Light>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Edit {
    SetLabel(String),
    ClearLabel,
    SetLight(Light),
    /// Lossless conversion. New writes must continue using the new format.
    UpgradeLight,
    SwitchOff,
}

impl Components {
    fn patch(&mut self, edits: &[Edit]) -> Result<(), Error> {
        if !(1..=2).contains(&edits.len()) {
            return Err(Error::Invalid);
        }
        let mut label = false;
        let mut light = false;
        for edit in edits {
            let edited = match edit {
                Edit::SetLabel(_) | Edit::ClearLabel => &mut label,
                _ => &mut light,
            };
            if std::mem::replace(edited, true) {
                return Err(Error::Invalid);
            }
            match edit {
                Edit::SetLabel(value)
                    if !value.is_empty()
                        && value.len() <= 64
                        && value.trim() == value
                        && !value.chars().any(char::is_control) =>
                {
                    self.label = Some(value.clone())
                }
                Edit::ClearLabel if self.label.is_some() => self.label = None,
                Edit::SetLight(next) => {
                    match (self.light, next) {
                        (Some(Light::Permille { .. }), Light::Percent { .. })
                        | (Some(Light::Percent { .. }), Light::Permille { .. }) => {
                            return Err(Error::Schema)
                        }
                        (_, Light::Percent { level, .. }) if *level <= 100 => {}
                        (_, Light::Permille { level, .. }) if *level <= 1000 => {}
                        _ => return Err(Error::Invalid),
                    }
                    self.light = Some(*next);
                }
                Edit::UpgradeLight => {
                    let Some(Light::Percent { level, rgb }) = self.light else {
                        return Err(Error::Schema);
                    };
                    self.light = Some(Light::Permille {
                        level: u16::from(level) * 10,
                        rgb,
                    });
                }
                Edit::SwitchOff => match &mut self.light {
                    Some(Light::Percent { level, .. }) => *level = 0,
                    Some(Light::Permille { level, .. }) => *level = 0,
                    None => return Err(Error::Invalid),
                },
                _ => return Err(Error::Invalid),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub domain: DomainId,
    pub issuer: IdentityId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Object(AssetAction),
    UpdateComponents {
        instance: AssetInstanceId,
        expected_object_revision: u64,
        edits: Vec<Edit>,
    },
}

impl Action {
    pub fn instance(&self) -> AssetInstanceId {
        match self {
            Self::UpdateComponents { instance, .. } => *instance,
            Self::Object(action) => match action {
                AssetAction::Mint { instance, .. }
                | AssetAction::PutInContainer { instance, .. }
                | AssetAction::RemoveFromContainer { instance, .. }
                | AssetAction::ConfigureContainer { instance, .. }
                | AssetAction::Transfer { instance, .. }
                | AssetAction::Burn { instance } => *instance,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub domain: DomainId,
    pub operation: OperationId,
    /// The previous accepted mutation count, excluding genesis.
    pub expected: u64,
    pub action: Action,
}

/// actor comes from authenticated admission. An intent has no identity field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entry {
    Open(Genesis),
    Submit { actor: IdentityId, intent: Intent },
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("object entry")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    Denied,
    Conflict,
    Stale,
    Schema,
    Capacity,
    Object(AssetError),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Recorded { revision: u64, replayed: bool },
    Refused(Error),
    Noop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Objects {
    history: Vec<Entry>,
    assets: AssetInstanceState,
    overlays: BTreeMap<AssetInstanceId, Components>,
}

impl Objects {
    pub fn history(&self) -> &[Entry] {
        &self.history
    }
    pub fn genesis(&self) -> Option<Genesis> {
        match self.history.first()? {
            Entry::Open(g) => Some(*g),
            _ => None,
        }
    }
    pub fn revision(&self) -> u64 {
        self.history.len().saturating_sub(1) as u64
    }
    pub fn controlled(&self, reader: IdentityId, id: AssetInstanceId) -> Option<(u64, Components)> {
        if !self.assets.actor_controls(id, reader).ok()? {
            return None;
        }
        let edits=self.history.iter().filter(|entry|matches!(entry,
            Entry::Submit{intent:Intent{action:Action::UpdateComponents{instance,..},..},..} if *instance==id
        )).count() as u64;
        let revision = self.assets.get(id)?.revision.checked_add(edits)?;
        Some((
            revision,
            self.overlays.get(&id).cloned().unwrap_or_default(),
        ))
    }

    pub fn apply(&mut self, entry: Entry) -> Reply {
        match self.accept(&entry) {
            Ok(Some(revision)) => Reply::Recorded {
                revision,
                replayed: true,
            },
            Ok(None) => {
                self.history.push(entry);
                Reply::Recorded {
                    revision: self.revision(),
                    replayed: false,
                }
            }
            Err(e) => Reply::Refused(e),
        }
    }

    fn accept(&mut self, entry: &Entry) -> Result<Option<u64>, Error> {
        let (actor, intent) = match entry {
            Entry::Open(g) if g.domain.0 == [0; 32] || g.issuer.0 == [0; 32] => {
                return Err(Error::Invalid)
            }
            Entry::Open(g) => {
                return match self.genesis() {
                    None => Ok(None),
                    Some(old) if old == *g => Ok(Some(0)),
                    _ => Err(Error::Conflict),
                }
            }
            Entry::Submit { actor, intent } => (*actor, intent),
        };
        let g = self.genesis().ok_or(Error::Invalid)?;
        let instance = intent.action.instance();
        if g.domain != intent.domain
            || actor.0 == [0; 32]
            || instance.0 == [0; 32]
            || intent.operation.0 == [0; 16]
        {
            return Err(Error::Invalid);
        }
        // Preserve the original instance profile's domain-wide operation keys.
        if let Some((i, prior)) = self.history.iter().enumerate().find(
            |(_, e)| matches!(e,Entry::Submit{intent:old,..} if old.operation==intent.operation),
        ) {
            return if prior == entry {
                Ok(Some(i as u64))
            } else {
                Err(Error::Conflict)
            };
        }
        if self.revision() != intent.expected {
            return Err(Error::Stale);
        }
        if self.history.len() >= MAX_ENTRIES {
            return Err(Error::Capacity);
        }
        match &intent.action {
            Action::Object(action) => {
                match action {
                    AssetAction::Mint { .. } if actor != g.issuer => return Err(Error::Denied),
                    AssetAction::Transfer { to, .. }
                    | AssetAction::RemoveFromContainer { to, .. } => {
                        // No export to escrow, another world or an unbound address.
                        if !matches!(to,AssetLocation::Owned{owner}|AssetLocation::Equipped{holder:owner,..} if owner.0!=[0;32])
                        {
                            return Err(Error::Invalid);
                        }
                    }
                    _ => {}
                }
                self.assets
                    .apply(
                        actor,
                        AssetIntent {
                            operation: intent.operation,
                            expected_revision: self.assets.revision(),
                            action: action.clone(),
                        },
                    )
                    .map_err(Error::Object)?;
                if matches!(action, AssetAction::Burn { .. }) {
                    self.overlays.remove(&instance);
                }
            }
            Action::UpdateComponents {
                expected_object_revision,
                edits,
                ..
            } => {
                let (rev, mut next) = self.controlled(actor, instance).ok_or(Error::Denied)?;
                if rev != *expected_object_revision {
                    return Err(Error::Stale);
                }
                next.patch(edits)?;
                self.overlays.insert(instance, next);
            }
        }
        Ok(None)
    }
}
