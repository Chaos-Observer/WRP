//! One-way crossing between two adjacent Helios regions. Each region has a
//! distinct ordered history. A frozen or reserved avatar cannot move. Only
//! the west can create an avatar, and a source export permanently fences it.
//! The admission adapter verifies bilateral approvals and the finality of
//! remote evidence. Raw entries are never a public client protocol.
use crate::{moved, Point, BOUNDARY_MM, MAX_PLAYERS, STEP_MM};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::{Command, Phase, Receipt, Transfers},
    IdentityId, OperationId,
};

pub mod view;
pub const MAX_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    West,
    East,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    pub domain: DomainId,
    pub configuration: [u8; 32],
    pub scene: [u8; 32],
    pub capacity: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Map {
    pub world: DomainId,
    pub rules: [u8; 32],
    pub west: Region,
    pub east: Region,
}
impl Map {
    pub fn region(&self, side: Side) -> Region {
        match side {
            Side::West => self.west,
            Side::East => self.east,
        }
    }
    pub fn valid(&self) -> bool {
        self.world.0 != [0; 32]
            && self.rules != [0; 32]
            && self.west.domain != self.east.domain
            && [self.west, self.east].iter().all(|r| {
                r.domain.0 != [0; 32]
                    && r.configuration != [0; 32]
                    && r.scene != [0; 32]
                    && (1..=MAX_PLAYERS).contains(&usize::from(r.capacity))
            })
    }
}

/// This specific profile maps one authenticated account to one avatar.
/// Positions are millimetres, relative to the centre of the local region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Avatar {
    pub actor: IdentityId,
    pub position: Point,
    pub generation: u64,
    pub sequence: u64,
    pub last_tick: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Enter,
    Step {
        generation: u64,
        sequence: u64,
        x: i8,
        z: i8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crossing {
    pub snapshot: Avatar,
    pub change: Command,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entry {
    Open {
        layout: Box<Map>,
        side: Side,
    },
    /// Actor and tick are authority observations.
    Input {
        domain: DomainId,
        actor: IdentityId,
        op: OperationId,
        tick: u64,
        action: Action,
    },
    Cross(Box<Crossing>),
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("region entry")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    Scope,
    Conflict,
    Fenced,
    Stale,
    Capacity,
    Phase,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Recorded {
        position: u64,
        replayed: bool,
        receipt: Option<Box<Receipt>>,
    },
    Refused(Error),
    Noop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zone {
    history: Vec<Entry>,
    records: Vec<Option<Box<Receipt>>>,
    transfers: Transfers,
    present: BTreeMap<IdentityId, Avatar>,
    pending: BTreeMap<IdentityId, (OperationId, Avatar)>,
    entered: BTreeSet<IdentityId>,
}
impl Zone {
    pub fn history(&self) -> &[Entry] {
        &self.history
    }
    pub fn layout(&self) -> Option<(Map, Side)> {
        match self.history.first()? {
            Entry::Open { layout, side } => Some((**layout, *side)),
            _ => None,
        }
    }
    pub fn active(&self, actor: IdentityId) -> Option<Avatar> {
        self.present.get(&actor).copied()
    }
    pub fn transfers(&self) -> &Transfers {
        &self.transfers
    }
    pub fn occupied(&self) -> usize {
        self.present.len() + self.pending.len()
    }

    fn original(&self, e: &Entry) -> Option<Reply> {
        let (index, prior) = self
            .history
            .iter()
            .enumerate()
            .find(|(_, old)| match (old, e) {
                (Entry::Open { .. }, Entry::Open { .. }) => true,
                (
                    Entry::Input {
                        actor: a, op: k, ..
                    },
                    Entry::Input {
                        actor: b, op: l, ..
                    },
                ) => a == b && k == l,
                (Entry::Cross(a), Entry::Cross(b)) => a.change == b.change,
                _ => false,
            })?;
        let same = match (prior, e) {
            (
                Entry::Input {
                    action: a,
                    domain: d,
                    ..
                },
                Entry::Input {
                    action: b,
                    domain: f,
                    ..
                },
            ) => a == b && d == f,
            _ => prior == e,
        };
        Some(if same {
            Reply::Recorded {
                position: index as u64 + 1,
                replayed: true,
                receipt: self.records[index].clone(),
            }
        } else {
            Reply::Refused(Error::Conflict)
        })
    }

    pub fn apply(&mut self, entry: Entry) -> Reply {
        if let Some(r) = self.original(&entry) {
            return r;
        }
        let mut next = self.clone();
        let receipt = match next.transition(&entry) {
            Ok(r) => r.map(Box::new),
            Err(e) => return Reply::Refused(e),
        };
        // Capacity and one terminal log slot per outstanding lock/reservation
        // are part of the same decision, including under client input load.
        if next.history.len() + 1 + next.pending.len() > MAX_ENTRIES
            || next.pending.len() != next.transfers.pending_finalizations()
        {
            return Reply::Refused(Error::Capacity);
        }
        next.history.push(entry);
        next.records.push(receipt.clone());
        *self = next;
        Reply::Recorded {
            position: self.history.len() as u64,
            replayed: false,
            receipt,
        }
    }

    fn transition(&mut self, e: &Entry) -> Result<Option<Receipt>, Error> {
        if let Entry::Open { layout, side } = e {
            if !layout.valid() {
                return Err(Error::Invalid);
            }
            self.transfers = Transfers::new(layout.region(*side).domain);
            return Ok(None);
        }
        let (layout, side) = self.layout().ok_or(Error::Scope)?;
        let region = layout.region(side);
        match e {
            Entry::Open { .. } => unreachable!(),
            Entry::Input {
                actor,
                op,
                domain,
                tick,
                action,
            } => {
                if *domain != region.domain || actor.0 == [0; 32] || op.0 == [0; 16] || *tick == 0 {
                    return Err(Error::Scope);
                }
                match action {
                    Action::Enter => {
                        if side != Side::West || !self.entered.insert(*actor) {
                            return Err(Error::Fenced);
                        }
                        if self.occupied() >= usize::from(region.capacity) {
                            return Err(Error::Capacity);
                        }
                        self.present.insert(
                            *actor,
                            Avatar {
                                actor: *actor,
                                position: Point {
                                    x: BOUNDARY_MM - STEP_MM,
                                    z: 0,
                                },
                                generation: 1,
                                sequence: 0,
                                last_tick: *tick,
                            },
                        );
                    }
                    Action::Step {
                        generation,
                        sequence,
                        x,
                        z,
                    } => {
                        let avatar = self.present.get_mut(actor).ok_or(Error::Fenced)?;
                        if avatar.generation != *generation
                            || avatar.sequence.checked_add(1) != Some(*sequence)
                            || *tick <= avatar.last_tick
                        {
                            return Err(Error::Stale);
                        }
                        avatar.position =
                            moved(avatar.position, *x, *z).map_err(|_| Error::Invalid)?;
                        avatar.sequence = *sequence;
                        avatar.last_tick = *tick;
                    }
                }
                Ok(None)
            }
            Entry::Cross(c) => self.cross(layout, c).map(Some),
        }
    }

    fn cross(&mut self, layout: Map, c: &Crossing) -> Result<Receipt, Error> {
        let before = self.transfers.revision();
        let receipt = self
            .transfers
            .apply(c.change.clone())
            .map_err(|_| Error::Phase)?;
        let contract = &receipt.contract;
        let pose = c.snapshot;
        let who = pose.actor;
        if receipt.revision <= before
            || contract.source != layout.west.domain
            || contract.target != layout.east.domain
            || contract.source_configuration != layout.west.configuration
            || contract.target_configuration != layout.east.configuration
            || contract.terms == [0; 32]
            || contract.transfer.0 == [0; 16]
            || contract.asset != AssetInstanceId(who.0)
            || contract.beneficiary != who
            || who.0 == [0; 32]
            || contract.generation != pose.generation
            || pose.generation != 1
            || pose.sequence == 0
            || pose.last_tick == 0
            || pose.position.x != BOUNDARY_MM
            || !(-BOUNDARY_MM..=BOUNDARY_MM).contains(&pose.position.z)
        {
            return Err(Error::Scope);
        }
        let reservation = (contract.transfer, pose);
        match receipt.phase {
            Phase::Locked => {
                if self.present.remove(&who) != Some(pose) {
                    return Err(Error::Stale);
                }
                self.pending.insert(who, reservation);
            }
            Phase::Prepared => {
                if self.occupied() >= usize::from(layout.east.capacity) {
                    return Err(Error::Capacity);
                }
                if self.present.contains_key(&who)
                    || self.pending.insert(who, reservation).is_some()
                {
                    return Err(Error::Fenced);
                }
            }
            phase => {
                if self.pending.remove(&who) != Some(reservation) {
                    return Err(Error::Conflict);
                }
                match phase {
                    Phase::Active => {
                        let target = Avatar {
                            generation: pose.generation + 1,
                            position: Point {
                                x: -BOUNDARY_MM,
                                z: pose.position.z,
                            },
                            ..pose
                        };
                        self.present.insert(who, target);
                    }
                    Phase::Aborted => {
                        let sequence = pose.sequence.checked_add(1).ok_or(Error::Stale)?;
                        self.present.insert(who, Avatar { sequence, ..pose });
                    }
                    Phase::Exported | Phase::Released => {}
                    _ => unreachable!(),
                }
            }
        }
        Ok(receipt)
    }
}
