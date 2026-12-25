//! Per-region, alias-only viewport. The authenticated reader supplies a
//! trusted history floor, scene clearance and current read barrier for this
//! particular viewer. No inventory, controller key or transfer evidence.
use super::{Error, Map, Side, Zone};
use crate::{Point, BOUNDARY_MM, MAX_PLAYERS, TICK_MS};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::{asset_instance::DomainId, IdentityId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    pub layout: Map,
    pub side: Side,
    pub viewer: IdentityId,
    pub session: [u8; 16],
    pub epoch: u64,
    pub start: u64,
    pub until: u64,
    pub aliases: BTreeMap<IdentityId, u16>,
    pub approved_scene: [u8; 32],
}

pub struct Read<'a> {
    pub state: &'a Zone,
    pub floor: &'a Zone,
    pub permit: &'a Permit,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub world: DomainId,
    pub region: DomainId,
    pub session: [u8; 16],
    pub rules: [u8; 32],
    pub scene: [u8; 32],
    pub tick_ms: u64,
    pub observed: u64,
    pub offset_x_mm: i32,
    pub half_extent_mm: i32,
    pub positions: BTreeMap<u16, Point>,
}

pub struct Cached {
    permit: Permit,
    head: usize,
    view: View,
}

pub fn fetch_region(read: &Read<'_>) -> Result<Cached, Error> {
    let p = read.permit;
    let expected = Some((p.layout, p.side));
    let region = p.layout.region(p.side);
    if read.state.layout() != expected
        || read.floor.layout() != expected
        || !read.state.history.starts_with(&read.floor.history)
    {
        return Err(Error::Stale);
    }
    if p.viewer.0 == [0; 32]
        || p.session == [0; 16]
        || p.epoch == 0
        || p.start == 0
        || read.at < p.start
        || read.at >= p.until
        || p.approved_scene != region.scene
        || p.aliases.len() > MAX_PLAYERS
        || p.aliases.keys().any(|k| k.0 == [0; 32])
        || p.aliases.values().any(|v| *v == 0)
        || p.aliases.values().collect::<BTreeSet<_>>().len() != p.aliases.len()
    {
        return Err(Error::Scope);
    }
    let positions = p
        .aliases
        .iter()
        .filter_map(|(actor, alias)| {
            read.state
                .active(*actor)
                .map(|avatar| (*alias, avatar.position))
        })
        .collect();
    let view = View {
        world: p.layout.world,
        region: region.domain,
        session: p.session,
        rules: p.layout.rules,
        scene: region.scene,
        tick_ms: TICK_MS,
        observed: read.at,
        offset_x_mm: if p.side == Side::West {
            0
        } else {
            2 * BOUNDARY_MM
        },
        half_extent_mm: BOUNDARY_MM,
        positions,
    };
    Ok(Cached {
        permit: p.clone(),
        head: read.state.history.len(),
        view,
    })
}

impl Cached {
    pub fn present(&self, current: &Read<'_>) -> Result<View, Error> {
        let mut check = fetch_region(current)?;
        if self.permit != check.permit || self.head != check.head || current.at < self.view.observed
        {
            return Err(Error::Stale);
        }
        check.view.observed = self.view.observed;
        if check.view != self.view {
            return Err(Error::Stale);
        }
        Ok(self.view.clone())
    }
}
