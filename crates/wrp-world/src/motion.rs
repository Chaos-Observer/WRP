//! Disposable Helios motion. The host supplies a fresh, authenticated
//! scope and read view per sample. No global player ids, private inventory,
//! operation receipts or world mutations are exposed through this projection.
use crate::{moved, Point, World, BOUNDARY_MM, MAX_PLAYERS};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::{asset_instance::DomainId, IdentityId};

pub const MAX_DELTA_WINDOW: u8 = 16;
pub const MAX_PREDICTION: usize = 3;
pub const SELF: u16 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Stream {
    pub region: DomainId,
    /// Unique for each admission. Never reuse across viewers or restarts.
    pub session: [u8; 16],
    pub epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Interest {
    pub stream: Stream,
    pub viewer: IdentityId,
    pub visible: BTreeMap<IdentityId, u16>,
    pub radius_mm: i32,
    pub starts: u64,
    pub until: u64,
    pub delta_window: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Invalid,
    Closed,
    Stale,
    SnapshotRequired,
    NoPrediction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Frame {
    pub stream: Stream,
    pub sequence: u64,
    pub tick: u64,
    /// None means replace the entire visible set.
    pub base: Option<u64>,
    pub positions: BTreeMap<u16, Point>,
    pub removed: BTreeSet<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub stream: Stream,
    pub radius_mm: i32,
    pub starts: u64,
    pub until: u64,
    pub delta_window: u8,
}

pub struct Subscription {
    interest: Interest,
    sequence: u64,
    last_tick: Option<u64>,
    revision: u64,
    deltas: u8,
    previous: BTreeMap<u16, Point>,
    closed: bool,
}

impl Subscription {
    pub fn enter(interest: Interest, world: &World) -> Result<Self, Error> {
        if interest.visible.len() >= MAX_PLAYERS {
            return Err(Error::Invalid);
        }
        let aliases: BTreeSet<_> = interest.visible.values().copied().collect();
        if interest.stream.region.0 == [0; 32]
            || interest.stream.session == [0; 16]
            || interest.stream.epoch == 0
            || interest.viewer.0 == [0; 32]
            || interest.visible.contains_key(&interest.viewer)
            || interest.visible.contains_key(&IdentityId([0; 32]))
            || aliases.len() != interest.visible.len()
            || aliases.contains(&SELF)
            || !(1..=BOUNDARY_MM).contains(&interest.radius_mm)
            || !(1..=MAX_DELTA_WINDOW).contains(&interest.delta_window)
        {
            return Err(Error::Invalid);
        }
        if world.player(interest.viewer).is_none()
            || world.tick() < interest.starts
            || world.tick() >= interest.until
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            interest,
            sequence: 0,
            last_tick: None,
            revision: world.revision(),
            deltas: 0,
            previous: BTreeMap::new(),
            closed: false,
        })
    }

    pub fn view(&self) -> View {
        let i = &self.interest;
        View {
            stream: i.stream,
            radius_mm: i.radius_mm,
            starts: i.starts,
            until: i.until,
            delta_window: i.delta_window,
        }
    }
    pub fn leave(&mut self) {
        self.previous.clear();
        self.interest.visible.clear();
        self.closed = true;
    }

    /// One frame per authority tick. Missing acknowledgement, drift or the
    /// configured delta bound causes a full, filtered replacement. A client
    /// can acknowledge only the last frame sent on this subscription.
    pub fn observe_motion(
        &mut self,
        world: &World,
        current: Option<&Interest>,
        ack: Option<u64>,
    ) -> Result<Frame, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let now = world.tick();
        if current != Some(&self.interest)
            || now < self.interest.starts
            || now >= self.interest.until
        {
            self.leave();
            return Err(Error::Denied);
        }
        if self.last_tick.is_some_and(|t| t >= now)
            || self.revision > world.revision()
            || ack.is_some_and(|a| a > self.sequence)
        {
            return Err(Error::Stale);
        }
        let center = world
            .player(self.interest.viewer)
            .ok_or(Error::Denied)?
            .position;
        let mut visible = BTreeMap::from([(SELF, center)]);
        for (actor, alias) in &self.interest.visible {
            if let Some(player) = world.player(*actor) {
                if center.within(player.position, self.interest.radius_mm) {
                    visible.insert(*alias, player.position);
                }
            }
        }
        let delta = self
            .last_tick
            .is_some_and(|t| t.checked_add(1) == Some(now))
            && ack == Some(self.sequence)
            && self.deltas < self.interest.delta_window;
        let mut frame = Frame {
            stream: self.interest.stream,
            sequence: self.sequence.checked_add(1).ok_or(Error::Stale)?,
            tick: now,
            base: delta.then_some(self.sequence),
            positions: visible.clone(),
            removed: BTreeSet::new(),
        };
        if delta {
            frame
                .positions
                .retain(|id, p| self.previous.get(id) != Some(p));
            frame.removed = self
                .previous
                .keys()
                .copied()
                .filter(|id| !visible.contains_key(id))
                .collect();
            self.deltas += 1;
        } else {
            self.deltas = 0;
        }
        self.previous = visible;
        self.last_tick = Some(now);
        self.revision = world.revision();
        self.sequence = frame.sequence;
        Ok(frame)
    }
}

/// Local viewer. Frames are already authenticated by the transport. An
/// incomplete or rejected frame never partially updates the presentation.
pub struct Viewer {
    scope: View,
    tick: Option<u64>,
    sequence: u64,
    deltas: u8,
    positions: BTreeMap<u16, Point>,
    gap: bool,
    floor: u64,
    closed: bool,
}

impl Viewer {
    pub fn new(scope: View) -> Self {
        Self {
            scope,
            tick: None,
            sequence: 0,
            deltas: 0,
            positions: BTreeMap::new(),
            gap: true,
            floor: scope.starts,
            closed: false,
        }
    }
    pub fn leave(&mut self) {
        self.closed = true;
        self.positions.clear();
    }
    /// Advance the trusted presentation clock even when no frames arrive.
    /// Drop the visible set on expiry or prolonged loss. An explicit
    /// revocation must also call leave immediately.
    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.floor {
            return Err(Error::Stale);
        }
        if now >= self.scope.until {
            self.leave();
            return Err(Error::Denied);
        }
        self.floor = now;
        if self
            .tick
            .is_some_and(|t| now.saturating_sub(t) > u64::from(self.scope.delta_window))
        {
            self.gap = true;
            self.positions.clear();
        }
        Ok(())
    }
    pub fn ack(&self) -> Option<u64> {
        (!self.closed && !self.gap).then_some(self.sequence)
    }
    pub fn position(&self, alias: u16) -> Option<Point> {
        self.ack()?;
        self.positions.get(&alias).copied()
    }

    pub fn receive(&mut self, f: &Frame) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if f.stream != self.scope.stream {
            return Err(Error::Denied);
        }
        if f.tick >= self.scope.until {
            self.leave();
            return Err(Error::Denied);
        }
        if f.sequence <= self.sequence
            || f.tick < self.floor
            || self.tick.is_some_and(|t| f.tick <= t)
        {
            return Err(Error::Stale);
        }
        if f.positions.len() > MAX_PLAYERS || f.removed.len() > MAX_PLAYERS {
            return Err(Error::Invalid);
        }
        let mut next = if let Some(base) = f.base {
            if self.gap
                || base != self.sequence
                || base.checked_add(1) != Some(f.sequence)
                || self.tick.and_then(|t| t.checked_add(1)) != Some(f.tick)
                || self.deltas >= self.scope.delta_window
            {
                self.gap = true;
                return Err(Error::SnapshotRequired);
            }
            self.positions.clone()
        } else {
            if !f.removed.is_empty() {
                return Err(Error::Invalid);
            }
            BTreeMap::new()
        };
        for id in &f.removed {
            if *id == SELF || next.remove(id).is_none() || f.positions.contains_key(id) {
                return Err(Error::Invalid);
            }
        }
        next.extend(f.positions.iter().map(|(id, p)| (*id, *p)));
        let center = *next.get(&SELF).ok_or(Error::Invalid)?;
        if next.len() > MAX_PLAYERS
            || next.values().any(|p| {
                p.x.unsigned_abs() > BOUNDARY_MM as u32
                    || p.z.unsigned_abs() > BOUNDARY_MM as u32
                    || !p.within(center, self.scope.radius_mm)
            })
        {
            return Err(Error::Invalid);
        }
        self.positions = next;
        self.sequence = f.sequence;
        self.tick = Some(f.tick);
        self.floor = f.tick;
        self.gap = false;
        self.deltas = if f.base.is_some() { self.deltas + 1 } else { 0 };
        Ok(())
    }

    /// Predict only this viewer's next few movement steps. Every call starts
    /// from the latest accepted position. A later frame corrects the preview.
    pub fn predict_frame(&self, steps: &[(i8, i8)]) -> Result<Point, Error> {
        let mut position = self.position(SELF).ok_or(Error::NoPrediction)?;
        if steps.len() > MAX_PREDICTION
            || self
                .tick
                .and_then(|t| t.checked_add(steps.len() as u64))
                .is_none_or(|t| t >= self.scope.until)
        {
            return Err(Error::NoPrediction);
        }
        for &(x, z) in steps {
            position = moved(position, x, z).map_err(|_| Error::Invalid)?;
        }
        Ok(position)
    }
}

#[cfg(test)]
mod tests;
