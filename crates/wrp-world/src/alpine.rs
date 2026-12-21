//! Cooperative survey. Only a host clock may advance the tick. Accepted
//! intents in log order are the sole source of derived positions and credit.
use crate::{moved, Decision, Point, INTERACTION_MM, MAX_PLAYERS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wrp_core::{IdentityId, OperationId};

pub const PROFILE: &str = "alpine-station/1";
pub const STATIONS: [Point; 3] = [
    Point { x: -4000, z: 0 },
    Point { x: -4000, z: -4500 },
    Point { x: 3500, z: -4500 },
];
pub const MAX_ACTIONS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Join,
    Move { x: i8, z: i8 },
    Calibrate { station: u8 },
    Upload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub actor: IdentityId,
    pub operation: OperationId,
    pub expected_revision: u64,
    pub action: Action,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Conflict,
    Stale,
    Capacity,
    AlreadyJoined,
    MissingPlayer,
    AlreadyMoved,
    InvalidMove,
    Blocked,
    OutOfRange,
    Sequence,
    Complete,
    History,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Survey {
    tick: u64,
    players: BTreeMap<IdentityId, (Point, Option<u64>)>,
    calibrated: Vec<IdentityId>,
    uploaded_by: Option<IdentityId>,
    history: Vec<(u64, Intent)>,
    keys: BTreeMap<(IdentityId, OperationId), usize>,
}
impl Survey {
    pub fn revision(&self) -> u64 {
        self.history.len() as u64
    }
    pub fn tick(&self) -> u64 {
        self.tick
    }
    pub fn calibrated(&self) -> &[IdentityId] {
        &self.calibrated
    }
    pub fn uploaded_by(&self) -> Option<IdentityId> {
        self.uploaded_by
    }
    pub fn positions(&self) -> impl Iterator<Item = (IdentityId, Point)> + '_ {
        self.players.iter().map(|(id, (pos, _))| (*id, *pos))
    }
    pub fn position(&self, actor: IdentityId) -> Option<Point> {
        self.players.get(&actor).map(|p| p.0)
    }
    pub fn advance(&mut self, tick: u64) -> Result<u64, Error> {
        if tick < self.tick {
            return Err(Error::Stale);
        }
        self.tick = tick;
        Ok(tick)
    }
    pub fn lookup(&self, actor: IdentityId, key: OperationId) -> Option<Decision> {
        self.keys.get(&(actor, key)).map(|&i| Decision {
            revision: i as u64 + 1,
            tick: self.history[i].0,
            replayed: false,
        })
    }
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, Error> {
        let key = (intent.actor, intent.operation);
        if let Some(&i) = self.keys.get(&key) {
            if self.history[i].1 != intent {
                return Err(Error::Conflict);
            }
            return Ok(Decision {
                revision: i as u64 + 1,
                tick: self.history[i].0,
                replayed: true,
            });
        }
        if intent.expected_revision != self.revision() {
            return Err(Error::Stale);
        }
        if self.history.len() >= MAX_ACTIONS {
            return Err(Error::Capacity);
        }
        if self.uploaded_by.is_some() {
            return Err(Error::Complete);
        }
        if intent.action == Action::Join {
            if self.players.contains_key(&intent.actor) {
                return Err(Error::AlreadyJoined);
            }
            if self.players.len() >= MAX_PLAYERS {
                return Err(Error::Capacity);
            }
            self.players.insert(intent.actor, (Point::default(), None));
        } else {
            let (pos, last) = self
                .players
                .get_mut(&intent.actor)
                .ok_or(Error::MissingPlayer)?;
            match intent.action {
                Action::Join => unreachable!(),
                Action::Move { x, z } => {
                    if *last == Some(self.tick) {
                        return Err(Error::AlreadyMoved);
                    }
                    let next = moved(*pos, x, z).map_err(|_| Error::InvalidMove)?;
                    if next.x.abs() > 8000
                        || next.z.abs() > 8000
                        || (next.x >= 4100 && next.z < -4300)
                    {
                        return Err(Error::Blocked);
                    }
                    *pos = next;
                    *last = Some(self.tick);
                }
                Action::Calibrate { station } => {
                    if usize::from(station) != self.calibrated.len() {
                        return Err(Error::Sequence);
                    }
                    let target = STATIONS.get(usize::from(station)).ok_or(Error::Sequence)?;
                    if !pos.within(*target, INTERACTION_MM) {
                        return Err(Error::OutOfRange);
                    }
                    self.calibrated.push(intent.actor);
                }
                Action::Upload => {
                    if self.calibrated.len() != STATIONS.len() {
                        return Err(Error::Sequence);
                    }
                    if !pos.within(Point::default(), INTERACTION_MM) {
                        return Err(Error::OutOfRange);
                    }
                    self.uploaded_by = Some(intent.actor);
                }
            }
        }
        self.keys.insert(key, self.history.len());
        self.history.push((self.tick, intent));
        Ok(Decision {
            revision: self.revision(),
            tick: self.tick,
            replayed: false,
        })
    }
    pub fn history(&self) -> &[(u64, Intent)] {
        &self.history
    }
    pub fn restore(tick: u64, records: &[(u64, Intent)]) -> Result<Self, Error> {
        if records.len() > MAX_ACTIONS {
            return Err(Error::Capacity);
        }
        let mut result = Self::default();
        for &(when, intent) in records {
            result.advance(when)?;
            if result.apply(intent)?.replayed {
                return Err(Error::History);
            }
        }
        result.advance(tick)?;
        Ok(result)
    }
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.tick >= previous.tick
            && self.history.starts_with(&previous.history)
            && self
                .history
                .get(previous.history.len())
                .is_none_or(|r| r.0 >= previous.tick)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn make(s: &Survey, n: u8, action: Action) -> Intent {
        let mut key = [0; 16];
        key[..8].copy_from_slice(&s.revision().to_le_bytes());
        Intent {
            actor: IdentityId([n; 32]),
            operation: OperationId(key),
            expected_revision: s.revision(),
            action,
        }
    }
    fn step(s: &mut Survey, n: u8, action: Action) {
        s.apply(make(s, n, action)).unwrap();
    }
    #[test]
    fn cooperative_upload_preserves_credit_and_replay() {
        let mut s = Survey::default();
        for n in [1, 2] {
            step(&mut s, n, Action::Join);
        }
        assert_eq!(s.apply(make(&s, 1, Action::Upload)), Err(Error::Sequence));
        assert_eq!(
            s.apply(make(&s, 2, Action::Calibrate { station: 0 })),
            Err(Error::OutOfRange)
        );
        for (index, (x, z, count)) in [(-1, 0, 16), (0, -1, 18), (1, 0, 30)]
            .into_iter()
            .enumerate()
        {
            for _ in 0..count {
                s.advance(s.tick() + 1).unwrap();
                step(&mut s, 1, Action::Move { x, z });
                assert_eq!(
                    s.apply(make(&s, 1, Action::Move { x, z })),
                    Err(Error::AlreadyMoved)
                );
            }
            step(
                &mut s,
                1,
                Action::Calibrate {
                    station: index as u8,
                },
            );
        }
        assert_eq!(s.apply(make(&s, 1, Action::Upload)), Err(Error::OutOfRange));
        let upload = make(&s, 2, Action::Upload);
        let decision = s.apply(upload).unwrap();
        let mut restored = Survey::restore(s.tick(), s.history()).unwrap();
        assert_eq!(s, restored);
        assert_eq!(restored.uploaded_by(), Some(upload.actor));
        assert_eq!(
            restored.lookup(upload.actor, upload.operation),
            Some(decision)
        );
        assert!(restored.apply(upload).unwrap().replayed);
        assert_eq!(
            restored.apply(Intent {
                action: Action::Join,
                ..upload
            }),
            Err(Error::Conflict)
        );
        assert_eq!(
            restored.apply(make(&s, 2, Action::Upload)),
            Err(Error::Complete)
        );
    }
    #[test]
    fn history_rejects_duplicates_backdated_additions_and_forks() {
        let mut s = Survey::default();
        step(&mut s, 1, Action::Join);
        let r = s.history()[0];
        assert_eq!(Survey::restore(0, &[r, r]), Err(Error::History));
        let mut newer = s.clone();
        s.advance(10).unwrap();
        step(&mut newer, 2, Action::Join);
        newer.advance(12).unwrap();
        assert!(!newer.extends_history(&s));
        assert!(Survey::restore(0, &[(1, r.1)]).is_err());
        let mut fork = Survey::default();
        step(&mut fork, 2, Action::Join);
        fork.advance(12).unwrap();
        assert!(!fork.extends_history(&s));
    }
}
