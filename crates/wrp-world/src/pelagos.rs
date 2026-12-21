//! A finite restoration survey. Only accepted changes need replication.
//! The terrain is generated from immutable inputs and never from a client mesh.
use serde::{Deserialize, Serialize};
use wrp_core::{IdentityId, OperationId};

pub const PROFILE: &str = "pelagos-atoll/1";
pub const SIDE: usize = 33;
pub const SITES: usize = 3;
pub const MAX_ACTIONS: usize = SITES * 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Scene {
    pub profile: &'static str,
    pub seed: u32,
    pub side: usize,
    pub spawn: [u8; 2],
    pub sites: [[u8; 2]; SITES],
    pub height_cm: Vec<i32>,
}

/// Integer lattice noise with bilinear interpolation. All arithmetic except
/// the explicit 32-bit mixing operations fits the JavaScript exact range.
fn field(seed: u32, x: i32, z: i32, step: i32) -> i32 {
    let sample = |i: i32, j: i32| {
        let mut v =
            seed ^ (i as u32).wrapping_mul(0x9e3779b1) ^ (j as u32).wrapping_mul(0x85ebca77);
        v = (v ^ (v >> 16)).wrapping_mul(0x7feb352d);
        v = (v ^ (v >> 15)).wrapping_mul(0x846ca68b);
        (v >> 24) as i32 - 128
    };
    let (i, j, a, b) = (x / step, z / step, x % step, z % step);
    let row = |k| sample(i, k) * (step - a) + sample(i + 1, k) * a;
    (row(j) * (step - b) + row(j + 1) * b) / (step * step)
}
pub fn generate(seed: u32) -> Scene {
    let offset = |shift: u32| 6 + ((seed >> shift) % 4) as u8;
    let sites = [
        [16 - offset(0), 16],
        [16, 16 - offset(8)],
        [16 + offset(16), 16],
    ];
    let mut height_cm = Vec::with_capacity(SIDE * SIDE);
    for z in 0..SIDE as i32 {
        for x in 0..SIDE as i32 {
            let radius = (x - 16).pow(2) + (z - 16).pow(2);
            let height = 360 - 2 * radius
                + field(seed, x, z, 8) * 2
                + field(!seed, x, z, 4)
                + field(seed, x, z, 2) / 3;
            // Contiguous dry corridors connect each survey site to the camp.
            let trail = radius <= 81 && (x == 16 || z == 16);
            height_cm.push(if trail { height.max(65) } else { height });
        }
    }
    Scene {
        profile: PROFILE,
        seed,
        side: SIDE,
        spawn: [16, 16],
        sites,
        height_cm,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Sample,
    Restore,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub seed: u32,
    pub actor: IdentityId,
    pub operation: OperationId,
    pub site: u8,
    pub action: Action,
    pub expected_revision: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    WrongRegion,
    Conflict,
    Stale,
    Occupied,
    NeedsSample,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub revision: u8,
    pub replayed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Survey {
    seed: u32,
    history: Vec<Intent>,
}
impl Survey {
    pub fn new(seed: u32) -> Self {
        Self {
            seed,
            history: Vec::new(),
        }
    }
    pub fn seed(&self) -> u32 {
        self.seed
    }
    pub fn history(&self) -> &[Intent] {
        &self.history
    }
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, Error> {
        if intent.seed != self.seed {
            return Err(Error::WrongRegion);
        }
        if intent.site as usize >= SITES
            || intent.actor.0 == [0; 32]
            || intent.operation.0 == [0; 16]
        {
            return Err(Error::Invalid);
        }
        if let Some((i, old)) = self
            .history
            .iter()
            .enumerate()
            .find(|(_, e)| e.operation == intent.operation)
        {
            return if old == &intent {
                Ok(Decision {
                    revision: i as u8 + 1,
                    replayed: true,
                })
            } else {
                Err(Error::Conflict)
            };
        }
        if intent.expected_revision as usize != self.history.len() {
            return Err(Error::Stale);
        }
        let phase = self
            .history
            .iter()
            .filter(|e| e.site == intent.site)
            .count();
        match (phase, intent.action) {
            (0, Action::Sample) | (1, Action::Restore) => {}
            (0, Action::Restore) => return Err(Error::NeedsSample),
            _ => return Err(Error::Occupied),
        }
        self.history.push(intent);
        Ok(Decision {
            revision: self.history.len() as u8,
            replayed: false,
        })
    }
    pub fn restore(seed: u32, history: &[Intent]) -> Result<Self, Error> {
        if history.len() > MAX_ACTIONS {
            return Err(Error::Invalid);
        }
        let mut state = Self::new(seed);
        for intent in history {
            if state.apply(*intent)?.replayed {
                return Err(Error::Conflict);
            }
        }
        Ok(state)
    }
    pub fn extends_history(&self, old: &Self) -> bool {
        self.seed == old.seed && self.history.starts_with(&old.history)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_sites_are_connected_by_dry_trails() {
        for seed in (0..256).chain([u32::MAX, 0x80000000, 9999999]) {
            let scene = generate(seed);
            assert_eq!(scene.height_cm.len(), SIDE * SIDE);
            assert_eq!(scene, generate(seed));
            for [mut x, mut z] in scene.sites {
                loop {
                    assert!(scene.height_cm[z as usize * SIDE + x as usize] >= 65);
                    match (x, z) {
                        (16, 16) => break,
                        (16, _) => z += 1,
                        (0..=15, _) => x += 1,
                        _ => x -= 1,
                    }
                }
            }
        }
    }
    #[test]
    fn contention_is_ordered_and_user_deltas_survive_regeneration() {
        let first = Intent {
            seed: 42,
            actor: IdentityId([1; 32]),
            operation: OperationId([1; 16]),
            site: 0,
            action: Action::Sample,
            expected_revision: 0,
        };
        let mut state = Survey::new(42);
        assert_eq!(
            state.apply(Intent {
                action: Action::Restore,
                ..first
            }),
            Err(Error::NeedsSample)
        );
        assert_eq!(
            state.apply(Intent { seed: 43, ..first }),
            Err(Error::WrongRegion)
        );
        assert_eq!(
            state.apply(Intent { site: 3, ..first }),
            Err(Error::Invalid)
        );
        state.apply(first).unwrap();
        let rival = Intent {
            actor: IdentityId([2; 32]),
            ..first
        };
        assert_eq!(state.apply(rival), Err(Error::Conflict));
        let rival = Intent {
            operation: OperationId([2; 16]),
            ..rival
        };
        assert_eq!(state.apply(rival), Err(Error::Stale));
        assert_eq!(
            state.apply(Intent {
                expected_revision: 1,
                ..rival
            }),
            Err(Error::Occupied)
        );
        for i in 1..6u8 {
            state
                .apply(Intent {
                    expected_revision: i,
                    operation: OperationId([i + 1; 16]),
                    site: i / 2,
                    action: if i % 2 == 1 {
                        Action::Restore
                    } else {
                        Action::Sample
                    },
                    ..rival
                })
                .unwrap();
        }
        let mut copy = Survey::restore(42, state.history()).unwrap();
        assert!(copy.apply(first).unwrap().replayed);
        assert_eq!(copy, state);
        assert!(Survey::restore(42, &[first, first]).is_err());
        assert!(Survey::restore(42, &[first; 7]).is_err());
        assert!(!Survey::new(42).extends_history(&copy));
        assert_eq!(generate(copy.seed()), generate(42));
    }
}
