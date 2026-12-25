//! Helios local simulation profile. The host authenticates actors and owns the
//! 100 ms tick. No peer may advance time by sending movement commands.
//! Inventory here is scenario material, not a portable asset ledger.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wrp_core::{IdentityId, OperationId};

pub mod alpine;
pub mod motion;
pub mod pelagos;
pub mod publication;
pub mod seam;
pub mod workshop;

pub const PROFILE: &str = "helios-local/2";
pub const TICK_MS: u64 = 100;
pub const STEP_MM: i32 = 250;
pub const BOUNDARY_MM: i32 = 24_000;
pub const INTERACTION_MM: i32 = 1_500;
pub const MAX_PLAYERS: usize = 64;
pub const MAX_OPERATIONS: usize = 4096;
pub const RESOURCES: [Point; 3] = [
    Point { x: 3000, z: 0 },
    Point { x: 0, z: -4000 },
    Point { x: -3500, z: 1000 },
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub x: i32,
    pub z: i32,
}

impl Point {
    pub fn within(self, other: Self, radius: i32) -> bool {
        let x = i128::from(self.x) - i128::from(other.x);
        let z = i128::from(self.z) - i128::from(other.z);
        radius >= 0 && x * x + z * z <= i128::from(radius) * i128::from(radius)
    }
}

/// Axis validation precedes arithmetic. Diagonal movement uses a smaller
/// integer step so it cannot exceed the cardinal speed budget.
pub fn moved(position: Point, x: i8, z: i8) -> Result<Point, Error> {
    if !(-1..=1).contains(&x) || !(-1..=1).contains(&z) || (x == 0 && z == 0) {
        return Err(Error::InvalidMove);
    }
    let step = if x != 0 && z != 0 { 176 } else { STEP_MM };
    let next_x = i64::from(position.x) + i64::from(x) * i64::from(step);
    let next_z = i64::from(position.z) + i64::from(z) * i64::from(step);
    Ok(Point {
        x: next_x.clamp(-i64::from(BOUNDARY_MM), i64::from(BOUNDARY_MM)) as i32,
        z: next_z.clamp(-i64::from(BOUNDARY_MM), i64::from(BOUNDARY_MM)) as i32,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Join,
    Move {
        x: i8,
        z: i8,
    },
    Gather {
        resource: u8,
    },
    BuildBeacon,
    /// Voluntarily give an exact number of samples to another participant
    /// at the beacon. Only the authenticated holder's inventory can decrease.
    TransferSamples {
        recipient: IdentityId,
        amount: u8,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub actor: IdentityId,
    pub operation: OperationId,
    pub expected_revision: u64,
    pub command: Command,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub revision: u64,
    pub tick: u64,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    Conflict,
    Stale,
    Capacity,
    InvalidMove,
    MissingPlayer,
    AlreadyJoined,
    AlreadyMoved,
    OutOfRange,
    ResourceGone,
    InvalidResource,
    MaterialsRequired,
    AlreadyBuilt,
    InvariantViolation,
    InvalidTransfer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Player {
    pub position: Point,
    pub materials: u8,
    last_move: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct World {
    revision: u64,
    tick: u64,
    players: BTreeMap<IdentityId, Player>,
    harvested: BTreeSet<u8>,
    beacon: bool,
    operations: BTreeMap<(IdentityId, OperationId), (Intent, Decision)>,
}

impl World {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn tick(&self) -> u64 {
        self.tick
    }
    pub fn player(&self, actor: IdentityId) -> Option<&Player> {
        self.players.get(&actor)
    }
    pub fn beacon(&self) -> bool {
        self.beacon
    }
    pub fn players(&self) -> impl Iterator<Item = (&IdentityId, &Player)> {
        self.players.iter()
    }
    pub fn harvested(&self) -> impl Iterator<Item = u8> + '_ {
        self.harvested.iter().copied()
    }
    pub fn lookup(&self, actor: IdentityId, operation: OperationId) -> Option<Decision> {
        self.operations
            .get(&(actor, operation))
            .map(|(_, decision)| decision.clone())
    }

    /// Compare complete accepted operation records when installing a newer
    /// replica snapshot. Both worlds must pass validate before being trusted.
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.tick >= previous.tick
            && self.revision >= previous.revision
            && previous
                .operations
                .iter()
                .all(|(key, record)| self.operations.get(key) == Some(record))
    }

    /// Checks persisted or otherwise externally reconstructed state before it
    /// is trusted by a host. Values use the same bounds as live transitions.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_invariants()?;
        let mut ordered: Vec<_> = self.operations.values().collect();
        ordered.sort_unstable_by_key(|(_, decision)| decision.revision);
        let mut replay = Self::default();
        for (intent, decision) in ordered {
            if decision.tick < replay.tick {
                return Err(Error::InvariantViolation);
            }
            replay.tick = decision.tick;
            replay
                .execute(intent.actor, &intent.command)
                .map_err(|_| Error::InvariantViolation)?;
            replay.revision += 1;
            if replay.revision != decision.revision {
                return Err(Error::InvariantViolation);
            }
            replay.operations.insert(
                (intent.actor, intent.operation),
                (intent.clone(), decision.clone()),
            );
        }
        replay.tick = self.tick;
        if replay != *self {
            return Err(Error::InvariantViolation);
        }
        Ok(())
    }

    // Live transitions already start from validated state. Restored snapshots
    // additionally require the complete bounded replay performed by validate.
    fn validate_invariants(&self) -> Result<(), Error> {
        if self.players.len() > MAX_PLAYERS || self.operations.len() > MAX_OPERATIONS {
            return Err(Error::Capacity);
        }
        if self
            .harvested
            .iter()
            .any(|resource| usize::from(*resource) >= RESOURCES.len())
        {
            return Err(Error::InvariantViolation);
        }
        if self.players.values().any(|player| {
            player.position.x.unsigned_abs() > BOUNDARY_MM as u32
                || player.position.z.unsigned_abs() > BOUNDARY_MM as u32
                || player.materials > RESOURCES.len() as u8
                || player.last_move.is_some_and(|tick| tick > self.tick)
        }) {
            return Err(Error::InvariantViolation);
        }
        if self.revision != self.operations.len() as u64 {
            return Err(Error::InvariantViolation);
        }
        let held: usize = self
            .players
            .values()
            .map(|p| usize::from(p.materials))
            .sum();
        let consumed = if self.beacon { 3 } else { 0 };
        if held + consumed != self.harvested.len() {
            return Err(Error::InvariantViolation);
        }
        let mut revisions = BTreeSet::new();
        for ((actor, operation), (intent, decision)) in &self.operations {
            if !self.players.contains_key(actor)
                || !revisions.insert(decision.revision)
                || intent.actor != *actor
                || intent.operation != *operation
                || decision.replayed
                || decision.revision == 0
                || decision.revision > self.revision
                || intent.expected_revision.checked_add(1) != Some(decision.revision)
                || decision.tick > self.tick
            {
                return Err(Error::InvariantViolation);
            }
        }
        Ok(())
    }

    /// Operator-owned logical clock. This method is never a client intent.
    /// Storage may restore an independently committed clock after validating
    /// the complete business snapshot. Moving that clock backwards is invalid.
    pub fn advance_to_tick(&mut self, tick: u64) -> Result<u64, Error> {
        if tick < self.tick {
            return Err(Error::InvariantViolation);
        }
        self.tick = tick;
        Ok(tick)
    }

    pub fn advance_tick(&mut self) -> Result<u64, Error> {
        self.advance_to_tick(self.tick.checked_add(1).ok_or(Error::Capacity)?)
    }

    /// Execute an actor's command against the state at admission time. Exact
    /// retries keep the original stored precondition and decision. Conditional
    /// actions should continue to call apply with an explicit precondition.
    pub fn admit(
        &mut self,
        actor: IdentityId,
        operation: OperationId,
        command: Command,
    ) -> Result<Decision, Error> {
        // Transfer authorization always names a specific observed revision.
        if matches!(command, Command::TransferSamples { .. }) {
            return Err(Error::InvalidTransfer);
        }
        let expected_revision = self
            .operations
            .get(&(actor, operation))
            .map_or(self.revision, |(intent, _)| intent.expected_revision);
        self.apply(Intent {
            actor,
            operation,
            expected_revision,
            command,
        })
    }

    pub fn apply(&mut self, intent: Intent) -> Result<Decision, Error> {
        let key = (intent.actor, intent.operation);
        if let Some((previous, decision)) = self.operations.get(&key) {
            if previous != &intent {
                return Err(Error::Conflict);
            }
            return Ok(Decision {
                replayed: true,
                ..decision.clone()
            });
        }
        if intent.expected_revision != self.revision {
            return Err(Error::Stale);
        }
        if self.operations.len() >= MAX_OPERATIONS {
            return Err(Error::Capacity);
        }
        let mut candidate = self.clone();
        candidate.execute(intent.actor, &intent.command)?;
        candidate.revision = candidate.revision.checked_add(1).ok_or(Error::Capacity)?;
        let decision = Decision {
            revision: candidate.revision,
            tick: candidate.tick,
            replayed: false,
        };
        candidate.operations.insert(key, (intent, decision.clone()));
        candidate.validate_invariants()?;
        *self = candidate;
        Ok(decision)
    }

    fn execute(&mut self, actor: IdentityId, command: &Command) -> Result<(), Error> {
        if command == &Command::Join {
            if self.players.contains_key(&actor) {
                return Err(Error::AlreadyJoined);
            }
            if self.players.len() >= MAX_PLAYERS {
                return Err(Error::Capacity);
            }
            self.players.insert(
                actor,
                Player {
                    position: Point::default(),
                    materials: 0,
                    last_move: None,
                },
            );
            return Ok(());
        }
        let player = self.players.get_mut(&actor).ok_or(Error::MissingPlayer)?;
        match command {
            Command::Move { x, z } => {
                if player.last_move == Some(self.tick) {
                    return Err(Error::AlreadyMoved);
                }
                let position = moved(player.position, *x, *z)?;
                player.position = position;
                player.last_move = Some(self.tick);
            }
            Command::Gather { resource } => {
                let target = RESOURCES
                    .get(usize::from(*resource))
                    .ok_or(Error::InvalidResource)?;
                if self.harvested.contains(resource) {
                    return Err(Error::ResourceGone);
                }
                if !player.position.within(*target, INTERACTION_MM) {
                    return Err(Error::OutOfRange);
                }
                player.materials = player.materials.checked_add(1).ok_or(Error::Capacity)?;
                self.harvested.insert(*resource);
            }
            Command::BuildBeacon => {
                if self.beacon {
                    return Err(Error::AlreadyBuilt);
                }
                if !player.position.within(Point::default(), INTERACTION_MM) {
                    return Err(Error::OutOfRange);
                }
                if player.materials < 3 {
                    return Err(Error::MaterialsRequired);
                }
                player.materials -= 3;
                self.beacon = true;
            }
            Command::TransferSamples { recipient, amount } => {
                if recipient == &actor || !(1..=3).contains(amount) {
                    return Err(Error::InvalidTransfer);
                }
                if self.beacon {
                    return Err(Error::AlreadyBuilt);
                }
                if player.materials < *amount {
                    return Err(Error::MaterialsRequired);
                }
                if !player.position.within(Point::default(), INTERACTION_MM) {
                    return Err(Error::OutOfRange);
                }
                // Only execute on an isolated candidate or a replay under validation.
                player.materials -= amount;
                let receiver = self
                    .players
                    .get_mut(recipient)
                    .ok_or(Error::MissingPlayer)?;
                if !receiver.position.within(Point::default(), INTERACTION_MM) {
                    return Err(Error::OutOfRange);
                }
                receiver.materials = receiver
                    .materials
                    .checked_add(*amount)
                    .ok_or(Error::Capacity)?;
            }
            Command::Join => unreachable!(),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod transfer;
    fn actor(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn apply(world: &mut World, n: u8, op: u16, command: Command) -> Result<Decision, Error> {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&op.to_le_bytes());
        world.apply(Intent {
            actor: actor(n),
            operation: OperationId(bytes),
            expected_revision: world.revision(),
            command,
        })
    }
    fn move_to(world: &mut World, n: u8, point: Point, op: &mut u16) {
        while !world.player(actor(n)).unwrap().position.within(point, 250) {
            let current = world.player(actor(n)).unwrap().position;
            let x = if (point.x - current.x).abs() > 176 {
                (point.x - current.x).signum() as i8
            } else {
                0
            };
            let z = if (point.z - current.z).abs() > 176 {
                (point.z - current.z).signum() as i8
            } else {
                0
            };
            world.advance_tick().unwrap();
            *op += 1;
            apply(world, n, *op, Command::Move { x, z }).unwrap();
        }
    }

    #[test]
    fn complete_gather_return_and_build_loop() {
        let mut world = World::default();
        let mut op = 1;
        apply(&mut world, 1, op, Command::Join).unwrap();
        assert_eq!(
            apply(&mut world, 1, 2, Command::BuildBeacon),
            Err(Error::MaterialsRequired)
        );
        for (resource, point) in RESOURCES.into_iter().enumerate() {
            move_to(&mut world, 1, point, &mut op);
            op += 1;
            apply(
                &mut world,
                1,
                op,
                Command::Gather {
                    resource: resource as u8,
                },
            )
            .unwrap();
        }
        assert_eq!(world.player(actor(1)).unwrap().materials, 3);
        move_to(&mut world, 1, Point::default(), &mut op);
        op += 1;
        apply(&mut world, 1, op, Command::BuildBeacon).unwrap();
        assert!(world.beacon());
        assert_eq!(world.player(actor(1)).unwrap().materials, 0);
        assert_eq!(
            apply(&mut world, 1, op + 1, Command::BuildBeacon),
            Err(Error::AlreadyBuilt)
        );
    }

    #[test]
    fn repeated_movement_cannot_advance_the_host_tick() {
        let mut world = World::default();
        apply(&mut world, 1, 1, Command::Join).unwrap();
        apply(&mut world, 1, 2, Command::Move { x: 1, z: 0 }).unwrap();
        let before = world.clone();
        assert_eq!(
            apply(&mut world, 1, 3, Command::Move { x: 1, z: 0 }),
            Err(Error::AlreadyMoved)
        );
        assert_eq!(world, before);
        assert_eq!(world.tick(), 0);
    }

    #[test]
    fn scarce_resource_has_one_winner_and_retry_is_idempotent() {
        let mut world = World::default();
        let mut op = 2;
        apply(&mut world, 1, 1, Command::Join).unwrap();
        apply(&mut world, 2, 1, Command::Join).unwrap();
        move_to(&mut world, 1, RESOURCES[0], &mut op);
        move_to(&mut world, 2, RESOURCES[0], &mut op);
        let request = Intent {
            actor: actor(1),
            operation: OperationId([99; 16]),
            expected_revision: world.revision(),
            command: Command::Gather { resource: 0 },
        };
        world.apply(request.clone()).unwrap();
        assert_eq!(
            apply(&mut world, 2, op + 1, Command::Gather { resource: 0 }),
            Err(Error::ResourceGone)
        );
        assert!(world.apply(request).unwrap().replayed);
        assert_eq!(world.player(actor(1)).unwrap().materials, 1);
        assert_eq!(world.player(actor(2)).unwrap().materials, 0);
    }

    #[test]
    fn distance_and_invalid_commands_leave_state_unchanged() {
        let mut world = World::default();
        apply(&mut world, 1, 1, Command::Join).unwrap();
        let before = world.clone();
        assert_eq!(
            apply(&mut world, 1, 2, Command::Gather { resource: 0 }),
            Err(Error::OutOfRange)
        );
        assert_eq!(
            apply(&mut world, 1, 2, Command::Move { x: 2, z: 0 }),
            Err(Error::InvalidMove)
        );
        assert_eq!(world, before);
    }

    #[test]
    fn restored_state_must_match_the_entire_accepted_history() {
        let mut world = World::default();
        apply(&mut world, 1, 1, Command::Join).unwrap();
        world.advance_tick().unwrap();
        apply(&mut world, 1, 2, Command::Move { x: 1, z: 0 }).unwrap();
        world.advance_tick().unwrap();
        assert_eq!(world.validate(), Ok(()));
        let mut invalid = world.clone();
        invalid.players.get_mut(&actor(1)).unwrap().position.x += 1;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world.clone();
        invalid.players.get_mut(&actor(1)).unwrap().last_move = None;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world.clone();
        invalid
            .players
            .insert(actor(2), world.players[&actor(1)].clone());
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world.clone();
        invalid.operations.clear();
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world.clone();
        invalid.revision += 1;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
    }

    #[test]
    fn restored_materials_and_resource_ownership_cannot_be_invented() {
        let mut world = World::default();
        apply(&mut world, 1, 1, Command::Join).unwrap();
        let mut invalid = world.clone();
        invalid.players.get_mut(&actor(1)).unwrap().materials = 1;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        invalid.harvested.insert(0);
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world;
        invalid.beacon = true;
        invalid.harvested.extend([0, 1, 2]);
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
    }

    #[test]
    fn restored_history_rejects_duplicate_revisions_and_reversed_time() {
        let mut world = World::default();
        apply(&mut world, 1, 1, Command::Join).unwrap();
        world.advance_tick().unwrap();
        apply(&mut world, 1, 2, Command::Move { x: 1, z: 0 }).unwrap();
        let mut invalid = world.clone();
        let (_, decision) = invalid
            .operations
            .values_mut()
            .find(|(_, d)| d.revision == 1)
            .unwrap();
        decision.tick = 2;
        invalid.tick = 2;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
        let mut invalid = world;
        let (intent, decision) = invalid
            .operations
            .values_mut()
            .find(|(_, d)| d.revision == 2)
            .unwrap();
        decision.revision = 1;
        intent.expected_revision = 0;
        assert_eq!(invalid.validate(), Err(Error::InvariantViolation));
    }

    #[derive(Deserialize)]
    struct Vector {
        position: Point,
        x: i8,
        z: i8,
        expected: Point,
    }
    #[test]
    fn shared_browser_movement_vectors() {
        let vectors: Vec<Vector> = serde_json::from_str(include_str!(
            "../../../specs/examples/helios-movement-1.json"
        ))
        .unwrap();
        for vector in vectors {
            assert_eq!(
                moved(vector.position, vector.x, vector.z).unwrap(),
                vector.expected
            );
        }
    }
    #[test]
    fn admission_keeps_original_key_across_unrelated_writes_and_conditional_api() {
        let mut world = World::default();
        let first = world
            .admit(actor(1), OperationId([1; 16]), Command::Join)
            .unwrap();
        world
            .admit(actor(2), OperationId([1; 16]), Command::Join)
            .unwrap();
        let retry = world
            .admit(actor(1), OperationId([1; 16]), Command::Join)
            .unwrap();
        assert_eq!(retry.revision, first.revision);
        assert!(retry.replayed);
        assert_eq!(
            world.admit(actor(1), OperationId([1; 16]), Command::BuildBeacon),
            Err(Error::Conflict)
        );
        assert!(
            world
                .apply(Intent {
                    actor: actor(1),
                    operation: OperationId([1; 16]),
                    expected_revision: 0,
                    command: Command::Join
                })
                .unwrap()
                .replayed
        );
        assert_eq!(
            world.apply(Intent {
                actor: actor(1),
                operation: OperationId([1; 16]),
                expected_revision: 2,
                command: Command::Join
            }),
            Err(Error::Conflict)
        );
        world.advance_tick().unwrap();
        world
            .admit(actor(1), OperationId([2; 16]), Command::Move { x: 1, z: 0 })
            .unwrap();
        world
            .admit(actor(2), OperationId([2; 16]), Command::Move { x: 1, z: 0 })
            .unwrap();
        assert_eq!(
            world.player(actor(1)).unwrap().position,
            world.player(actor(2)).unwrap().position
        );
        assert_eq!(
            world.admit(actor(1), OperationId([3; 16]), Command::Move { x: 1, z: 0 }),
            Err(Error::AlreadyMoved)
        );
        assert_eq!(world.validate(), Ok(()));
    }
}
