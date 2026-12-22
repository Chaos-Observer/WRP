use super::*;
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../../specs/helios/transfer-v1.json")).unwrap()
}

fn transfer(to: u8, amount: u8) -> Command {
    Command::TransferSamples {
        recipient: actor(to),
        amount,
    }
}

fn initial() -> World {
    let mut world = World::default();
    for user in [1, 2, 3] {
        apply(&mut world, user, 1, Command::Join).unwrap();
    }
    // A sample and the beacon are both in range at the exact 1.5 m boundary.
    for step in 2..=7 {
        world.advance_tick().unwrap();
        apply(&mut world, 1, step, Command::Move { x: 1, z: 0 }).unwrap();
    }
    apply(&mut world, 1, 8, Command::Gather { resource: 0 }).unwrap();
    world
}

#[test]
fn rust_decodes_shared_handoff_vectors_and_rejects_extended_commands() {
    let input = vectors();
    assert_eq!(input["simulation"], PROFILE);
    for row in input["cases"].as_array().unwrap() {
        let command: Command = serde_json::from_value(row["command"].clone()).unwrap();
        assert_eq!(
            command,
            transfer(
                row["receiver"].as_u64().unwrap() as u8,
                row["amount"].as_u64().unwrap() as u8
            )
        );
        assert_eq!(serde_json::to_value(command).unwrap(), row["command"]);
    }
    for row in input["invalid_wire"].as_array().unwrap() {
        assert!(
            serde_json::from_value::<Command>(row.clone()).is_err(),
            "{row}"
        );
    }
    let mut world = initial();
    for row in input["invalid_transfer"].as_array().unwrap() {
        let command: Command = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(
            apply(&mut world, 1, 9, command),
            Err(Error::InvalidTransfer)
        );
    }
}

#[test]
fn competing_handoffs_have_one_decision_and_exact_retries_survive_replay() {
    for (winner, loser) in [(2, 3), (3, 2)] {
        let mut world = initial();
        let intent = Intent {
            actor: actor(1),
            operation: OperationId([91; 16]),
            expected_revision: world.revision(),
            command: transfer(winner, 1),
        };
        let race = Intent {
            operation: OperationId([92; 16]),
            command: transfer(loser, 1),
            ..intent.clone()
        };
        let accepted = world.apply(intent.clone()).unwrap();
        assert!(!accepted.replayed);
        let after = world.clone();
        assert_eq!(world.apply(race), Err(Error::Stale));
        assert_eq!(
            world.apply(Intent {
                command: transfer(loser, 1),
                ..intent.clone()
            }),
            Err(Error::Conflict)
        );
        assert_eq!(
            world.apply(Intent {
                command: transfer(winner, 2),
                ..intent.clone()
            }),
            Err(Error::Conflict)
        );
        assert_eq!(
            world.lookup(actor(1), intent.operation),
            Some(accepted.clone())
        );
        let retry = world.apply(intent).unwrap();
        assert!(retry.replayed);
        assert_eq!(retry.revision, accepted.revision);
        assert_eq!(world, after);
        for n in [1, 2, 3] {
            assert_eq!(
                world.player(actor(n)).unwrap().materials,
                u8::from(n == winner)
            );
        }
        world.validate().unwrap();
        let mut forged = world.clone();
        forged.players.get_mut(&actor(winner)).unwrap().materials = 0;
        forged.players.get_mut(&actor(loser)).unwrap().materials = 1;
        assert_eq!(forged.validate(), Err(Error::InvariantViolation));
    }
}

#[test]
fn invalid_debits_missing_participants_and_out_of_range_receivers_are_atomic() {
    let mut world = initial();
    let before = world.clone();
    assert_eq!(
        world.admit(actor(1), OperationId([19; 16]), transfer(2, 1)),
        Err(Error::InvalidTransfer)
    );
    for (from, command, error) in [
        (1, transfer(2, 2), Error::MaterialsRequired),
        (2, transfer(1, 1), Error::MaterialsRequired),
        (1, transfer(4, 1), Error::MissingPlayer),
        (4, transfer(2, 1), Error::MissingPlayer),
    ] {
        assert_eq!(apply(&mut world, from, 10, command), Err(error));
        assert_eq!(world, before);
    }
    for user in [1, 2] {
        let mut far = world.clone();
        let mut op = 20;
        move_to(&mut far, user, RESOURCES[1], &mut op);
        let before = far.clone();
        assert_eq!(
            apply(&mut far, 1, 90, transfer(2, 1)),
            Err(Error::OutOfRange)
        );
        assert_eq!(far, before);
        far.validate().unwrap();
    }
}

#[test]
fn independent_collectors_can_finish_the_same_beacon() {
    let mut world = initial();
    let mut op = 50;
    for (user, resource) in [(2, 1), (2, 2)] {
        move_to(&mut world, user, RESOURCES[resource as usize], &mut op);
        op += 1;
        apply(&mut world, user, op, Command::Gather { resource }).unwrap();
    }
    move_to(&mut world, 2, Point::default(), &mut op);
    assert_eq!(
        apply(&mut world, 1, 900, Command::BuildBeacon),
        Err(Error::MaterialsRequired)
    );
    let handoff: Command =
        serde_json::from_value(json!({"TransferSamples":{"recipient":vec![1;32],"amount":2}}))
            .unwrap();
    apply(&mut world, 2, 901, handoff).unwrap();
    apply(&mut world, 1, 902, Command::BuildBeacon).unwrap();
    assert!(world.beacon());
    assert_eq!(world.harvested().count(), 3);
    assert!(world.players().all(|(_, p)| p.materials == 0));
    assert_eq!(
        apply(&mut world, 1, 903, transfer(2, 1)),
        Err(Error::AlreadyBuilt)
    );
    world.validate().unwrap();
}
