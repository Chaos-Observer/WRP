//! Deterministic tests use admitted internal inputs. Signature and read
//! barrier checks run in the separate two-group node integration trial.
use std::collections::BTreeMap;
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::{Command, Contract, Phase, Receipt},
    IdentityId, OperationId,
};
use wrp_replication::{application::Application, seam::Regions as App};
use wrp_world::{
    seam::{view::*, *},
    Point, BOUNDARY_MM,
};

const A: IdentityId = IdentityId([1; 32]);
const B: IdentityId = IdentityId([2; 32]);
fn layout() -> Map {
    let cell = |n: u8, capacity: u16| Region {
        domain: DomainId([n; 32]),
        configuration: [10 + n; 32],
        scene: [20 + n; 32],
        capacity,
    };
    Map {
        world: DomainId([5; 32]),
        rules: [6; 32],
        west: cell(3, 2),
        east: cell(4, 1),
    }
}
fn record(s: &mut Zone, e: Entry) -> Option<Receipt> {
    let r = App::apply(s, e);
    let Reply::Recorded {
        receipt,
        replayed: false,
        ..
    } = r
    else {
        panic!("unexpected {r:?}")
    };
    receipt.map(|r| *r)
}
fn reject(s: &mut Zone, e: Entry, reason: Error) {
    let old = s.clone();
    assert_eq!(App::apply(s, e), Reply::Refused(reason));
    assert_eq!(old, *s);
}
fn region(side: Side) -> Zone {
    let mut s = Zone::default();
    record(
        &mut s,
        Entry::Open {
            layout: Box::new(layout()),
            side,
        },
    );
    s
}
fn enter(s: &mut Zone, actor: IdentityId) {
    for (n, action) in [
        (1, Action::Enter),
        (
            2,
            Action::Step {
                generation: 1,
                sequence: 1,
                x: 1,
                z: 0,
            },
        ),
    ] {
        record(
            s,
            Entry::Input {
                domain: layout().west.domain,
                actor,
                op: OperationId([n; 16]),
                tick: n.into(),
                action,
            },
        );
    }
}
fn cross(a: Avatar, change: Command) -> Entry {
    Entry::Cross(Box::new(Crossing {
        snapshot: a,
        change,
    }))
}
fn lock(a: Avatar) -> Entry {
    let l = layout();
    cross(
        a,
        Command::Lock(Contract {
            transfer: OperationId([a.actor.0[0]; 16]),
            source: l.west.domain,
            target: l.east.domain,
            asset: AssetInstanceId(a.actor.0),
            generation: 1,
            beneficiary: a.actor,
            terms: [88; 32],
            source_configuration: l.west.configuration,
            target_configuration: l.east.configuration,
        }),
    )
}

#[test]
fn reservation_is_atomic_and_does_not_allow_two_active_owners() {
    let mut w = region(Side::West);
    let mut e = region(Side::East);
    enter(&mut w, A);
    enter(&mut w, B);
    let a = w.active(A).unwrap();
    let b = w.active(B).unwrap();
    let one = record(&mut w, lock(a)).unwrap();
    let two = record(&mut w, lock(b)).unwrap();
    let prep = record(&mut e, cross(a, Command::Prepare(one.clone()))).unwrap();
    assert_eq!(e.occupied(), 1);
    reject(
        &mut e,
        cross(b, Command::Prepare(two.clone())),
        Error::Capacity,
    );
    assert!(e.transfers().get(two.contract.transfer).is_none());
    assert_eq!(w.active(A), None);
    assert_eq!(e.active(A), None);
    e = App::decode_checkpoint(&App::encode_checkpoint(&e).unwrap()).unwrap();
    let mut corrupt = a;
    corrupt.position.z += 1;
    reject(
        &mut w,
        cross(corrupt, Command::Export(prep.clone())),
        Error::Conflict,
    );
    let out = record(&mut w, cross(a, Command::Export(prep))).unwrap();
    reject(
        &mut w,
        cross(
            a,
            Command::Abort {
                transfer: one.contract.transfer,
            },
        ),
        Error::Phase,
    );
    reject(
        &mut e,
        cross(corrupt, Command::Activate(out.clone())),
        Error::Conflict,
    );
    let done = record(&mut e, cross(a, Command::Activate(out))).unwrap();
    assert_eq!(done.phase, Phase::Active);
    assert_eq!(
        e.active(A).unwrap().position,
        Point {
            x: -BOUNDARY_MM,
            z: 0
        }
    );
    assert!(w.active(A).is_none());
    assert!(matches!(
        App::apply(&mut w, lock(a)),
        Reply::Recorded { replayed: true, .. }
    ));
    assert!(w.active(A).is_none());
    reject(
        &mut w,
        Entry::Input {
            domain: layout().west.domain,
            actor: A,
            op: OperationId([99; 16]),
            tick: 5,
            action: Action::Enter,
        },
        Error::Fenced,
    );
    assert_eq!(e, App::decode_validate(&App::encode(&e).unwrap()).unwrap());
}

#[test]
fn region_prefetch_rechecks_permit_scene_and_verified_prefix_before_presentation() {
    let mut w = region(Side::West);
    let floor = w.clone();
    enter(&mut w, A);
    enter(&mut w, B);
    let permit = Permit {
        layout: layout(),
        side: Side::West,
        viewer: B,
        session: [7; 16],
        epoch: 1,
        start: 1,
        until: 30,
        aliases: BTreeMap::from([(A, 7)]),
        approved_scene: layout().west.scene,
    };
    let view = Read {
        state: &w,
        floor: &floor,
        permit: &permit,
        at: 15,
    };
    let ready = fetch_region(&view).unwrap();
    let visible = ready.present(&view).unwrap();
    assert_eq!(
        visible.positions,
        BTreeMap::from([(
            7,
            Point {
                x: BOUNDARY_MM,
                z: 0
            }
        )])
    );
    let json = serde_json::to_string(&visible).unwrap();
    for field in [
        "actor",
        "viewer",
        "beneficiary",
        "inventory",
        "transfer",
        "admission",
    ] {
        assert!(!json.contains(field));
    }
    for n in 0..6 {
        let mut p = permit.clone();
        match n {
            0 => p.epoch += 1,
            1 => p.until = 15,
            2 => p.approved_scene = layout().east.scene,
            3 => {
                p.aliases.insert(B, 7);
            }
            4 => p.viewer = A,
            _ => p.session = [11; 16],
        }
        assert!(ready.present(&Read { permit: &p, ..view }).is_err());
    }
    let other = region(Side::East);
    assert_eq!(
        fetch_region(&Read {
            floor: &other,
            ..view
        })
        .err(),
        Some(Error::Stale)
    );
    let mut fork = region(Side::West);
    enter(&mut fork, B);
    assert_eq!(
        fetch_region(&Read {
            floor: &fork,
            ..view
        })
        .err(),
        Some(Error::Stale)
    );
    let a = w.active(A).unwrap();
    record(&mut w, lock(a));
    let fresh = Read {
        state: &w,
        floor: &floor,
        permit: &permit,
        at: 16,
    };
    assert_eq!(ready.present(&fresh), Err(Error::Stale));
    assert!(fetch_region(&fresh)
        .unwrap()
        .present(&fresh)
        .unwrap()
        .positions
        .is_empty());
}
