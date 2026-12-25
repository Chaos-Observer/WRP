use super::*;
use crate::{Command, STEP_MM};
use wrp_core::OperationId;

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn setup() -> (World, Interest, Subscription, Viewer) {
    let mut w = World::default();
    for n in 1..=4 {
        w.admit(id(n), OperationId([1; 16]), Command::Join).unwrap();
    }
    let i = Interest {
        stream: Stream {
            region: DomainId([1; 32]),
            session: [9; 16],
            epoch: 3,
        },
        viewer: id(1),
        visible: BTreeMap::from([(id(2), 41), (id(3), 42)]),
        radius_mm: STEP_MM,
        starts: 0,
        until: 20,
        delta_window: 2,
    };
    let subscription = Subscription::enter(i.clone(), &w).unwrap();
    let viewer = Viewer::new(subscription.view());
    (w, i, subscription, viewer)
}
fn step(w: &mut World, actor: u8, x: i8, z: i8) {
    w.advance_tick().unwrap();
    w.admit(
        id(actor),
        OperationId([w.tick() as u8 + 1; 16]),
        Command::Move { x, z },
    )
    .unwrap();
}

#[test]
fn interest_filters_positions_removes_departures_and_never_exposes_inventory() {
    let (mut w, i, mut stream, mut viewer) = setup();
    let baseline = w.clone();
    let first = stream.observe_motion(&w, Some(&i), None).unwrap();
    assert_eq!(
        first.positions.keys().copied().collect::<Vec<_>>(),
        [0, 41, 42]
    );
    let wire = serde_json::to_value(&first).unwrap();
    assert_eq!(wire["positions"]["41"], serde_json::json!({"x":0,"z":0}));
    assert!(!wire.to_string().contains("materials"));
    viewer.receive(&first).unwrap();
    assert_eq!(
        stream.observe_motion(&w, Some(&i), viewer.ack()),
        Err(Error::Stale)
    );
    assert_eq!(w, baseline);
    step(&mut w, 2, 1, 0);
    let next = stream.observe_motion(&w, Some(&i), viewer.ack()).unwrap();
    assert_eq!(next.base, Some(1));
    assert_eq!(next.positions.len(), 1);
    viewer.receive(&next).unwrap();
    assert_eq!(viewer.position(41), Some(Point { x: STEP_MM, z: 0 }));
    step(&mut w, 2, 1, 0);
    let gone = stream.observe_motion(&w, Some(&i), viewer.ack()).unwrap();
    assert_eq!(gone.removed, BTreeSet::from([41]));
    viewer.receive(&gone).unwrap();
    assert_eq!(viewer.position(41), None);
    step(&mut w, 2, -1, 0);
    let fresh = stream.observe_motion(&w, Some(&i), viewer.ack()).unwrap();
    assert_eq!(fresh.base, None);
    viewer.receive(&fresh).unwrap();
    assert_eq!(viewer.position(41), Some(Point { x: STEP_MM, z: 0 }));
}

#[test]
fn loss_requires_a_filtered_snapshot_and_late_deltas_never_roll_back() {
    let (mut w, i, mut stream, mut v) = setup();
    v.receive(&stream.observe_motion(&w, Some(&i), None).unwrap())
        .unwrap();
    step(&mut w, 1, 1, 0);
    let lost = stream.observe_motion(&w, Some(&i), v.ack()).unwrap();
    step(&mut w, 1, 1, 0);
    let gap = stream
        .observe_motion(&w, Some(&i), Some(lost.sequence))
        .unwrap();
    assert_eq!(v.receive(&gap), Err(Error::SnapshotRequired));
    assert_eq!(v.predict_frame(&[(1, 0)]), Err(Error::NoPrediction));
    assert_eq!(v.ack(), None);
    assert_eq!(v.receive(&lost), Err(Error::SnapshotRequired));
    w.advance_tick().unwrap();
    let repair = stream.observe_motion(&w, Some(&i), v.ack()).unwrap();
    assert_eq!(repair.base, None);
    v.receive(&repair).unwrap();
    assert_eq!(v.position(SELF), Some(w.player(id(1)).unwrap().position));
    assert_eq!(v.position(41), None);
    assert_eq!(v.receive(&lost), Err(Error::Stale));
    v.advance(7).unwrap();
    assert_eq!(v.ack(), None);
    assert_eq!(v.position(SELF), None);
    assert_eq!(v.advance(6), Err(Error::Stale));
}

#[test]
fn prediction_is_bounded_correctable_and_never_changes_authoritative_state() {
    let (mut w, i, mut s, mut v) = setup();
    v.receive(&s.observe_motion(&w, Some(&i), None).unwrap())
        .unwrap();
    let before = w.clone();
    assert_eq!(
        v.predict_frame(&[(1, 0), (1, 0)]).unwrap(),
        Point { x: 500, z: 0 }
    );
    assert_eq!(v.predict_frame(&[(1, 1); 4]), Err(Error::NoPrediction));
    assert_eq!(v.predict_frame(&[(2, 0)]), Err(Error::Invalid));
    assert_eq!(v.position(SELF), Some(Point::default()));
    assert_eq!(w, before);
    step(&mut w, 1, -1, 0);
    v.receive(&s.observe_motion(&w, Some(&i), v.ack()).unwrap())
        .unwrap();
    assert_eq!(v.predict_frame(&[(1, 0)]).unwrap(), Point::default());
    assert_eq!(v.position(SELF), Some(Point { x: -250, z: 0 }));
}

#[test]
fn admission_and_departure_invalidate_scope_and_expiry_even_without_packets() {
    let (mut w, i, mut s, mut v) = setup();
    let mut bad = i.clone();
    bad.visible.insert(id(4), 41);
    assert!(matches!(Subscription::enter(bad, &w), Err(Error::Invalid)));
    let first = s.observe_motion(&w, Some(&i), None).unwrap();
    v.receive(&first).unwrap();
    w.advance_tick().unwrap();
    let mut revoked = i.clone();
    revoked.visible.remove(&id(2));
    assert_eq!(
        s.observe_motion(&w, Some(&revoked), v.ack()),
        Err(Error::Denied)
    );
    assert_eq!(s.observe_motion(&w, Some(&i), v.ack()), Err(Error::Closed));
    assert_eq!(v.advance(i.until), Err(Error::Denied));
    assert_eq!(v.position(SELF), None);
    assert_eq!(v.receive(&first), Err(Error::Closed));
    let mut other = Subscription::enter(i.clone(), &w).unwrap();
    other.leave();
    assert_eq!(other.observe_motion(&w, Some(&i), None), Err(Error::Closed));
    w.advance_to_tick(i.until).unwrap();
    assert!(matches!(Subscription::enter(i, &w), Err(Error::Denied)));
}

#[test]
fn wrong_session_and_malformed_delta_cannot_partially_replace_a_view() {
    let (mut w, i, mut stream, mut v) = setup();
    let first = stream.observe_motion(&w, Some(&i), None).unwrap();
    v.receive(&first).unwrap();
    step(&mut w, 1, 1, 0);
    let next = stream.observe_motion(&w, Some(&i), v.ack()).unwrap();
    for n in 0..6 {
        let mut bad = next.clone();
        match n {
            0 => bad.stream.epoch += 1,
            1 => bad.stream.session = [8; 16],
            2 => bad.stream.region = DomainId([8; 32]),
            3 => {
                bad.removed.insert(SELF);
            }
            4 => {
                bad.positions.insert(41, Point { x: i32::MIN, z: 0 });
            }
            _ => {
                bad.positions.insert(41, Point { x: -1, z: 0 });
            }
        }
        assert!(v.receive(&bad).is_err());
        assert_eq!(v.position(SELF), Some(Point::default()));
        assert_eq!(v.ack(), Some(1));
    }
    v.receive(&next).unwrap();
    assert_eq!(v.position(SELF), Some(Point { x: 250, z: 0 }));
}
