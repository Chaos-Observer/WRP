use super::{
    adapters, Adapter, Binding, CallCheck, CallPolicy, Control, DependencyCheck, NodeRuntime,
    OperationGate, LIMIT, UNIT,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
    Arc,
};
use std::time::{Duration, Instant};
use wrp_core::IdentityId;
use wrp_node::runtime::input::*;

#[derive(Clone, Default)]
struct Fixture {
    revoked: Arc<AtomicBool>,
    calls: Arc<AtomicU32>,
}

impl CallPolicy for Fixture {
    fn permitted(&self, _: &CallCheck<'_>) -> bool {
        true
    }
    fn applies(&self, _: &CallCheck<'_>, _: &Binding) -> Option<bool> {
        Some(false)
    }
    fn verify(&self, _: &CallCheck<'_>, _: &OperationGate) -> DependencyCheck {
        DependencyCheck::Verified
    }
}
impl InputPolicy for Fixture {
    fn authorized(&self, p: &Permit) -> bool {
        p.reader == IdentityId([7; 32]) && p.epoch == 4 && !self.revoked.load(SeqCst)
    }
}

fn source(kind: Kind) -> Source {
    Source {
        kind,
        stream: [8; 32],
        provider: IdentityId([9; 32]),
    }
}
fn permit(kind: Kind) -> Permit {
    let now = Instant::now();
    Permit {
        source: source(kind),
        reader: IdentityId([7; 32]),
        epoch: 4,
        from: now - Duration::from_secs(120),
        until: now + Duration::from_secs(120),
        max_age: Duration::from_secs(30),
        max_sample: 8,
        attempts: 6,
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}
enum Mode {
    Valid,
    BadStream,
    Revoke,
    Late,
}
struct Sensor {
    fixture: Fixture,
    mode: Mode,
    source: Source,
}
impl Input for Sensor {
    fn read(&mut self, buffer: &mut [u8], deadline: Instant) -> Option<Capture> {
        let i = self.fixture.calls.fetch_add(1, SeqCst) + 1;
        buffer[0] = i as u8;
        let mut stamp = Capture {
            source: self.source,
            sequence: u64::from(i),
            at: Instant::now(),
            length: 1,
        };
        match self.mode {
            Mode::Valid => {}
            Mode::BadStream => match i {
                1 => stamp.source.stream = [10; 32],
                2 => stamp.at += Duration::from_secs(60),
                3 => stamp.at -= Duration::from_secs(60),
                4 => stamp.length = buffer.len() + 1,
                5 => {}
                _ => stamp.sequence = 5,
            },
            Mode::Revoke => self.fixture.revoked.store(true, SeqCst),
            Mode::Late => std::thread::sleep(
                deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
            ),
        }
        Some(stamp)
    }
}
fn host(fixture: &Fixture, p: Permit, mode: Mode) -> NodeRuntime {
    let name = match p.source.kind {
        Kind::Device => "twin-adapter",
        Kind::Resource => "participant",
    };
    let mut roles = adapters(name, &Control::default());
    let sensor = Sensor {
        fixture: fixture.clone(),
        mode,
        source: p.source,
    };
    let adapter = Box::new(InputAdapter::new(p, UNIT, Box::new(sensor))) as Adapter;
    roles.retain(|r| r.installation().instance != adapter.installation().instance);
    roles.push(adapter);
    let mut h = NodeRuntime::prepare(name, vec![], roles, LIMIT).unwrap();
    h.start().unwrap();
    h
}

#[test]
fn capability_is_bound_to_runtime_interval_reader_and_shared_attempt_budget() {
    for kind in [Kind::Device, Kind::Resource] {
        let policy = Fixture::default();
        let p = Permit {
            attempts: 2,
            ..permit(kind)
        };
        let mut h = host(&policy, p, Mode::Valid);
        let mut other = host(&policy, p, Mode::Valid);
        let one = h.open_input(p.source, &policy).unwrap();
        let two = h.open_input(p.source, &policy).unwrap();
        assert_eq!(
            other.read_input(&one, 1, deadline(), &policy),
            Err(Refusal::Inactive)
        );
        assert_eq!(
            h.read_input(&one, 9, deadline(), &policy),
            Err(Refusal::Limit)
        );
        assert_eq!(
            h.read_input(&one, 2, Instant::now(), &policy),
            Err(Refusal::Expired)
        );
        let sample = h.read_input(&one, 2, deadline(), &policy).unwrap();
        assert_eq!(sample.capture.source, p.source);
        assert_eq!(sample.bytes, vec![1]);
        assert_eq!(
            h.read_input(&two, 2, deadline(), &policy).unwrap().bytes,
            vec![2]
        );
        let three = h.open_input(p.source, &policy).unwrap();
        assert_eq!(
            h.read_input(&three, 2, deadline(), &policy),
            Err(Refusal::Limit)
        );
        assert_eq!(policy.calls.load(SeqCst), 2);
        h.drain_and_stop().unwrap();
        assert_eq!(
            h.read_input(&one, 2, deadline(), &policy),
            Err(Refusal::Inactive)
        );
        other.drain_and_stop().unwrap();
    }
}

#[test]
fn simulator_rejects_wrong_stream_clock_size_duplicate_and_revocation_during_read() {
    let policy = Fixture::default();
    let p = permit(Kind::Device);
    let mut h = host(&policy, p, Mode::BadStream);
    assert!(matches!(
        h.open_input(
            Source {
                stream: [5; 32],
                ..p.source
            },
            &policy
        ),
        Err(Refusal::Scope)
    ));
    let handle = h.open_input(p.source, &policy).unwrap();
    for _ in 0..4 {
        assert_eq!(
            h.read_input(&handle, 2, deadline(), &policy),
            Err(Refusal::InvalidSample)
        );
    }
    let stamp = h
        .read_input(&handle, 2, deadline(), &policy)
        .unwrap()
        .capture;
    assert_eq!(stamp.sequence, 5);
    assert_eq!(
        h.read_input(&handle, 2, deadline(), &policy),
        Err(Refusal::InvalidSample)
    );
    h.drain_and_stop().unwrap();
    let mut h = host(&policy, p, Mode::Revoke);
    let handle = h.open_input(p.source, &policy).unwrap();
    assert_eq!(
        h.read_input(&handle, 2, deadline(), &policy),
        Err(Refusal::Policy)
    );
    assert_eq!(
        h.read_input(&handle, 2, deadline(), &policy),
        Err(Refusal::Policy)
    );
    assert_eq!(policy.calls.load(SeqCst), 7);
    h.drain_and_stop().unwrap();
}

#[test]
fn expired_or_late_input_is_never_delivered() {
    let policy = Fixture::default();
    let p = permit(Kind::Resource);
    let mut h = host(
        &policy,
        Permit {
            until: Instant::now(),
            ..p
        },
        Mode::Valid,
    );
    assert!(matches!(
        h.open_input(p.source, &policy),
        Err(Refusal::Expired)
    ));
    h.drain_and_stop().unwrap();
    let mut h = host(&policy, p, Mode::Late);
    let handle = h.open_input(p.source, &policy).unwrap();
    assert_eq!(
        h.read_input(
            &handle,
            2,
            Instant::now() + Duration::from_millis(8),
            &policy
        ),
        Err(Refusal::Expired)
    );
    h.drain_and_stop().unwrap();
}
