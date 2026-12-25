//! Session-scoped, cooperative read-only input. A reviewed local adapter can
//! fill a bounded buffer. Network peers cannot submit paths or raw handles.
//! Monotonic capture times are local observations, never a world clock.
use super::host::{CallCheck, CallPath, CallPolicy, NodeRuntime};
use std::{
    sync::Weak,
    time::{Duration, Instant},
};
use wrp_core::IdentityId;
use wrp_framework::{
    lifecycle::{
        AdapterFailure, AdapterResult, Budget, DomainBinding, Installation, ModuleLifecycle,
        RecoveryReport, HOST_INTERFACE,
    },
    Instance, Role,
};

pub const MAX_SAMPLE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Resource,
    Device,
}

impl Kind {
    fn instance(self) -> Instance {
        Instance {
            role: Role::new(
                "IO",
                match self {
                    Self::Resource => "resource_provider",
                    Self::Device => "device_adapter",
                },
            ),
            domain: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    pub kind: Kind,
    pub provider: IdentityId,
    pub stream: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permit {
    pub source: Source,
    pub reader: IdentityId,
    pub epoch: u64,
    pub from: Instant,
    pub until: Instant,
    pub max_age: Duration,
    pub max_sample: usize,
    /// Shared by all handles to this installed adapter in its serving interval.
    pub attempts: u32,
}

pub trait InputPolicy: CallPolicy {
    /// Check the authenticated current actor, device permission, stream,
    /// permission epoch and revocations. No user-provided boolean.
    fn authorized(&self, permit: &Permit) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    pub source: Source,
    pub sequence: u64,
    pub at: Instant,
    pub length: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sample {
    pub capture: Capture,
    pub bytes: Vec<u8>,
}

pub trait Input: Send {
    /// This method must cooperate with cancellation. It must not issue
    /// actuator commands, or retain any references to the caller's buffer.
    fn read(&mut self, buffer: &mut [u8], deadline: Instant) -> Option<Capture>;
}

#[derive(Debug)]
pub struct Handle {
    interval: Weak<()>,
    permit: Permit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Inactive,
    Policy,
    Scope,
    Limit,
    Expired,
    Unavailable,
    InvalidSample,
}

pub struct InputAdapter {
    permit: Permit,
    budget: Budget,
    source: Box<dyn Input>,
    serving: bool,
    attempts: u32,
    previous: Option<Capture>,
}
impl InputAdapter {
    pub fn new(permit: Permit, budget: Budget, source: Box<dyn Input>) -> Self {
        Self {
            permit,
            budget,
            source,
            serving: false,
            attempts: 0,
            previous: None,
        }
    }
    fn capture(&mut self, limit: usize, deadline: Instant) -> Result<Sample, Refusal> {
        let p = self.permit;
        if limit == 0 || limit > p.max_sample || self.attempts >= p.attempts {
            return Err(Refusal::Limit);
        }
        if !self.serving {
            return Err(Refusal::Inactive);
        }
        let now = Instant::now();
        if now < p.from || now >= p.until || now >= deadline {
            return Err(Refusal::Expired);
        }
        self.attempts += 1;
        let mut bytes = vec![0; limit];
        let stamp = self.source.read(&mut bytes, deadline.min(p.until));
        let now = Instant::now();
        if now >= deadline || now >= p.until {
            return Err(Refusal::Expired);
        }
        let stamp = stamp.ok_or(Refusal::Unavailable)?;
        if stamp.sequence == 0
            || stamp.length == 0
            || stamp.length > limit
            || stamp.source != p.source
            || stamp.at < p.from
            || stamp.at > now
            || now.duration_since(stamp.at) > p.max_age
            || self
                .previous
                .is_some_and(|s| s.sequence >= stamp.sequence || s.at > stamp.at)
        {
            return Err(Refusal::InvalidSample);
        }
        self.previous = Some(stamp);
        bytes.truncate(stamp.length);
        Ok(Sample {
            capture: stamp,
            bytes,
        })
    }
}
impl ModuleLifecycle for InputAdapter {
    fn installation(&self) -> Installation {
        Installation {
            instance: self.permit.source.kind.instance(),
            requested: self.budget,
            host_interface: HOST_INTERFACE,
        }
    }
    fn validate(&self, domain: Option<&DomainBinding>) -> AdapterResult<()> {
        let p = self.permit;
        if domain.is_some()
            || p.source.provider.0 == [0; 32]
            || p.source.stream == [0; 32]
            || p.reader.0 == [0; 32]
            || p.epoch == 0
            || p.max_age.is_zero()
            || p.from >= p.until
            || p.attempts == 0
            || !(1..=MAX_SAMPLE).contains(&p.max_sample)
            || p.max_sample as u64 > self.budget.memory_bytes
            || self.budget.tasks == 0
        {
            return Err(AdapterFailure);
        }
        Ok(())
    }
    fn start(&mut self) -> AdapterResult<()> {
        self.serving = true;
        Ok(())
    }
    fn restore(&mut self, _: &DomainBinding) -> AdapterResult<RecoveryReport> {
        Err(AdapterFailure)
    }
    fn healthy(&self) -> bool {
        self.serving
    }
    fn drain(&mut self) -> AdapterResult<()> {
        Ok(())
    }
    fn stop(&mut self) {
        self.serving = false;
    }
}

impl NodeRuntime {
    fn authorize_input(
        &self,
        p: &Permit,
        opening: bool,
        policy: &dyn InputPolicy,
    ) -> Result<Weak<()>, Refusal> {
        let interval = self.serving_interval().ok_or(Refusal::Inactive)?;
        let role = if opening {
            Kind::Resource
        } else {
            p.source.kind
        };
        let call = CallCheck {
            consumer: &role.instance(),
            operation: if opening {
                "openCapability"
            } else {
                "readInput"
            },
            signals: None,
            allow_retained_read: false,
        };
        if self.check_call(&call, policy) != Ok(CallPath::Local) || !policy.authorized(p) {
            return Err(Refusal::Policy);
        }
        let now = Instant::now();
        if now < p.from || now >= p.until {
            return Err(Refusal::Expired);
        }
        Ok(interval)
    }
    pub fn open_input(
        &mut self,
        source: Source,
        policy: &dyn InputPolicy,
    ) -> Result<Handle, Refusal> {
        let permit = self
            .adapter_mut::<InputAdapter>(&source.kind.instance())
            .ok_or(Refusal::Scope)?
            .permit;
        if permit.source != source {
            return Err(Refusal::Scope);
        }
        let interval = self.authorize_input(&permit, true, policy)?;
        self.authorize_input(&permit, false, policy)?;
        Ok(Handle { interval, permit })
    }

    pub fn read_input(
        &mut self,
        handle: &Handle,
        limit: usize,
        deadline: Instant,
        policy: &dyn InputPolicy,
    ) -> Result<Sample, Refusal> {
        let interval = self.authorize_input(&handle.permit, false, policy)?;
        if !interval.ptr_eq(&handle.interval) {
            return Err(Refusal::Inactive);
        }
        let adapter = self
            .adapter_mut::<InputAdapter>(&handle.permit.source.kind.instance())
            .ok_or(Refusal::Scope)?;
        if adapter.permit != handle.permit {
            return Err(Refusal::Scope);
        }
        let sample = adapter.capture(limit, deadline)?;
        // Authorization may have changed during cooperative I/O.
        self.authorize_input(&handle.permit, false, policy)?;
        if Instant::now() >= deadline {
            return Err(Refusal::Expired);
        }
        Ok(sample)
    }
}
