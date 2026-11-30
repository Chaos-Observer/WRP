//! wrp-log — Merkle 事件日志与独立重放器。
//! 期望哈希来自独立承诺（tick 承诺表），不是重放时重算，否则校验退化为自证。

use wrp_kernel::{InputPayload, KernelError, RuleKernel, SignedInput, State};
use wrp_spec::{merkle_root, Event, GenesisId, Hash32};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// 分叉必须定位到具体 tick，不能只说「不一致」。
    Diverged { tick: u64, expected: Hash32, actual: Hash32 },
    Kernel(KernelError),
    InvalidPayload,
}

/// 事件日志 + 每 tick 的权威状态哈希承诺。
#[derive(Clone, Debug)]
pub struct EventLog {
    pub genesis_id: GenesisId,
    pub events: Vec<Event>,
    pub tick_commitments: Vec<(u64, Hash32)>,
}

impl EventLog {
    pub fn new(genesis_id: GenesisId) -> Self {
        Self { genesis_id, events: Vec::new(), tick_commitments: Vec::new() }
    }

    /// 记录一个 tick：执行 step、生成事件、写入权威承诺。
    pub fn append_tick(
        &mut self,
        kernel: &dyn RuleKernel,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<State, KernelError> {
        let prev_root = self.event_root();
        let (next, receipt) = kernel.step(state, inputs, tick)?;

        for input in inputs {
            let event = Event::new(
                self.genesis_id,
                1,
                tick,
                input.actor,
                input.seq_no,
                input.payload.canonical_bytes(),
                prev_root,
            );
            self.events.push(event);
        }
        self.tick_commitments.push((tick, receipt.state_hash));
        Ok(next)
    }

    pub fn event_root(&self) -> Hash32 {
        let ids: Vec<Hash32> = self.events.iter().map(|e| e.event_id).collect();
        merkle_root(&ids)
    }

    /// 从创世状态独立重放，逐 tick 与权威承诺比对。
    pub fn replay(
        &self,
        kernel: &dyn RuleKernel,
        initial: &State,
        until: u64,
    ) -> Result<State, ReplayError> {
        let mut state = initial.clone();
        for (tick, expected) in &self.tick_commitments {
            if *tick > until {
                break;
            }
            let tick_events: Vec<&Event> =
                self.events.iter().filter(|e| e.tick == *tick).collect();
            let mut inputs = Vec::with_capacity(tick_events.len());
            for e in tick_events {
                let payload = InputPayload::from_bytes(&e.payload).ok_or(ReplayError::InvalidPayload)?;
                inputs.push(SignedInput { actor: e.actor, seq_no: e.seq_no, payload });
            }
            let (next, receipt) =
                kernel.step(&state, &inputs, *tick).map_err(ReplayError::Kernel)?;
            if receipt.state_hash != *expected {
                return Err(ReplayError::Diverged {
                    tick: *tick,
                    expected: *expected,
                    actual: receipt.state_hash,
                });
            }
            state = next;
        }
        Ok(state)
    }

    /// Phase 0 固定演示场景：CLI 与验收测试共用，禁止两处手抄常量。
    pub fn demo_scenario() -> (EventLog, State, wrp_kernel::ReferenceKernel) {
        let genesis = wrp_spec::hash_bytes(b"wrp-phase0-vector");
        let kernel = wrp_kernel::ReferenceKernel::new(genesis, 1_000_000);
        let mut log = EventLog::new(genesis);
        let mut state = State::empty();
        for tick in 1..=3u64 {
            let inputs = vec![
                SignedInput {
                    actor: [0x42; 32],
                    seq_no: tick * 10,
                    payload: InputPayload::Spawn {
                        entity_id: tick,
                        x: wrp_spec::Fixed64::ZERO,
                        y: wrp_spec::Fixed64::ZERO,
                        hp: 100,
                    },
                },
                SignedInput {
                    actor: [0x42; 32],
                    seq_no: tick * 10 + 1,
                    payload: InputPayload::Move {
                        entity_id: tick,
                        dx: wrp_spec::Fixed64::ONE,
                        dy: wrp_spec::Fixed64::ZERO,
                    },
                },
            ];
            state = log.append_tick(&kernel, &state, &inputs, tick).unwrap();
        }
        (log, state, kernel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_kernel::{InputPayload, ReferenceKernel};
    use wrp_spec::hash_bytes;

    fn sample_log() -> EventLog {
        EventLog::demo_scenario().0
    }

    #[test]
    fn replay_matches_recorded_state() {
        let genesis = hash_bytes(b"wrp-phase0-vector");
        let kernel = ReferenceKernel::new(genesis, 1_000_000);
        let log = sample_log();
        let rebuilt = log.replay(&kernel, &State::empty(), 3).unwrap();
        let expected = log.tick_commitments.last().unwrap().1;
        assert_eq!(rebuilt.hash(), expected);
    }

    #[test]
    fn tampered_event_is_located_to_exact_tick() {
        let genesis = hash_bytes(b"wrp-phase0-vector");
        let kernel = ReferenceKernel::new(genesis, 1_000_000);
        let mut tampered = sample_log();

        let target = tampered.events.iter_mut().find(|e| e.tick == 2).unwrap();
        let changed = InputPayload::Spawn {
            entity_id: 2,
            x: wrp_spec::Fixed64::ZERO,
            y: wrp_spec::Fixed64::ZERO,
            hp: 999,
        };
        target.payload = changed.canonical_bytes();
        // 模拟「改数据但保留原 event_id」的攻击者
        let old_id = target.event_id;

        match tampered.replay(&kernel, &State::empty(), 3) {
            Err(ReplayError::Diverged { tick, .. }) => {
                assert_eq!(tick, 2, "divergence must be located at tampered tick");
            }
            other => panic!("expected Diverged at tick 2, got {:?}, old_id={:?}", other, old_id),
        }
    }
}
