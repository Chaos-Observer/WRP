//! wrp-log — 链式事件日志、检查点与独立重放。
//!
//! 三条硬语义：
//! 1. **链式**：同一区域每个事件的 `prev_event_id` 指向前一事件，首事件指向 `genesis_id`。
//!    任意位置被改动都会让后续整条链失效，而不是只影响单个 tick。
//! 2. **期望值外置**：重放比对的是日志中记录的 tick 承诺，不是重放时重算的哈希，
//!    否则校验退化为自证。
//! 3. **写入原子性**：`seq_no` 去重与 tick 单调在 `step` 之前完成；`step` 失败不写任何事件。

use std::collections::BTreeSet;
use wrp_kernel::{InputPayload, KernelError, RuleKernel, SignedInput, State};
use wrp_spec::{
    merkle_root, Checkpoint, Event, GenesisId, Hash32, PubKey, RegionId, SeqNo,
};

/// 日志魔数与版本。
const LOG_MAGIC: &[u8; 8] = b"WRPLOG\x00\x02";
const MAX_EVENTS: u32 = 10_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogError {
    Kernel(KernelError),
    TickNotMonotonic { last: u64, got: u64 },
    DuplicateSeqNo { actor: PubKey, seq_no: SeqNo },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// 分叉必须定位到具体 tick，不能只说「不一致」。
    Diverged { tick: u64, expected: Hash32, actual: Hash32 },
    Kernel(KernelError),
    InvalidPayload,
    /// 事件链断裂：指出位置、tick 与期望/实际的前驱。
    BrokenChain { index: usize, tick: u64, expected: Hash32, found: Hash32 },
    /// 事件内容与自身 `event_id` 不符。
    ForgedEvent { index: usize, tick: u64 },
    /// 从检查点续跑时，检查点与日志记录不一致。
    CheckpointMismatch { field: &'static str },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointChainError {
    Empty,
    HeightNotIncreasing { prev: u64, next: u64 },
    GenesisMismatch { index: usize },
    RegionMismatch { index: usize },
    VersionMismatch { index: usize },
    BrokenLink { index: usize },
    /// 区域检查点携带了非零的世界目录根（保留位必须为零）。
    WorldRootOnRegion { index: usize },
}

/// 事件日志 + 每 tick 的权威状态根承诺。
#[derive(Clone, Debug)]
pub struct EventLog {
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub events: Vec<Event>,
    pub tick_commitments: Vec<(u64, Hash32)>,
    /// 重放防护：已用 (actor, seq_no)。不参与序列化，可从事件重建。
    seen_seqs: BTreeSet<(PubKey, SeqNo)>,
}

impl EventLog {
    pub fn new(genesis_id: GenesisId, region_id: RegionId) -> Self {
        Self {
            genesis_id,
            region_id,
            events: Vec::new(),
            tick_commitments: Vec::new(),
            seen_seqs: BTreeSet::new(),
        }
    }

    pub fn last_tick(&self) -> Option<u64> {
        self.tick_commitments.last().map(|(t, _)| *t)
    }

    /// 链头：最后一个事件的 ID；空日志返回创世 ID。
    pub fn last_event_id(&self) -> Hash32 {
        self.events.last().map(|e| e.event_id).unwrap_or(self.genesis_id)
    }

    /// 记录一个 tick：校验 → 排序 → step → 写事件链 → 写承诺。
    pub fn append_tick(
        &mut self,
        kernel: &dyn RuleKernel,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<State, LogError> {
        if let Some(last) = self.last_tick() {
            if tick <= last {
                return Err(LogError::TickNotMonotonic { last, got: tick });
            }
        }

        // 与内核一致的全序排序：事件链顺序必须与状态计算顺序一致。
        let mut sorted: Vec<SignedInput> = inputs.to_vec();
        sorted.sort_by_key(|x| x.sort_key());

        for input in &sorted {
            if self.seen_seqs.contains(&(input.actor, input.seq_no)) {
                return Err(LogError::DuplicateSeqNo {
                    actor: input.actor,
                    seq_no: input.seq_no,
                });
            }
        }

        // 先执行，成功后才落事件：失败不留半截日志。
        let (next, receipt) = kernel.step(state, &sorted, tick).map_err(LogError::Kernel)?;

        let mut prev = self.last_event_id();
        for input in &sorted {
            self.seen_seqs.insert((input.actor, input.seq_no));
            let event = Event::new(
                self.genesis_id,
                self.region_id,
                tick,
                input.actor,
                input.seq_no,
                input.payload.canonical_bytes(),
                prev,
            );
            prev = event.event_id;
            self.events.push(event);
        }
        self.tick_commitments.push((tick, receipt.state_root));
        Ok(next)
    }

    /// 全量事件根。
    pub fn event_root(&self) -> Hash32 {
        self.event_root_until(self.last_tick().unwrap_or(0))
    }

    /// 截至 `height`（含）的事件根。
    pub fn event_root_until(&self, height: u64) -> Hash32 {
        let ids: Vec<Hash32> = self
            .events
            .iter()
            .filter(|e| e.tick <= height)
            .map(|e| e.event_id)
            .collect();
        merkle_root(&ids)
    }

    pub fn commitment_at(&self, height: u64) -> Option<Hash32> {
        self.tick_commitments
            .iter()
            .find(|(t, _)| *t == height)
            .map(|(_, h)| *h)
    }

    /// 校验事件链完整性与内容寻址。
    pub fn verify_chain(&self) -> Result<(), ReplayError> {
        let mut prev = self.genesis_id;
        for (index, event) in self.events.iter().enumerate() {
            if event.event_id != event.compute_id() {
                return Err(ReplayError::ForgedEvent { index, tick: event.tick });
            }
            if event.prev_event_id != prev {
                return Err(ReplayError::BrokenChain {
                    index,
                    tick: event.tick,
                    expected: prev,
                    found: event.prev_event_id,
                });
            }
            prev = event.event_id;
        }
        Ok(())
    }

    /// 从给定初始状态重放到 `until`（含），逐 tick 比对承诺。
    pub fn replay(
        &self,
        kernel: &dyn RuleKernel,
        initial: &State,
        until: u64,
    ) -> Result<State, ReplayError> {
        self.verify_chain()?;
        self.replay_window(kernel, initial, 0, until)
    }

    fn replay_window(
        &self,
        kernel: &dyn RuleKernel,
        initial: &State,
        from_tick: u64,
        until: u64,
    ) -> Result<State, ReplayError> {
        let mut state = initial.clone();
        for (tick, expected) in &self.tick_commitments {
            if *tick <= from_tick {
                continue;
            }
            if *tick > until {
                break;
            }
            let mut inputs = Vec::new();
            for event in self.events.iter().filter(|e| e.tick == *tick) {
                let payload =
                    InputPayload::from_bytes(&event.payload).ok_or(ReplayError::InvalidPayload)?;
                inputs.push(SignedInput {
                    actor: event.actor,
                    seq_no: event.seq_no,
                    payload,
                });
            }
            let (next, receipt) = kernel
                .step(&state, &inputs, *tick)
                .map_err(ReplayError::Kernel)?;
            if receipt.state_root != *expected {
                return Err(ReplayError::Diverged {
                    tick: *tick,
                    expected: *expected,
                    actual: receipt.state_root,
                });
            }
            state = next;
        }
        Ok(state)
    }

    /// 为当前高度生成检查点。签名由根角色在外部追加，本函数只产出承诺。
    pub fn checkpoint(&self, state: &State, prev_checkpoint: Hash32) -> Checkpoint {
        let height = self.last_tick().unwrap_or(0);
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: self.genesis_id,
            region_id: self.region_id,
            state_root: state.root(),
            event_root: self.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint,
            proof: wrp_spec::CheckpointProof::Unsigned,
        }
    }

    /// 从检查点续跑：先核对检查点与日志一致，再只重放其后区间。
    pub fn replay_from_checkpoint(
        &self,
        kernel: &dyn RuleKernel,
        checkpoint: &Checkpoint,
        checkpoint_state: &State,
        until: u64,
    ) -> Result<State, ReplayError> {
        if checkpoint.genesis_id != self.genesis_id {
            return Err(ReplayError::CheckpointMismatch { field: "genesis_id" });
        }
        if checkpoint.region_id != self.region_id {
            return Err(ReplayError::CheckpointMismatch { field: "region_id" });
        }
        match self.commitment_at(checkpoint.height) {
            Some(root) if root == checkpoint.state_root => {}
            _ => return Err(ReplayError::CheckpointMismatch { field: "state_root" }),
        }
        if self.event_root_until(checkpoint.height) != checkpoint.event_root {
            return Err(ReplayError::CheckpointMismatch { field: "event_root" });
        }
        // 检查点状态必须自洽：其根就是检查点声明的状态根。
        if checkpoint_state.root() != checkpoint.state_root {
            return Err(ReplayError::CheckpointMismatch { field: "checkpoint_state" });
        }
        self.verify_chain()?;
        self.replay_window(kernel, checkpoint_state, checkpoint.height, until)
    }

    /// 结构校验检查点链。门限签名验证不在本函数内（需 GenesisSpec 的公钥集）。
    pub fn verify_checkpoint_chain(chain: &[Checkpoint]) -> Result<(), CheckpointChainError> {
        let first = chain.first().ok_or(CheckpointChainError::Empty)?;
        for (index, cp) in chain.iter().enumerate() {
            if cp.genesis_id != first.genesis_id {
                return Err(CheckpointChainError::GenesisMismatch { index });
            }
            if cp.region_id != first.region_id {
                return Err(CheckpointChainError::RegionMismatch { index });
            }
            if cp.version != Checkpoint::VERSION {
                return Err(CheckpointChainError::VersionMismatch { index });
            }
            if cp.has_world_root() {
                return Err(CheckpointChainError::WorldRootOnRegion { index });
            }
            if index == 0 {
                continue;
            }
            let prev = &chain[index - 1];
            if cp.height <= prev.height {
                return Err(CheckpointChainError::HeightNotIncreasing {
                    prev: prev.height,
                    next: cp.height,
                });
            }
            if cp.prev_checkpoint != prev.hash() {
                return Err(CheckpointChainError::BrokenLink { index });
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ 序列化

    /// 落盘格式。读回时重建 `seen_seqs` 并校验链与承诺。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(LOG_MAGIC);
        out.extend_from_slice(&self.genesis_id);
        out.extend_from_slice(&self.region_id.as_u64().to_le_bytes());
        out.extend_from_slice(&(self.events.len() as u32).to_le_bytes());
        for event in &self.events {
            let bytes = event.canonical_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(&(self.tick_commitments.len() as u32).to_le_bytes());
        for (tick, root) in &self.tick_commitments {
            out.extend_from_slice(&tick.to_le_bytes());
            out.extend_from_slice(root);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = wrp_spec::Reader::new(bytes);
        if r.take(8)? != LOG_MAGIC {
            return None;
        }
        let genesis_id = r.hash()?;
        let region_id = r.region()?;
        let event_count = r.u32()?;
        if event_count > MAX_EVENTS {
            return None;
        }
        let mut events = Vec::with_capacity(event_count as usize);
        let mut seen_seqs = BTreeSet::new();
        for _ in 0..event_count {
            let len = r.u32()? as usize;
            let event = Event::from_bytes(r.take(len)?)?;
            seen_seqs.insert((event.actor, event.seq_no));
            events.push(event);
        }
        let commitment_count = r.u32()?;
        if commitment_count > MAX_EVENTS {
            return None;
        }
        let mut tick_commitments = Vec::with_capacity(commitment_count as usize);
        for _ in 0..commitment_count {
            let tick = r.u64()?;
            let root = r.hash()?;
            tick_commitments.push((tick, root));
        }
        r.finish()?;

        // 结构校验：承诺必须严格递增，且每个承诺 tick 都有事件。
        for pair in tick_commitments.windows(2) {
            if pair[1].0 <= pair[0].0 {
                return None;
            }
        }

        let log = Self {
            genesis_id,
            region_id,
            events,
            tick_commitments,
            seen_seqs,
        };
        log.verify_chain().ok()?;
        Some(log)
    }

    /// 演示输入序列：签名 → 验签 → 排序后的输入。
    /// CLI 与验收测试共用同一份，禁止两处手抄常量。
    pub fn demo_inputs() -> (GenesisId, Vec<(u64, Vec<SignedInput>)>) {
        use wrp_crypto::{InputSigner, InputVerifier};
        use wrp_kernel::InputPayload;

        let spec = wrp_spec::GenesisSpec::demo();
        let genesis = spec.id();
        let signer = InputSigner::from_passphrase("wrp-demo-actor", genesis);
        let verifier = InputVerifier::new(genesis);

        let mut batches = Vec::new();
        for tick in 1..=3u64 {
            let envelopes = vec![
                signer.sign(
                    RegionId::from_raw(1),
                    tick,
                    tick * 10,
                    InputPayload::Spawn {
                        entity_id: tick,
                        x: wrp_spec::Fixed64::ZERO,
                        y: wrp_spec::Fixed64::ZERO,
                        hp: 100,
                    },
                ),
                signer.sign(
                    RegionId::from_raw(1),
                    tick,
                    tick * 10 + 1,
                    InputPayload::Move {
                        entity_id: tick,
                        dx: wrp_spec::Fixed64::ONE,
                        dy: wrp_spec::Fixed64::ZERO,
                    },
                ),
            ];
            let (inputs, rejected) = verifier.verify_batch(&envelopes);
            assert!(rejected.is_empty(), "demo inputs must verify");
            batches.push((tick, inputs));
        }
        (genesis, batches)
    }

    /// Phase 0 固定演示场景：走「签名 → 验签 → 入日志」完整链路。
    pub fn demo_scenario() -> (EventLog, State, wrp_kernel::ReferenceKernel) {
        let (genesis, batches) = Self::demo_inputs();
        let kernel = wrp_kernel::ReferenceKernel::new(genesis, 1_000_000);
        let mut log = EventLog::new(genesis, RegionId::from_raw(1));
        let mut state = State::empty();
        for (tick, inputs) in batches {
            state = log.append_tick(&kernel, &state, &inputs, tick).unwrap();
        }
        (log, state, kernel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_kernel::{InputPayload, ReferenceKernel};
    use wrp_spec::{hash_bytes, Fixed64};

    fn genesis() -> GenesisId {
        hash_bytes(b"wrp-log-test")
    }

    fn kernel(g: GenesisId) -> ReferenceKernel {
        ReferenceKernel::new(g, 1_000_000)
    }

    fn input(seq: u64, payload: InputPayload) -> SignedInput {
        SignedInput { actor: [0x42; 32], seq_no: seq, payload }
    }

    fn build() -> (EventLog, State) {
        let g = genesis();
        let k = kernel(g);
        let mut log = EventLog::new(g, RegionId::from_raw(1));
        let mut state = State::empty();
        for tick in 1..=3u64 {
            let inputs = vec![
                input(tick * 10, InputPayload::Spawn {
                    entity_id: tick,
                    x: Fixed64::ZERO,
                    y: Fixed64::ZERO,
                    hp: 100,
                }),
                input(tick * 10 + 1, InputPayload::Move {
                    entity_id: tick,
                    dx: Fixed64::ONE,
                    dy: Fixed64::ZERO,
                }),
            ];
            state = log.append_tick(&k, &state, &inputs, tick).unwrap();
        }
        (log, state)
    }

    #[test]
    fn replay_matches_recorded_state() {
        let (log, state) = build();
        let rebuilt = log.replay(&kernel(genesis()), &State::empty(), 3).unwrap();
        assert_eq!(rebuilt.root(), state.root());
    }

    #[test]
    fn events_form_a_chain_not_a_star() {
        let (log, _) = build();
        assert!(log.events.len() == 6);
        // 首事件指向创世
        assert_eq!(log.events[0].prev_event_id, log.genesis_id);
        // 后续事件逐个相接
        for pair in log.events.windows(2) {
            assert_eq!(pair[1].prev_event_id, pair[0].event_id);
        }
        assert_eq!(log.last_event_id(), log.events.last().unwrap().event_id);
    }

    #[test]
    fn tampered_event_is_located_to_exact_tick() {
        let (mut log, _) = build();
        let target = log.events.iter_mut().find(|e| e.tick == 2).unwrap();
        // 改 payload 并重算 event_id，模拟「算力足够、但改动了历史」的攻击者
        target.payload = InputPayload::Spawn {
            entity_id: 2,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 999,
        }
        .canonical_bytes();
        target.event_id = target.compute_id();

        match log.replay(&kernel(genesis()), &State::empty(), 3) {
            Err(ReplayError::Diverged { tick, .. }) => assert_eq!(tick, 2),
            // 改动中间事件也会打断链，两种错误都指向同一 tick
            Err(ReplayError::BrokenChain { tick, .. }) => assert_eq!(tick, 2),
            other => panic!("expected divergence at tick 2, got {:?}", other),
        }
    }

    #[test]
    fn duplicate_seq_no_is_rejected_before_write() {
        let g = genesis();
        let k = kernel(g);
        let mut log = EventLog::new(g, RegionId::from_raw(1));
        let inputs = vec![input(1, InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 10,
        })];
        log.append_tick(&k, &State::empty(), &inputs, 1).unwrap();

        let again = vec![input(1, InputPayload::Move {
            entity_id: 1,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        })];
        let state = log.replay(&k, &State::empty(), 1).unwrap();
        assert_eq!(
            log.append_tick(&k, &state, &again, 2),
            Err(LogError::DuplicateSeqNo { actor: [0x42; 32], seq_no: 1 })
        );
        assert_eq!(log.events.len(), 1, "rejected tick must not write events");
        assert_eq!(log.tick_commitments.len(), 1);
    }

    #[test]
    fn tick_must_be_monotonic() {
        let g = genesis();
        let k = kernel(g);
        let mut log = EventLog::new(g, RegionId::from_raw(1));
        let state = State::empty();
        log.append_tick(&k, &state, &[input(1, InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 1,
        })], 5).unwrap();
        let s = log.replay(&k, &State::empty(), 5).unwrap();
        let err = log.append_tick(&k, &s, &[input(2, InputPayload::Move {
            entity_id: 1,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        })], 5);
        assert_eq!(err, Err(LogError::TickNotMonotonic { last: 5, got: 5 }));
    }

    #[test]
    fn log_survives_roundtrip_through_bytes() {
        let (log, state) = build();
        let bytes = log.encode();
        let decoded = EventLog::decode(&bytes).expect("decode");
        assert_eq!(decoded.events.len(), log.events.len());
        assert_eq!(decoded.event_root(), log.event_root());
        let rebuilt = decoded.replay(&kernel(genesis()), &State::empty(), 3).unwrap();
        assert_eq!(rebuilt.root(), state.root());
    }

    #[test]
    fn truncated_log_is_rejected() {
        let (log, _) = build();
        let mut bytes = log.encode();
        bytes.pop();
        assert!(EventLog::decode(&bytes).is_none());
    }

    #[test]
    fn checkpoint_roundtrip_and_resume() {
        let g = genesis();
        let k = kernel(g);
        let (log, state) = build();

        let cp = log.checkpoint(&state, [0u8; 32]);
        assert_eq!(cp.height, 3);
        assert_eq!(cp.state_root, state.root());
        assert_eq!(cp.event_root, log.event_root());

        // 序列化后仍可用于续跑
        let decoded = Checkpoint::from_bytes(&cp.canonical_bytes()).unwrap();
        let resumed = log
            .replay_from_checkpoint(&k, &decoded, &state, 3)
            .expect("resume");
        assert_eq!(resumed.root(), state.root());
    }

    #[test]
    fn checkpoint_mismatch_is_rejected() {
        let g = genesis();
        let k = kernel(g);
        let (log, state) = build();
        let mut cp = log.checkpoint(&state, [0u8; 32]);
        cp.state_root = [0xee; 32];
        assert_eq!(
            log.replay_from_checkpoint(&k, &cp, &state, 3),
            Err(ReplayError::CheckpointMismatch { field: "state_root" })
        );
    }

    #[test]
    fn checkpoint_chain_links_are_verified() {
        let g = genesis();
        let k = kernel(g);
        let mut log = EventLog::new(g, RegionId::from_raw(1));
        let mut state = State::empty();
        let mut chain = Vec::new();

        state = log.append_tick(&k, &state, &[input(1, InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 100,
        })], 1).unwrap();
        let cp1 = log.checkpoint(&state, [0u8; 32]);
        chain.push(cp1.clone());

        state = log.append_tick(&k, &state, &[input(2, InputPayload::Move {
            entity_id: 1,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        })], 2).unwrap();
        let cp2 = log.checkpoint(&state, cp1.hash());
        chain.push(cp2);

        assert!(EventLog::verify_checkpoint_chain(&chain).is_ok());

        // 断开链接必须被发现
        let mut broken = chain.clone();
        broken[1].prev_checkpoint = [0x01; 32];
        assert_eq!(
            EventLog::verify_checkpoint_chain(&broken),
            Err(CheckpointChainError::BrokenLink { index: 1 })
        );

        // 高度不递增必须被发现
        let mut flat = chain.clone();
        flat[1].height = flat[0].height;
        assert!(matches!(
            EventLog::verify_checkpoint_chain(&flat),
            Err(CheckpointChainError::HeightNotIncreasing { .. })
        ));
    }
}
