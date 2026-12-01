//! wrp-seq — 单 PC 定序器。
//!
//! 职责边界（必须说清，否则会和根角色混为一谈）：
//! - **决定哪条输入进入哪个 tick**：按到达 tick + 缓冲窗口；
//! - **决定 tick 内顺序**：沿用内核的全序排序键，不另造规则；
//! - **产出并签名检查点**；
//! - **报告冲突但不仲裁**：全序已经给出确定结果（同实体后写覆盖），
//!   冲突列表只供观测与上层策略使用。
//!
//! 不负责：跨区域调度、门限签名、网络接收、租约与接管。这些属于 `wrp-root` / `wrp-net`。
//!
//! 确定性：给定相同的 `(input, arrival_tick)` 序列与配置，`advance` 的每一步结果唯一。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use wrp_crypto::RootSigner;
use wrp_kernel::{RuleKernel, SignedInput, State};
use wrp_log::{EventLog, LogError, ReplayError};
use wrp_spec::{Checkpoint, GenesisId, Hash32, PubKey, RegionId};

#[derive(Clone, Copy, Debug)]
pub struct SequencerConfig {
    pub tick_rate: u32,
    /// 输入到达后等待多少 tick 才执行，给网络抖动留余量。
    pub buffer_ticks: u64,
    pub max_pending: usize,
    /// 每多少 tick 自动产出检查点；0 表示关闭自动签发。
    pub checkpoint_every: u64,
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self { tick_rate: 10, buffer_ticks: 2, max_pending: 10_000, checkpoint_every: 100 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeqError {
    QueueFull { pending: usize, limit: usize },
    Log(LogError),
    TickNotIncreasing { current: u64, requested: u64 },
}

impl From<LogError> for SeqError {
    fn from(e: LogError) -> Self {
        Self::Log(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitReceipt {
    pub target_tick: u64,
    pub pending: usize,
}

/// 同一 tick 内被多个 actor 写入的实体。**不是错误**，只是需要观测的信号。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub entity_id: u64,
    pub actors: Vec<PubKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    pub tick: u64,
    pub applied: usize,
    pub state_root: Hash32,
    pub conflicts: Vec<Conflict>,
    pub checkpoint: Option<Checkpoint>,
}

pub struct Sequencer {
    genesis_id: GenesisId,
    region_id: RegionId,
    /// 多区域共享同一内核实例：WASM 模块编译成本高，不能每个区域各编一次。
    kernel: Arc<dyn RuleKernel>,
    log: EventLog,
    state: State,
    config: SequencerConfig,
    /// tick → 输入。按 tick 分桶，取出时再统一排序。
    pending: BTreeMap<u64, Vec<SignedInput>>,
    pending_count: usize,
    current_tick: u64,
    last_checkpoint: Hash32,
    signer: Option<RootSigner>,
}

impl Sequencer {
    pub fn new(
        config: SequencerConfig,
        genesis_id: GenesisId,
        region_id: RegionId,
        kernel: Arc<dyn RuleKernel>,
        signer: Option<RootSigner>,
    ) -> Self {
        Self {
            genesis_id,
            region_id,
            kernel,
            log: EventLog::new(genesis_id, region_id),
            state: State::empty(),
            config,
            pending: BTreeMap::new(),
            pending_count: 0,
            current_tick: 0,
            last_checkpoint: [0u8; 32],
            signer,
        }
    }

    /// 提交已验签输入。`arrival_tick` 由调用方给出（通常是接收时的 tick），
    /// 执行 tick = `max(arrival + buffer, current + 1)`，不允许倒流。
    pub fn submit(
        &mut self,
        input: SignedInput,
        arrival_tick: u64,
    ) -> Result<SubmitReceipt, SeqError> {
        if self.pending_count >= self.config.max_pending {
            return Err(SeqError::QueueFull {
                pending: self.pending_count,
                limit: self.config.max_pending,
            });
        }
        let target = arrival_tick
            .saturating_add(self.config.buffer_ticks)
            .max(self.current_tick + 1);
        self.pending.entry(target).or_default().push(input);
        self.pending_count += 1;
        Ok(SubmitReceipt { target_tick: target, pending: self.pending_count })
    }

    /// 推进一个 tick。
    pub fn advance(&mut self) -> Result<TickOutcome, SeqError> {
        self.advance_to(self.current_tick + 1)
    }

    /// 追赶到指定 tick。中间 tick 的输入会被合并到目标 tick 执行。
    pub fn advance_to(&mut self, tick: u64) -> Result<TickOutcome, SeqError> {
        if tick <= self.current_tick {
            return Err(SeqError::TickNotIncreasing {
                current: self.current_tick,
                requested: tick,
            });
        }

        let due_ticks: Vec<u64> = self.pending.range(..=tick).map(|(k, _)| *k).collect();
        let mut due: Vec<SignedInput> = Vec::new();
        for key in due_ticks {
            if let Some(batch) = self.pending.remove(&key) {
                self.pending_count -= batch.len();
                due.extend(batch);
            }
        }
        due.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let conflicts = detect_conflicts(&due);
        let next = self
            .log
            .append_tick(&*self.kernel, &self.state, &due, tick)?;
        self.state = next;
        self.current_tick = tick;

        let checkpoint = if self.config.checkpoint_every > 0
            && tick % self.config.checkpoint_every == 0
        {
            Some(self.make_checkpoint())
        } else {
            None
        };

        Ok(TickOutcome {
            tick,
            applied: due.len(),
            state_root: self.state.root(),
            conflicts,
            checkpoint,
        })
    }

    /// 立即生成并签名一个检查点（不受周期限制）。
    pub fn make_checkpoint(&mut self) -> Checkpoint {
        let mut cp = self.log.checkpoint(&self.state, self.last_checkpoint);
        if let Some(signer) = &self.signer {
            signer.sign_checkpoint(&mut cp);
        }
        self.last_checkpoint = cp.hash();
        cp
    }

    /// 从检查点恢复。核对检查点与日志一致后，只重放其后的区间。
    pub fn recover(
        config: SequencerConfig,
        kernel: Arc<dyn RuleKernel>,
        log: EventLog,
        checkpoint: &Checkpoint,
        checkpoint_state: &State,
        signer: Option<RootSigner>,
    ) -> Result<Self, ReplayError> {
        let height = log.last_tick().unwrap_or(checkpoint.height);
        let state =
            log.replay_from_checkpoint(&*kernel, checkpoint, checkpoint_state, height)?;
        Ok(Self {
            genesis_id: checkpoint.genesis_id,
            region_id: checkpoint.region_id,
            kernel,
            log,
            state,
            config,
            pending: BTreeMap::new(),
            pending_count: 0,
            current_tick: height,
            last_checkpoint: checkpoint.hash(),
            signer,
        })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn log(&self) -> &EventLog {
        &self.log
    }

    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    pub fn pending(&self) -> usize {
        self.pending_count
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.genesis_id
    }

    pub fn region_id(&self) -> RegionId {
        self.region_id
    }
}

/// 同一 tick 内多个 actor 写同一实体。检查的是「改谁」，不是「改成什么」。
fn detect_conflicts(inputs: &[SignedInput]) -> Vec<Conflict> {
    let mut by_entity: BTreeMap<u64, BTreeSet<PubKey>> = BTreeMap::new();
    for input in inputs {
        by_entity
            .entry(input.payload.entity_id())
            .or_default()
            .insert(input.actor);
    }
    by_entity
        .into_iter()
        .filter(|(_, actors)| actors.len() > 1)
        .map(|(entity_id, actors)| Conflict {
            entity_id,
            actors: actors.into_iter().collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_crypto::{verify_checkpoint_signature, InputSigner, RootSigner};
    use wrp_kernel::{InputPayload, ReferenceKernel};
    use wrp_spec::Fixed64;
    use wrp_spec::GenesisSpec;

    const SEED: [u8; 32] = [0x21; 32];

    /// 构造一个 root set 只含本定序器签名者的世界。
    fn world() -> (GenesisSpec, RootSigner) {
        let probe = {
            let mut g = GenesisSpec::demo();
            // 先用占位 root 算出真实 signer 公钥，再回填
            g.initial_root_set = vec![[0u8; 32]];
            g.threshold_m = 1;
            g.threshold_n = 1;
            g
        };
        let placeholder = RootSigner::from_seed(SEED, probe.id());
        let mut spec = probe;
        spec.initial_root_set = vec![placeholder.public_key()];
        let signer = RootSigner::from_seed(SEED, spec.id());
        (spec, signer)
    }

    fn actor(passphrase: &str) -> InputSigner {
        let (spec, _) = world();
        InputSigner::from_passphrase(passphrase, spec.id())
    }

    fn spawn(actor: &InputSigner, tick: u64, entity_id: u64, hp: i64) -> SignedInput {
        let (spec, _) = world();
        let env = actor.sign(
            1,
            tick,
            tick * 100 + entity_id,
            InputPayload::Spawn {
                entity_id,
                x: Fixed64::ZERO,
                y: Fixed64::ZERO,
                hp,
            },
        );
        wrp_crypto::InputVerifier::new(spec.id()).verify(&env).expect("verify")
    }

    fn mover(actor: &InputSigner, tick: u64, seq: u64, entity_id: u64, dx: i64) -> SignedInput {
        let (spec, _) = world();
        let env = actor.sign(
            1,
            tick,
            seq,
            InputPayload::Move {
                entity_id,
                dx: Fixed64(dx << 32),
                dy: Fixed64::ZERO,
            },
        );
        wrp_crypto::InputVerifier::new(spec.id()).verify(&env).expect("verify")
    }

    fn sequencer() -> (Sequencer, GenesisSpec, RootSigner) {
        let (spec, signer) = world();
        let kernel = ReferenceKernel::new(spec.id(), 10_000_000);
        let seq = Sequencer::new(
            SequencerConfig::default(),
            spec.id(),
            1,
            Arc::new(kernel),
            Some(RootSigner::from_seed(SEED, spec.id())),
        );
        (seq, spec, signer)
    }

    #[test]
    fn submit_then_advance_applies_inputs() {
        let (mut seq, _, _) = sequencer();
        let alice = actor("alice");

        let r = seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();
        // buffer_ticks = 2
        assert_eq!(r.target_tick, 3);
        assert_eq!(seq.pending(), 1);

        let out = seq.advance_to(3).unwrap();
        assert_eq!(out.applied, 1);
        assert_eq!(seq.state().len(), 1);
        assert_eq!(seq.current_tick(), 3);
        assert_eq!(seq.pending(), 0);
    }

    #[test]
    fn buffer_delays_execution_and_never_goes_backwards() {
        let (mut seq, _, _) = sequencer();
        let alice = actor("alice");

        // 到达 tick 0 的输入，因缓冲被推到 tick 2
        let r = seq.submit(spawn(&alice, 0, 1, 100), 0).unwrap();
        assert_eq!(r.target_tick, 2);

        // 已经推进到 tick 5 后，迟到的输入不得回填到 tick 2
        seq.advance_to(5).unwrap();
        let late = seq.submit(spawn(&alice, 5, 2, 100), 0).unwrap();
        assert_eq!(late.target_tick, 6, "迟到输入必须排到当前 tick 之后");
    }

    #[test]
    fn queue_limit_is_enforced_without_partial_state_change() {
        let (spec, signer) = world();
        let kernel = ReferenceKernel::new(spec.id(), 10_000_000);
        let mut seq = Sequencer::new(
            SequencerConfig { max_pending: 2, ..Default::default() },
            spec.id(),
            1,
            Arc::new(kernel),
            Some(signer),
        );
        let alice = actor("alice");
        seq.submit(spawn(&alice, 1, 1, 10), 1).unwrap();
        seq.submit(spawn(&alice, 1, 2, 10), 1).unwrap();
        assert_eq!(
            seq.submit(spawn(&alice, 1, 3, 10), 1),
            Err(SeqError::QueueFull { pending: 2, limit: 2 })
        );
        assert_eq!(seq.pending(), 2, "被拒绝的输入不得进入队列");
    }

    #[test]
    fn same_tick_multi_actor_write_is_reported_as_conflict() {
        let (mut seq, _, _) = sequencer();
        let alice = actor("alice");
        let bob = actor("bob");

        seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();
        seq.advance_to(3).unwrap();

        // 同一实体在同一 tick 被两个 actor 移动
        seq.submit(mover(&alice, 4, 400, 1, 1), 4).unwrap();
        seq.submit(mover(&bob, 4, 401, 1, 2), 4).unwrap();

        let out = seq.advance_to(6).unwrap();
        assert_eq!(out.applied, 2);
        assert_eq!(out.conflicts.len(), 1);
        assert_eq!(out.conflicts[0].entity_id, 1);
        assert_eq!(out.conflicts[0].actors.len(), 2);

        // 冲突不改变确定性：结果仍是全序后的 last-write-wins
        let x = seq.state().entities[&1].x;
        assert_eq!(x.to_f64(), 3.0, "两个 +1/+2 应叠加（同一 actor 外的全序执行）");
    }

    #[test]
    fn checkpoint_is_signed_and_verifiable() {
        let (mut seq, spec, _) = sequencer();
        let alice = actor("alice");
        seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();
        seq.advance_to(3).unwrap();

        let cp = seq.make_checkpoint();
        assert_eq!(cp.height, 3);
        assert_eq!(cp.state_root, seq.state().root());
        assert_eq!(cp.signers.len(), 1, "单签阶段必须恰好一个签名者");
        assert_eq!(verify_checkpoint_signature(&cp, &spec), Ok(()));

        // 篡改必须失败
        let mut bad = cp.clone();
        bad.state_root = [0xee; 32];
        assert!(verify_checkpoint_signature(&bad, &spec).is_err());
    }

    #[test]
    fn automatic_checkpoint_fires_on_period() {
        let (spec, signer) = world();
        let kernel = ReferenceKernel::new(spec.id(), 10_000_000);
        let mut seq = Sequencer::new(
            SequencerConfig { checkpoint_every: 2, buffer_ticks: 0, ..Default::default() },
            spec.id(),
            1,
            Arc::new(kernel),
            Some(signer),
        );
        let alice = actor("alice");
        seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();

        assert!(seq.advance().unwrap().checkpoint.is_none(), "tick 1 不该出检查点");
        let out = seq.advance().unwrap();
        assert!(out.checkpoint.is_some(), "tick 2 应自动出检查点");
        assert_eq!(verify_checkpoint_signature(out.checkpoint.as_ref().unwrap(), &spec), Ok(()));
    }

    #[test]
    fn recover_from_checkpoint_continues_state() {
        let (mut seq, spec, signer) = sequencer();
        let alice = actor("alice");
        seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();
        seq.advance_to(3).unwrap();
        let cp = seq.make_checkpoint();
        let snapshot_state = seq.state().clone();
        let log = seq.log().clone();
        let root_before = seq.state().root();

        // 丢弃内存状态，只靠日志 + 检查点恢复
        let kernel = ReferenceKernel::new(spec.id(), 10_000_000);
        let recovered = Sequencer::recover(
            SequencerConfig::default(),
            Arc::new(kernel),
            log,
            &cp,
            &snapshot_state,
            Some(RootSigner::from_seed(SEED, spec.id())),
        )
        .expect("recover");

        assert_eq!(recovered.state().root(), root_before);
        assert_eq!(recovered.current_tick(), 3);
        assert_eq!(signer.genesis_id(), spec.id());
    }

    #[test]
    fn two_sequencers_with_same_inputs_agree() {
        fn run() -> Hash32 {
            let (mut seq, _, _) = sequencer();
            let alice = actor("alice");
            let bob = actor("bob");
            seq.submit(spawn(&alice, 1, 1, 100), 1).unwrap();
            seq.submit(spawn(&bob, 1, 2, 50), 1).unwrap();
            seq.advance_to(3).unwrap();
            seq.submit(mover(&alice, 4, 400, 1, 5), 4).unwrap();
            seq.submit(mover(&bob, 4, 401, 2, 7), 4).unwrap();
            seq.advance_to(6).unwrap();
            seq.state().root()
        }
        assert_eq!(run(), run(), "相同输入序列必须得到相同状态根");
    }

    #[test]
    fn tick_must_increase() {
        let (mut seq, _, _) = sequencer();
        seq.advance_to(5).unwrap();
        assert_eq!(
            seq.advance_to(5),
            Err(SeqError::TickNotIncreasing { current: 5, requested: 5 })
        );
        assert_eq!(
            seq.advance_to(3),
            Err(SeqError::TickNotIncreasing { current: 5, requested: 3 })
        );
    }
}
