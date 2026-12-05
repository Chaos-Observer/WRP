//! wrp-sdk — 接入一个新世界所需的最小面。
//!
//! ## 这个 crate 解决的是什么问题
//!
//! 规则内核本来就是可插拔的（`RuleKernel` 是 trait）。真正卡住外部开发者的是**接线**：
//! 创世怎么构造（12 个字段、哪些进哈希、哪些是占位）、定序器怎么起、检查点怎么恢复、
//! 以及「我怎么知道自己这个世界的确定性没坏」。这些知识此前只存在于 CLI 的 21 个演示函数里，
//! 也就是「只有原作者知道怎么接」。
//!
//! 这里把它压成三件东西：
//!
//! 1. [`WorldDefinition`]：世界的**数据**定义（种子、规则标识、常量、根集合、门限）。
//!    它唯一决定 `GenesisId`——两个声称同一个世界的人，必须算出同一个 ID。
//! 2. [`World`]：定义 + 内核 + 定序器，提供 `submit` / `pump` / `checkpoint` / `recover`。
//! 3. [`conformance`]：把「确定性、重放、恢复」做成可执行判据，而不是文档清单。
//!
//! ## 唯一扩展点
//!
//! 规则通过实现 [`RuleKernel`] 注入。SDK **不限制**内核怎么算，但要求它是纯函数：
//! 同样输入必须得到同样状态。这条无法由类型系统保证，只能靠 [`conformance`] 实测
//! ——而且要说清楚它测不出的东西（见 [`Report`] 文档）。
//!
//! ## 输入字母表是固定的
//!
//! `Spawn/Move/Damage/Despawn` 属于传输与冲突检测的公共面，SDK v1 **不允许**新增输入类型。
//! 新世界是通过**对这些输入定义不同规则**来接入的，不是通过扩展协议。
//! 这是刻意的取舍：新增输入类型会改动 canonical 编码与全部历史向量，
//! 那种改动必须由框架统一做，不能由每个世界各做一份。

pub use wrp_crypto::InputSigner;
pub use wrp_kernel::{
    compute_input_root, Entity, InputPayload, KernelError, RuleKernel, SignedInput, State,
    StepReceipt,
};
pub use wrp_seq::{SeqError, SequencerConfig, TickOutcome};
pub use wrp_spec::{
    hash_bytes, hex, Checkpoint, Fixed64, GenesisId, GenesisSpec, Hash32, PubKey, RegionId,
};

use std::sync::Arc;

use wrp_crypto::InputVerifier;
use wrp_log::EventLog;
use wrp_seq::Sequencer;

/// 规则标识。
///
/// 它的摘要进创世，因此**规则变了，世界就变了**。
/// 没有这一步，两个规则完全不同、种子相同的世界会算出同一个 `GenesisId`，
/// 而检查点、证据、世界根全部会互相冒充。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RulesIdentity {
    /// 原生内核：以「名字 + 版本」声明身份。
    ///
    /// 必须诚实说明：这是**声明**，不是证明。改了代码却不改版本号，
    /// `GenesisId` 不会变，SDK 也无法发现。真正需要密码学绑定请用 [`Self::Wasm`]。
    Native { name: String, version: u32 },
    /// WASM 内核：以模块哈希绑定，改一个字节就换世界。
    Wasm { module_hash: Hash32 },
}

impl RulesIdentity {
    /// 进创世的 32 字节摘要。
    pub fn digest(&self) -> Hash32 {
        match self {
            Self::Native { name, version } => {
                let mut body = Vec::with_capacity(name.len() + 12);
                body.extend_from_slice(b"wrp-sdk/native-rules\0");
                body.extend_from_slice(name.as_bytes());
                body.push(0);
                body.extend_from_slice(&version.to_le_bytes());
                hash_bytes(&body)
            }
            Self::Wasm { module_hash } => {
                let mut body = Vec::with_capacity(32 + 24);
                body.extend_from_slice(b"wrp-sdk/wasm-rules\0");
                body.extend_from_slice(module_hash);
                hash_bytes(&body)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdkError {
    /// 定义不自洽。宁可拒绝，也不要「帮忙修好」——修出来的世界和别人算的不一样。
    InvalidDefinition(&'static str),
    /// 内核声称的创世与定义算出的不一致。
    KernelWorldMismatch { kernel: GenesisId, definition: GenesisId },
    /// 输入验签失败。
    BadInput(String),
    Seq(SeqError),
    Replay(String),
    LogDecode,
}

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDefinition(why) => write!(f, "invalid world definition: {}", why),
            Self::KernelWorldMismatch { kernel, definition } => write!(
                f,
                "kernel belongs to another world: kernel {} vs definition {}",
                wrp_spec::hex(kernel),
                wrp_spec::hex(definition)
            ),
            Self::BadInput(e) => write!(f, "bad input: {}", e),
            Self::Seq(e) => write!(f, "sequencer: {:?}", e),
            Self::Replay(e) => write!(f, "replay: {}", e),
            Self::LogDecode => write!(f, "event log decode failed"),
        }
    }
}

impl From<SeqError> for SdkError {
    fn from(e: SeqError) -> Self {
        Self::Seq(e)
    }
}

/// 世界的完整定义。所有影响 `GenesisId` 的东西都必须在这里，没有隐式默认值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldDefinition {
    name: String,
    world_seed: u64,
    rules: RulesIdentity,
    tick_rate: u32,
    dt: Fixed64,
    constants: Vec<u8>,
    roots: Vec<PubKey>,
    threshold: (u16, u16),
    challenge_window_ticks: u64,
}

impl WorldDefinition {
    /// 只给名字与规则身份，其余用显式默认值。默认值**全部**是可审计的常量。
    pub fn new(name: &str, rules: RulesIdentity) -> Self {
        Self {
            name: name.to_string(),
            world_seed: 0,
            rules,
            tick_rate: 10,
            dt: Fixed64(1i64 << 32),
            constants: Vec::new(),
            // 空根集合不是「没人能签」，而是「这个定义不完整」。由 validate 拒绝。
            roots: Vec::new(),
            threshold: (1, 1),
            challenge_window_ticks: 600,
        }
    }

    pub fn with_seed(mut self, seed: u64) -> Self {
        self.world_seed = seed;
        self
    }

    pub fn with_tick_rate(mut self, tick_rate: u32) -> Self {
        self.tick_rate = tick_rate;
        self
    }

    pub fn with_dt(mut self, dt: Fixed64) -> Self {
        self.dt = dt;
        self
    }

    /// 世界常量。会被哈希进创世，因此**改一个字节就是一个新世界**。
    pub fn with_constants(mut self, bytes: &[u8]) -> Self {
        self.constants = bytes.to_vec();
        self
    }

    pub fn with_roots(mut self, roots: Vec<PubKey>, m: u16, n: u16) -> Self {
        self.roots = roots;
        self.threshold = (m, n);
        self
    }

    pub fn with_challenge_window(mut self, ticks: u64) -> Self {
        self.challenge_window_ticks = ticks;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn rules(&self) -> &RulesIdentity {
        &self.rules
    }

    /// 定义自洽性。全部拒绝理由都是**结构性**的，不是风格问题。
    pub fn validate(&self) -> Result<(), SdkError> {
        if self.name.is_empty() {
            return Err(SdkError::InvalidDefinition("world name must not be empty"));
        }
        if self.tick_rate == 0 {
            return Err(SdkError::InvalidDefinition("tick_rate must be positive"));
        }
        if self.dt.0 <= 0 {
            return Err(SdkError::InvalidDefinition("dt must be positive"));
        }
        if self.roots.is_empty() {
            return Err(SdkError::InvalidDefinition("root set must not be empty"));
        }
        let (m, n) = self.threshold;
        if n as usize != self.roots.len() {
            // n 与根集合长度不一致时，创世会承诺一个「凑不齐的」门限。
            return Err(SdkError::InvalidDefinition(
                "threshold n must equal the number of roots",
            ));
        }
        if m == 0 || m > n {
            return Err(SdkError::InvalidDefinition(
                "threshold must satisfy 1 <= m <= n",
            ));
        }
        if self.challenge_window_ticks == 0 {
            return Err(SdkError::InvalidDefinition(
                "challenge window must be positive",
            ));
        }
        Ok(())
    }

    pub fn genesis(&self) -> Result<GenesisSpec, SdkError> {
        self.validate()?;
        Ok(GenesisSpec {
            version: GenesisSpec::VERSION,
            world_seed: self.world_seed,
            // 这个字段名是历史包袱：它承诺的是**规则身份**，不一定是 wasm 模块。
            rule_wasm_hash: self.rules.digest(),
            tick_rate: self.tick_rate,
            dt: self.dt,
            constants_hash: hash_bytes(&self.constants),
            initial_root_set: self.roots.clone(),
            threshold_m: self.threshold.0,
            threshold_n: self.threshold.1,
            // 无门限公钥时检查点只走 ed25519；要 BLS 的世界需自行注入（SDK v1 未接 DKG）。
            threshold_public_key: None,
            challenge_window_ticks: self.challenge_window_ticks,
        })
    }

    pub fn genesis_id(&self) -> Result<GenesisId, SdkError> {
        Ok(self.genesis()?.id())
    }
}

/// 一个可运行的世界。
pub struct World {
    definition: WorldDefinition,
    kernel: Arc<dyn RuleKernel>,
    verifier: InputVerifier,
    seq: Sequencer,
    config: SequencerConfig,
    /// 最近一次检查点及其高度上的状态，供 [`Self::restore`] 使用。
    checkpointed: Option<(Checkpoint, State)>,
}

impl World {
    /// 启动世界。
    ///
    /// 会**先核对**内核自称的创世与定义算出的创世是否一致。这一步看着多余，
    /// 但拿错内核（比如把测试内核接到生产创世上）不会在任何地方报错，
    /// 只会让状态根永远对不上——到那时候，原因已经离现场很远了。
    pub fn start(
        definition: WorldDefinition,
        kernel: Arc<dyn RuleKernel>,
        config: SequencerConfig,
    ) -> Result<Self, SdkError> {
        let genesis = definition.genesis()?;
        let genesis_id = genesis.id();
        if kernel.genesis_id() != genesis_id {
            return Err(SdkError::KernelWorldMismatch {
                kernel: kernel.genesis_id(),
                definition: genesis_id,
            });
        }
        let seq = Sequencer::new(
            config,
            genesis_id,
            Self::DEFAULT_REGION,
            kernel.clone(),
            None,
        );
        Ok(Self {
            definition,
            kernel,
            verifier: InputVerifier::new(genesis_id),
            seq,
            config,
            checkpointed: None,
        })
    }

    /// SDK v1 只跑单区域。多区域是世界运行时的职责，不在这里重复。
    pub const DEFAULT_REGION: RegionId = RegionId::from_raw(0);

    pub fn definition(&self) -> &WorldDefinition {
        &self.definition
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.seq.genesis_id()
    }

    pub fn tick(&self) -> u64 {
        self.seq.current_tick()
    }

    pub fn state(&self) -> &State {
        self.seq.state()
    }

    pub fn state_root(&self) -> Hash32 {
        self.seq.state().root()
    }

    pub fn event_root(&self) -> Hash32 {
        self.seq.log().event_root()
    }

    pub fn log(&self) -> &EventLog {
        self.seq.log()
    }

    /// 签名并提交一条输入。`arrival` 取当前 tick —— 调用方不需要知道定序细节。
    ///
    /// 返回该输入的实际执行 tick。执行点 = `max(arrival + buffer, current + 1)`，
    /// 因此 `buffer > 0` 时不是下一个 tick。这条必须在文档里写明，
    /// 否则脚本作者会以为「提交即生效」。
    pub fn submit(
        &mut self,
        signer: &InputSigner,
        seq_no: u64,
        payload: InputPayload,
    ) -> Result<u64, SdkError> {
        let arrival = self.seq.current_tick();
        let envelope = signer.sign(Self::DEFAULT_REGION, arrival, seq_no, payload);
        let input = self
            .verifier
            .verify(&envelope)
            .map_err(|e| SdkError::BadInput(format!("{:?}", e)))?;
        let receipt = self.seq.submit(input, arrival)?;
        Ok(receipt.target_tick)
    }

    /// 推进到「刚提交的这批输入都已执行」的位置。
    pub fn pump(&mut self) -> Result<TickOutcome, SdkError> {
        let target = self.seq.current_tick() + self.config.buffer_ticks + 1;
        Ok(self.seq.advance_to(target)?)
    }

    pub fn advance_to(&mut self, tick: u64) -> Result<TickOutcome, SdkError> {
        Ok(self.seq.advance_to(tick)?)
    }

    /// 出检查点，并保留该高度上的状态，使 [`Self::restore`] 有可复核的输入。
    pub fn checkpoint(&mut self) -> Checkpoint {
        let cp = self.seq.make_checkpoint();
        self.checkpointed = Some((cp.clone(), self.seq.state().clone()));
        cp
    }

    /// 从检查点恢复，并与原世界对比状态根。
    ///
    /// 恢复必须只依赖「日志 + 检查点 + 该高度状态」，不能依赖内存里的任何东西
    /// ——否则那叫「接着跑」，不叫「恢复」。
    pub fn restore(&self) -> Result<World, SdkError> {
        let (cp, state) = self
            .checkpointed
            .clone()
            .ok_or(SdkError::InvalidDefinition("no checkpoint to restore from"))?;
        let log = EventLog::decode(&self.seq.log().encode()).ok_or(SdkError::LogDecode)?;
        let seq = Sequencer::recover(
            self.config,
            self.kernel.clone(),
            log,
            &cp,
            &state,
            None,
        )
        .map_err(|e| SdkError::Replay(format!("{:?}", e)))?;
        Ok(World {
            definition: self.definition.clone(),
            kernel: self.kernel.clone(),
            verifier: InputVerifier::new(self.genesis_id()),
            seq,
            config: self.config,
            checkpointed: None,
        })
    }
}

// ---------------------------------------------------------------- 一致性判据

/// 脚本里的一条输入。用种子而不是签名器，因为签名需要创世，而创世在定义之后才存在。
#[derive(Clone, Debug)]
pub struct ScriptedInput {
    pub actor_seed: [u8; 32],
    pub seq_no: u64,
    pub payload: InputPayload,
}

impl ScriptedInput {
    pub fn new(actor_seed: [u8; 32], seq_no: u64, payload: InputPayload) -> Self {
        Self { actor_seed, seq_no, payload }
    }

    /// 固定顺序的实体操作。
    pub fn spawn(actor_seed: [u8; 32], seq_no: u64, id: u64, x: i64, y: i64, hp: i64) -> Self {
        Self::new(
            actor_seed,
            seq_no,
            InputPayload::Spawn {
                entity_id: id,
                x: Fixed64(x),
                y: Fixed64(y),
                hp,
            },
        )
    }

    pub fn move_to(actor_seed: [u8; 32], seq_no: u64, id: u64, dx: i64, dy: i64) -> Self {
        Self::new(
            actor_seed,
            seq_no,
            InputPayload::Move {
                entity_id: id,
                dx: Fixed64(dx),
                dy: Fixed64(dy),
            },
        )
    }

    pub fn damage(actor_seed: [u8; 32], seq_no: u64, id: u64, amount: i64) -> Self {
        Self::new(
            actor_seed,
            seq_no,
            InputPayload::Damage { entity_id: id, amount },
        )
    }
}

/// 一段可重复执行的输入序列：每轮 = 一个 tick 的输入。
#[derive(Clone, Debug, Default)]
pub struct Script {
    pub rounds: Vec<Vec<ScriptedInput>>,
}

impl Script {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tick(mut self, inputs: Vec<ScriptedInput>) -> Self {
        self.rounds.push(inputs);
        self
    }

    pub fn input_count(&self) -> usize {
        self.rounds.iter().map(|r| r.len()).sum()
    }

    /// 在一份世界上跑完整个脚本。
    pub fn run(&self, world: &mut World) -> Result<(), SdkError> {
        let genesis_id = world.genesis_id();
        for round in &self.rounds {
            for input in round {
                let signer = InputSigner::from_seed(input.actor_seed, genesis_id);
                world.submit(&signer, input.seq_no, input.payload.clone())?;
            }
            world.pump()?;
        }
        Ok(())
    }
}

/// 一致性报告。字段全部是可直接 diff 的具体值，不是「通过 / 不通过」。
#[derive(Clone, Debug)]
pub struct Report {
    pub world: String,
    pub genesis_id: GenesisId,
    pub runs: usize,
    pub inputs: usize,
    pub ticks: u64,
    pub state_run_a: Hash32,
    pub state_run_b: Hash32,
    pub event_root_run_a: Hash32,
    pub event_root_run_b: Hash32,
    pub replay_state: Hash32,
    pub checkpoint_height: u64,
    pub checkpoint_state: Hash32,
    pub restored_state: Hash32,
}

impl Report {
    /// 两边独立跑出的状态根一致。
    pub fn runs_agree(&self) -> bool {
        self.state_run_a == self.state_run_b
    }

    /// 事件根也一致：只比状态根会漏掉「状态相同但历史不同」的分叉。
    pub fn history_agrees(&self) -> bool {
        self.event_root_run_a == self.event_root_run_b
    }

    /// 只凭日志重放能重建同一状态。
    pub fn replay_agrees(&self) -> bool {
        self.replay_state == self.state_run_a
    }

    /// 从检查点恢复得到同一状态。
    pub fn restore_agrees(&self) -> bool {
        self.restored_state == self.checkpoint_state
    }

    pub fn is_ok(&self) -> bool {
        self.runs_agree() && self.history_agrees() && self.replay_agrees() && self.restore_agrees()
    }
}

/// 跑一致性判据。
///
/// ## 它证明什么
///
/// - 两个**独立构造**的世界（各自新建内核实例）在同一脚本下得到相同的状态根与事件根。
///   这能抓住：内核持有可变状态、依赖遍历顺序（`HashMap`）、依赖进程内计数器。
/// - 只凭日志重放（新内核实例）能重建同一状态根。这能抓住：裁决路径依赖了日志里没有的东西。
/// - 从检查点恢复得到同一状态根。这能抓住：恢复偷偷用了内存里的状态。
///
/// ## 它**不**证明什么
///
/// - **不证明内核是纯的**。读时钟但每次返回相同值的内核会通过。
/// - **不证明规则正确**。判据只说「两处一致」，不说「符合设计」。
/// - **不证明跨版本一致**。两条运行在同一二进制里，编译器优化差异测不到；
///   那需要两个平台各跑一次再 diff 输出。
pub fn conformance<F>(
    definition: &WorldDefinition,
    kernel_factory: F,
    config: SequencerConfig,
    script: &Script,
) -> Result<Report, SdkError>
where
    F: Fn(&GenesisSpec) -> Arc<dyn RuleKernel>,
{
    let genesis = definition.genesis()?;

    let mut a = World::start(definition.clone(), kernel_factory(&genesis), config)?;
    script.run(&mut a)?;

    let mut b = World::start(definition.clone(), kernel_factory(&genesis), config)?;
    script.run(&mut b)?;

    // 重放：日志字节 → 新日志对象 → 全新内核实例 → 从空状态重建。
    let log_bytes = a.log().encode();
    let decoded = EventLog::decode(&log_bytes).ok_or(SdkError::LogDecode)?;
    let replayer = kernel_factory(&genesis);
    let height = decoded.last_tick().unwrap_or(0);
    let replay_state = decoded
        .replay(&*replayer, &State::empty(), height)
        .map_err(|e| SdkError::Replay(format!("{:?}", e)))?;

    let cp = a.checkpoint();
    let original = a.state_root();
    let restored = a.restore()?;

    Ok(Report {
        world: definition.name().to_string(),
        genesis_id: genesis.id(),
        runs: 2,
        inputs: script.input_count(),
        ticks: a.tick(),
        state_run_a: original,
        state_run_b: b.state_root(),
        event_root_run_a: a.event_root(),
        event_root_run_b: b.event_root(),
        replay_state: replay_state.root(),
        checkpoint_height: cp.height,
        checkpoint_state: cp.state_root,
        restored_state: restored.state_root(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_kernel::ReferenceKernel;

    fn definition() -> WorldDefinition {
        WorldDefinition::new(
            "sdk-test",
            RulesIdentity::Native { name: "reference".into(), version: 1 },
        )
        .with_seed(7)
        .with_roots(vec![[1; 32], [2; 32], [3; 32]], 2, 3)
        .with_constants(b"dt=1")
    }

    fn factory(genesis: &GenesisSpec) -> Arc<dyn RuleKernel> {
        Arc::new(ReferenceKernel::new(genesis.id(), 1_000_000))
    }

    fn script() -> Script {
        Script::new()
            .tick(vec![ScriptedInput::spawn([0x11; 32], 1, 1, 0, 0, 10)])
            .tick(vec![ScriptedInput::move_to([0x11; 32], 2, 1, 1 << 32, 0)])
            .tick(vec![ScriptedInput::damage([0x11; 32], 3, 1, 3)])
    }

    #[test]
    fn a_valid_definition_produces_a_stable_genesis() {
        let d = definition();
        assert_eq!(d.genesis_id().unwrap(), definition().genesis_id().unwrap());
    }

    #[test]
    fn the_rules_identity_changes_the_world() {
        // 规则不同、其余全同 —— 创世必须不同，否则两个世界会互相冒充。
        let other = WorldDefinition::new(
            "sdk-test",
            RulesIdentity::Native { name: "reference".into(), version: 2 },
        )
        .with_seed(7)
        .with_roots(vec![[1; 32], [2; 32], [3; 32]], 2, 3)
        .with_constants(b"dt=1");
        assert_ne!(definition().genesis_id().unwrap(), other.genesis_id().unwrap());
    }

    #[test]
    fn constants_are_committed_to() {
        let other = definition().with_constants(b"dt=2");
        assert_ne!(definition().genesis_id().unwrap(), other.genesis_id().unwrap());
    }

    #[test]
    fn incomplete_definitions_are_rejected_not_repaired() {
        let no_roots = WorldDefinition::new("x", RulesIdentity::Wasm { module_hash: [0; 32] });
        assert!(matches!(no_roots.validate(), Err(SdkError::InvalidDefinition(_))));

        let bad_threshold = definition().with_roots(vec![[1; 32], [2; 32]], 3, 2);
        assert!(bad_threshold.validate().is_err(), "m > n 必须被拒");

        let n_mismatch = definition().with_roots(vec![[1; 32], [2; 32]], 1, 3);
        assert!(n_mismatch.validate().is_err(), "n 与根集合长度不一致必须被拒");
    }

    #[test]
    fn a_kernel_from_another_world_is_rejected_at_start() {
        let wrong = ReferenceKernel::new([0x99; 32], 1_000_000);
        let err = match World::start(definition(), Arc::new(wrong), SequencerConfig::default()) {
            Ok(_) => panic!("拿错内核必须被拒绝，否则状态根会永远对不上"),
            Err(e) => e,
        };
        assert!(matches!(err, SdkError::KernelWorldMismatch { .. }));
    }

    #[test]
    fn conformance_passes_for_a_deterministic_kernel() {
        let report = conformance(&definition(), factory, SequencerConfig::default(), &script())
            .expect("conformance");
        assert!(report.runs_agree(), "{:?}", report);
        assert!(report.history_agrees(), "{:?}", report);
        assert!(report.replay_agrees(), "{:?}", report);
        assert!(report.restore_agrees(), "{:?}", report);
        assert_eq!(report.inputs, 3);
    }

    /// 一个「状态随调用次数变化」的内核：第二次构造的实例行为不同。
    /// 这类内核在单次运行里完全正常，只有交叉对比才暴露。
    struct DriftingKernel {
        genesis: GenesisId,
        offset: std::sync::atomic::AtomicI64,
    }

    impl RuleKernel for DriftingKernel {
        fn genesis_id(&self) -> GenesisId {
            self.genesis
        }

        fn step(
            &self,
            state: &State,
            inputs: &[SignedInput],
            tick: u64,
        ) -> Result<(State, StepReceipt), KernelError> {
            let mut next = state.clone();
            for input in inputs {
                if let InputPayload::Spawn { entity_id, x, y, hp } = &input.payload {
                    let drift = self.offset.load(std::sync::atomic::Ordering::SeqCst);
                    next.entities.insert(
                        *entity_id,
                        Entity { id: *entity_id, x: *x, y: *y, hp: hp + drift },
                    );
                }
            }
            Ok((
                next.clone(),
                StepReceipt {
                    tick,
                    input_root: [0; 32],
                    fuel_used: 0,
                    state_root: next.root(),
                },
            ))
        }
    }

    #[test]
    fn conformance_catches_a_kernel_that_drifts_between_instances() {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
        let factory = {
            let counter = counter.clone();
            move |genesis: &GenesisSpec| -> Arc<dyn RuleKernel> {
                // 每个新实例偏移量不同
                let v = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Arc::new(DriftingKernel {
                    genesis: genesis.id(),
                    offset: std::sync::atomic::AtomicI64::new(v),
                })
            }
        };
        match conformance(&definition(), factory, SequencerConfig::default(), &script()) {
            // 框架在追加日志时就核对回执根，漂移会当场报 Diverged。
            // 这比「跑完再比对」更早，也说明判据不是摆设。
            Err(SdkError::Replay(_)) => {}
            Err(other) => panic!("漂移必须被当作重放分歧报出，实际：{:?}", other),
            Ok(report) => assert!(
                !report.is_ok(),
                "两个实例行为不同却判一致，说明判据本身失效：{:?}",
                report
            ),
        }
    }
}
