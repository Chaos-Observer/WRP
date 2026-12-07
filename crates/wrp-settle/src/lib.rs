//! wrp-settle — 把「发现造假」变成「有代价」。
//!
//! ## 为什么这一层必须存在
//!
//! `wrp-verify` 能判定一份检查点在说谎，`wrp-p2p` 能把证据传出去，`wrp-observer`
//! 会在收到假检查点时回滚。但**作恶的成本仍然是零**：被抓到只是「别人不信你了」，
//! 换个身份重来即可。威慑链的最后一段是押金。
//!
//! ## 三条不可妥协的规则
//!
//! 1. **先验签，后审计**。审计不验证签名（那是刻意的：两件事分开做，一类失败不会掩盖另一类）。
//!    但罚没必须两者都过：否则任何人都能捏一份「署名 X、内容造假」的检查点来陷害 X。
//! 2. **不确定就不罚**。`EvidenceMismatch`（证据与检查点不是同一段历史）、
//!    `LogUnsound`（挑战者自己的日志坏了）、签名不合法、BLS 参与者无法映射到身份——
//!    全部走「不罚」。罚错的代价比罚不到大得多。
//! 3. **按罪行去重，不按证据去重**。同一份假检查点可以用不同日志反复举证，
//!    但那是**同一次作恶**，只能扣一次。去重键是检查点哈希，不是证据字节。
//!
//! ## 边界（不许淡化）
//!
//! - 这是**本地账本**，不是链上结算。没有跨节点共识，没有争议期，没有提款流程。
//! - 没有「押金不足」的处理策略（余额扣到 0 为止，不做追偿）。
//! - 没有罚没收益分配（扣掉的钱进入 `total_slashed`，不给举报者分成）。
//! - 没有证据有效期：一份旧证据在任意时刻都能触发罚没（只要还没结算过）。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use wrp_crypto::verify_checkpoint_signature;
use wrp_kernel::RuleKernel;
use wrp_root::{DoubleSignInvalid, DoubleSignProof};
use wrp_spec::{Checkpoint, CheckpointProof, GenesisSpec, Hash32, PubKey, RegionId};
use wrp_verify::{Challenge, Verdict};

/// 账本文件魔数。末字节是格式版本，改格式必须换版本。
const LEDGER_MAGIC: &[u8; 9] = b"WRPSETL\0\x01";
/// 单文件上限：账本是账户表，不该长到需要分片。
pub const MAX_LEDGER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashPolicy {
    /// 扣减比例，单位是万分之一（`5000` = 50%）。
    pub slash_bps: u16,
}

impl Default for SlashPolicy {
    fn default() -> Self {
        // 50%：一次作恶掉一半押金。比例本身是可治理参数，不是共识常量。
        Self { slash_bps: 5_000 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettleError {
    /// 比例必须落在 (0, 10000]。
    BadPolicy(u16),
    /// 押金必须为正。
    BadAmount(i64),
    BalanceOverflow,
    Io(String),
    /// 账本文件损坏：magic / 长度 / 校验和不符。
    Corrupt(&'static str),
}

impl std::fmt::Display for SettleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadPolicy(bps) => write!(f, "slash ratio must be in (0, 10000], got {}", bps),
            Self::BadAmount(a) => write!(f, "deposit must be positive, got {}", a),
            Self::BalanceOverflow => write!(f, "balance overflow"),
            Self::Io(e) => write!(f, "ledger io: {}", e),
            Self::Corrupt(why) => write!(f, "ledger corrupt: {}", why),
        }
    }
}

/// 为什么不能指认具体的人。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unattributable {
    /// 检查点没有签名。没人签，就没人可罚。
    Unsigned,
    /// 签名本身不合法（或签名者不在根集合里）。
    BadSignature,
    /// BLS 证明里的参与者索引无法映射到身份。
    ///
    /// 这种情况下**整笔都不罚**，而不是「能认出几个罚几个」——
    /// 部分处罚等于按运营者的便利来分配责任。
    UnknownParticipants,
    /// 两份冲突检查点没有共同签名者：那是两个人在各说各话，不是双签。
    ///
    /// 双签的定义是**同一个人**在同一高度签了两个不同结果。没有交集就没有双签，
    /// 此时罚任何一方都是错的。
    NoCommonSigner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// 没有可归责的主体。
    None,
    /// 构成欺诈，但无法指认签名者。
    Unattributable(Unattributable),
    /// 构成欺诈且可指认。
    Fraud { targets: Vec<PubKey> },
}

/// 一次裁决的结论。`offence` 是去重键。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ruling {
    pub verdict: Verdict,
    pub attribution: Attribution,
    /// 作恶身份 = 检查点哈希。同一份假检查点只结算一次。
    pub offence: Hash32,
}

impl Ruling {
    pub fn is_slashable(&self) -> bool {
        matches!(self.attribution, Attribution::Fraud { .. })
    }
}

/// BLS 参与者索引 → 公钥。
///
/// 索引本身不携带身份，必须由调用方给出映射（来自 DKG 的合格集合）。
/// 没有映射时**不能猜**：把索引 0 当成某个人，等于凭空造出责任人。
#[derive(Clone, Debug, Default)]
pub struct IdentityMap {
    index_to_key: BTreeMap<u16, PubKey>,
}

impl IdentityMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, index: u16, key: PubKey) {
        self.index_to_key.insert(index, key);
    }

    pub fn get(&self, index: u16) -> Option<&PubKey> {
        self.index_to_key.get(&index)
    }
}

/// 从（**已验签**的）检查点里读出应负责的签名者。
///
/// 调用方必须先跑 [`verify_checkpoint_signature`]；本函数只做归属解析。
pub fn attribute(checkpoint: &Checkpoint, identities: &IdentityMap) -> Attribution {
    match &checkpoint.proof {
        CheckpointProof::Unsigned => Attribution::Unattributable(Unattributable::Unsigned),
        CheckpointProof::Ed25519 { signers, .. } => {
            if signers.is_empty() {
                Attribution::Unattributable(Unattributable::BadSignature)
            } else {
                Attribution::Fraud { targets: signers.clone() }
            }
        }
        CheckpointProof::Bls { participants, .. } => {
            if participants.is_empty() {
                return Attribution::Unattributable(Unattributable::BadSignature);
            }
            let mut targets = Vec::with_capacity(participants.len());
            for index in participants {
                match identities.get(*index) {
                    Some(key) => targets.push(*key),
                    None => {
                        return Attribution::Unattributable(Unattributable::UnknownParticipants)
                    }
                }
            }
            Attribution::Fraud { targets }
        }
    }
}

/// 裁决一份挑战。顺序是刻意的：**先验签、再审计、最后归属**。
pub fn adjudicate(
    challenge: &Challenge,
    spec: &GenesisSpec,
    kernel: &dyn RuleKernel,
    identities: &IdentityMap,
) -> Result<Ruling, wrp_verify::AuditError> {
    let checkpoint = &challenge.checkpoint;
    let offence = checkpoint.hash();

    // 1. 签名。验不过就没有「谁签的」这回事，直接不可归责。
    //
    // 「没签名」与「签名不合法」必须分开报：前者是这份检查点根本没主张过作者，
    // 后者是它主张了但主张不成立。混成一个原因，追查时会走错方向。
    if matches!(checkpoint.proof, CheckpointProof::Unsigned) {
        return Ok(Ruling {
            verdict: Verdict::Valid,
            attribution: Attribution::Unattributable(Unattributable::Unsigned),
            offence,
        });
    }
    if verify_checkpoint_signature(checkpoint, spec).is_err() {
        return Ok(Ruling {
            verdict: Verdict::Valid, // 审计尚未开始，不对内容表态
            attribution: Attribution::Unattributable(Unattributable::BadSignature),
            offence,
        });
    }

    // 2. 内容。审计用**调用方声明的世界**，不信证据自报的归属。
    let report = challenge.verify(kernel, &spec.id())?;

    // 3. 只有「检查点说谎」才构成可罚的欺诈。
    //    EvidenceMismatch / LogUnsound 都是挑战者侧的问题，不能拿来罚人。
    let attribution = if report.verdict.is_fraud() {
        attribute(checkpoint, identities)
    } else {
        Attribution::None
    };

    Ok(Ruling { verdict: report.verdict, attribution, offence })
}

/// 已结算的记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashRecord {
    pub taken: i64,
    pub targets: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlashOutcome {
    Applied {
        offence: Hash32,
        taken: i64,
        /// 实际扣到的每个账户金额（可能因余额不足小于应收）。
        per_target: BTreeMap<PubKey, i64>,
    },
    /// 这份罪行已经结算过。**余额不再变化**。
    AlreadySettled { offence: Hash32, previously_taken: i64 },
    /// 目标账户余额都是 0：没有可扣的。
    NothingToTake { offence: Hash32 },
}

/// 押金账本。
#[derive(Clone, Debug)]
pub struct Ledger {
    stakes: BTreeMap<PubKey, i64>,
    settled: BTreeMap<Hash32, SlashRecord>,
    policy: SlashPolicy,
    total_slashed: i64,
}

impl Ledger {
    pub fn new(policy: SlashPolicy) -> Result<Self, SettleError> {
        if policy.slash_bps == 0 || policy.slash_bps > 10_000 {
            return Err(SettleError::BadPolicy(policy.slash_bps));
        }
        Ok(Self {
            stakes: BTreeMap::new(),
            settled: BTreeMap::new(),
            policy,
            total_slashed: 0,
        })
    }

    pub fn policy(&self) -> SlashPolicy {
        self.policy
    }

    pub fn balance(&self, who: &PubKey) -> i64 {
        self.stakes.get(who).copied().unwrap_or(0)
    }

    pub fn total_slashed(&self) -> i64 {
        self.total_slashed
    }

    pub fn settled_count(&self) -> usize {
        self.settled.len()
    }

    pub fn deposit(&mut self, who: PubKey, amount: i64) -> Result<i64, SettleError> {
        if amount <= 0 {
            return Err(SettleError::BadAmount(amount));
        }
        let slot = self.stakes.entry(who).or_insert(0);
        *slot = slot.checked_add(amount).ok_or(SettleError::BalanceOverflow)?;
        Ok(*slot)
    }

    /// 按裁决扣减。幂等：同一 `offence` 只生效一次。
    pub fn apply(&mut self, ruling: &Ruling) -> SlashOutcome {
        self.settle(ruling.offence, &ruling.attribution)
    }

    /// 按双签裁决扣减。与 [`Self::apply`] 共用同一份结算逻辑与去重表。
    pub fn apply_double_sign(&mut self, ruling: &DoubleSignRuling) -> SlashOutcome {
        self.settle(ruling.offence, &ruling.attribution)
    }

    fn settle(&mut self, offence: Hash32, attribution: &Attribution) -> SlashOutcome {
        let Attribution::Fraud { targets } = attribution else {
            // 不可归责的裁决不该走到这里；走到这里也只当无事发生。
            return SlashOutcome::NothingToTake { offence };
        };

        if let Some(record) = self.settled.get(&offence) {
            return SlashOutcome::AlreadySettled {
                offence,
                previously_taken: record.taken,
            };
        }

        let mut per_target = BTreeMap::new();
        let mut taken_total = 0i64;
        for key in targets {
            let balance = self.stakes.get(key).copied().unwrap_or(0);
            if balance <= 0 {
                continue;
            }
            // 向下取整，且至少 1：比例再小，也不能让作恶「零成本」。
            let mut amount = (balance as i128 * self.policy.slash_bps as i128 / 10_000) as i64;
            if amount == 0 {
                amount = 1;
            }
            let amount = amount.min(balance);
            self.stakes.insert(*key, balance - amount);
            taken_total = taken_total.saturating_add(amount);
            per_target.insert(*key, amount);
        }

        if per_target.is_empty() {
            // 没有可扣的余额：不记为已结算。等对方充值后再举证仍可生效
            // ——「现在没钱」不等于「免于处罚」。
            return SlashOutcome::NothingToTake { offence };
        }

        self.settled.insert(
            offence,
            SlashRecord { taken: taken_total, targets: per_target.len() },
        );
        self.total_slashed = self.total_slashed.saturating_add(taken_total);
        SlashOutcome::Applied { offence, taken: taken_total, per_target }
    }

    // ---------------------------------------------------------- 持久化

    /// canonical 编码：magic + 长度 + body + 内容哈希。
    ///
    /// 带内容哈希不是为了防篡改（本地文件拦不住有权限的人），
    /// 而是为了**区分「文件坏了」和「账本本来就是这样」**——
    /// 截断的文件如果恰好解出一半账户，扣款会静默地少罚几个人。
    pub fn encode(&self) -> Vec<u8> {
        let mut c = wrp_spec::Canon::new();
        c.u16(1) // 账本格式版本
            .u16(self.policy.slash_bps)
            .i64(self.total_slashed);
        c.u32(self.stakes.len() as u32);
        for (key, balance) in &self.stakes {
            c.hash(key).i64(*balance);
        }
        c.u32(self.settled.len() as u32);
        for (offence, record) in &self.settled {
            c.hash(offence).i64(record.taken).u32(record.targets as u32);
        }
        let body = c.finish();

        let mut out = Vec::with_capacity(LEDGER_MAGIC.len() + 4 + body.len() + 32);
        out.extend_from_slice(LEDGER_MAGIC);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&wrp_spec::hash_bytes(&body));
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SettleError> {
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err(SettleError::Corrupt("ledger too large"));
        }
        let header = LEDGER_MAGIC.len() + 4;
        if bytes.len() < header + 32 {
            return Err(SettleError::Corrupt("truncated"));
        }
        if &bytes[..LEDGER_MAGIC.len()] != LEDGER_MAGIC {
            return Err(SettleError::Corrupt("bad magic"));
        }
        let len = u32::from_le_bytes([
            bytes[LEDGER_MAGIC.len()],
            bytes[LEDGER_MAGIC.len() + 1],
            bytes[LEDGER_MAGIC.len() + 2],
            bytes[LEDGER_MAGIC.len() + 3],
        ]) as usize;
        if bytes.len() != header + len + 32 {
            return Err(SettleError::Corrupt("length mismatch"));
        }
        let body = &bytes[header..header + len];
        let expected = &bytes[header + len..];
        if wrp_spec::hash_bytes(body) != *expected {
            return Err(SettleError::Corrupt("checksum mismatch"));
        }

        let mut r = wrp_spec::Reader::new(body);
        let version = r.u16().ok_or(SettleError::Corrupt("bad version"))?;
        if version != 1 {
            return Err(SettleError::Corrupt("unsupported version"));
        }
        let slash_bps = r.u16().ok_or(SettleError::Corrupt("bad policy"))?;
        if slash_bps == 0 || slash_bps > 10_000 {
            return Err(SettleError::Corrupt("bad policy"));
        }
        let total_slashed = r.i64().ok_or(SettleError::Corrupt("bad total"))?;

        let stake_count = r.u32().ok_or(SettleError::Corrupt("bad stake count"))? as usize;
        let mut stakes = BTreeMap::new();
        for _ in 0..stake_count {
            let key = r.hash().ok_or(SettleError::Corrupt("bad key"))?;
            let balance = r.i64().ok_or(SettleError::Corrupt("bad balance"))?;
            if balance < 0 {
                return Err(SettleError::Corrupt("negative balance"));
            }
            stakes.insert(key, balance);
        }

        let settled_count = r.u32().ok_or(SettleError::Corrupt("bad settled count"))? as usize;
        let mut settled = BTreeMap::new();
        for _ in 0..settled_count {
            let offence = r.hash().ok_or(SettleError::Corrupt("bad offence"))?;
            let taken = r.i64().ok_or(SettleError::Corrupt("bad taken"))?;
            let targets = r.u32().ok_or(SettleError::Corrupt("bad targets"))? as usize;
            settled.insert(offence, SlashRecord { taken, targets });
        }
        r.finish().ok_or(SettleError::Corrupt("trailing bytes"))?;

        Ok(Self {
            stakes,
            settled,
            policy: SlashPolicy { slash_bps },
            total_slashed,
        })
    }

    /// 原子落盘：临时文件 → fsync → rename。
    ///
    /// 直接写目标文件的话，崩溃会留半截账本；而半截账本**可能恰好解得出**
    /// （截断点落在条目边界上），于是「文件存在」和「账本完整」不再等价。
    pub fn save(&self, path: &Path) -> Result<(), SettleError> {
        let bytes = self.encode();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| SettleError::Io(e.to_string()))?;
            }
        }
        let tmp = path.with_extension("tmp");
        {
            let mut file = fs::File::create(&tmp).map_err(|e| SettleError::Io(e.to_string()))?;
            file.write_all(&bytes).map_err(|e| SettleError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| SettleError::Io(e.to_string()))?;
        }
        // Windows 上 rename 不能覆盖已存在目标，先删再改名。
        // 这个窗口里读方会看到「文件不存在」，而不是半截账本——可以接受。
        if path.exists() {
            fs::remove_file(path).map_err(|e| SettleError::Io(e.to_string()))?;
        }
        fs::rename(&tmp, path).map_err(|e| SettleError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, SettleError> {
        let bytes = fs::read(path).map_err(|e| SettleError::Io(e.to_string()))?;
        Self::decode(&bytes)
    }
}

/// 双签裁决的结论。
///
/// 与 [`Ruling`] 分开，是因为双签**不是审计结论**：它不需要重放日志，
/// 只需要两份签名都有效、且同一签名者在同一高度签了不同结果。
/// 硬塞进 `Ruling` 会让 `verdict` 字段说一句它并不知道的话。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSignRuling {
    pub offence: Hash32,
    pub attribution: Attribution,
    pub region: RegionId,
    pub height: u64,
}

/// 一份检查点里的签名者集合。BLS 参与者无法映射时返回 `None`（不可归责）。
fn signer_set(checkpoint: &Checkpoint, identities: &IdentityMap) -> Option<Vec<PubKey>> {
    match &checkpoint.proof {
        CheckpointProof::Unsigned => Some(Vec::new()),
        CheckpointProof::Ed25519 { signers, .. } => Some(signers.clone()),
        CheckpointProof::Bls { participants, .. } => {
            let mut out = Vec::with_capacity(participants.len());
            for index in participants {
                out.push(*identities.get(*index)?);
            }
            Some(out)
        }
    }
}

/// 双签裁决：同一签名者在同一区域、同一高度签了两个不同结果。
pub fn adjudicate_double_sign(
    proof: &DoubleSignProof,
    spec: &GenesisSpec,
    identities: &IdentityMap,
) -> Result<DoubleSignRuling, DoubleSignInvalid> {
    // 结构、签名、root set 归属全在这一步里（`wrp-root` 已经做过，不重复实现）。
    proof.verify(spec)?;

    // 罪行 ID 与两份检查点的**提交顺序无关**：否则换个顺序就是第二笔罚没。
    let (lo, hi) = {
        let a = proof.first.hash();
        let b = proof.second.hash();
        if a <= b { (a, b) } else { (b, a) }
    };
    let mut body = Vec::with_capacity(8 + 8 + 64);
    body.extend_from_slice(&proof.region.as_u64().to_le_bytes());
    body.extend_from_slice(&proof.height.to_le_bytes());
    body.extend_from_slice(&lo);
    body.extend_from_slice(&hi);
    let offence = wrp_spec::hash_bytes(&body);

    let attribution = match (signer_set(&proof.first, identities), signer_set(&proof.second, identities)) {
        (Some(a), Some(b)) => {
            let mut common: Vec<PubKey> = a.into_iter().filter(|k| b.contains(k)).collect();
            common.sort();
            common.dedup();
            if common.is_empty() {
                Attribution::Unattributable(Unattributable::NoCommonSigner)
            } else {
                Attribution::Fraud { targets: common }
            }
        }
        _ => Attribution::Unattributable(Unattributable::UnknownParticipants),
    };

    Ok(DoubleSignRuling {
        offence,
        attribution,
        region: proof.region,
        height: proof.height,
    })
}

/// 端到端封装：验签 + 审计 + 归属 + 扣减，一次调用。
pub struct Settlement {
    spec: GenesisSpec,
    identities: IdentityMap,
    ledger: Ledger,
    /// 打点句柄。`None` = 不观测。
    metrics: Option<SettleMetrics>,
}

/// 罚没侧句柄。
///
/// 四个计数对应四种**结论**，而不是四个代码位置：
/// 实际扣款、重复提交、无款可扣、判定为欺诈但未能归责。
/// 只统计「罚了几次」会掩盖「有多少次该罚而罚不到」。
struct SettleMetrics {
    fraud_rulings: wrp_obs::Counter,
    applied: wrp_obs::Counter,
    already_settled: wrp_obs::Counter,
    nothing_to_take: wrp_obs::Counter,
    total_taken: wrp_obs::Gauge,
}

impl Settlement {
    pub fn new(
        spec: GenesisSpec,
        identities: IdentityMap,
        policy: SlashPolicy,
    ) -> Result<Self, SettleError> {
        Ok(Self { spec, identities, ledger: Ledger::new(policy)?, metrics: None })
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn deposit(&mut self, who: PubKey, amount: i64) -> Result<i64, SettleError> {
        self.ledger.deposit(who, amount)
    }

    /// 挂载指标注册表。显式注入：一个进程里可能同时跑多个账本（演示与测试）。
    pub fn attach_metrics(&mut self, metrics: &std::sync::Arc<wrp_obs::Metrics>) {
        self.metrics = Some(SettleMetrics {
            fraud_rulings: metrics.counter("settle.rulings.fraud"),
            applied: metrics.counter("settle.slash.applied"),
            already_settled: metrics.counter("settle.slash.already_settled"),
            nothing_to_take: metrics.counter("settle.slash.nothing_to_take"),
            total_taken: metrics.gauge("settle.slash.total_taken"),
        });
        // 从磁盘载入的账本可能已经有扣款记录。不初始化的话，
        // 挂载瞬间 gauge 是 0 而账本说 750——同上一轮那个自相矛盾，
        // 只是这次发生在「重启之后」。
        if let Some(m) = &self.metrics {
            m.total_taken.set(self.ledger.total_slashed());
        }
    }

    /// 按结论计数。`fraud` 表示裁决本身认定可罚——
    /// 与「实际扣到钱」分开记：认定可罚但无款可扣，是两种完全不同的运维信号。
    fn record(&self, fraud: bool, outcome: &SlashOutcome) {
        let Some(m) = &self.metrics else {
            return;
        };
        if fraud {
            m.fraud_rulings.inc();
        }
        match outcome {
            SlashOutcome::Applied { taken, .. } => {
                m.applied.inc();
                m.total_taken.add(*taken);
            }
            SlashOutcome::AlreadySettled { .. } => m.already_settled.inc(),
            SlashOutcome::NothingToTake { .. } => m.nothing_to_take.inc(),
        }
    }

    /// 处理一份双签证据：结构校验 → 归属 → 扣减。
    ///
    /// 双签不需要重放日志，所以不走 `handle`。
    pub fn handle_double_sign(
        &mut self,
        proof: &DoubleSignProof,
    ) -> Result<(DoubleSignRuling, SlashOutcome), DoubleSignInvalid> {
        let ruling = adjudicate_double_sign(proof, &self.spec, &self.identities)?;
        let outcome = self.ledger.apply_double_sign(&ruling);
        let fraud = matches!(ruling.attribution, Attribution::Fraud { .. });
        self.record(fraud, &outcome);
        Ok((ruling, outcome))
    }

    /// 处理一份挑战：判定 → 扣减。返回裁决与实际结果。
    pub fn handle(
        &mut self,
        challenge: &Challenge,
        kernel: &dyn RuleKernel,
    ) -> Result<(Ruling, SlashOutcome), wrp_verify::AuditError> {
        let ruling = adjudicate(challenge, &self.spec, kernel, &self.identities)?;
        let outcome = self.ledger.apply(&ruling);
        let fraud = matches!(ruling.attribution, Attribution::Fraud { .. });
        self.record(fraud, &outcome);
        Ok((ruling, outcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use wrp_crypto::RootSigner;
    use wrp_kernel::{InputPayload, ReferenceKernel, SignedInput, State};
    use wrp_log::EventLog;
    use wrp_spec::{Fixed64, GenesisId};

    const ROGUE_SEED: [u8; 32] = [0x91; 32];
    const HONEST_SEED: [u8; 32] = [0x92; 32];

    fn spec() -> GenesisSpec {
        let mut s = GenesisSpec::demo();
        // 把两个运营者放进根集合，便于验签通过
        s.initial_root_set = vec![
            RootSigner::from_seed(ROGUE_SEED, [0; 32]).public_key(),
            RootSigner::from_seed(HONEST_SEED, [0; 32]).public_key(),
        ];
        s.threshold_m = 1;
        s.threshold_n = 2;
        s
    }

    struct Fixture {
        spec: GenesisSpec,
        log: EventLog,
        kernel: Arc<dyn RuleKernel>,
        state: State,
    }

    fn fixture() -> Fixture {
        let spec = spec();
        let genesis = spec.id();
        let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 1_000_000));
        let mut log = EventLog::new(genesis, RegionId::from_raw(1));
        let mut state = State::empty();
        for tick in 1..=3u64 {
            let inputs = vec![SignedInput {
                actor: [0x01; 32],
                seq_no: tick,
                payload: InputPayload::Spawn {
                    entity_id: tick,
                    x: Fixed64(0),
                    y: Fixed64(0),
                    hp: 10,
                },
            }];
            state = log.append_tick(&*kernel, &state, &inputs, tick).expect("append");
        }
        Fixture { spec, log, kernel, state }
    }

    fn checkpoint_at(fx: &Fixture, height: u64, state_root: Hash32) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: fx.spec.id(),
            region_id: RegionId::from_raw(1),
            state_root,
            event_root: fx.log.event_root_until(height),
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    fn signed_by(cp: &mut Checkpoint, seed: [u8; 32], genesis: GenesisId) {
        let signer = RootSigner::from_seed(seed, genesis);
        signer.sign_checkpoint(cp);
    }

    fn rogue_key() -> PubKey {
        RootSigner::from_seed(ROGUE_SEED, [0; 32]).public_key()
    }

    fn honest_key() -> PubKey {
        RootSigner::from_seed(HONEST_SEED, [0; 32]).public_key()
    }

    fn ledger() -> Ledger {
        let mut l = Ledger::new(SlashPolicy::default()).expect("ledger");
        l.deposit(rogue_key(), 1_000).expect("deposit");
        l.deposit(honest_key(), 1_000).expect("deposit");
        l
    }

    #[test]
    fn an_honest_checkpoint_slashes_nobody() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, fx.state.root());
        signed_by(&mut cp, HONEST_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);

        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        assert!(ruling.verdict.is_valid(), "{:?}", ruling.verdict);
        assert_eq!(ruling.attribution, Attribution::None);

        let mut l = ledger();
        let out = l.apply(&ruling);
        assert!(matches!(out, SlashOutcome::NothingToTake { .. }));
        assert_eq!(l.balance(&rogue_key()), 1_000);
    }

    #[test]
    fn a_signed_lie_slashes_the_signer_not_the_challenger() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]); // 假状态根
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);

        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        assert!(ruling.verdict.is_fraud(), "{:?}", ruling.verdict);
        assert_eq!(ruling.attribution, Attribution::Fraud { targets: vec![rogue_key()] });

        let mut l = ledger();
        let out = l.apply(&ruling);
        match out {
            SlashOutcome::Applied { taken, .. } => assert_eq!(taken, 500, "50% of 1000"),
            other => panic!("{:?}", other),
        }
        assert_eq!(l.balance(&rogue_key()), 500);
        assert_eq!(l.balance(&honest_key()), 1_000, "举报者不能被牵连");
        assert_eq!(l.total_slashed(), 500);
    }

    #[test]
    fn resubmitting_the_same_offence_does_not_double_charge() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");

        let mut l = ledger();
        let _ = l.apply(&ruling);
        let after_first = l.balance(&rogue_key());

        let out = l.apply(&ruling);
        assert!(
            matches!(out, SlashOutcome::AlreadySettled { .. }),
            "重复提交同一份证据必须被识别"
        );
        assert_eq!(l.balance(&rogue_key()), after_first, "第二次不能扣钱");
        assert_eq!(l.total_slashed(), 500);
    }

    #[test]
    fn a_different_evidence_for_the_same_offence_is_still_the_same_offence() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());

        let first = Challenge::new(&cp, &fx.log);

        // 同一段历史，但日志更长：检查点只到高度 3，`event_root_until(3)` 仍匹配，
        // 所以这**是**一份有效证据，只是字节不同。这是「同罪行、不同证据」的真实情形。
        // （换一份不同历史的日志则根本判 EvidenceMismatch，那是防陷害，不是重复举证。）
        let mut longer = fx.log.clone();
        let extra = vec![SignedInput {
            actor: [0x04; 32],
            seq_no: 4,
            payload: InputPayload::Damage { entity_id: 1, amount: 1 },
        }];
        longer
            .append_tick(&*fx.kernel, &fx.state, &extra, 4)
            .expect("append");
        let second = Challenge::new(&cp, &longer);
        assert_ne!(first.encode(), second.encode(), "两份证据的字节必须不同");

        let mut s = Settlement::new(fx.spec.clone(), IdentityMap::new(), SlashPolicy::default())
            .expect("settlement");
        s.deposit(rogue_key(), 1_000).expect("deposit");
        let _ = s.handle(&first, &*fx.kernel).expect("first");
        let after = s.ledger().balance(&rogue_key());
        let (ruling, out) = s.handle(&second, &*fx.kernel).expect("second");
        assert!(
            ruling.verdict.is_fraud(),
            "第二份证据本身也是有效的欺诈证明：{:?}",
            ruling.verdict
        );
        assert!(
            matches!(out, SlashOutcome::AlreadySettled { .. }),
            "同一检查点的第二份证据不能再次扣款：{:?}",
            out
        );
        assert_eq!(s.ledger().balance(&rogue_key()), after);
    }

    #[test]
    fn evidence_from_another_history_never_slashes() {
        let fx = fixture();
        let mut honest = checkpoint_at(&fx, 3, fx.state.root());
        signed_by(&mut honest, HONEST_SEED, fx.spec.id());

        // 挑战者换一段历史：检查点本身诚实，但 event_root 对不上
        let mut alt = EventLog::new(fx.spec.id(), RegionId::from_raw(1));
        let mut st = State::empty();
        for tick in 1..=3u64 {
            let inputs = vec![SignedInput {
                actor: [0x03; 32],
                seq_no: tick,
                payload: InputPayload::Spawn {
                    entity_id: 200 + tick,
                    x: Fixed64(0),
                    y: Fixed64(2 << 32),
                    hp: 7,
                },
            }];
            st = alt.append_tick(&*fx.kernel, &st, &inputs, tick).expect("append");
        }
        let framed = Challenge { checkpoint: honest, log: alt.encode() };

        let ruling = adjudicate(&framed, &fx.spec, &*fx.kernel, &IdentityMap::new())
            .expect("adjudicate");
        assert!(
            matches!(ruling.verdict, Verdict::EvidenceMismatch { .. }),
            "错历史只能判证据不符：{:?}",
            ruling.verdict
        );
        assert_eq!(ruling.attribution, Attribution::None, "不能据此定罪");
    }

    #[test]
    fn an_unsigned_lie_cannot_be_punished() {
        let fx = fixture();
        let cp = checkpoint_at(&fx, 3, [0xaa; 32]); // 造假但没签名
        let ch = Challenge::new(&cp, &fx.log);

        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        assert_eq!(
            ruling.attribution,
            Attribution::Unattributable(Unattributable::Unsigned),
            "没签名就没有责任人"
        );
        assert!(!ruling.is_slashable());
    }

    #[test]
    fn a_forged_checkpoint_claiming_another_signer_is_rejected_by_signature() {
        // 关键攻击：伪造一份「署名诚实节点、内容造假」的检查点来陷害他。
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        // 用 rogue 的私钥签，却把 signers 伪造成 honest 的公钥
        let signer = RootSigner::from_seed(ROGUE_SEED, fx.spec.id());
        signer.sign_checkpoint(&mut cp);
        if let CheckpointProof::Ed25519 { signers, .. } = &mut cp.proof {
            *signers = vec![honest_key()];
        }
        let ch = Challenge::new(&cp, &fx.log);

        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        assert_eq!(
            ruling.attribution,
            Attribution::Unattributable(Unattributable::BadSignature),
            "签名对不上时必须拒绝归责，否则罚没成了陷害工具"
        );
    }

    #[test]
    fn bls_participants_without_identity_mapping_are_not_slashed() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        cp.proof = CheckpointProof::Bls {
            public_key: [0x11; 48],
            participants: vec![0, 1],
            signature: [0x22; 96],
        };
        // 验签一定失败（伪造的 BLS 签名），所以先确认「不罚」
        let ch = Challenge::new(&cp, &fx.log);
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        assert!(!ruling.is_slashable());

        // 单独测归属逻辑：没有映射时整笔不罚
        let mut identities = IdentityMap::new();
        identities.insert(0, rogue_key());
        assert_eq!(
            attribute(&cp, &identities),
            Attribution::Unattributable(Unattributable::UnknownParticipants),
            "缺一个参与者就必须整笔放弃，不能只罚认得出来的那个"
        );
        identities.insert(1, honest_key());
        assert_eq!(
            attribute(&cp, &identities),
            Attribution::Fraud { targets: vec![rogue_key(), honest_key()] }
        );
    }

    #[test]
    fn slashing_is_capped_by_the_balance() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");

        let mut l = Ledger::new(SlashPolicy { slash_bps: 10_000 }).expect("ledger");
        l.deposit(rogue_key(), 7).expect("deposit");
        let out = l.apply(&ruling);
        match out {
            SlashOutcome::Applied { taken, .. } => assert_eq!(taken, 7),
            other => panic!("{:?}", other),
        }
        assert_eq!(l.balance(&rogue_key()), 0, "不能扣成负数");
    }

    #[test]
    fn zero_balance_defers_rather_than_excuses() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");

        let mut l = Ledger::new(SlashPolicy::default()).expect("ledger");
        assert!(matches!(l.apply(&ruling), SlashOutcome::NothingToTake { .. }));
        // 记为「未结算」：充值后再举证仍应生效
        l.deposit(rogue_key(), 100).expect("deposit");
        match l.apply(&ruling) {
            SlashOutcome::Applied { taken, .. } => assert_eq!(taken, 50),
            other => panic!("充值后必须能结算：{:?}", other),
        }
    }

    // ------------------------------------------------------------ 双签

    fn double_sign(rogue_a: bool, rogue_b: bool) -> (DoubleSignProof, GenesisSpec) {
        let fx = fixture();
        let mut first = checkpoint_at(&fx, 3, [0x01; 32]);
        let mut second = checkpoint_at(&fx, 3, [0x02; 32]);
        if rogue_a {
            signed_by(&mut first, ROGUE_SEED, fx.spec.id());
        } else {
            signed_by(&mut first, HONEST_SEED, fx.spec.id());
        }
        if rogue_b {
            signed_by(&mut second, ROGUE_SEED, fx.spec.id());
        } else {
            signed_by(&mut second, HONEST_SEED, fx.spec.id());
        }
        (
            DoubleSignProof { region: RegionId::from_raw(1), height: 3, first, second },
            fx.spec,
        )
    }

    #[test]
    fn the_same_signer_at_one_height_is_double_signing() {
        let (proof, spec) = double_sign(true, true);
        let ruling = adjudicate_double_sign(&proof, &spec, &IdentityMap::new()).expect("verify");
        assert_eq!(ruling.attribution, Attribution::Fraud { targets: vec![rogue_key()] });

        let mut l = ledger();
        match l.apply_double_sign(&ruling) {
            SlashOutcome::Applied { taken, .. } => assert_eq!(taken, 500),
            other => panic!("{:?}", other),
        }
        assert_eq!(l.balance(&honest_key()), 1_000);
    }

    #[test]
    fn double_sign_offence_id_is_order_independent() {
        let (proof, spec) = double_sign(true, true);
        let forward = adjudicate_double_sign(&proof, &spec, &IdentityMap::new()).expect("verify");

        let mut swapped = proof.clone();
        std::mem::swap(&mut swapped.first, &mut swapped.second);
        let backward = adjudicate_double_sign(&swapped, &spec, &IdentityMap::new()).expect("verify");

        assert_eq!(
            forward.offence, backward.offence,
            "换个提交顺序就是第二笔罚没，等于可以重复扣"
        );

        let mut l = ledger();
        let _ = l.apply_double_sign(&forward);
        let after = l.balance(&rogue_key());
        assert!(matches!(
            l.apply_double_sign(&backward),
            SlashOutcome::AlreadySettled { .. }
        ));
        assert_eq!(l.balance(&rogue_key()), after);
    }

    #[test]
    fn two_different_signers_are_not_double_signing() {
        // 两个人各签各的：这是分歧，不是双签。罚任何一方都是错的。
        let (proof, spec) = double_sign(true, false);
        let ruling = adjudicate_double_sign(&proof, &spec, &IdentityMap::new()).expect("verify");
        assert_eq!(
            ruling.attribution,
            Attribution::Unattributable(Unattributable::NoCommonSigner)
        );
        let mut l = ledger();
        assert!(matches!(
            l.apply_double_sign(&ruling),
            SlashOutcome::NothingToTake { .. }
        ));
        assert_eq!(l.balance(&rogue_key()), 1_000);
        assert_eq!(l.balance(&honest_key()), 1_000);
    }

    #[test]
    fn identical_checkpoints_are_not_double_signing() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0x01; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let proof = DoubleSignProof { region: RegionId::from_raw(1), height: 3, first: cp.clone(), second: cp };
        assert!(
            adjudicate_double_sign(&proof, &fx.spec, &IdentityMap::new()).is_err(),
            "同一份检查点提交两次不是双签，必须被结构校验拒掉"
        );
    }

    // ------------------------------------------------------------ 持久化

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("wrp-settle-test-{}-{}.ledger", std::process::id(), tag));
        p
    }

    #[test]
    fn a_saved_ledger_reloads_with_balances_and_settlements() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);

        let mut l = ledger();
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        let _ = l.apply(&ruling);

        let path = temp_path("roundtrip");
        l.save(&path).expect("save");
        let loaded = Ledger::load(&path).expect("load");
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.balance(&rogue_key()), 500);
        assert_eq!(loaded.balance(&honest_key()), 1_000);
        assert_eq!(loaded.total_slashed(), 500);
        assert_eq!(loaded.settled_count(), 1, "已结算记录必须一起落盘");
        assert_eq!(loaded.policy(), l.policy());
    }

    #[test]
    fn a_duplicate_evidence_is_still_rejected_after_a_restart() {
        // 这条是持久化真正的目的：如果重启后去重表丢了，
        // 同一份证据会被当成新案子再扣一次。
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);

        let mut l = ledger();
        let ruling = adjudicate(&ch, &fx.spec, &*fx.kernel, &IdentityMap::new()).expect("adjudicate");
        let _ = l.apply(&ruling);

        let path = temp_path("restart");
        l.save(&path).expect("save");
        let mut reloaded = Ledger::load(&path).expect("load");
        let _ = std::fs::remove_file(&path);

        let out = reloaded.apply(&ruling);
        assert!(
            matches!(out, SlashOutcome::AlreadySettled { .. }),
            "重启后重复举证必须仍被拒绝：{:?}",
            out
        );
        assert_eq!(reloaded.balance(&rogue_key()), 500);
    }

    #[test]
    fn a_corrupted_ledger_is_rejected_rather_than_partially_loaded() {
        let l = ledger();
        let mut bytes = l.encode();

        // 改一个字节：内容哈希必须拦住
        let last = bytes.len() - 40;
        bytes[last] ^= 0xff;
        assert!(matches!(Ledger::decode(&bytes), Err(SettleError::Corrupt(_))));

        // 截断：长度与哈希都不符
        let truncated = &l.encode()[..l.encode().len() - 5];
        assert!(matches!(Ledger::decode(truncated), Err(SettleError::Corrupt(_))));

        // 尾随字节：strict 解码拒绝
        let mut trailing = l.encode();
        trailing.push(0);
        assert!(matches!(Ledger::decode(&trailing), Err(SettleError::Corrupt(_))));
    }

    #[test]
    fn a_negative_balance_in_a_forged_file_is_rejected() {
        // 手工构造一份「余额为负」的账本：解码器必须拒绝，
        // 而不是把它当成合法状态继续算罚没。
        let mut c = wrp_spec::Canon::new();
        c.u16(1).u16(5_000).i64(0);
        c.u32(1);
        c.hash(&rogue_key()).i64(-1);
        c.u32(0);
        let body = c.finish();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(LEDGER_MAGIC);
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(&wrp_spec::hash_bytes(&body));
        assert!(matches!(Ledger::decode(&bytes), Err(SettleError::Corrupt(_))));
    }

    #[test]
    fn slash_metrics_separate_rulings_from_actual_collection() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let ch = Challenge::new(&cp, &fx.log);

        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let mut s = Settlement::new(fx.spec.clone(), IdentityMap::new(), SlashPolicy::default())
            .expect("settlement");
        s.deposit(rogue_key(), 1_000).expect("deposit");
        s.attach_metrics(&metrics);

        let _ = s.handle(&ch, &*fx.kernel).expect("first");
        let snap = metrics.snapshot();
        assert_eq!(snap.get("settle.rulings.fraud"), Some(1));
        assert_eq!(snap.get("settle.slash.applied"), Some(1));
        assert_eq!(snap.get("settle.slash.total_taken"), Some(500));

        // 重复提交：扣款额不能跟着涨，否则监控会以为罚了两倍
        let _ = s.handle(&ch, &*fx.kernel).expect("duplicate");
        let snap = metrics.snapshot();
        assert_eq!(snap.get("settle.slash.already_settled"), Some(1));
        assert_eq!(
            snap.get("settle.slash.total_taken"),
            Some(500),
            "重复提交把总额加上去，等于指标在说谎"
        );
    }

    #[test]
    fn an_honest_checkpoint_counts_as_nothing_to_take_not_as_a_ruling() {
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, fx.state.root());
        signed_by(&mut cp, HONEST_SEED, fx.spec.id());

        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let mut s = Settlement::new(fx.spec.clone(), IdentityMap::new(), SlashPolicy::default())
            .expect("settlement");
        s.deposit(honest_key(), 1_000).expect("deposit");
        s.attach_metrics(&metrics);

        let _ = s
            .handle(&Challenge::new(&cp, &fx.log), &*fx.kernel)
            .expect("honest");

        let snap = metrics.snapshot();
        assert_eq!(snap.get("settle.rulings.fraud"), Some(0), "诚实检查点不该记成欺诈裁决");
        assert_eq!(snap.get("settle.slash.nothing_to_take"), Some(1));
    }

    #[test]
    fn attaching_metrics_after_a_slash_reports_the_existing_total() {
        // 重启或后挂监控时，累计值必须与账本一致。
        // 从 0 开始的话，挂载瞬间 gauge 说「一分没罚」，账本说「已罚 500」。
        let fx = fixture();
        let mut cp = checkpoint_at(&fx, 3, [0xaa; 32]);
        signed_by(&mut cp, ROGUE_SEED, fx.spec.id());
        let mut s = Settlement::new(fx.spec.clone(), IdentityMap::new(), SlashPolicy::default())
            .expect("settlement");
        s.deposit(rogue_key(), 1_000).expect("deposit");
        let _ = s
            .handle(&Challenge::new(&cp, &fx.log), &*fx.kernel)
            .expect("first");

        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        s.attach_metrics(&metrics);

        assert_eq!(
            metrics.snapshot().get("settle.slash.total_taken"),
            Some(500),
            "挂载时累计值必须从账本初始化，否则指标与账本互相矛盾"
        );
        assert_eq!(metrics.snapshot().get("settle.slash.applied"), Some(0));
    }
}
