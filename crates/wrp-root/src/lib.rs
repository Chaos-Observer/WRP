//! wrp-root — 根角色的租约、候选集、接管与双签证据。
//!
//! 核心约束（ADR-004 / 红线 R3、R4）：
//! - 根是**角色**不是机器：由租约定义谁在什么 tick 区间内可以出块；
//! - 时钟是 **tick**，不是墙钟。任何 `SystemTime` 都不许进来；
//! - 接管必须**单调**：每次换人 `generation + 1`，旧代不能复活；
//! - 同一 height 出现两个内容不同的检查点就是双签，必须留下可验证证据。
//!
//! 本 crate 不签名、不验签具体算法，只编排「谁有权、什么时候、换了谁」。
//! 签名本身在 `wrp-crypto`，检查点的结构在 `wrp-spec`。

pub mod delegation;

use std::collections::BTreeMap;
use wrp_crypto::{verify_checkpoint_signature, CheckpointVerifyError, InputSigner};
use wrp_spec::{Checkpoint, CheckpointProof, GenesisSpec, Hash32, PubKey, RegionId};
use wrp_threshold::refresh::RefreshDeal;
use wrp_threshold::{
    aggregate, dkg::DkgOutput, partial_sign, setup, verify_partial, PartialSignature, Share,
    ThresholdAttestation, ThresholdError, ThresholdPublicKey, ThresholdSetup,
};

/// 租约：某个持有者在 `[start_tick, end_tick)` 内可以代表该区域出块。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub holder: PubKey,
    pub region: RegionId,
    /// 每次接管递增。旧代的租约不得复活。
    pub generation: u64,
    pub start_tick: u64,
    /// 不含。`tick == end_tick` 时租约已失效。
    pub end_tick: u64,
}

impl Lease {
    pub fn covers(&self, tick: u64) -> bool {
        self.start_tick <= tick && tick < self.end_tick
    }

    pub fn remaining(&self, tick: u64) -> u64 {
        self.end_tick.saturating_sub(tick)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRole {
    /// 有人持租约，可以出块。
    Active(Lease),
    /// 租约已过期，等待候选接管。此期间**只读**。
    Expired { last: Lease, at: u64 },
    /// 从未有人持租约，或已被显式清空。
    Vacant { since: u64 },
}

impl RootRole {
    pub fn holder(&self) -> Option<PubKey> {
        match self {
            Self::Active(lease) => Some(lease.holder),
            _ => None,
        }
    }

    pub fn accepts_checkpoint(&self, tick: u64) -> bool {
        matches!(self, Self::Active(lease) if lease.covers(tick))
    }
}

/// 候选集。接管顺序是环形：当前持有者的下一个。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSet {
    ordered: Vec<PubKey>,
}

impl CandidateSet {
    pub fn new(keys: Vec<PubKey>) -> Self {
        let mut ordered = keys;
        ordered.sort_unstable();
        ordered.dedup();
        Self { ordered }
    }

    pub fn from_genesis(spec: &GenesisSpec) -> Self {
        Self::new(spec.initial_root_set.clone())
    }

    pub fn keys(&self) -> &[PubKey] {
        &self.ordered
    }

    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    pub fn contains(&self, key: &PubKey) -> bool {
        self.ordered.binary_search(key).is_ok()
    }

    /// 环形的下一个候选。集合为空返回 None。
    pub fn successor(&self, current: &PubKey) -> Option<PubKey> {
        if self.ordered.is_empty() {
            return None;
        }
        match self.ordered.binary_search(current) {
            Ok(index) => {
                let next = (index + 1) % self.ordered.len();
                // 只有一个候选时，下一个就是自己
                Some(self.ordered[next])
            }
            Err(_) => self.ordered.first().copied(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootError {
    NotHolder { expected: PubKey, got: PubKey },
    LeaseStillValid { until: u64 },
    NotCandidate { who: PubKey },
    NoSuccessor,
    GenerationOverflow,
    /// 该检查点不是当前持有者签的。
    UnauthorizedSigner,
}

impl std::fmt::Display for RootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotHolder { .. } => write!(f, "not the current lease holder"),
            Self::LeaseStillValid { until } => write!(f, "lease still valid until tick {}", until),
            Self::NotCandidate { .. } => write!(f, "not in the candidate set"),
            Self::NoSuccessor => write!(f, "no candidate available for takeover"),
            Self::GenerationOverflow => write!(f, "lease generation overflow"),
            Self::UnauthorizedSigner => write!(f, "checkpoint not signed by the lease holder"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootEvent {
    None,
    /// 租约刚刚过期，角色进入只读。
    Expired { holder: PubKey, at: u64 },
    /// 接管完成。
    Handover { from: Option<PubKey>, to: PubKey, generation: u64 },
}

/// 检查点观测结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObserveOutcome {
    FirstSeen,
    /// 同一 height 的同一份内容（可能签名者不同）。不是作恶。
    Duplicate,
    /// 同一 height 两个不同内容 —— 双签证据。
    DoubleSigned(Box<DoubleSignProof>),
}

/// 双签证据。两个检查点 region/height 相同但签名对象不同。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSignProof {
    pub region: RegionId,
    pub height: u64,
    pub first: Checkpoint,
    pub second: Checkpoint,
}

impl DoubleSignProof {
    /// 证据自洽性校验：结构不同、签名有效、签名者在 root set 内。
    ///
    /// 注意：它**不判断谁该被罚没**——那取决于租约历史，属于治理层。
    pub fn verify(&self, spec: &GenesisSpec) -> Result<(), DoubleSignInvalid> {
        if self.first.region_id != self.region || self.second.region_id != self.region {
            return Err(DoubleSignInvalid::RegionMismatch);
        }
        if self.first.height != self.height || self.second.height != self.height {
            return Err(DoubleSignInvalid::HeightMismatch);
        }
        if self.first.signing_payload() == self.second.signing_payload() {
            return Err(DoubleSignInvalid::SamePayload);
        }
        verify_checkpoint_signature(&self.first, spec)
            .map_err(DoubleSignInvalid::First)?;
        verify_checkpoint_signature(&self.second, spec)
            .map_err(DoubleSignInvalid::Second)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoubleSignInvalid {
    RegionMismatch,
    HeightMismatch,
    SamePayload,
    First(CheckpointVerifyError),
    Second(CheckpointVerifyError),
}

/// 根角色状态机。
pub struct RootState {
    role: RootRole,
    candidates: CandidateSet,
    /// 租约时长（tick）。续租与接管都用它。
    lease_ticks: u64,
    /// 已观测的检查点，键是 (region, height)。
    tracked: BTreeMap<(RegionId, u64), Checkpoint>,
    max_tracked: usize,
}

impl RootState {
    /// 从创世引导：第一个候选在 `now` 起持有一个完整租约。
    pub fn bootstrap(
        candidates: CandidateSet,
        now: u64,
        lease_ticks: u64,
    ) -> Result<Self, RootError> {
        let first = *candidates.keys().first().ok_or(RootError::NoSuccessor)?;
        let region = RegionId::from_raw(0); // 世界级根，区域维度后续按需扩展
        Ok(Self {
            role: RootRole::Active(Lease {
                holder: first,
                region,
                generation: 0,
                start_tick: now,
                end_tick: now.saturating_add(lease_ticks),
            }),
            candidates,
            lease_ticks,
            tracked: BTreeMap::new(),
            max_tracked: 1024,
        })
    }

    pub fn role(&self) -> &RootRole {
        &self.role
    }

    pub fn candidates(&self) -> &CandidateSet {
        &self.candidates
    }

    pub fn current_holder(&self) -> Option<PubKey> {
        self.role.holder()
    }

    pub fn lease_ticks(&self) -> u64 {
        self.lease_ticks
    }

    /// 推进时钟。租约到期时转入 Expired（只读），**不自动接管**——
    /// 接管必须由候选人显式发起，否则会出现「无人愿意接管但状态自己前进」的假象。
    pub fn tick(&mut self, now: u64) -> RootEvent {
        if let RootRole::Active(lease) = self.role {
            if !lease.covers(now) {
                let event = RootEvent::Expired { holder: lease.holder, at: now };
                self.role = RootRole::Expired { last: lease, at: now };
                return event;
            }
        }
        RootEvent::None
    }

    /// 持有者续租。只在租约仍有效时允许，避免过期的持有者自己续命。
    pub fn renew(&mut self, holder: &PubKey, now: u64) -> Result<Lease, RootError> {
        let lease = match self.role {
            RootRole::Active(lease) => lease,
            RootRole::Expired { last, .. } => {
                return Err(RootError::LeaseStillValid { until: last.end_tick })
            }
            RootRole::Vacant { .. } => return Err(RootError::NoSuccessor),
        };
        if lease.holder != *holder {
            return Err(RootError::NotHolder { expected: lease.holder, got: *holder });
        }
        if !lease.covers(now) {
            return Err(RootError::LeaseStillValid { until: lease.end_tick });
        }
        let renewed = Lease {
            end_tick: now.saturating_add(self.lease_ticks),
            ..lease
        };
        self.role = RootRole::Active(renewed);
        Ok(renewed)
    }

    /// 候选接管。只有租约已过期、且接管者属于候选集时才允许。
    /// `generation` 单调递增——旧代租约无法复活。
    pub fn takeover(&mut self, candidate: &PubKey, now: u64) -> Result<Lease, RootError> {
        if !self.candidates.contains(candidate) {
            return Err(RootError::NotCandidate { who: *candidate });
        }
        let generation = match self.role {
            RootRole::Active(lease) => {
                if lease.covers(now) {
                    return Err(RootError::LeaseStillValid { until: lease.end_tick });
                }
                lease.generation
            }
            RootRole::Expired { last, .. } => last.generation,
            RootRole::Vacant { .. } => 0,
        };
        let generation = generation
            .checked_add(1)
            .ok_or(RootError::GenerationOverflow)?;

        let lease = Lease {
            holder: *candidate,
            region: RegionId::from_raw(0),
            generation,
            start_tick: now,
            end_tick: now.saturating_add(self.lease_ticks),
        };
        self.role = RootRole::Active(lease);
        Ok(lease)
    }

    /// 按候选顺序自动接管，等价于「选出当前持有者的下一个候选」。
    pub fn takeover_next(&mut self, now: u64) -> Result<Lease, RootError> {
        let next = match self.role {
            RootRole::Active(lease) => self.candidates.successor(&lease.holder),
            RootRole::Expired { last, .. } => self.candidates.successor(&last.holder),
            RootRole::Vacant { .. } => self.candidates.keys().first().copied(),
        }
        .ok_or(RootError::NoSuccessor)?;
        self.takeover(&next, now)
    }

    /// 观测一个检查点，检测双签。
    pub fn observe_checkpoint(&mut self, checkpoint: &Checkpoint) -> ObserveOutcome {
        let key = (checkpoint.region_id, checkpoint.height);
        match self.tracked.get(&key) {
            None => {
                self.insert_tracked(key, checkpoint.clone());
                ObserveOutcome::FirstSeen
            }
            Some(existing) => {
                // 比较签名对象而不是哈希：哈希含签名，签名者不同会被误判为作恶。
                if existing.signing_payload() == checkpoint.signing_payload() {
                    ObserveOutcome::Duplicate
                } else {
                    ObserveOutcome::DoubleSigned(Box::new(DoubleSignProof {
                        region: checkpoint.region_id,
                        height: checkpoint.height,
                        first: existing.clone(),
                        second: checkpoint.clone(),
                    }))
                }
            }
        }
    }

    /// 已跟踪的检查点数。用于观测内存增长。
    pub fn tracked_len(&self) -> usize {
        self.tracked.len()
    }

    fn insert_tracked(&mut self, key: (RegionId, u64), checkpoint: Checkpoint) {
        if self.tracked.len() >= self.max_tracked {
            // 按 (region, height) 排序，淘汰最小的高度——旧证据优先丢弃。
            if let Some(oldest) = self.tracked.keys().next().copied() {
                self.tracked.remove(&oldest);
            }
        }
        self.tracked.insert(key, checkpoint);
    }

    /// 校验某个检查点是否由当前持有者签发。用于拒绝旧代签名。
    pub fn authorize(&self, checkpoint: &Checkpoint, now: u64) -> Result<(), RootError> {
        match self.role {
            RootRole::Active(lease) if lease.covers(now) => {
                if checkpoint.signers().first() == Some(&lease.holder) {
                    Ok(())
                } else {
                    Err(RootError::UnauthorizedSigner)
                }
            }
            _ => Err(RootError::UnauthorizedSigner),
        }
    }
}

/// 检查点链的世代单调性：高度必须严格递增。
/// 这是「旧代不能复活」在日志层的兜底——即使有人拿旧租约签了低高度检查点，也会被拒。
pub fn chain_height_increases(chain: &[Checkpoint]) -> bool {
    chain.windows(2).all(|pair| pair[1].height > pair[0].height)
}

/// 世界级根的角色摘要，便于观测与断言。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootSummary {
    pub holder: Option<PubKey>,
    pub generation: u64,
    pub active: bool,
}

impl RootState {
    pub fn summary(&self) -> RootSummary {
        match self.role {
            RootRole::Active(lease) => RootSummary {
                holder: Some(lease.holder),
                generation: lease.generation,
                active: true,
            },
            RootRole::Expired { last, .. } => RootSummary {
                holder: None,
                generation: last.generation,
                active: false,
            },
            RootRole::Vacant { .. } => RootSummary { holder: None, generation: 0, active: false },
        }
    }
}

/// 便于测试与观测的哈希缩写。
pub fn short(key: &PubKey) -> String {
    wrp_spec::hex(&key[..4])
}

// ---------------------------------------------------------------- 门限根集群

/// 把「谁有权出块」「谁参与合签」「谁在作恶」绑到同一组身份上。
///
/// 三者共用一组 ed25519 身份：候选集、BLS 份额、签名者。份额索引与身份是**显式映射**，
/// 不依赖排序——排序只决定默认的接管顺序。
///
/// 授权规则（关键）：合签必须包含**当前租约持有者**。
/// 这让「持有者失联」不能靠几个候选择越权解决，而必须走完租约到期 → 接管的流程；
/// 活性由租约保证，安全性由门限保证。
pub struct RootCluster {
    setup: ThresholdSetup,
    state: RootState,
    holder_of: BTreeMap<u16, PubKey>,
    index_of: BTreeMap<PubKey, u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterError {
    EmptyCluster,
    DuplicateIdentity,
    Threshold(ThresholdError),
    Root(RootError),
    UnknownIdentity { who: PubKey },
    /// 合签者里没有当前租约持有者。
    MissingHolder { holder: PubKey },
    /// 当前没有有效租约，任何人都不能签。
    NoActiveLease,
    /// DKG 各参与者算出的联合公钥不一致——说明合格集合没有达成共识。
    DkgKeyMismatch,
    /// DKG 产物数量或索引与身份列表不匹配。
    DkgLayout { identities: usize, outputs: usize },
    /// 部分签名不是对当前检查点签的（用错主体）。
    PartialMismatch { index: u16 },
}

impl std::fmt::Display for ClusterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCluster => write!(f, "cluster has no identities"),
            Self::DuplicateIdentity => write!(f, "duplicate identity in cluster"),
            Self::Threshold(e) => write!(f, "threshold: {}", e),
            Self::Root(e) => write!(f, "root: {}", e),
            Self::UnknownIdentity { who } => write!(f, "unknown identity {}", short(who)),
            Self::MissingHolder { holder } => {
                write!(f, "lease holder {} did not co-sign", short(holder))
            }
            Self::NoActiveLease => write!(f, "no active lease"),
            Self::DkgKeyMismatch => write!(f, "dkg participants disagree on the joint key"),
            Self::DkgLayout { identities, outputs } => {
                write!(f, "dkg layout mismatch: {} identities, {} outputs", identities, outputs)
            }
            Self::PartialMismatch { index } => {
                write!(f, "partial signature {} does not match this checkpoint", index)
            }
        }
    }
}

impl RootCluster {
    /// 引导一个门限根集群。
    ///
    /// `identity_seeds` 是每个候选的 ed25519 种子；份额按**排序后**的身份顺序分配，
    /// 因此 index 1 恰好是默认持有者。`dealer_seed` 只用于可复现的密钥生成，
    /// 生产环境应换成真实熵源（DKG 未实装，见模块文档）。
    pub fn bootstrap(
        identity_seeds: &[[u8; 32]],
        threshold: u16,
        dealer_seed: [u8; 32],
        now: u64,
        lease_ticks: u64,
    ) -> Result<Self, ClusterError> {
        if identity_seeds.is_empty() {
            return Err(ClusterError::EmptyCluster);
        }

        let mut identities: Vec<PubKey> = identity_seeds
            .iter()
            .map(|seed| InputSigner::from_seed(*seed, [0u8; 32]).public_key())
            .collect();
        identities.sort_unstable();
        identities.dedup();
        if identities.len() != identity_seeds.len() {
            return Err(ClusterError::DuplicateIdentity);
        }

        let keys = setup(threshold, identities.len() as u16, dealer_seed)
            .map_err(ClusterError::Threshold)?;

        let holder_of: BTreeMap<u16, PubKey> = identities
            .iter()
            .enumerate()
            .map(|(i, pk)| (i as u16 + 1, *pk))
            .collect();
        let index_of: BTreeMap<PubKey, u16> =
            holder_of.iter().map(|(index, pk)| (*pk, *index)).collect();

        let candidates = CandidateSet::new(identities);
        let state =
            RootState::bootstrap(candidates, now, lease_ticks).map_err(ClusterError::Root)?;

        Ok(Self { setup: keys, state, holder_of, index_of })
    }

    /// 用 **DKG 产物**装配集群，而不是 dealer 生成的份额。
    ///
    /// 与 [`Self::bootstrap`] 的唯一区别是密钥来源：这里没有任何一方知道主秘密。
    ///
    /// 身份与份额的绑定是**声明**的（`assignments` 里的配对），
    /// 不是从位置推导的——密码学上无法从一份份额得知「它属于谁」，
    /// 任何按顺序推断的写法都会在身份列表被打乱时静默错位。
    ///
    /// 会强制检查所有参与者算出的联合公钥一致。不一致说明合格集合没有达成共识，
    /// 此时拒绝启动，而不是挑一个用。
    pub fn from_dkg(
        assignments: &[(PubKey, DkgOutput)],
        threshold: u16,
        now: u64,
        lease_ticks: u64,
    ) -> Result<Self, ClusterError> {
        if assignments.is_empty() {
            return Err(ClusterError::EmptyCluster);
        }

        let total = assignments.len() as u16;
        let public_key: ThresholdPublicKey = assignments[0].1.public_key;

        let mut holder_of: BTreeMap<u16, PubKey> = BTreeMap::new();
        let mut index_of: BTreeMap<PubKey, u16> = BTreeMap::new();
        let mut shares = Vec::with_capacity(assignments.len());

        for (identity, output) in assignments {
            if output.public_key != public_key {
                return Err(ClusterError::DkgKeyMismatch);
            }
            if holder_of.contains_key(&output.index) {
                return Err(ClusterError::DkgLayout {
                    identities: assignments.len(),
                    outputs: output.index as usize,
                });
            }
            holder_of.insert(output.index, *identity);
            if index_of.insert(*identity, output.index).is_some() {
                return Err(ClusterError::DuplicateIdentity);
            }
            shares.push(Share {
                index: output.index,
                secret: output.secret,
            });
        }

        // 索引必须恰好是 1..=n：集群按索引找份额，缺号会在签名时才发现。
        if holder_of.len() != total as usize
            || holder_of.keys().copied().ne(1..=total)
        {
            return Err(ClusterError::DkgLayout {
                identities: assignments.len(),
                outputs: holder_of.len(),
            });
        }
        shares.sort_by_key(|s| s.index);

        let keys = ThresholdSetup {
            public_key,
            shares,
            threshold,
            total,
        };

        // 候选集内部按公钥排序（`CandidateSet::new`），因此**默认持有者是最小公钥**，
        // 不一定是份额索引 1 的持有者。这与 `bootstrap` 不同：那里先排序再编号，
        // 两者恰好重合。这里不做重编号——份额值绑定在 x 上，重新编号等于伪造份额。
        // 调用方要出块，必须从 `state().current_holder()` 取真正的持有者。
        let identities: Vec<PubKey> = (1..=total)
            .map(|index| holder_of[&index])
            .collect();

        let candidates = CandidateSet::new(identities);
        let state =
            RootState::bootstrap(candidates, now, lease_ticks).map_err(ClusterError::Root)?;

        Ok(Self { setup: keys, state, holder_of, index_of })
    }

    /// 某个候选本地生成部分签名。**生产环境中每个节点只应持有自己的份额**，
    /// 这里由集群统一持有只是为了可信分发阶段的演示与测试。
    pub fn partial_for(
        &self,
        identity: &PubKey,
        checkpoint: &Checkpoint,
    ) -> Result<PartialSignature, ClusterError> {
        // 签名对象与 `ThresholdAttestation.subject` 必须**是同一个值**，
        // 否则聚合签名永远验不过。全系统统一用 `signing_subject()`（只覆盖体）。
        self.partial_for_subject(identity, &checkpoint.signing_subject())
    }

    /// 对任意 32 字节主体出部分签名。
    ///
    /// 存在的理由：世界检查点（`WorldCheckpoint`）不是区域检查点，
    /// 但需要同一套租约与合签规则。把「主体」抽出来，就不必为它复制一份签名流程——
    /// 复制出来的第二套流程迟早会和第一套分叉。
    pub fn partial_for_subject(
        &self,
        identity: &PubKey,
        subject: &Hash32,
    ) -> Result<PartialSignature, ClusterError> {
        let index = *self
            .index_of
            .get(identity)
            .ok_or(ClusterError::UnknownIdentity { who: *identity })?;
        let share = self
            .setup
            .share(index)
            .ok_or(ClusterError::UnknownIdentity { who: *identity })?;
        partial_sign(share, subject).map_err(ClusterError::Threshold)
    }

    /// 生成一份刷新贡献（测试与复现用确定性种子）。
    ///
    /// 贡献里只有公开部分：多项式承诺 + 每个成员应得的增量。
    /// 多项式系数不出这个函数，所以它可以安全地广播给全组。
    pub fn refresh_deal(&self, index: u16, seed: [u8; 32]) -> Result<RefreshDeal, ClusterError> {
        if self.identity_of(index).is_none() {
            return Err(ClusterError::UnknownIdentity { who: [0u8; 32] });
        }
        wrp_threshold::refresh::deal(index, self.setup.threshold, self.setup.total, seed)
            .map_err(ClusterError::Threshold)
    }

    /// 应用一轮份额刷新（ADR-041）。
    ///
    /// 成员集合与门限公钥都不变，所有份额全换。这是**主动刷新**：
    /// 跨轮攒份额不再有效，因为每轮的多项式不同。
    ///
    /// 它不是撤销：旧份额仍然能签出有效签名（编码的是同一个秘密）。
    /// 要让旧份额失效只能换钥匙，那时公钥会变。
    ///
    /// 刷新不影响租约与持有者——那些是治理状态，不是密钥材料。
    pub fn refresh_shares(&mut self, deals: &[RefreshDeal]) -> Result<(), ClusterError> {
        let refreshed = wrp_threshold::refresh::refresh(
            &self.setup.shares,
            deals,
            self.setup.threshold,
            self.setup.total,
        )
        .map_err(ClusterError::Threshold)?;

        // `refresh` 内部已自检；这里再核对一次，因为这条不变量关系到
        // 所有已锚定这个世界公钥的检查点——抄一次比信一次便宜。
        if refreshed.public_key.0 != self.setup.public_key.0 {
            return Err(ClusterError::Threshold(ThresholdError::RefreshChangedKey));
        }
        self.setup = refreshed;
        Ok(())
    }

    /// 世界根以门限签名授权一份委派书（ADR-040）。
    ///
    /// 与出块走同一套规则：租约有效、持有者必须参与。
    /// 委派不该是一条绕过租约的旁路——那等于把「谁有权」拆成两套。
    pub fn authorize_delegation(
        &self,
        delegation: &wrp_spec::delegation::Delegation,
        partials: &[PartialSignature],
        now: u64,
    ) -> Result<ThresholdAttestation, ClusterError> {
        self.assemble_subject(delegation.signing_subject(), partials, now)
    }

    /// 发起者收集部分签名后聚合。
    ///
    /// 两道检查：租约当前有效；且参与者里必须有租约持有者。
    /// 后者防止「持有者被绕过、少数候选私下出块」。
    pub fn assemble(
        &self,
        checkpoint: &Checkpoint,
        partials: &[PartialSignature],
        now: u64,
    ) -> Result<ThresholdAttestation, ClusterError> {
        self.assemble_subject(checkpoint.signing_subject(), partials, now)
    }

    /// 把门限证明**写进检查点本身**，不再旁挂。
    ///
    /// 与 [`Self::assemble_subject`] 的区别：这里产出的是 `CheckpointProof::Bls`，
    /// 任何持有该检查点与创世的人都可独立验证，不需要额外携带证明结构。
    ///
    /// 签名前逐份校验部分签名：它们必须是对**这个检查点**的 `signing_payload()` 签的。
    /// 少了这一步，用错主体的部分签名也能聚合出一个「看起来正常」的检查点，
    /// 直到验证方才发现——而那时已经落盘了。
    pub fn sign_checkpoint(
        &self,
        checkpoint: &mut Checkpoint,
        partials: &[PartialSignature],
        now: u64,
    ) -> Result<(), ClusterError> {
        self.ensure_authority(partials, now)?;

        let payload = checkpoint.signing_payload();
        for partial in partials {
            let share = self
                .setup
                .share(partial.index)
                .ok_or(ClusterError::UnknownIdentity { who: [0u8; 32] })?;
            let share_key = share.public_key().map_err(ClusterError::Threshold)?;
            if !verify_partial(&share_key, &payload, partial) {
                return Err(ClusterError::PartialMismatch { index: partial.index });
            }
        }

        let signature = aggregate(partials, self.setup.threshold).map_err(ClusterError::Threshold)?;
        checkpoint.proof = CheckpointProof::Bls {
            public_key: self.setup.public_key.0,
            participants: partials.iter().map(|p| p.index).collect(),
            signature: signature.0,
        };
        Ok(())
    }

    /// 门限公钥。创世必须锚定它，否则 BLS 检查点无法被第三方验证。
    pub fn threshold_public_key(&self) -> ThresholdPublicKey {
        self.setup.public_key
    }

    /// 租约有效且持有者参与合签。所有签名路径共用的唯一判据。
    fn ensure_authority(
        &self,
        partials: &[PartialSignature],
        now: u64,
    ) -> Result<(), ClusterError> {
        if !self.state.role().accepts_checkpoint(now) {
            return Err(ClusterError::NoActiveLease);
        }
        let holder = self
            .state
            .current_holder()
            .ok_or(ClusterError::NoActiveLease)?;
        let holder_index = *self
            .index_of
            .get(&holder)
            .ok_or(ClusterError::UnknownIdentity { who: holder })?;
        if !partials.iter().any(|p| p.index == holder_index) {
            return Err(ClusterError::MissingHolder { holder });
        }
        Ok(())
    }

    /// 对任意主体聚合出证明。`partial_for_subject` 的对偶。
    ///
    /// 校验逻辑与 [`Self::assemble`] 完全一致（租约有效 + 持有者必须参与），
    /// 差别只在主体来源。世界检查点走这里。
    pub fn assemble_subject(
        &self,
        subject: Hash32,
        partials: &[PartialSignature],
        now: u64,
    ) -> Result<ThresholdAttestation, ClusterError> {
        self.ensure_authority(partials, now)?;
        let signature = aggregate(partials, self.setup.threshold).map_err(ClusterError::Threshold)?;
        Ok(ThresholdAttestation {
            subject,
            public_key: self.setup.public_key,
            participants: partials.iter().map(|p| p.index).collect(),
            signature,
        })
    }

    /// 验证一份被门限签名的检查点。
    pub fn verify_attestation(
        &self,
        checkpoint: &Checkpoint,
        attestation: &ThresholdAttestation,
    ) -> bool {
        attestation.subject == checkpoint.signing_subject()
            && attestation.meets(self.setup.threshold)
            && attestation.verify()
    }

    pub fn tick(&mut self, now: u64) -> RootEvent {
        self.state.tick(now)
    }

    pub fn takeover_next(&mut self, now: u64) -> Result<Lease, RootError> {
        self.state.takeover_next(now)
    }

    pub fn current_holder(&self) -> Option<PubKey> {
        self.state.current_holder()
    }

    pub fn state(&self) -> &RootState {
        &self.state
    }

    pub fn threshold(&self) -> u16 {
        self.setup.threshold
    }

    pub fn size(&self) -> u16 {
        self.setup.total
    }

    pub fn public_key(&self) -> wrp_threshold::ThresholdPublicKey {
        self.setup.public_key
    }

    pub fn identity_of(&self, index: u16) -> Option<PubKey> {
        self.holder_of.get(&index).copied()
    }

    pub fn index_of(&self, identity: &PubKey) -> Option<u16> {
        self.index_of.get(identity).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_crypto::RootSigner;
    use wrp_spec::Hash32;

    const SEED_A: [u8; 32] = [1; 32];
    const SEED_B: [u8; 32] = [2; 32];
    const SEED_C: [u8; 32] = [3; 32];

    fn spec_with(seeds: &[[u8; 32]]) -> GenesisSpec {
        let mut spec = wrp_spec::GenesisSpec::demo();
        spec.initial_root_set = seeds
            .iter()
            .map(|s| RootSigner::from_seed(*s, [0u8; 32]).public_key())
            .collect();
        spec.threshold_m = 1;
        spec.threshold_n = seeds.len() as u16;
        spec
    }

    fn signers(spec: &GenesisSpec, seeds: &[[u8; 32]]) -> Vec<RootSigner> {
        seeds.iter().map(|s| RootSigner::from_seed(*s, spec.id())).collect()
    }

    fn state(seeds: &[[u8; 32]], lease_ticks: u64) -> (RootState, GenesisSpec) {
        let spec = spec_with(seeds);
        let candidates = CandidateSet::new(
            seeds
                .iter()
                .map(|s| RootSigner::from_seed(*s, spec.id()).public_key())
                .collect(),
        );
        (RootState::bootstrap(candidates, 0, lease_ticks).unwrap(), spec)
    }

    fn checkpoint(genesis: Hash32, height: u64, state_root: u8) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: genesis,
            region_id: RegionId::from_raw(0),
            state_root: [state_root; 32],
            event_root: [0x10; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: wrp_spec::CheckpointProof::Unsigned,
        }
    }

    #[test]
    fn bootstrap_grants_first_candidate_a_lease() {
        let (root, _) = state(&[SEED_A, SEED_B], 100);
        let holder = root.current_holder().expect("holder");
        assert_eq!(root.summary().generation, 0);
        assert!(root.role().accepts_checkpoint(0));
        assert!(root.role().accepts_checkpoint(99));
        assert!(!root.role().accepts_checkpoint(100), "end_tick 不含");
        assert!(root.candidates().contains(&holder));
    }

    #[test]
    fn lease_expiry_moves_to_read_only_without_auto_takeover() {
        let (mut root, _) = state(&[SEED_A, SEED_B], 10);
        assert_eq!(root.tick(5), RootEvent::None);
        match root.tick(10) {
            RootEvent::Expired { at, .. } => assert_eq!(at, 10),
            other => panic!("expected Expired, got {:?}", other),
        }
        assert!(root.current_holder().is_none(), "过期后无人可出块");
        assert!(!root.role().accepts_checkpoint(10));
    }

    #[test]
    fn takeover_requires_expiry_and_increments_generation() {
        let (mut root, _) = state(&[SEED_A, SEED_B], 10);
        let holder = root.current_holder().unwrap();

        // 未到期：拒绝
        assert!(matches!(
            root.takeover(&holder, 5),
            Err(RootError::LeaseStillValid { .. })
        ));

        root.tick(10);
        let next = root.candidates().successor(&holder).unwrap();
        let lease = root.takeover(&next, 10).expect("takeover");
        assert_eq!(lease.generation, 1, "每次接管必须 +1");
        assert_eq!(root.current_holder(), Some(next));
        assert!(root.role().accepts_checkpoint(10));
    }

    #[test]
    fn non_candidate_cannot_take_over() {
        let (mut root, _) = state(&[SEED_A, SEED_B], 10);
        root.tick(10);
        let outsider = [0xee; 32];
        assert_eq!(
            root.takeover(&outsider, 10),
            Err(RootError::NotCandidate { who: outsider })
        );
    }

    #[test]
    fn renew_only_by_holder_and_before_expiry() {
        let (mut root, _) = state(&[SEED_A, SEED_B], 10);
        let holder = root.current_holder().unwrap();

        let lease = root.renew(&holder, 5).expect("renew");
        assert_eq!(lease.end_tick, 15, "续租从当前 tick 起算");

        let other = root.candidates().keys().iter().find(|k| **k != holder).copied().unwrap();
        assert!(matches!(
            root.renew(&other, 6),
            Err(RootError::NotHolder { .. })
        ));

        root.tick(16);
        assert!(root.renew(&holder, 16).is_err(), "过期后不能自己续命");
    }

    #[test]
    fn successor_is_cyclic() {
        let spec = spec_with(&[SEED_A, SEED_B, SEED_C]);
        let keys: Vec<PubKey> = signers(&spec, &[SEED_A, SEED_B, SEED_C])
            .iter()
            .map(|s| s.public_key())
            .collect();
        let candidates = CandidateSet::new(keys.clone());
        let last = *candidates.keys().last().unwrap();
        assert_eq!(candidates.successor(&last), Some(*candidates.keys().first().unwrap()));
    }

    #[test]
    fn automatic_handover_walks_the_candidate_ring() {
        let (mut root, _) = state(&[SEED_A, SEED_B, SEED_C], 10);
        let first = root.current_holder().unwrap();

        root.tick(10);
        let second = root.takeover_next(10).unwrap();
        assert_ne!(second.holder, first);
        assert_eq!(second.generation, 1);

        root.tick(20);
        let third = root.takeover_next(20).unwrap();
        assert_eq!(third.generation, 2);
        assert_ne!(third.holder, second.holder);

        root.tick(30);
        let back = root.takeover_next(30).unwrap();
        assert_eq!(back.generation, 3);
        assert_eq!(back.holder, first, "环形回到第一个人");
    }

    #[test]
    fn double_sign_is_detected_across_different_content() {
        let (mut root, spec) = state(&[SEED_A, SEED_B], 100);
        let s = signers(&spec, &[SEED_A, SEED_B]);
        let holder = root.current_holder().unwrap();
        let signer = s.iter().find(|x| x.public_key() == holder).unwrap();

        let mut cp1 = checkpoint(spec.id(), 7, 0xaa);
        signer.sign_checkpoint(&mut cp1);
        assert_eq!(root.observe_checkpoint(&cp1), ObserveOutcome::FirstSeen);

        let mut cp2 = checkpoint(spec.id(), 7, 0xbb);
        signer.sign_checkpoint(&mut cp2);
        match root.observe_checkpoint(&cp2) {
            ObserveOutcome::DoubleSigned(proof) => {
                assert_eq!(proof.height, 7);
                assert_eq!(proof.verify(&spec), Ok(()));
            }
            other => panic!("expected DoubleSigned, got {:?}", other),
        }
    }

    #[test]
    fn same_content_from_different_signer_is_not_double_sign() {
        let (mut root, spec) = state(&[SEED_A, SEED_B], 100);
        let s = signers(&spec, &[SEED_A, SEED_B]);

        // 同一个体，分别由两个签名者签：哈希不同，但签名对象相同
        let mut a = checkpoint(spec.id(), 9, 0x11);
        s[0].sign_checkpoint(&mut a);
        let mut b = checkpoint(spec.id(), 9, 0x11);
        s[1].sign_checkpoint(&mut b);
        assert_ne!(a.hash(), b.hash(), "签名不同则检查点哈希不同");

        assert_eq!(root.observe_checkpoint(&a), ObserveOutcome::FirstSeen);
        assert_eq!(
            root.observe_checkpoint(&b),
            ObserveOutcome::Duplicate,
            "内容相同不算双签，否则会误伤正常的重复广播"
        );
    }

    #[test]
    fn double_sign_proof_rejects_identical_payloads() {
        let (_, spec) = state(&[SEED_A], 100);
        let s = signers(&spec, &[SEED_A]);
        let mut cp = checkpoint(spec.id(), 3, 0x22);
        s[0].sign_checkpoint(&mut cp);

        let proof = DoubleSignProof {
            region: RegionId::from_raw(0),
            height: 3,
            first: cp.clone(),
            second: cp,
        };
        assert_eq!(proof.verify(&spec), Err(DoubleSignInvalid::SamePayload));
    }

    #[test]
    fn double_sign_proof_rejects_wrong_height() {
        let (_, spec) = state(&[SEED_A], 100);
        let s = signers(&spec, &[SEED_A]);
        let mut a = checkpoint(spec.id(), 3, 0x22);
        s[0].sign_checkpoint(&mut a);
        let mut b = checkpoint(spec.id(), 4, 0x33);
        s[0].sign_checkpoint(&mut b);

        let proof = DoubleSignProof { region: RegionId::from_raw(0), height: 3, first: a, second: b };
        assert_eq!(proof.verify(&spec), Err(DoubleSignInvalid::HeightMismatch));
    }

    #[test]
    fn authorize_rejects_old_generation_signer() {
        let (mut root, spec) = state(&[SEED_A, SEED_B], 10);
        let s = signers(&spec, &[SEED_A, SEED_B]);
        let old = root.current_holder().unwrap();
        let old_signer = s.iter().find(|x| x.public_key() == old).unwrap();

        root.tick(10);
        root.takeover_next(10).unwrap();
        let new_holder = root.current_holder().unwrap();

        // 旧持有者签的检查点必须被拒
        let mut cp = checkpoint(spec.id(), 11, 0x44);
        old_signer.sign_checkpoint(&mut cp);
        assert_eq!(root.authorize(&cp, 11), Err(RootError::UnauthorizedSigner));

        // 新持有者签的可以
        let new_signer = s.iter().find(|x| x.public_key() == new_holder).unwrap();
        let mut ok = checkpoint(spec.id(), 11, 0x44);
        new_signer.sign_checkpoint(&mut ok);
        assert_eq!(root.authorize(&ok, 11), Ok(()));
    }

    #[test]
    fn tracked_checkpoints_are_bounded() {
        let (mut root, spec) = state(&[SEED_A], 1000);
        let s = signers(&spec, &[SEED_A]);
        for height in 0..50 {
            let mut cp = checkpoint(spec.id(), height, height as u8);
            s[0].sign_checkpoint(&mut cp);
            root.observe_checkpoint(&cp);
        }
        assert_eq!(root.tracked_len(), 50);
        assert!(root.tracked_len() <= root.max_tracked);
    }

    #[test]
    fn chain_height_must_increase() {
        let (_, spec) = state(&[SEED_A], 100);
        let s = signers(&spec, &[SEED_A]);
        let mk = |h: u64, v: u8| {
            let mut c = checkpoint(spec.id(), h, v);
            s[0].sign_checkpoint(&mut c);
            c
        };
        assert!(chain_height_increases(&[mk(1, 1), mk(2, 2), mk(3, 3)]));
        assert!(!chain_height_increases(&[mk(1, 1), mk(1, 2)]));
        assert!(!chain_height_increases(&[mk(2, 1), mk(1, 2)]));
    }

    // ------------------------------------------------------ 门限根集群

    fn cluster(threshold: u16, seeds: &[[u8; 32]], lease_ticks: u64) -> RootCluster {
        RootCluster::bootstrap(seeds, threshold, [5u8; 32], 0, lease_ticks).expect("cluster")
    }

    fn bare_checkpoint(height: u64, state_root: u8) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: [0x77; 32],
            region_id: RegionId::from_raw(0),
            state_root: [state_root; 32],
            event_root: [0x10; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: wrp_spec::CheckpointProof::Unsigned,
        }
    }

    #[test]
    fn bootstrap_assigns_holder_to_index_one() {
        let c = cluster(2, &[SEED_A, SEED_B, SEED_C], 100);
        assert_eq!(c.threshold(), 2);
        assert_eq!(c.size(), 3);
        let holder = c.current_holder().expect("holder");
        assert_eq!(c.index_of(&holder), Some(1), "默认持有者必须是 index 1");
        assert_eq!(c.identity_of(1), Some(holder));
    }

    #[test]
    fn holder_plus_one_cosigner_produces_a_valid_attestation() {
        let c = cluster(2, &[SEED_A, SEED_B, SEED_C], 100);
        let holder = c.current_holder().unwrap();
        let other = c.identity_of(2).unwrap();

        let cp = bare_checkpoint(10, 0xab);
        let partials = vec![
            c.partial_for(&holder, &cp).unwrap(),
            c.partial_for(&other, &cp).unwrap(),
        ];
        let attestation = c.assemble(&cp, &partials, 10).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation));
        assert_eq!(attestation.participants.len(), 2);
    }

    #[test]
    fn missing_holder_cosignature_is_rejected() {
        let c = cluster(2, &[SEED_A, SEED_B, SEED_C], 100);
        let holder = c.current_holder().unwrap();
        let (a, b) = (c.identity_of(2).unwrap(), c.identity_of(3).unwrap());

        let cp = bare_checkpoint(10, 0xcd);
        let partials = vec![
            c.partial_for(&a, &cp).unwrap(),
            c.partial_for(&b, &cp).unwrap(),
        ];
        assert_eq!(
            c.assemble(&cp, &partials, 10),
            Err(ClusterError::MissingHolder { holder }),
            "绕过持有者的合签必须被拒绝"
        );
    }

    #[test]
    fn holder_alone_is_not_enough() {
        let c = cluster(2, &[SEED_A, SEED_B, SEED_C], 100);
        let holder = c.current_holder().unwrap();
        let cp = bare_checkpoint(10, 0xef);
        let partials = vec![c.partial_for(&holder, &cp).unwrap()];
        assert!(matches!(
            c.assemble(&cp, &partials, 10),
            Err(ClusterError::Threshold(ThresholdError::NotEnoughShares { .. }))
        ));
    }

    #[test]
    fn expired_lease_blocks_any_signing() {
        let mut c = cluster(2, &[SEED_A, SEED_B, SEED_C], 10);
        let holder = c.current_holder().unwrap();
        let other = c.identity_of(2).unwrap();

        c.tick(10);
        let cp = bare_checkpoint(11, 0x12);
        let partials = vec![
            c.partial_for(&holder, &cp).unwrap(),
            c.partial_for(&other, &cp).unwrap(),
        ];
        assert_eq!(
            c.assemble(&cp, &partials, 10),
            Err(ClusterError::NoActiveLease)
        );
    }

    #[test]
    fn takeover_moves_the_right_to_initiate() {
        let mut c = cluster(2, &[SEED_A, SEED_B, SEED_C], 10);
        let old_holder = c.current_holder().unwrap();
        c.tick(10);
        let lease = c.takeover_next(10).expect("takeover");
        assert_eq!(lease.generation, 1);
        assert_ne!(lease.holder, old_holder);

        let other = (1..=3)
            .map(|i| c.identity_of(i).unwrap())
            .find(|pk| *pk != lease.holder)
            .expect("a cosigner other than the new holder");

        let cp = bare_checkpoint(12, 0x34);

        // 新持有者 + 另一个 → 通过
        let fresh = vec![
            c.partial_for(&lease.holder, &cp).unwrap(),
            c.partial_for(&other, &cp).unwrap(),
        ];
        let attestation = c.assemble(&cp, &fresh, 12).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation));

        // 旧持有者 + 另一个 → 缺当前持有者，拒绝
        let stale = vec![
            c.partial_for(&old_holder, &cp).unwrap(),
            c.partial_for(&other, &cp).unwrap(),
        ];
        assert_eq!(
            c.assemble(&cp, &stale, 12),
            Err(ClusterError::MissingHolder { holder: lease.holder })
        );
    }

    #[test]
    fn tampered_checkpoint_fails_attestation() {
        let c = cluster(2, &[SEED_A, SEED_B, SEED_C], 100);
        let holder = c.current_holder().unwrap();
        let other = c.identity_of(2).unwrap();

        let cp = bare_checkpoint(20, 0x56);
        let partials = vec![
            c.partial_for(&holder, &cp).unwrap(),
            c.partial_for(&other, &cp).unwrap(),
        ];
        let attestation = c.assemble(&cp, &partials, 20).unwrap();

        let mut tampered = cp.clone();
        tampered.state_root = [0xff; 32];
        assert!(
            !c.verify_attestation(&tampered, &attestation),
            "改内容后哈希变化，证明必须失效"
        );
    }

    #[test]
    fn unknown_identity_cannot_participate() {
        let c = cluster(2, &[SEED_A, SEED_B], 100);
        let outsider = [0x9f; 32];
        let cp = bare_checkpoint(1, 1);
        assert_eq!(
            c.partial_for(&outsider, &cp),
            Err(ClusterError::UnknownIdentity { who: outsider })
        );
    }

    #[test]
    fn all_members_can_reach_the_threshold() {
        let c = cluster(3, &[SEED_A, SEED_B, SEED_C], 100);
        let cp = bare_checkpoint(5, 0x78);
        let partials: Vec<_> = (1..=3)
            .map(|i| c.partial_for(&c.identity_of(i).unwrap(), &cp).unwrap())
            .collect();
        let attestation = c.assemble(&cp, &partials, 5).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation));
        assert_eq!(attestation.participants.len(), 3);
    }

    #[test]
    fn duplicate_identity_seeds_are_rejected() {
        assert!(matches!(
            RootCluster::bootstrap(&[SEED_A, SEED_A], 1, [1u8; 32], 0, 10),
            Err(ClusterError::DuplicateIdentity)
        ));
    }

    // ------------------------------------------------------ DKG 装配

    fn dkg_identities(seeds: &[[u8; 32]]) -> Vec<PubKey> {
        seeds
            .iter()
            .map(|s| InputSigner::from_seed(*s, [0u8; 32]).public_key())
            .collect()
    }

    #[test]
    fn cluster_built_from_dkg_can_produce_a_checkpoint() {
        use wrp_threshold::dkg::{simulate, DkgConfig};

        let seeds = [SEED_A, SEED_B, SEED_C];
        let outputs = simulate(DkgConfig::new(2, 3).unwrap(), [0x2a; 32]).unwrap();
        let identities = dkg_identities(&seeds);
        let assignments: Vec<(PubKey, DkgOutput)> = identities
            .iter()
            .copied()
            .zip(outputs.iter().cloned())
            .collect();

        let c = RootCluster::from_dkg(&assignments, 2, 0, 100).expect("cluster");
        let cp = bare_checkpoint(7, 0x5a);

        let holder = c.identity_of(1).unwrap();
        let cosigner = c.identity_of(2).unwrap();
        let partials = vec![
            c.partial_for(&holder, &cp).unwrap(),
            c.partial_for(&cosigner, &cp).unwrap(),
        ];
        let attestation = c.assemble(&cp, &partials, 7).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation), "DKG 派生的密钥必须能验证");
        assert_eq!(attestation.participants.len(), 2);
    }

    #[test]
    fn dkg_assignments_bind_identity_to_share_explicitly() {
        use wrp_threshold::dkg::{simulate, DkgConfig};

        let seeds = [SEED_A, SEED_B, SEED_C];
        let outputs = simulate(DkgConfig::new(2, 3).unwrap(), [0x2b; 32]).unwrap();
        let mut identities = dkg_identities(&seeds);
        // 打乱身份顺序：绑定是声明的，顺序无关，结果必须照样可用
        identities.swap(0, 1);
        let assignments: Vec<(PubKey, DkgOutput)> = identities
            .iter()
            .copied()
            .zip(outputs.iter().cloned())
            .collect();

        let c = RootCluster::from_dkg(&assignments, 2, 0, 100).expect("cluster");
        let cp = bare_checkpoint(3, 0x11);
        let partials: Vec<_> = (1..=2)
            .map(|i| c.partial_for(&c.identity_of(i).unwrap(), &cp).unwrap())
            .collect();
        let attestation = c.assemble(&cp, &partials, 3).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation));
    }

    #[test]
    fn duplicate_share_index_in_assignments_is_rejected() {
        use wrp_threshold::dkg::{simulate, DkgConfig};

        let seeds = [SEED_A, SEED_B, SEED_C];
        let outputs = simulate(DkgConfig::new(2, 3).unwrap(), [0x2e; 32]).unwrap();
        let identities = dkg_identities(&seeds);

        // 同一个份额索引被声明给两个身份
        let assignments = vec![
            (identities[0], outputs[0].clone()),
            (identities[1], outputs[0].clone()),
            (identities[2], outputs[2].clone()),
        ];
        assert!(matches!(
            RootCluster::from_dkg(&assignments, 2, 0, 100),
            Err(ClusterError::DkgLayout { .. })
        ));
    }

    #[test]
    fn dkg_holder_is_the_smallest_key_not_index_one() {
        use wrp_threshold::dkg::{simulate, DkgConfig};

        let seeds = [SEED_A, SEED_B, SEED_C];
        let outputs = simulate(DkgConfig::new(2, 3).unwrap(), [0x2f; 32]).unwrap();
        let mut identities = dkg_identities(&seeds);
        // 逆向声明：最小公钥拿到最后一份份额，于是「索引 1」不是默认持有者
        identities.sort_unstable();
        identities.reverse();
        let assignments: Vec<(PubKey, DkgOutput)> = identities
            .iter()
            .copied()
            .zip(outputs.iter().cloned())
            .collect();

        let c = RootCluster::from_dkg(&assignments, 2, 0, 100).expect("cluster");
        let holder = c.state().current_holder().expect("holder");
        assert_eq!(holder, *identities.last().unwrap(), "持有者是最小公钥");
        assert_ne!(
            c.index_of(&holder),
            Some(1),
            "本用例的前提：持有者不是索引 1"
        );

        // 若实现里假设「索引 1 = 持有者」，这里会 MissingHolder
        let peer = c
            .identity_of(1)
            .filter(|pk| *pk != holder)
            .expect("cosigner");
        let cp = bare_checkpoint(4, 0x21);
        let partials = vec![
            c.partial_for(&holder, &cp).unwrap(),
            c.partial_for(&peer, &cp).unwrap(),
        ];
        let attestation = c.assemble(&cp, &partials, 4).expect("assemble");
        assert!(c.verify_attestation(&cp, &attestation));
    }

    #[test]
    fn dkg_outputs_from_different_runs_are_rejected() {
        use wrp_threshold::dkg::{simulate, DkgConfig};

        let seeds = [SEED_A, SEED_B, SEED_C];
        let identities = dkg_identities(&seeds);
        let mut a = simulate(DkgConfig::new(2, 3).unwrap(), [0x2c; 32]).unwrap();
        let b = simulate(DkgConfig::new(2, 3).unwrap(), [0x2d; 32]).unwrap();
        // 混入另一轮 DKG 的产物：联合公钥不一致，必须拒绝
        a[1] = b[1].clone();
        let assignments: Vec<(PubKey, DkgOutput)> =
            identities.iter().copied().zip(a).collect();

        assert!(matches!(
            RootCluster::from_dkg(&assignments, 2, 0, 100),
            Err(ClusterError::DkgKeyMismatch)
        ));
    }

    // ------------------------------------------------ 检查点内嵌门限证明

    /// 造一个创世已锚定门限公钥的世界，返回 (spec, cluster)。
    fn anchored_world(lease_ticks: u64) -> (GenesisSpec, RootCluster) {
        let cluster = cluster(2, &[SEED_A, SEED_B, SEED_C], lease_ticks);
        let mut spec = spec_with(&[SEED_A, SEED_B, SEED_C]);
        spec.threshold_m = 2;
        spec.threshold_n = 3;
        spec.threshold_public_key = Some(cluster.threshold_public_key().0);
        (spec, cluster)
    }

    fn cosigned_partials(
        c: &RootCluster,
        cp: &Checkpoint,
    ) -> Vec<PartialSignature> {
        let holder = c.state().current_holder().unwrap();
        let peer = (1..=3)
            .map(|i| c.identity_of(i).unwrap())
            .find(|pk| *pk != holder)
            .unwrap();
        vec![
            c.partial_for(&holder, cp).unwrap(),
            c.partial_for(&peer, cp).unwrap(),
        ]
    }

    #[test]
    fn checkpoint_carries_a_threshold_proof_verifiable_from_genesis_alone() {
        let (spec, c) = anchored_world(100);
        let mut cp = bare_checkpoint(11, 0x3a);
        cp.genesis_id = spec.id();

        let partials = cosigned_partials(&c, &cp);
        c.sign_checkpoint(&mut cp, &partials, 11).expect("sign");

        // 没有任何旁挂结构：只有检查点 + 创世
        assert!(matches!(cp.proof, CheckpointProof::Bls { .. }));
        assert_eq!(
            wrp_crypto::verify_checkpoint_signature(&cp, &spec),
            Ok(()),
            "内嵌门限证明必须能被独立验证"
        );

        // 落盘再读回仍然有效
        let decoded = Checkpoint::from_bytes(&cp.canonical_bytes()).expect("decode");
        assert_eq!(decoded, cp);
        assert_eq!(wrp_crypto::verify_checkpoint_signature(&decoded, &spec), Ok(()));
    }

    #[test]
    fn threshold_proof_over_a_different_body_is_rejected() {
        let (spec, c) = anchored_world(100);
        let mut cp = bare_checkpoint(12, 0x3b);
        cp.genesis_id = spec.id();
        let partials = cosigned_partials(&c, &cp);

        // 用 A 的部分签名去签被改过的 B：必须在签名前就被拒，
        // 而不是写进检查点后等验证方发现。
        let mut other = cp.clone();
        other.state_root = [0x77; 32];
        assert_eq!(
            c.sign_checkpoint(&mut other, &partials, 12),
            Err(ClusterError::PartialMismatch { index: 1 })
        );
    }

    #[test]
    fn signing_without_the_holder_is_rejected() {
        let (_, c) = anchored_world(100);
        let mut cp = bare_checkpoint(13, 0x3c);
        let holder = c.state().current_holder().unwrap();
        let others: Vec<_> = (1..=3)
            .map(|i| c.identity_of(i).unwrap())
            .filter(|pk| *pk != holder)
            .collect();
        let partials: Vec<_> = others
            .iter()
            .take(2)
            .map(|pk| c.partial_for(pk, &cp).unwrap())
            .collect();
        assert!(matches!(
            c.sign_checkpoint(&mut cp, &partials, 13),
            Err(ClusterError::MissingHolder { .. })
        ));
    }

    #[test]
    fn expired_lease_cannot_sign_a_checkpoint() {
        let (_, c) = anchored_world(10);
        let mut cp = bare_checkpoint(99, 0x3d);
        let partials = cosigned_partials(&c, &cp);
        assert_eq!(
            c.sign_checkpoint(&mut cp, &partials, 99),
            Err(ClusterError::NoActiveLease)
        );
    }

    // ------------------------------------------------------------ 份额刷新

    fn cluster_2of3() -> RootCluster {
        RootCluster::bootstrap(&[[0x11; 32], [0x12; 32], [0x13; 32]], 2, [0x21; 32], 0, 1_000)
            .expect("bootstrap")
    }

    fn blank_checkpoint(genesis: Hash32) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height: 5,
            genesis_id: genesis,
            region_id: RegionId::from_raw(1),
            state_root: [0x11; 32],
            event_root: [0u8; 32],
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    fn partials_for(
        cluster: &RootCluster,
        subject: &Hash32,
        indices: &[u16],
    ) -> Vec<PartialSignature> {
        indices
            .iter()
            .filter_map(|index| {
                let who = cluster.identity_of(*index)?;
                cluster.partial_for_subject(&who, subject).ok()
            })
            .collect()
    }

    #[test]
    fn refreshing_the_cluster_keeps_the_world_key_and_still_signs() {
        let mut c = cluster_2of3();
        let world_key = c.public_key().0;

        let mut spec = wrp_spec::GenesisSpec::demo();
        spec.threshold_public_key = Some(world_key);
        spec.threshold_m = 2;
        spec.threshold_n = 3;
        let genesis = spec.id();

        let deals = vec![
            c.refresh_deal(1, [0x31; 32]).expect("deal 1"),
            c.refresh_deal(2, [0x32; 32]).expect("deal 2"),
        ];
        c.refresh_shares(&deals).expect("refresh");

        assert_eq!(
            c.public_key().0,
            world_key,
            "世界公钥一变，所有锚定它的检查点与委派书一起失效"
        );

        let mut cp = blank_checkpoint(genesis);
        let subject = cp.signing_subject();
        let partials = partials_for(&c, &subject, &[1, 2, 3]);
        c.sign_checkpoint(&mut cp, &partials, 10).expect("sign");

        wrp_crypto::verify_checkpoint_signature(&cp, &spec)
            .expect("刷新后的签名必须能用**旧的**公钥验证通过");
    }

    #[test]
    fn partials_collected_before_a_refresh_are_rejected_afterwards() {
        let mut c = cluster_2of3();
        let mut cp = blank_checkpoint([0x01; 32]);
        let subject = cp.signing_subject();
        let stale = partials_for(&c, &subject, &[1, 2, 3]);
        assert_eq!(stale.len(), 3);

        c.refresh_shares(&[c.refresh_deal(1, [0x33; 32]).expect("deal")])
            .expect("refresh");

        assert!(
            matches!(
                c.sign_checkpoint(&mut cp, &stale, 10),
                Err(ClusterError::PartialMismatch { .. })
            ),
            "刷新后旧的部分签名必须被集群拒收——集群知道当前份额公钥，没有理由接受旧的"
        );
    }

    #[test]
    fn refresh_does_not_disturb_the_lease() {
        // 租约是治理状态，份额是密钥材料。刷新只动后者。
        let mut c = cluster_2of3();
        let holder = c.current_holder();
        assert!(holder.is_some());

        c.refresh_shares(&[c.refresh_deal(2, [0x34; 32]).expect("deal")])
            .expect("refresh");

        assert_eq!(c.current_holder(), holder, "刷新不该换持有者");
    }

    #[test]
    fn a_refresh_deal_from_a_non_member_is_rejected() {
        let c = cluster_2of3();
        assert!(matches!(
            c.refresh_deal(9, [0x35; 32]),
            Err(ClusterError::UnknownIdentity { .. })
        ));
    }
}
