//! wrp-verify — 检查点审计、欺诈证据与回滚点选择。
//!
//! ## 它解决什么问题
//!
//! 检查点带签名，只能证明「谁说的」；证明不了「说得对不对」。
//! 一个持有有效份额的运营者完全可以签一个状态根错误的检查点——
//! 签名链一路合法，历史却是假的。**没有审计，正确性就只是一个信念。**
//!
//! 审计的做法是把检查点引用的那段日志重放一遍，比对状态根：
//! 日志是确定的、规则是确定的、tick 是确定的，所以结果也是确定的。
//!
//! ## 三类判定，必须分开
//!
//! | 判定 | 含义 | 能定谁的罪 |
//! |---|---|---|
//! | `Valid` | 检查点忠实于这段日志 | —— |
//! | `CheckpointLies` | 日志自洽，但状态根对不上 | 出块者 |
//! | `LogUnsound` | 日志自身不自洽（改过/断链/伪造事件） | 提供日志的人 |
//! | `EvidenceMismatch` | 证据与检查点不是同一段历史 | **不能定罪**，只能拒绝 |
//!
//! 最后一类是关键的防陷害设计：检查点里有 `event_root`，日志能独立算出同一高度的事件根。
//! 两者不等说明挑战者拿的是另一段历史，此时**不能**判出块者造假，
//! 只能判定「证据不成立」。少了这条，任何人都能拿一份随便的日志去诬告。
//!
//! ## 诚实边界
//!
//! - 审计只能判定「检查点是否忠实于**给定的**日志」，判定不了「这段日志是不是唯一历史」。
//!   后者需要同一高度两份不同检查点（等价证据），由 `wrp-root::DoubleSignProof` 承担。
//! - 挑战携带整段日志（canonical 字节）。真实部署应只带日志切片 + DA 引用；
//!   当前实现优先保证「证据自包含、可离线复核」。
//! - **不验证签名**。签名是「谁说的」，审计是「说得对不对」，两件事分开做，
//!   合在一起会让「日志不可信」和「签名不可信」互相掩盖。
//! - 审计的代价是重放，成本随高度线性增长。这里不做增量审计（需要可信基线状态）。

use wrp_kernel::{RuleKernel, State};
use wrp_log::{EventLog, ReplayError};
use wrp_spec::{Checkpoint, GenesisId, Hash32, RegionId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// 检查点、日志、审计器三者的创世不一致。
    GenesisMismatch { expected: GenesisId },
    /// 检查点与日志不属于同一区域。
    RegionMismatch { checkpoint: RegionId, log: RegionId },
    /// 检查点编码版本不是当前版本。
    WrongVersion { found: u16, expected: u16 },
    /// 区域检查点携带了世界目录根（保留位必须为零）。
    WorldRootOnRegion,
    /// 检查点的高度超出日志覆盖范围：**无法判定**，不是「有罪」。
    HeightBeyondLog { height: u64, last_tick: u64 },
    /// 证据里的日志解不开（编码损坏或被截断）。
    LogDecode,
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GenesisMismatch { expected } => {
                write!(f, "genesis mismatch, expected {}", wrp_spec::hex(&expected[..4]))
            }
            Self::RegionMismatch { checkpoint, log } => {
                write!(f, "region mismatch: checkpoint {}, log {}", checkpoint, log)
            }
            Self::WrongVersion { found, expected } => {
                write!(f, "checkpoint version {}, expected {}", found, expected)
            }
            Self::WorldRootOnRegion => write!(f, "region checkpoint carries a world root"),
            Self::HeightBeyondLog { height, last_tick } => {
                write!(f, "checkpoint height {} beyond log {}", height, last_tick)
            }
            Self::LogDecode => write!(f, "evidence log does not decode"),
        }
    }
}

/// 审计结论。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    /// 日志重放成功，但得到的根与检查点声称的不同。**这是出块者造假。**
    CheckpointLies { claimed: Hash32, computed: Hash32 },
    /// 日志自身不自洽，不能据此判断检查点。
    LogUnsound { reason: ReplayError },
    /// 证据与检查点不是同一段历史（`event_root` 对不上）。
    /// **不能据此定罪**——挑战者可能拿的是另一个世界的日志。
    EvidenceMismatch {
        checkpoint_event_root: Hash32,
        log_event_root: Hash32,
    },
}

impl Verdict {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    /// 是否构成对出块者的欺诈指控。
    ///
    /// 只有 `CheckpointLies` 算。`LogUnsound` 指控的是提供日志的人，
    /// `EvidenceMismatch` 什么都不指控。
    pub fn is_fraud(&self) -> bool {
        matches!(self, Self::CheckpointLies { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::CheckpointLies { .. } => "lies",
            Self::LogUnsound { .. } => "unsound",
            Self::EvidenceMismatch { .. } => "evidence-mismatch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub height: u64,
    pub verdict: Verdict,
}

/// 回滚点：从哪个高度之后的历史不可信。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rollback {
    /// 最后一个通过审计的检查点高度；`None` 表示链首就不可信。
    pub trusted_height: Option<u64>,
    /// 第一个未通过审计的高度。
    pub rejected_height: u64,
}

/// 审计器。持有内核（规则）与创世，其他什么都不信。
pub struct Auditor<'a> {
    genesis_id: GenesisId,
    kernel: &'a dyn RuleKernel,
    /// 打点句柄。`None` = 不观测，不是错误。
    metrics: Option<AuditMetrics>,
}

/// 审计侧的句柄。按判定结果分类计数——
/// 「审了多少次」没有意义，「审出几类结果」才有。
struct AuditMetrics {
    valid: wrp_obs::Counter,
    checkpoint_lies: wrp_obs::Counter,
    log_unsound: wrp_obs::Counter,
    evidence_mismatch: wrp_obs::Counter,
    /// 审计耗时。这是**全量重放**的代价，随高度线性增长。
    duration: wrp_obs::Histogram,
}

impl<'a> Auditor<'a> {
    pub fn new(genesis_id: GenesisId, kernel: &'a dyn RuleKernel) -> Self {
        Self { genesis_id, kernel, metrics: None }
    }

    /// 挂载指标注册表。显式注入，不用全局单例——
    /// 同进程里可能有多个世界，混在一起就分不清是谁在造假。
    pub fn with_metrics(mut self, metrics: &std::sync::Arc<wrp_obs::Metrics>) -> Self {
        self.metrics = Some(AuditMetrics {
            valid: metrics.counter("verify.verdict.valid"),
            checkpoint_lies: metrics.counter("verify.verdict.checkpoint_lies"),
            log_unsound: metrics.counter("verify.verdict.log_unsound"),
            evidence_mismatch: metrics.counter("verify.verdict.evidence_mismatch"),
            duration: metrics.histogram("verify.audit.duration_us"),
        });
        self
    }

    /// 审计单个检查点，并按结果计数。
    ///
    /// 只有「审完了」才计数；结构校验失败（版本、创世、区域、高度越界）
    /// 属于**输入不合法**，不是审计结论，混进判定计数会污染「造假率」。
    pub fn audit(&self, log: &EventLog, checkpoint: &Checkpoint) -> Result<Report, AuditError> {
        let started = std::time::Instant::now();
        let result = self.audit_impl(log, checkpoint);
        if let Some(m) = &self.metrics {
            // 耗时为**所有调用**计时，包括结构校验失败的那些：
            // 工作确实发生了。因此 duration.count 会略大于各判定计数之和，
            // 这个差就是「被拒绝的输入」的数量——不是 bug，是刻意分开的。
            m.duration.observe_duration(started.elapsed());
            if let Ok(report) = &result {
                match &report.verdict {
                    Verdict::Valid => m.valid.inc(),
                    Verdict::CheckpointLies { .. } => m.checkpoint_lies.inc(),
                    Verdict::LogUnsound { .. } => m.log_unsound.inc(),
                    Verdict::EvidenceMismatch { .. } => m.evidence_mismatch.inc(),
                }
            }
        }
        result
    }

    /// 审计单个检查点。
    ///
    /// 顺序是刻意的：先做**廉价的**结构校验，再做**昂贵的**重放。
    /// 否则一个畸形检查点就能让验证方白跑一遍全量历史。
    fn audit_impl(&self, log: &EventLog, checkpoint: &Checkpoint) -> Result<Report, AuditError> {
        if checkpoint.version != Checkpoint::VERSION {
            return Err(AuditError::WrongVersion {
                found: checkpoint.version,
                expected: Checkpoint::VERSION,
            });
        }
        if checkpoint.genesis_id != self.genesis_id || log.genesis_id != self.genesis_id {
            return Err(AuditError::GenesisMismatch {
                expected: self.genesis_id,
            });
        }
        if checkpoint.has_world_root() {
            return Err(AuditError::WorldRootOnRegion);
        }
        if checkpoint.region_id != log.region_id {
            return Err(AuditError::RegionMismatch {
                checkpoint: checkpoint.region_id,
                log: log.region_id,
            });
        }

        let last_tick = log.last_tick().unwrap_or(0);
        if checkpoint.height > last_tick {
            return Err(AuditError::HeightBeyondLog {
                height: checkpoint.height,
                last_tick,
            });
        }

        // 证据绑定：检查点承诺的事件根，必须等于这段日志在同一高度的事件根。
        // 不等就意味着「检查点和日志不是同一段历史」，此时不能定罪。
        let log_event_root = log.event_root_until(checkpoint.height);
        if log_event_root != checkpoint.event_root {
            return Ok(Report {
                height: checkpoint.height,
                verdict: Verdict::EvidenceMismatch {
                    checkpoint_event_root: checkpoint.event_root,
                    log_event_root,
                },
            });
        }

        match log.replay(self.kernel, &State::empty(), checkpoint.height) {
            Err(reason) => Ok(Report {
                height: checkpoint.height,
                verdict: Verdict::LogUnsound { reason },
            }),
            Ok(state) => {
                let computed = state.root();
                let verdict = if computed == checkpoint.state_root {
                    Verdict::Valid
                } else {
                    Verdict::CheckpointLies {
                        claimed: checkpoint.state_root,
                        computed,
                    }
                };
                Ok(Report { height: checkpoint.height, verdict })
            }
        }
    }

    pub fn audit_chain(
        &self,
        log: &EventLog,
        chain: &[Checkpoint],
    ) -> Result<Vec<Report>, AuditError> {
        chain.iter().map(|cp| self.audit(log, cp)).collect()
    }

    /// 找到第一个不可信的检查点，以及它之前最后一个可信的高度。
    ///
    /// `chain` 必须按高度升序。链上一旦出现不可信的点，后面的点也不可信——
    /// 因为检查点首尾相接，后面签的是前面那个假的。
    pub fn rollback_point(
        &self,
        log: &EventLog,
        chain: &[Checkpoint],
    ) -> Result<Option<Rollback>, AuditError> {
        let mut trusted_height = None;
        for cp in chain {
            let report = self.audit(log, cp)?;
            if report.verdict.is_valid() {
                trusted_height = Some(cp.height);
            } else {
                return Ok(Some(Rollback {
                    trusted_height,
                    rejected_height: cp.height,
                }));
            }
        }
        Ok(None)
    }
}

/// 可传输的欺诈证据：一个检查点 + 它引用的那段日志。
///
/// 自包含是刻意的：任何拿到这两个字节串的人都能离线复算，
/// 不需要相信提交证据的人，也不需要网络。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub checkpoint: Checkpoint,
    pub log: Vec<u8>,
}

impl Challenge {
    pub fn new(checkpoint: &Checkpoint, log: &EventLog) -> Self {
        Self {
            checkpoint: checkpoint.clone(),
            log: log.encode(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut c = wrp_spec::Canon::new();
        c.blob(&self.checkpoint.canonical_bytes()).blob(&self.log);
        c.finish()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = wrp_spec::Reader::new(bytes);
        let checkpoint = Checkpoint::from_bytes(r.blob(64 * 1024)?)?;
        let log = r.blob(256 * 1024 * 1024)?.to_vec();
        r.finish()?;
        Some(Self { checkpoint, log })
    }

    /// 独立复核：解日志、跑审计。提交者说什么都不影响结论。
    ///
    /// `world` 是**调用方**认定的创世，必须显式传入。
    /// 以前这里用 `self.checkpoint.genesis_id` 建审计器，等于让证据自己声明它属于哪个世界——
    /// 一份为别的世界伪造的证据，会被当成「对我们这个世界有效」，这是自指信任。
    pub fn verify(&self, kernel: &dyn RuleKernel, world: &GenesisId) -> Result<Report, AuditError> {
        if self.checkpoint.genesis_id != *world {
            return Err(AuditError::GenesisMismatch { expected: *world });
        }
        let log = EventLog::decode(&self.log).ok_or(AuditError::LogDecode)?;
        if log.genesis_id != *world {
            return Err(AuditError::GenesisMismatch { expected: *world });
        }
        Auditor::new(*world, kernel).audit(&log, &self.checkpoint)
    }
}

/// 挑战是否还在窗口内。
///
/// 创世里的 `challenge_window_ticks` 就是这个窗口：超过之后历史被视为已最终，
/// 但**已经提交的证据不受窗口限制**——窗口限制的是「何时可以发起」，
/// 不是「已经发生的欺诈可以免于追究」。
pub fn within_challenge_window(now_tick: u64, checkpoint_height: u64, window: u64) -> bool {
    now_tick.saturating_sub(checkpoint_height) <= window
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_kernel::ReferenceKernel;
    use wrp_spec::{CheckpointProof, GenesisSpec};

    fn scenario() -> (EventLog, State, GenesisSpec) {
        let (log, state, _) = EventLog::demo_scenario();
        let spec = GenesisSpec::demo();
        (log, state, spec)
    }

    fn cp_at(log: &EventLog, height: u64, state_root: Hash32, prev: Hash32) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root,
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: prev,
            proof: CheckpointProof::Unsigned,
        }
    }

    fn state_at(log: &EventLog, height: u64) -> State {
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        log.replay(&kernel, &State::empty(), height).unwrap()
    }

    #[test]
    fn honest_checkpoint_passes() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);
        let cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        let report = auditor.audit(&log, &cp).unwrap();
        assert!(report.verdict.is_valid());
        assert!(!report.verdict.is_fraud());
    }

    #[test]
    fn a_wrong_state_root_is_caught_and_names_the_claim() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);

        let mut cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        cp.state_root = [0xaa; 32];
        let report = auditor.audit(&log, &cp).unwrap();
        assert!(report.verdict.is_fraud());
        match report.verdict {
            Verdict::CheckpointLies { claimed, computed } => {
                assert_eq!(claimed, [0xaa; 32]);
                assert_eq!(computed, state.root(), "必须报出真实根，而不是只说错了");
            }
            other => panic!("unexpected verdict {:?}", other),
        }
    }

    #[test]
    fn evidence_from_a_different_history_is_not_fraud() {
        // 拿一段别的历史的日志去指控：event_root 对不上，只能判「证据不成立」
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);

        let mut cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        cp.event_root = [0xbb; 32];
        let report = auditor.audit(&log, &cp).unwrap();
        assert_eq!(report.verdict.label(), "evidence-mismatch");
        assert!(!report.verdict.is_fraud(), "证据不成立时不得定罪");
    }

    #[test]
    fn tampered_log_is_reported_as_unsound_with_a_position() {
        let (mut log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);
        let cp = cp_at(&log, 3, state.root(), [0u8; 32]);

        // 改一个事件的载荷，不动 event_id / 承诺
        log.events[0].payload[0] ^= 0xff;
        let report = auditor.audit(&log, &cp).unwrap();
        assert_eq!(report.verdict.label(), "unsound");
        match report.verdict {
            Verdict::LogUnsound { reason } => match reason {
                ReplayError::ForgedEvent { .. } | ReplayError::Diverged { .. } => {}
                other => panic!("应当定位到具体事件或 tick，实际 {:?}", other),
            },
            other => panic!("unexpected verdict {:?}", other),
        }
    }

    #[test]
    fn chain_rollback_points_at_the_last_trusted_height() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);

        let s1 = state_at(&log, 1);
        let cp1 = cp_at(&log, 1, s1.root(), [0u8; 32]);
        let s2 = state_at(&log, 2);
        let cp2 = cp_at(&log, 2, s2.root(), cp1.hash());
        let mut cp3 = cp_at(&log, 3, state.root(), cp2.hash());
        cp3.state_root = [0x01; 32];

        let chain = vec![cp1, cp2, cp3];
        let rollback = auditor.rollback_point(&log, &chain).unwrap().expect("有坏点");
        assert_eq!(rollback.trusted_height, Some(2));
        assert_eq!(rollback.rejected_height, 3);
    }

    #[test]
    fn a_fully_honest_chain_has_no_rollback_point() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);

        let s1 = state_at(&log, 1);
        let cp1 = cp_at(&log, 1, s1.root(), [0u8; 32]);
        let cp2 = cp_at(&log, 3, state.root(), cp1.hash());
        assert!(auditor.rollback_point(&log, &[cp1, cp2]).unwrap().is_none());
    }

    #[test]
    fn a_checkpoint_above_the_log_cannot_be_judged() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);
        let cp = cp_at(&log, 9, state.root(), [0u8; 32]);
        assert!(matches!(
            auditor.audit(&log, &cp),
            Err(AuditError::HeightBeyondLog { height: 9, .. })
        ));
    }

    #[test]
    fn mismatched_genesis_or_region_is_rejected_before_replay() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let auditor = Auditor::new(log.genesis_id, &kernel);

        let mut cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        cp.region_id = RegionId::from_raw(log.region_id.as_u64() + 1);
        assert!(matches!(
            auditor.audit(&log, &cp),
            Err(AuditError::RegionMismatch { .. })
        ));

        cp.region_id = log.region_id;
        cp.genesis_id = [0x99; 32];
        assert!(matches!(
            auditor.audit(&log, &cp),
            Err(AuditError::GenesisMismatch { .. })
        ));
    }

    #[test]
    fn challenge_roundtrips_and_verifies_independently() {
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);

        let mut cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        cp.state_root = [0x44; 32];
        let challenge = Challenge::new(&cp, &log);

        let decoded = Challenge::decode(&challenge.encode()).expect("decode");
        assert_eq!(decoded, challenge);
        let report = decoded.verify(&kernel, &log.genesis_id).expect("verify");
        assert!(report.verdict.is_fraud(), "证据必须能独立复核出欺诈");
    }

    #[test]
    fn evidence_claiming_another_world_is_rejected() {
        // 证据自己声明 genesis 是不够的：调用方必须用自己的世界去校验。
        let (log, state, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);

        let mut cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        cp.genesis_id = [0x99; 32];
        let challenge = Challenge::new(&cp, &log);

        assert!(
            matches!(
                challenge.verify(&kernel, &log.genesis_id),
                Err(AuditError::GenesisMismatch { .. })
            ),
            "声明别的世界的证据必须被拒，而不是被当成对我们的指控"
        );
    }

    #[test]
    fn challenge_decoder_rejects_trailing_bytes() {
        let (log, state, _) = scenario();
        let cp = cp_at(&log, 3, state.root(), [0u8; 32]);
        let mut bytes = Challenge::new(&cp, &log).encode();
        bytes.push(0);
        assert!(Challenge::decode(&bytes).is_none());
    }

    #[test]
    fn challenge_window_is_closed_after_the_configured_gap() {
        assert!(within_challenge_window(100, 100, 600));
        assert!(within_challenge_window(700, 100, 600));
        assert!(!within_challenge_window(701, 100, 600));
        // 高度在未来（时钟错乱）时不 panic
        assert!(within_challenge_window(0, 100, 600));
    }

    #[test]
    fn audit_metrics_count_by_verdict_not_by_call() {
        let (log, _, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let auditor = Auditor::new(log.genesis_id, &kernel).with_metrics(&metrics);

        let last = log.last_tick().unwrap_or(0);
        let honest = cp_at(&log, last, state_at(&log, last).root(), [0u8; 32]);
        let lying = cp_at(&log, last, [0xde; 32], [0u8; 32]);

        auditor.audit(&log, &honest).expect("honest");
        auditor.audit(&log, &lying).expect("lying");

        let snap = metrics.snapshot();
        assert_eq!(snap.get("verify.verdict.valid"), Some(1));
        assert_eq!(
            snap.get("verify.verdict.checkpoint_lies"),
            Some(1),
            "造假必须单独计数：与「有效」混在一起就看不出造假率"
        );
    }

    #[test]
    fn a_malformed_checkpoint_is_not_counted_as_a_verdict() {
        // 结构校验失败属于输入不合法，不是审计结论。
        // 把它计入判定，会让「造假率」被垃圾输入拉高。
        let (log, _, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let auditor = Auditor::new(log.genesis_id, &kernel).with_metrics(&metrics);

        let mut bad = cp_at(&log, 1, [0u8; 32], [0u8; 32]);
        bad.genesis_id = [0xff; 32];
        assert!(auditor.audit(&log, &bad).is_err());

        let snap = metrics.snapshot();
        assert_eq!(snap.get("verify.verdict.valid"), Some(0));
        assert_eq!(snap.get("verify.verdict.checkpoint_lies"), Some(0));
    }

    #[test]
    fn audit_duration_is_measured_on_every_call_including_rejected_input() {
        let (log, _, _) = scenario();
        let kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let auditor = Auditor::new(log.genesis_id, &kernel).with_metrics(&metrics);

        let last = log.last_tick().unwrap_or(0);
        let honest = cp_at(&log, last, state_at(&log, last).root(), [0u8; 32]);
        auditor.audit(&log, &honest).expect("honest");

        let mut rejected = honest.clone();
        rejected.genesis_id = [0xff; 32];
        assert!(auditor.audit(&log, &rejected).is_err());

        let snap = metrics.snapshot();
        let histogram = snap.histogram("verify.audit.duration_us").expect("直方图必须存在");
        assert_eq!(
            histogram.count, 2,
            "两次调用都要计时：被拒绝的输入同样跑了结构校验，工作确实发生了"
        );
        assert!(histogram.max_us >= 1);
        assert!(histogram.quantile(1.0).expect("q").ge(&1));

        // 判定计数只有 1，与 duration.count 的差 = 被拒绝的输入数。这是刻意分开的。
        assert_eq!(snap.get("verify.verdict.valid"), Some(1));
        assert_eq!(snap.get("verify.verdict.checkpoint_lies"), Some(0));
    }
}
