//! wrp-observer — 把「收到的检查点」变成「处理决定」。
//!
//! ## 为什么需要它
//!
//! `wrp-verify` 能判、`wrp-p2p` 能传，但两者没接起来：节点收到检查点就只是收到，
//! 收到挑战就只是收到。**能送到却没人处理，等于没送。**
//! 这个 crate 是那条缝里的逻辑：订阅到的每个检查点都要过一遍判定，欺诈要留证据。
//!
//! ## 判定到动作
//!
//! | 审计结论 | 观察者的动作 |
//! |---|---|
//! | `Valid` | 推进本地可信高度 |
//! | `CheckpointLies` | 构造 `Challenge`（检查点 + 本地日志）并回滚到可信高度 |
//! | `LogUnsound` | **不指控别人**——是本地日志坏了，报 `CannotJudge` |
//! | `EvidenceMismatch` | 不能定罪，报 `CannotJudge` |
//!
//! 这张表是全部要点：**本地日志坏了却去指控运营者，等于用坏尺子量别人。**
//!
//! ## 幂等与单调
//!
//! 同一个高度只判一次；低于已判高度的检查点直接忽略（历史不可倒退）。
//! 没有这两条，一个反复广播旧检查点的节点会让观察者反复审计同一段历史——
//! 既是浪费，也会把「已确认」的历史重新打开。
//!
//! ## 边界
//!
//! - 观察者**必须持有日志**才能审计。没有日志只能验签名，不能验内容。
//! - 只处理单个区域。跨区域/世界检查点不在本层判定。
//! - 不做证据去重（同一欺诈被多人广播会重复产出证据），去重属于网络层。

use std::collections::BTreeMap;

use wrp_kernel::RuleKernel;
use wrp_log::EventLog;
use wrp_spec::{Checkpoint, GenesisId, RegionId};
use wrp_verify::{Auditor, Challenge, Report, Rollback, Verdict};

/// 观察者对一条检查点的处理结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// 检查点忠实于本地日志；`trusted_height` 已推进。
    Valid { height: u64, trusted_height: u64 },
    /// 抓到一个假检查点。`evidence` 可广播，`rollback` 说明该退到哪。
    ///
    /// 证据装日志，尺寸远大于其他变体，因此装箱：观察者高频判定，
    /// 不该让每个 `Valid` 都背上一个日志大小的栈开销。
    Fraud {
        height: u64,
        evidence: Box<Challenge>,
        rollback: Rollback,
    },
    /// 不关我们的事，或已经处理过。
    Ignored { reason: IgnoreReason },
    /// 判不了。**注意：这不是「对方无罪」，也不是「对方有罪」。**
    CannotJudge { reason: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoreReason {
    /// 别的世界。
    ForeignWorld,
    /// 别的区域。
    ForeignRegion,
    /// 高度不高于已判定过的最高高度。
    Stale,
    /// 这个高度已经判过了。
    AlreadyJudged,
}

impl std::fmt::Display for IgnoreReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::ForeignWorld => "foreign world",
            Self::ForeignRegion => "foreign region",
            Self::Stale => "stale height",
            Self::AlreadyJudged => "height already judged",
        };
        f.write_str(s)
    }
}

/// 观察者：持有本地日志与规则，对收到的检查点逐条判定。
pub struct Observer<'a> {
    genesis_id: GenesisId,
    region_id: RegionId,
    kernel: &'a dyn RuleKernel,
    log: EventLog,
    /// 已判定过的最高高度。低于它的检查点一律忽略。
    judged_height: Option<u64>,
    /// 最后一个通过审计的高度。
    trusted_height: Option<u64>,
    /// 已判定的具体高度（防重复审计）。
    judged: BTreeMap<u64, ()>,
    /// 打点注册表。观察者是**生产里的审计路径**，不接的话
    /// 指标里永远只有演示跑出来的那几个数。
    metrics: Option<std::sync::Arc<wrp_obs::Metrics>>,
}

impl<'a> Observer<'a> {
    /// `kernel` 的创世必须与 `log` 一致；不一致直接 panic 是错的，
    /// 因此返回 `None`，由调用方决定怎么处理配置错误。
    pub fn new(kernel: &'a dyn RuleKernel, log: EventLog) -> Option<Self> {
        if kernel.genesis_id() != log.genesis_id {
            return None;
        }
        Some(Self {
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            kernel,
            log,
            judged_height: None,
            trusted_height: None,
            judged: BTreeMap::new(),
            metrics: None,
        })
    }

    /// 挂载指标注册表。显式注入，与其它子系统一致。
    pub fn attach_metrics(&mut self, metrics: &std::sync::Arc<wrp_obs::Metrics>) {
        self.metrics = Some(metrics.clone());
    }

    pub fn trusted_height(&self) -> Option<u64> {
        self.trusted_height
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.genesis_id
    }

    /// 处理一条收到的检查点。
    pub fn observe(&mut self, checkpoint: &Checkpoint) -> Observation {
        if checkpoint.genesis_id != self.genesis_id {
            return Observation::Ignored { reason: IgnoreReason::ForeignWorld };
        }
        if checkpoint.region_id != self.region_id {
            return Observation::Ignored { reason: IgnoreReason::ForeignRegion };
        }
        if let Some(judged) = self.judged_height {
            if checkpoint.height <= judged {
                let reason = if self.judged.contains_key(&checkpoint.height) {
                    IgnoreReason::AlreadyJudged
                } else {
                    IgnoreReason::Stale
                };
                return Observation::Ignored { reason };
            }
        }

        let mut auditor = Auditor::new(self.genesis_id, self.kernel);
        if let Some(metrics) = &self.metrics {
            auditor = auditor.with_metrics(metrics);
        }
        let report = match auditor.audit(&self.log, checkpoint) {
            Ok(r) => r,
            // 结构不合法（版本/越界等）：不是我们能判的事，也不算欺诈。
            Err(_) => return Observation::CannotJudge { reason: "audit rejected the checkpoint" },
        };

        self.judged.insert(checkpoint.height, ());
        self.judged_height = Some(checkpoint.height);

        match report {
            Report { height, verdict: Verdict::Valid } => {
                self.trusted_height = Some(height);
                Observation::Valid { height, trusted_height: height }
            }
            Report { height, verdict: Verdict::CheckpointLies { .. } } => {
                // 证据自包含：检查点 + 我们手里的日志。
                let evidence = Challenge::new(checkpoint, &self.log);
                Observation::Fraud {
                    height,
                    evidence: Box::new(evidence),
                    rollback: Rollback {
                        trusted_height: self.trusted_height,
                        rejected_height: height,
                    },
                }
            }
            // 本地日志坏了：尺子坏了不能去量别人。
            Report { verdict: Verdict::LogUnsound { .. }, .. } => {
                Observation::CannotJudge { reason: "local log is unsound" }
            }
            // 证据与检查点不是同一段历史：不能定罪。
            Report { verdict: Verdict::EvidenceMismatch { .. }, .. } => {
                Observation::CannotJudge { reason: "evidence does not match this history" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_kernel::{ReferenceKernel, State};
    use wrp_spec::{CheckpointProof, Hash32};

    fn setup() -> (EventLog, State, ReferenceKernel) {
        let (log, state, kernel) = EventLog::demo_scenario();
        (log, state, kernel)
    }

    fn cp(log: &EventLog, height: u64, root: Hash32, prev: Hash32) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root: root,
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: prev,
            proof: CheckpointProof::Unsigned,
        }
    }

    fn state_at(log: &EventLog, kernel: &dyn RuleKernel, h: u64) -> State {
        log.replay(kernel, &State::empty(), h).expect("replay")
    }

    #[test]
    fn honest_checkpoints_advance_trust() {
        let (log, state, kernel) = setup();
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");
        let s1 = state_at(&log, &kernel, 1);
        let c1 = cp(&log, 1, s1.root(), [0u8; 32]);
        assert!(matches!(obs.observe(&c1), Observation::Valid { trusted_height: 1, .. }));

        let c3 = cp(&log, 3, state.root(), c1.hash());
        assert!(matches!(obs.observe(&c3), Observation::Valid { trusted_height: 3, .. }));
        assert_eq!(obs.trusted_height(), Some(3));
    }

    #[test]
    fn a_lying_checkpoint_produces_evidence_and_a_rollback_point() {
        let (log, state, kernel) = setup();
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");
        let s1 = state_at(&log, &kernel, 1);
        let c1 = cp(&log, 1, s1.root(), [0u8; 32]);
        obs.observe(&c1);

        let mut bad = cp(&log, 3, state.root(), c1.hash());
        bad.state_root = [0xaa; 32];
        match obs.observe(&bad) {
            Observation::Fraud { height, evidence, rollback } => {
                assert_eq!(height, 3);
                assert_eq!(rollback.trusted_height, Some(1), "必须退回最后一个可信高度");
                assert_eq!(rollback.rejected_height, 3);
                // 证据能独立复核出欺诈（且绑定我们的世界）
                let report = evidence.verify(&kernel, &log.genesis_id).expect("verify");
                assert!(report.verdict.is_fraud());
            }
            other => panic!("unexpected observation {:?}", other),
        }
    }

    #[test]
    fn a_broken_local_log_never_accuses_the_operator() {
        let (mut log, state, kernel) = setup();
        // 先改坏本地日志
        log.events[0].payload[0] ^= 0xff;
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");

        let c3 = cp(&log, 3, state.root(), [0u8; 32]);
        assert!(
            matches!(obs.observe(&c3), Observation::CannotJudge { reason } if reason.contains("log")),
            "本地日志坏了只能判不了，不能指控"
        );
        assert_eq!(obs.trusted_height(), None);
    }

    #[test]
    fn foreign_worlds_and_regions_are_ignored() {
        let (log, state, kernel) = setup();
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");

        let mut other_world = cp(&log, 3, state.root(), [0u8; 32]);
        other_world.genesis_id = [0x99; 32];
        assert!(matches!(
            obs.observe(&other_world),
            Observation::Ignored { reason: IgnoreReason::ForeignWorld }
        ));

        let mut other_region = cp(&log, 3, state.root(), [0u8; 32]);
        other_region.region_id = RegionId::from_raw(log.region_id.as_u64() + 1);
        assert!(matches!(
            obs.observe(&other_region),
            Observation::Ignored { reason: IgnoreReason::ForeignRegion }
        ));
        assert_eq!(obs.trusted_height(), None);
    }

    #[test]
    fn the_same_height_is_never_judged_twice() {
        let (log, state, kernel) = setup();
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");
        let c3 = cp(&log, 3, state.root(), [0u8; 32]);
        obs.observe(&c3);
        assert!(matches!(
            obs.observe(&c3),
            Observation::Ignored { reason: IgnoreReason::AlreadyJudged }
        ));

        // 更低的也忽略：历史不可倒退
        let s1 = state_at(&log, &kernel, 1);
        let c1 = cp(&log, 1, s1.root(), [0u8; 32]);
        assert!(matches!(
            obs.observe(&c1),
            Observation::Ignored { reason: IgnoreReason::Stale }
        ));
    }

    #[test]
    fn mismatched_kernel_and_log_are_refused_at_construction() {
        let (log, _, _) = setup();
        let other = ReferenceKernel::new([0x77; 32], 1_000_000);
        assert!(Observer::new(&other, log).is_none());
    }

    #[test]
    fn the_observer_counts_verdicts_because_it_is_the_production_audit_path() {
        // 观察者才是生产里真正跑审计的地方。不接打点的话，
        // 指标里永远只有演示脚本跑出来的数，线上造假一次也不会被计到。
        let (log, state, kernel) = setup();
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let mut obs = Observer::new(&kernel, log.clone()).expect("observer");
        obs.attach_metrics(&metrics);

        let s1 = state_at(&log, &kernel, 1);
        let c1 = cp(&log, 1, s1.root(), [0u8; 32]);
        obs.observe(&c1);

        let mut bad = cp(&log, 3, state.root(), c1.hash());
        bad.state_root = [0xaa; 32];
        let _ = obs.observe(&bad);

        let snap = metrics.snapshot();
        assert_eq!(snap.get("verify.verdict.valid"), Some(1));
        assert_eq!(
            snap.get("verify.verdict.checkpoint_lies"),
            Some(1),
            "观察者必须把判出的造假计入指标"
        );
    }
}
