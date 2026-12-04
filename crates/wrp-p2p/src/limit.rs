//! 入站配额：按对端 + 全局两级的窗口计数。
//!
//! ## 为什么在解码之前计数
//!
//! 刷屏攻击的成本几乎全在**解码与审计**上，不在收字节上。若先解码再判配额，
//! 攻击者已经让我们付过一次 CPU。所以这一层在 `wire::decode` 之前，只读
//! `message.data.len()`。
//!
//! ## 为什么裁决要能脱离网络被测
//!
//! 时间由调用方注入（`now`），因此同一串 (peer, bytes, now) 的判定结果是确定的。
//! 否则「配额生效」只能靠在真实网络上卡时序来证明，那既不稳也证明不了边界。
//!
//! ## 三级裁决
//!
//! | 裁决 | 含义 |
//! |---|---|
//! | `Allow` | 放行 |
//! | `Drop` | 本条丢弃，连接保留 |
//! | `DropAndDisconnect` | 连续多个窗口超限，断连 |
//!
//! 断连是**升级动作**，不是默认动作：偶发一次突发（重传、mesh 重排）不该断连，
//! 但一直超限的对端留着就是持续消耗。

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// 配额参数。
#[derive(Clone, Copy, Debug)]
pub struct RateLimits {
    /// 统计窗口长度。窗口是**固定窗口**（不是滑动），边界处最多放过 2 倍瞬时量。
    pub window: Duration,
    /// 单对端每窗口消息条数上限。
    pub max_messages_per_peer: u32,
    /// 单对端每窗口字节上限。
    pub max_bytes_per_peer: u32,
    /// 全部对端每窗口消息条数上限（内存保护）。
    pub max_messages_total: u32,
    /// 全部对端每窗口字节上限（内存保护）。
    pub max_bytes_total: u32,
    /// 连续多少个窗口超限后断连。
    pub strikes_before_disconnect: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(1),
            max_messages_per_peer: 64,
            max_bytes_per_peer: 4 * 1024 * 1024,
            max_messages_total: 512,
            max_bytes_total: 32 * 1024 * 1024,
            strikes_before_disconnect: 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    PeerMessages,
    PeerBytes,
    TotalMessages,
    TotalBytes,
}

impl DropReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PeerMessages => "peer message quota",
            Self::PeerBytes => "peer byte quota",
            Self::TotalMessages => "global message quota",
            Self::TotalBytes => "global byte quota",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Drop(DropReason),
    DropAndDisconnect(DropReason),
}

impl Verdict {
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    messages: u32,
    bytes: u32,
    /// 本窗口内被丢弃的条数。用于「干净窗口清零 strikes」。
    dropped: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct PeerBucket {
    counts: Counts,
    /// 连续超限窗口数。
    strikes: u32,
}

/// 有状态的配额判定器。
#[derive(Debug)]
pub struct FloodGuard {
    limits: RateLimits,
    window_start: Option<Instant>,
    peers: HashMap<PeerId, PeerBucket>,
    total: Counts,
    /// 累计丢弃条数，供观测用。不是判定依据。
    dropped_total: u64,
}

impl FloodGuard {
    pub fn new(limits: RateLimits) -> Self {
        Self {
            limits,
            window_start: None,
            peers: HashMap::new(),
            total: Counts::default(),
            dropped_total: 0,
        }
    }

    pub fn limits(&self) -> RateLimits {
        self.limits
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// 判定一条入站消息。`bytes` 应是未解码的线上长度。
    pub fn record(&mut self, peer: PeerId, bytes: usize, now: Instant) -> Verdict {
        self.roll(now);

        let bytes = bytes.min(u32::MAX as usize) as u32;
        let bucket = self.peers.entry(peer).or_default();

        // 先判全局，再判单对端：全局超限时**所有人**一起被限，
        // 这是内存保护，不能因为「不是他一个人的错」就放行。
        let reason = if self.total.messages >= self.limits.max_messages_total {
            Some(DropReason::TotalMessages)
        } else if self.total.bytes.saturating_add(bytes) > self.limits.max_bytes_total {
            Some(DropReason::TotalBytes)
        } else if bucket.counts.messages >= self.limits.max_messages_per_peer {
            Some(DropReason::PeerMessages)
        } else if bucket.counts.bytes.saturating_add(bytes) > self.limits.max_bytes_per_peer {
            Some(DropReason::PeerBytes)
        } else {
            None
        };

        // 无论放行还是丢弃，都计入窗口用量：否则「丢掉的」不占额度，
        // 攻击者只要保持在配额线上就能无限次触发判定路径本身。
        self.total.messages = self.total.messages.saturating_add(1);
        self.total.bytes = self.total.bytes.saturating_add(bytes);
        bucket.counts.messages = bucket.counts.messages.saturating_add(1);
        bucket.counts.bytes = bucket.counts.bytes.saturating_add(bytes);

        let Some(reason) = reason else {
            return Verdict::Allow;
        };

        self.total.dropped = self.total.dropped.saturating_add(1);
        bucket.counts.dropped = bucket.counts.dropped.saturating_add(1);
        self.dropped_total = self.dropped_total.saturating_add(1);

        // `strikes` 记的是「已经过去的连续超限**窗口**数」，不是丢弃条数。
        // 按条数累计会让一次突发（哪怕是合法重传）直接断连——惩罚的是速率，不是总量。
        if bucket.strikes.saturating_add(1) >= self.limits.strikes_before_disconnect {
            Verdict::DropAndDisconnect(reason)
        } else {
            Verdict::Drop(reason)
        }
    }

    /// 滚动窗口。`now` 早于窗口起点（时钟回退）时不滚动：宁可少放行也不清账。
    fn roll(&mut self, now: Instant) {
        let Some(start) = self.window_start else {
            self.window_start = Some(now);
            return;
        };
        if now.saturating_duration_since(start) < self.limits.window {
            return;
        }
        for bucket in self.peers.values_mut() {
            // 窗口结算：超限的窗口累加一次 strike，干净窗口清零。
            // 否则一次历史超限会在很久以后仍然触发断连，变成永久惩罚。
            if bucket.counts.dropped > 0 {
                bucket.strikes = bucket.strikes.saturating_add(1);
            } else {
                bucket.strikes = 0;
            }
            bucket.counts = Counts::default();
        }
        self.total = Counts::default();
        self.window_start = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> PeerId {
        // 用合法 ed25519 公钥造稳定 PeerId，避免依赖随机值。
        let mut key = [0u8; 32];
        key[0] = byte;
        let kp = libp2p::identity::Keypair::ed25519_from_bytes(key).expect("key");
        kp.public().to_peer_id()
    }

    fn tight() -> RateLimits {
        RateLimits {
            window: Duration::from_secs(1),
            max_messages_per_peer: 3,
            max_bytes_per_peer: 100,
            max_messages_total: 100,
            max_bytes_total: 10_000,
            strikes_before_disconnect: 3,
        }
    }

    #[test]
    fn allows_up_to_the_peer_message_quota_then_drops() {
        let mut g = FloodGuard::new(tight());
        let p = peer(1);
        let t0 = Instant::now();

        for i in 0..3 {
            assert_eq!(g.record(p, 10, t0), Verdict::Allow, "第 {} 条应放行", i);
        }
        assert_eq!(
            g.record(p, 10, t0),
            Verdict::Drop(DropReason::PeerMessages),
            "超出单对端条数必须丢弃"
        );
    }

    #[test]
    fn peer_byte_quota_is_independent_of_message_count() {
        let mut limits = tight();
        limits.max_messages_per_peer = 100;
        let mut g = FloodGuard::new(limits);
        let p = peer(2);
        let t0 = Instant::now();

        assert_eq!(g.record(p, 60, t0), Verdict::Allow);
        assert_eq!(
            g.record(p, 60, t0),
            Verdict::Drop(DropReason::PeerBytes),
            "字节超限必须独立生效"
        );
    }

    #[test]
    fn global_quota_limits_everyone_not_only_the_offender() {
        let mut limits = tight();
        limits.max_messages_per_peer = 1000;
        limits.max_messages_total = 4;
        let mut g = FloodGuard::new(limits);
        let (a, b) = (peer(3), peer(4));
        let t0 = Instant::now();

        for _ in 0..4 {
            assert!(g.record(a, 1, t0).is_allowed());
        }
        // 全局已满：另一个对端也被限。内存保护优先于「公平」。
        assert_eq!(
            g.record(b, 1, t0),
            Verdict::Drop(DropReason::TotalMessages),
            "全局配额必须对所有对端生效"
        );
    }

    #[test]
    fn quota_resets_on_the_next_window() {
        let mut g = FloodGuard::new(tight());
        let p = peer(5);
        let t0 = Instant::now();

        for _ in 0..3 {
            let _ = g.record(p, 10, t0);
        }
        assert!(!g.record(p, 10, t0).is_allowed());

        // 窗口滚过：额度恢复，且这一条不是断连
        assert_eq!(
            g.record(p, 10, t0 + Duration::from_secs(1)),
            Verdict::Allow,
            "新窗口必须恢复额度"
        );
    }

    #[test]
    fn repeated_abuse_in_consecutive_windows_escalates_to_disconnect() {
        let mut g = FloodGuard::new(tight());
        let p = peer(6);
        let t0 = Instant::now();

        let mut disconnect_at = None;
        for w in 0..3u64 {
            let at = t0 + Duration::from_secs(w);
            for _ in 0..4 {
                if let Verdict::DropAndDisconnect(_) = g.record(p, 10, at) {
                    disconnect_at = Some(w);
                }
            }
        }
        assert_eq!(disconnect_at, Some(2), "第三个连续超限窗口才断连，不能一超就断");
    }

    #[test]
    fn a_single_burst_inside_one_window_never_disconnects() {
        // 一次瞬时突发（合法重传、mesh 重排）可能丢掉几十条，
        // 但它只发生在**一个**窗口里，不该因此断连。惩罚的是持续的速率，不是总量。
        let mut g = FloodGuard::new(tight());
        let p = peer(11);
        let t0 = Instant::now();

        for _ in 0..200 {
            let v = g.record(p, 10, t0);
            assert!(
                !matches!(v, Verdict::DropAndDisconnect(_)),
                "同一窗口内无论丢多少条都不该断连"
            );
        }
        assert!(g.dropped_total() > 190, "确实发生了大量丢弃");
    }

    #[test]
    fn a_clean_window_clears_strikes() {        let mut g = FloodGuard::new(tight());
        let p = peer(7);
        let t0 = Instant::now();

        // 两个窗口超限
        for w in 0..2u64 {
            let at = t0 + Duration::from_secs(w);
            for _ in 0..4 {
                let _ = g.record(p, 10, at);
            }
        }
        // 一个窗口完全干净
        let clean = t0 + Duration::from_secs(2);
        for _ in 0..2 {
            assert!(g.record(p, 10, clean).is_allowed());
        }
        // 再一次超限不该直接断连：strikes 已被干净窗口清零
        let next = t0 + Duration::from_secs(3);
        for _ in 0..4 {
            let v = g.record(p, 10, next);
            assert!(
                !matches!(v, Verdict::DropAndDisconnect(_)),
                "干净窗口过后不应立刻断连"
            );
        }
    }

    #[test]
    fn one_peer_flooding_does_not_spend_another_peers_budget() {
        let mut limits = tight();
        limits.max_messages_total = 1000;
        limits.max_bytes_total = 100_000;
        let mut g = FloodGuard::new(limits);
        let (attacker, honest) = (peer(8), peer(9));
        let t0 = Instant::now();

        for _ in 0..50 {
            let _ = g.record(attacker, 10, t0);
        }
        assert!(
            g.record(honest, 10, t0).is_allowed(),
            "刷屏者不能花掉别人的配额——否则配额本身就是饿死工具"
        );
    }

    #[test]
    fn clock_going_backwards_does_not_reset_the_window() {
        let mut g = FloodGuard::new(tight());
        let p = peer(10);
        let t0 = Instant::now();

        for _ in 0..3 {
            let _ = g.record(p, 10, t0);
        }
        assert!(
            !g.record(p, 10, t0 - Duration::from_secs(5)).is_allowed(),
            "时间回退不能清空账本"
        );
    }
}
