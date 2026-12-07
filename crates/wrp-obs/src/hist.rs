//! 固定桶边界的延迟直方图。
//!
//! ## 为什么是固定桶，不是动态分位
//!
//! 动态分位（t-digest / HDR）能给出更准的分位数，但代价是**不可逐字节 diff**：
//! 两个节点各自压缩出的结构不同，导出的数字也就没法直接比对。
//! 这个项目的所有比对都建立在「同样的输入产出同样的字节」上，指标也不例外。
//!
//! 固定桶还有一个好处：桶边界是**全网统一的常量**，不是每个直方图各自配置。
//! 各配一套边界的话，两台机器的导出长得不一样，看板第一件事就是拼不起来。
//!
//! ## 分位数是**桶上界**，不是精确值
//!
//! 从桶计数能算出的只是「第 q 分位落在哪个桶里」。这里返回该桶的上界，
//! 因此**系统性偏高**，最多高一个桶宽。这一点必须写在文档里、也写在测试里，
//! 否则会有人把它当成精确 p99 去对 SLA。
//!
//! 要更准只有两条路：加桶（内存线性涨）或换动态分位（失去可比性）。
//! 当前阶段选「可比 + 有上界」，不选「精确但不可比」。
//!
//! ## 单位
//!
//! 一律**微秒**。纳秒在 tick 级测量里噪声太大，毫秒又把 95µs 这种值抹成 0。
//! 桶边界同样是微秒，导出键名带 `_us` 后缀，避免读的人猜单位。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// 桶上界（微秒，含）。最后还有一个溢出桶（> 最大值）。
///
/// 覆盖 50µs 到 5s：下端够量 tick step（实测 95µs @200 实体），
/// 上端够量一次全量审计（上万实体重放）。边界按 2~2.5 倍递增，
/// 使得相对误差最大约 1.5 倍，而不是固定绝对值——延迟本来就更适合按比例看。
pub const LATENCY_BUCKETS_US: &[u64] = &[
    50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 2_500_000, 5_000_000,
];

pub(crate) struct HistInner {
    /// 长度 = 桶数 + 1（最后一格是溢出）。
    buckets: Vec<AtomicU64>,
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl HistInner {
    pub(crate) fn new() -> Self {
        Self {
            buckets: (0..LATENCY_BUCKETS_US.len() + 1).map(|_| AtomicU64::new(0)).collect(),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }
}

/// 直方图句柄。与 [`crate::Counter`] 一样，构造期取一次并缓存。
#[derive(Clone)]
pub struct Histogram {
    name: &'static str,
    inner: Arc<HistInner>,
}

impl Histogram {
    pub(crate) fn new(name: &'static str, inner: Arc<HistInner>) -> Self {
        Self { name, inner }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// 记录一次观测。上界是**含**的：`v == 250` 落进 `le250` 这一格。
    pub fn observe_micros(&self, micros: u64) {
        let index = LATENCY_BUCKETS_US
            .iter()
            .position(|bound| micros <= *bound)
            .unwrap_or(LATENCY_BUCKETS_US.len());
        self.inner.buckets[index].fetch_add(1, Ordering::Relaxed);
        self.inner.count.fetch_add(1, Ordering::Relaxed);
        self.inner.sum_us.fetch_add(micros, Ordering::Relaxed);
        self.inner.max_us.fetch_max(micros, Ordering::Relaxed);
    }

    /// 记录一段耗时。亚微秒的观测会记为 1µs 而不是 0——
    /// 0 会让「count 与 sum 都是 0」和「没观测过」难以区分。
    pub fn observe_duration(&self, elapsed: Duration) {
        let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.observe_micros(micros.max(1));
    }

    pub fn sample(&self) -> HistogramSample {
        let buckets = LATENCY_BUCKETS_US
            .iter()
            .enumerate()
            .map(|(i, bound)| (Some(*bound), self.inner.buckets[i].load(Ordering::Relaxed)))
            .chain(std::iter::once((
                None,
                self.inner.buckets[LATENCY_BUCKETS_US.len()].load(Ordering::Relaxed),
            )))
            .collect();
        HistogramSample {
            name: self.name,
            buckets,
            count: self.inner.count.load(Ordering::Relaxed),
            sum_us: self.inner.sum_us.load(Ordering::Relaxed),
            max_us: self.inner.max_us.load(Ordering::Relaxed),
        }
    }
}

/// 某一时刻的直方图快照。桶计数是**非累计**的（真值），导出时才转累计。
///
/// 内部存非累计是为了让「各桶之和 == 总观测数」这条守恒关系一眼可查；
/// 导出的 `le` 语义是累计的，因为那是分位数计算需要的形状。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistogramSample {
    pub name: &'static str,
    /// `(上界 µs, 计数)`；最后一项上界为 `None`，表示溢出桶。
    pub buckets: Vec<(Option<u64>, u64)>,
    pub count: u64,
    pub sum_us: u64,
    pub max_us: u64,
}

impl HistogramSample {
    /// 累计计数（`le` 语义）。单调不减，最后一项等于 `count`。
    pub fn cumulative(&self) -> Vec<(Option<u64>, u64)> {
        let mut running = 0u64;
        self.buckets
            .iter()
            .map(|(bound, count)| {
                running += *count;
                (*bound, running)
            })
            .collect()
    }

    /// 第 `q` 分位的**桶上界**（微秒）。`q` 取 `(0, 1]`。
    ///
    /// 结果系统性偏高，最多高一个桶宽——从桶计数里只能知道落在哪一格。
    /// 溢出桶里的观测返回 `max_us` 作为下界意义上的回答（实际可能更大），
    /// 这也是为什么它必须被标注为「上界估计」而不是实测值。
    pub fn quantile(&self, q: f64) -> Option<u64> {
        if self.count == 0 || !(q > 0.0 && q <= 1.0) {
            return None;
        }
        let target = (q * self.count as f64).ceil().max(1.0) as u64;
        for (bound, running) in self.cumulative() {
            if running >= target {
                return match bound {
                    Some(bound) => Some(bound),
                    // 溢出桶：只能给已观测到的最大值，并明确它不封顶。
                    None => Some(self.max_us),
                };
            }
        }
        Some(self.max_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Metrics;

    fn registry() -> (Metrics, Histogram) {
        let metrics = Metrics::new();
        let histogram = metrics.histogram("test.latency_us");
        (metrics, histogram)
    }

    #[test]
    fn bucket_bounds_are_strictly_increasing() {
        // 边界乱序会让 position() 的「第一个够大的桶」变成随机的，
        // 观测被记到错误的桶里，而且没有任何报错。
        let mut previous = 0u64;
        for bound in LATENCY_BUCKETS_US {
            assert!(*bound > previous, "桶边界必须严格递增，{} 之后是 {}", previous, bound);
            previous = *bound;
        }
        assert!(LATENCY_BUCKETS_US.len() >= 8, "桶太少，分位数会粗到没用");
    }

    #[test]
    fn observations_land_in_the_inclusive_bucket() {
        let (_m, h) = registry();
        h.observe_micros(50); // 恰好等于边界 → 第一桶
        h.observe_micros(51); // 刚超过 → 第二桶
        h.observe_micros(100); // 恰好等于第二桶边界

        let sample = h.sample();
        assert_eq!(sample.buckets[0], (Some(50), 1));
        assert_eq!(sample.buckets[1], (Some(100), 2));
        assert_eq!(sample.count, 3);
    }

    #[test]
    fn counts_are_conserved_across_buckets() {
        let (_m, h) = registry();
        for value in [1u64, 49, 50, 120, 900, 12_000, 8_000_000] {
            h.observe_micros(value);
        }
        let sample = h.sample();
        let total: u64 = sample.buckets.iter().map(|(_, count)| count).sum();
        assert_eq!(
            total, sample.count,
            "各桶之和必须等于总观测数，否则说明有观测被吃掉"
        );
        assert_eq!(sample.max_us, 8_000_000);
        assert_eq!(sample.sum_us, 1 + 49 + 50 + 120 + 900 + 12_000 + 8_000_000);
    }

    #[test]
    fn the_overflow_bucket_catches_anything_above_the_last_bound() {
        let (_m, h) = registry();
        h.observe_micros(LATENCY_BUCKETS_US[LATENCY_BUCKETS_US.len() - 1] + 1);
        let sample = h.sample();
        let (bound, count) = *sample.buckets.last().expect("overflow bucket");
        assert_eq!(bound, None, "最后一格必须是溢出桶");
        assert_eq!(count, 1);
        assert_eq!(sample.cumulative().last().expect("cum").1, 1);
    }

    #[test]
    fn cumulative_is_monotone_and_ends_at_count() {
        let (_m, h) = registry();
        for value in [10u64, 300, 300, 40_000] {
            h.observe_micros(value);
        }
        let cumulative = h.sample().cumulative();
        let mut previous = 0;
        for (_, running) in &cumulative {
            assert!(*running >= previous, "累计计数不能下降");
            previous = *running;
        }
        assert_eq!(previous, 4);
    }

    #[test]
    fn quantile_returns_the_bucket_upper_bound_not_the_exact_value() {
        let (_m, h) = registry();
        // 全部落在 (100, 250] 这一桶里，真实值都是 126
        for _ in 0..100 {
            h.observe_micros(126);
        }
        let sample = h.sample();
        assert_eq!(sample.quantile(0.5), Some(250), "分位数只能给到桶上界");
        assert_eq!(sample.quantile(0.99), Some(250));
        // 诚实边界：它比真实值高，这正是必须在文档里写清的原因
        assert!(sample.quantile(0.5).expect("q") >= 126);
    }

    #[test]
    fn quantile_is_exact_when_the_distribution_is_single_valued_on_a_bound() {
        let (_m, h) = registry();
        for _ in 0..10 {
            h.observe_micros(1_000);
        }
        assert_eq!(h.sample().quantile(1.0), Some(1_000));
    }

    #[test]
    fn quantile_of_an_empty_histogram_is_none() {
        let (_m, h) = registry();
        assert_eq!(h.sample().quantile(0.5), None, "没观测过就不能报分位数");
        assert_eq!(h.sample().count, 0);
    }

    #[test]
    fn a_quantile_outside_zero_to_one_is_rejected() {
        let (_m, h) = registry();
        h.observe_micros(10);
        assert_eq!(h.sample().quantile(0.0), None);
        assert_eq!(h.sample().quantile(1.5), None);
    }

    #[test]
    fn sub_microsecond_observations_are_recorded_as_one_microsecond() {
        // 记成 0 的话，「观测过但极快」与「从未观测」会撞在一起。
        let (_m, h) = registry();
        h.observe_duration(Duration::from_nanos(1));
        let sample = h.sample();
        assert_eq!(sample.count, 1);
        assert_eq!(sample.sum_us, 1);
        assert!(sample.quantile(1.0).expect("q") >= 1);
    }

    #[test]
    fn histograms_show_up_in_the_snapshot_text() {
        let metrics = Metrics::new();
        let h = metrics.histogram("verify.audit.duration_us");
        h.observe_micros(120);
        h.observe_micros(9_000);

        let text = metrics.snapshot().to_text();
        assert!(text.contains("verify.audit.duration_us.le100 0"), "{}", text);
        assert!(text.contains("verify.audit.duration_us.le250 1"), "{}", text);
        assert!(text.contains("verify.audit.duration_us.count 2"), "{}", text);
        assert!(text.contains("verify.audit.duration_us.sum_us 9120"), "{}", text);
        assert!(text.contains("verify.audit.duration_us.max_us 9000"), "{}", text);
        // 导出必须整体有序，否则 diff 全是噪声
        let lines: Vec<&str> = text.lines().collect();
        let mut sorted = lines.clone();
        sorted.sort();
        assert_eq!(lines, sorted);
    }

    #[test]
    fn a_snapshot_taken_twice_reflects_only_what_happened_between() {
        let (_m, h) = registry();
        h.observe_micros(100);
        let first = h.sample().count;
        h.observe_micros(200);
        assert_eq!(h.sample().count, first + 1);
        assert_eq!(first, 1);
    }
}
