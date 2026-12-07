//! wrp-obs — 进程内指标注册表与确定性文本导出。
//!
//! ## 为什么没有全局单例
//!
//! 这是本模块唯一重要的设计决定。很多指标库提供「装一个全局 recorder，到处打点」，
//! 在这里是错的，理由具体：
//!
//! 1. **一个进程里会跑多个节点**。`wrp-p2p` 的双节点测试就是同进程两个 [`Node`]，
//!    全局计数器会把两个节点的丢弃数加在一起，测试与运维都会读到假数字。
//! 2. **全局状态让测试互相污染**。并行测试共享一个计数器，断言只能写「大于 0」，
//!    写不了确切值——那就等于没验证。
//! 3. **库不该偷偷装全局钩子**。外部世界（`examples/settlement`）只依赖 `wrp-sdk`，
//!    它不应该被框架塞进一个看不见的 recorder。
//!
//! 所以 [`Metrics`] 是一个**值**，由调用方创建、用 `Arc` 共享、显式注入。
//! 谁想要指标谁就传进去——依赖是看得见的。
//!
//! ## 指标名必须稳定且有限
//!
//! 名字是 `&'static str`，不是 `String`。这不是洁癖：把 peer id、区域号拼进指标名
//! 会造成**基数爆炸**（一个节点几万个 peer，就是几万个时间序列），监控系统会先垮，
//! 而不是先报警。需要按 peer/区域细分时，正确做法是导出事件日志或采样，
//! 而不是给每个实体建一个计数器。
//!
//! ## 导出是确定性的
//!
//! 快照按名字排序，导出逐字节稳定——两次同样的运行应当产出同样的文本，
//! 否则 diff 和「前后对比」都做不了。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub mod hist;
pub use hist::{Histogram, HistogramSample, LATENCY_BUCKETS_US};

/// 指标注册表。用 `Arc` 共享，显式注入到需要打点的子系统。
#[derive(Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<&'static str, Arc<AtomicU64>>>,
    gauges: Mutex<BTreeMap<&'static str, Arc<AtomicI64>>>,
    histograms: Mutex<BTreeMap<&'static str, Arc<hist::HistInner>>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// 取得一个计数器句柄。同名多次调用返回同一个底层计数器。
    ///
    /// 句柄应当在构造期取一次并缓存，而不是在热路径上反复调用本函数——
    /// 这里要拿锁，而热路径（入站配额）每秒可能被调用上万次。
    pub fn counter(&self, name: &'static str) -> Counter {
        let mut map = self.counters.lock().expect("metrics mutex poisoned");
        let value = map
            .entry(name)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();
        Counter { name, value }
    }

    /// 取得一个瞬时值句柄（可增可减）。
    pub fn gauge(&self, name: &'static str) -> Gauge {
        let mut map = self.gauges.lock().expect("metrics mutex poisoned");
        let value = map
            .entry(name)
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone();
        Gauge { name, value }
    }

    /// 取得一个直方图句柄。桶边界是全局常量，不接受每个直方图自配——
    /// 各配一套会让两台机器的导出对不上。
    pub fn histogram(&self, name: &'static str) -> Histogram {
        let mut map = self.histograms.lock().expect("metrics mutex poisoned");
        let inner = map
            .entry(name)
            .or_insert_with(|| Arc::new(hist::HistInner::new()))
            .clone();
        Histogram::new(name, inner)
    }

    /// 取一份快照。已注册但从未被写过的指标也会出现，值为 0——
    /// 「这个指标存在且为 0」与「这个指标根本不存在」是两件事。
    pub fn snapshot(&self) -> Snapshot {
        let mut samples = Vec::new();
        {
            let counters = self.counters.lock().expect("metrics mutex poisoned");
            for (name, value) in counters.iter() {
                samples.push((*name, value.load(Ordering::Relaxed) as i64));
            }
        }
        {
            let gauges = self.gauges.lock().expect("metrics mutex poisoned");
            for (name, value) in gauges.iter() {
                samples.push((*name, value.load(Ordering::Relaxed)));
            }
        }
        samples.sort_by(|a, b| a.0.cmp(b.0));

        let mut histograms = Vec::new();
        {
            let map = self.histograms.lock().expect("metrics mutex poisoned");
            for (name, inner) in map.iter() {
                histograms.push(Histogram::new(name, inner.clone()).sample());
            }
        }
        histograms.sort_by(|a, b| a.name.cmp(b.name));

        Snapshot { samples, histograms }
    }
}

/// 单调递增计数器。
#[derive(Clone)]
pub struct Counter {
    name: &'static str,
    value: Arc<AtomicU64>,
}

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }

    pub fn add(&self, n: u64) {
        self.value.fetch_add(n, Ordering::Relaxed);
    }

    pub fn value(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// 可增可减的瞬时值。
#[derive(Clone)]
pub struct Gauge {
    name: &'static str,
    value: Arc<AtomicI64>,
}

impl Gauge {
    pub fn set(&self, v: i64) {
        self.value.store(v, Ordering::Relaxed);
    }

    pub fn add(&self, delta: i64) {
        self.value.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn value(&self) -> i64 {
        self.value.load(Ordering::Relaxed)
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// 某一时刻的指标集合。按名字排序。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    samples: Vec<(&'static str, i64)>,
    histograms: Vec<HistogramSample>,
}

impl Snapshot {
    pub fn get(&self, name: &str) -> Option<i64> {
        self.samples
            .binary_search_by(|probe| probe.0.cmp(name))
            .ok()
            .map(|index| self.samples[index].1)
    }

    /// 指标不存在时返回 `None`，**不返回 0**。
    /// 「没有这个指标」和「指标是 0」在排查时是完全不同的结论。
    pub fn require(&self, name: &str) -> Result<i64, String> {
        self.get(name)
            .ok_or_else(|| format!("metric {} was never registered", name))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, i64)> + '_ {
        self.samples.iter().copied()
    }

    /// 计数器 + 瞬时值的条数。直方图另算，见 [`Self::exported_lines`]。
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty() && self.histograms.is_empty()
    }

    /// 某个直方图的快照。名字不存在返回 `None`。
    pub fn histogram(&self, name: &str) -> Option<&HistogramSample> {
        self.histograms.iter().find(|h| h.name == name)
    }

    pub fn histograms(&self) -> impl Iterator<Item = &HistogramSample> + '_ {
        self.histograms.iter()
    }

    /// 导出总行数（计数器 + 瞬时值 + 每个直方图的 le/count/sum/max）。
    pub fn exported_lines(&self) -> usize {
        self.samples.len() + self.histograms.iter().map(|h| h.buckets.len() + 3).sum::<usize>()
    }

    /// 确定性文本导出：一行一个指标，按名字排序。
    ///
    /// 格式刻意简单（`name value`），因为它的用途是 diff 与人工核对，
    /// 不是给某个特定监控系统喂数据。接 Prometheus 之类只需再加一个格式函数，
    /// 而不是把导出格式定死在这里。
    pub fn to_text(&self) -> String {
        let mut lines: Vec<(String, i64)> = self
            .samples
            .iter()
            .map(|(name, value)| (name.to_string(), *value))
            .collect();

        for histogram in &self.histograms {
            for (bound, running) in histogram.cumulative() {
                let key = match bound {
                    Some(bound) => format!("{}.le{}", histogram.name, bound),
                    None => format!("{}.le_inf", histogram.name),
                };
                lines.push((key, running as i64));
            }
            lines.push((format!("{}.count", histogram.name), histogram.count as i64));
            lines.push((format!("{}.sum_us", histogram.name), histogram.sum_us as i64));
            lines.push((format!("{}.max_us", histogram.name), histogram.max_us as i64));
        }

        lines.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::with_capacity(lines.len() * 40);
        for (name, value) in lines {
            out.push_str(&name);
            out.push(' ');
            out.push_str(&value.to_string());
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let m = Metrics::new();
        let c = m.counter("p2p.flood.dropped");
        c.inc();
        c.add(5);
        assert_eq!(c.value(), 6);
        assert_eq!(m.snapshot().get("p2p.flood.dropped"), Some(6));
    }

    #[test]
    fn the_same_name_yields_the_same_counter() {
        let m = Metrics::new();
        m.counter("a.b").add(3);
        // 后取的句柄必须看到前面的写入，否则「注册表」只是名字撞车
        assert_eq!(m.counter("a.b").value(), 3);
    }

    #[test]
    fn gauges_move_both_ways() {
        let m = Metrics::new();
        let g = m.gauge("world.regions.active");
        g.set(3);
        g.add(-1);
        assert_eq!(g.value(), 2);
        g.set(0);
        assert_eq!(m.snapshot().get("world.regions.active"), Some(0));
    }

    #[test]
    fn two_registries_are_independent() {
        // 这条是「不要全局单例」的可执行理由：
        // 同一进程里两个节点必须各有各的账，否则运维读到的是两个节点之和。
        let a = Metrics::new();
        let b = Metrics::new();
        a.counter("p2p.flood.dropped").add(7);
        assert_eq!(a.snapshot().get("p2p.flood.dropped"), Some(7));
        assert_eq!(
            b.snapshot().get("p2p.flood.dropped"),
            None,
            "另一个注册表不该看到这份计数"
        );
    }

    #[test]
    fn a_registered_but_untouched_metric_is_zero_not_missing() {
        let m = Metrics::new();
        m.counter("settle.slash.applied");
        assert_eq!(m.snapshot().get("settle.slash.applied"), Some(0));
        assert_eq!(m.snapshot().get("never.registered"), None);
        assert!(m.snapshot().require("never.registered").is_err());
    }

    #[test]
    fn snapshot_and_text_are_sorted_and_stable() {
        let m = Metrics::new();
        // 故意乱序写入
        m.counter("z.last").inc();
        m.counter("a.first").add(2);
        m.gauge("m.middle").set(5);

        let text = m.snapshot().to_text();
        assert_eq!(text, "a.first 2\nm.middle 5\nz.last 1\n");

        // 同样的写入，两次导出必须逐字节一致
        let again = Metrics::new();
        again.counter("a.first").add(2);
        again.gauge("m.middle").set(5);
        again.counter("z.last").inc();
        assert_eq!(text, again.snapshot().to_text());
    }

    #[test]
    fn concurrent_increments_do_not_lose_counts() {
        let m = Arc::new(Metrics::new());
        let c = m.counter("concurrent");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = c.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..1_000 {
                    c.inc();
                }
            }));
        }
        for h in handles {
            h.join().expect("join");
        }
        assert_eq!(c.value(), 8_000, "并发下丢计数，说明打点本身不可信");
    }

    #[test]
    fn a_handle_outlives_the_registry_handle() {
        // 子系统持有句柄，注册表本体可能已经被移动。句柄不能因此失效。
        let counter = {
            let m = Metrics::new();
            m.counter("survivor")
        };
        counter.add(4);
        assert_eq!(counter.value(), 4);
    }
}
