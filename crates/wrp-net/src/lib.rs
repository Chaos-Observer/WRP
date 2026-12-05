//! wrp-net — region-topic 覆盖网格、relay 选路与带宽预算。
//!
//! 这是**确定性模型**，不是 socket 实现：它把「订阅哪些 topic、谁做 relay、
//! 一条消息要发几份、是否超预算」这些决策做成纯函数，从而可以离线测试与回放。
//! 真实 libp2p 接入只需把这层的决策翻译成订阅/转发调用。
//!
//! 依据 ADR-005：不使用 IP 组播；IPv6 只做寻址与直连。

use std::collections::{BTreeSet, VecDeque};
use wrp_spec::{domain_hash, topic, GenesisId, Hash32, RegionId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub Hash32);

impl PeerId {
    pub fn from_seed(seed: &[u8]) -> Self {
        Self(domain_hash(0x21, seed))
    }
}

/// 区域 topic 标识。
///
/// 名字与哈希都由 [`wrp_spec::topic`] 定义——**这里不再自己拼**。
/// 以前这里只哈希区域号，不含创世，于是两个世界的 1 号区域落在同一个 topic 上；
/// 而 `wrp-p2p` 又另拼了一套字符串。两套定义从不相等，也从没对过账。
pub fn region_topic(genesis: &GenesisId, region_id: RegionId) -> Hash32 {
    topic::region_checkpoint_id(genesis, region_id)
}

/// AOI 子 topic：在大区内进一步按 cell 分片，用于降低无效广播。
pub fn cell_topic(genesis: &GenesisId, region_id: RegionId, cell: (i32, i32)) -> Hash32 {
    topic::topic_id(&topic::cell_checkpoint(genesis, region_id, cell))
}

/// 大区 topic：当精确 topic 数超过预算时的降级粒度。
pub fn super_region_topic(genesis: &GenesisId, super_cell: (i32, i32)) -> Hash32 {
    topic::topic_id(&topic::super_region_checkpoint(genesis, super_cell))
}

#[derive(Clone, Copy, Debug)]
pub struct MeshConfig {
    /// 目标出站邻居数（gossipsub 的 D）。
    pub fanout: usize,
    pub fanout_low: usize,
    pub fanout_high: usize,
    /// 单节点订阅 topic 上限。rust-libp2p 默认 100，超出必须合并粒度。
    pub max_topics: usize,
    /// 每 topic 的 relay 数上限。
    pub max_relays: usize,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self { fanout: 6, fanout_low: 4, fanout_high: 12, max_topics: 100, max_relays: 8 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshAction {
    Added,
    Removed,
    NoOp,
}

/// 单个 topic 的订阅集合与 relay 选路。
#[derive(Clone, Debug)]
pub struct TopicMesh {
    pub topic: Hash32,
    pub config: MeshConfig,
    subscribers: BTreeSet<PeerId>,
    relays: Vec<PeerId>,
}

impl TopicMesh {
    pub fn new(topic: Hash32, config: MeshConfig) -> Self {
        Self { topic, config, subscribers: BTreeSet::new(), relays: Vec::new() }
    }

    pub fn join(&mut self, peer: PeerId) -> MeshAction {
        if self.subscribers.insert(peer) {
            self.reselect_relays();
            MeshAction::Added
        } else {
            MeshAction::NoOp
        }
    }

    pub fn leave(&mut self, peer: PeerId) -> MeshAction {
        if self.subscribers.remove(&peer) {
            self.reselect_relays();
            MeshAction::Removed
        } else {
            MeshAction::NoOp
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    pub fn relays(&self) -> &[PeerId] {
        &self.relays
    }

    /// 按「topic 与 peer 的 XOR 距离」升序选 relay。确定性：同一集合必得同一结果。
    fn reselect_relays(&mut self) {
        let mut scored: Vec<([u8; 32], PeerId)> = self
            .subscribers
            .iter()
            .map(|p| (xor_distance(&self.topic, &p.0), *p))
            .collect();
        scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        self.relays = scored
            .into_iter()
            .take(self.config.max_relays)
            .map(|(_, p)| p)
            .collect();
    }

    /// 为一个发布者估算出站：直连 fanout 个邻居；relay 再向其余订阅者转发一次。
    pub fn outbound_plan(&self, publisher: &PeerId, msg_bytes: usize) -> OutboundPlan {
        let total = self.subscribers.len();
        let direct = self.config.fanout.min(total.saturating_sub(1));

        // 覆盖网格的冗余系数：发布者直发 fanout 份，每个 relay 再转发 fanout 份。
        // 用 relay 数做上界估计，避免把「理论全广播」当预算。
        let relay_fanout = self
            .relays
            .iter()
            .filter(|r| *r != publisher)
            .count()
            .min(self.config.max_relays);
        let copies = direct + relay_fanout.min(direct.saturating_mul(self.config.fanout));
        let copies = copies.max(if total > 1 { 1 } else { 0 });

        OutboundPlan {
            direct_peers: direct,
            relay_peers: relay_fanout,
            copies,
            total_bytes: copies * msg_bytes,
            exceeds_budget: copies > self.config.fanout_high * self.config.fanout,
        }
    }
}

fn xor_distance(a: &Hash32, b: &Hash32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundPlan {
    pub direct_peers: usize,
    pub relay_peers: usize,
    /// 一次发布在网格内产生的消息份数。
    pub copies: usize,
    pub total_bytes: usize,
    pub exceeds_budget: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopicLevel {
    /// 精确到区域（默认）。
    Region,
    /// 合并到 4×4 个区域的大区。
    SuperRegion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicPlan {
    pub level: TopicLevel,
    pub topics: Vec<Hash32>,
    /// 是否因为超出预算而降级到大区 topic。
    pub downgraded: bool,
}

/// 规划订阅集合。超过 `max_topics` 时按 4×4 合并为大区 topic。
///
/// 这是文档未决问题 1（「一区域一 topic」撞 100 topic 上限）的可执行答案。
pub fn plan_topics(genesis: &GenesisId, regions: &BTreeSet<RegionId>, max_topics: usize) -> TopicPlan {
    let exact: BTreeSet<Hash32> = regions.iter().map(|r| region_topic(genesis, *r)).collect();
    if exact.len() <= max_topics {
        return TopicPlan {
            level: TopicLevel::Region,
            topics: exact.into_iter().collect(),
            downgraded: false,
        };
    }

    let mut coarse: BTreeSet<Hash32> = BTreeSet::new();
    for region in regions {
        let (cx, cy) = super_cell_of(*region);
        coarse.insert(super_region_topic(genesis, (cx, cy)));
    }
    TopicPlan {
        level: TopicLevel::SuperRegion,
        topics: coarse.into_iter().collect(),
        downgraded: true,
    }
}

/// 大区按 4 格一档合并。子区域没有空间坐标，退化为原点档——
/// 它本来就不该出现在按空间聚合的规划里，聚合到 0 档比 panic 更安全。
fn super_cell_of(region: RegionId) -> (i32, i32) {
    match region.cell_coords() {
        Some((cx, cy)) => (cx.div_euclid(4), cy.div_euclid(4)),
        None => (0, 0),
    }
}

/// 消息去重（IHAVE/IWANT 风暴与重放防护）。容量受限，按插入顺序淘汰。
#[derive(Clone, Debug)]
pub struct Deduplicator {
    capacity: usize,
    order: VecDeque<Hash32>,
    seen: BTreeSet<Hash32>,
}

impl Deduplicator {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, order: VecDeque::new(), seen: BTreeSet::new() }
    }

    /// 首次见到返回 true；重复返回 false。
    pub fn accept(&mut self, id: Hash32) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        self.seen.insert(id);
        self.order.push_back(id);
        while self.order.len() > self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// 带宽模型。把 `01-architecture.md` §4 的公式变成可执行代码，
/// 使文档数字与实现不会各自漂移。
#[derive(Clone, Copy, Debug)]
pub struct BandwidthModel {
    pub tick_rate: u32,
    /// AOI 覆盖率分子（5 表示 5%）。
    pub aoi_num: u64,
    pub aoi_den: u64,
    /// 区域内交互实体数。
    pub entities_per_region: u64,
    /// 每实体状态差分字节数。
    pub bytes_per_entity: u64,
    /// 覆盖网格冗余系数。
    pub redundancy: u64,
}

impl Default for BandwidthModel {
    fn default() -> Self {
        Self {
            tick_rate: 10,
            aoi_num: 5,
            aoi_den: 100,
            entities_per_region: 200,
            bytes_per_entity: 12,
            redundancy: 10,
        }
    }
}

impl BandwidthModel {
    /// 单玩家出站字节/秒：`T × A × I × d`。
    pub fn per_player_outbound(&self) -> u64 {
        let den = self.aoi_den.max(1);
        self.tick_rate as u64 * self.aoi_num * self.entities_per_region * self.bytes_per_entity
            / den
    }

    /// 区域工作者总出站字节/秒：`P × 出站/玩家 × ρ`。
    pub fn region_outbound(&self, players: u64) -> u64 {
        players * self.per_player_outbound() * self.redundancy
    }

    pub fn kbps(bytes_per_sec: u64) -> u64 {
        bytes_per_sec * 8 / 1000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(byte: u8) -> GenesisId {
        [byte; 32]
    }

    fn r(n: u64) -> RegionId {
        RegionId::from_raw(n)
    }

    #[test]
    fn topic_ids_are_distinct_and_stable() {
        assert_eq!(region_topic(&g(1), r(1)), region_topic(&g(1), r(1)));
        assert_ne!(region_topic(&g(1), r(1)), region_topic(&g(1), r(2)));
        assert_ne!(region_topic(&g(1), r(1)), cell_topic(&g(1), r(1), (0, 0)));
        assert_ne!(super_region_topic(&g(1), (0, 0)), region_topic(&g(1), r(0)));
    }

    #[test]
    fn same_region_in_two_worlds_is_a_different_topic() {
        // 这是此前真正的缺陷：决策层哈希不含创世，两个世界的 1 号区域会撞在一起。
        assert_ne!(region_topic(&g(1), r(1)), region_topic(&g(2), r(1)));
    }

    #[test]
    fn relays_are_selected_deterministically() {
        let topic = region_topic(&g(1), r(42));
        let cfg = MeshConfig::default();
        let peers: Vec<PeerId> = (0..20).map(|i| PeerId::from_seed(&[i as u8])).collect();

        let mut a = TopicMesh::new(topic, cfg);
        let mut b = TopicMesh::new(topic, cfg);
        for p in &peers {
            a.join(*p);
        }
        for p in peers.iter().rev() {
            b.join(*p);
        }
        assert_eq!(a.relays(), b.relays(), "insert order must not affect relay set");
        assert_eq!(a.relays().len(), cfg.max_relays);
    }

    #[test]
    fn relay_selection_changes_when_member_leaves() {
        let cfg = MeshConfig::default();
        let mut mesh = TopicMesh::new(region_topic(&g(1), r(7)), cfg);
        let peers: Vec<PeerId> = (0..12).map(|i| PeerId::from_seed(&[i as u8])).collect();
        for p in &peers {
            mesh.join(*p);
        }
        let before = mesh.relays().to_vec();
        mesh.leave(peers[0]);
        let after = mesh.relays().to_vec();
        assert_ne!(before, after);
        assert!(!after.contains(&peers[0]));
    }

    #[test]
    fn outbound_plan_scales_with_fanout() {
        let cfg = MeshConfig::default();
        let mut mesh = TopicMesh::new(region_topic(&g(1), r(1)), cfg);
        let peers: Vec<PeerId> = (0..50).map(|i| PeerId::from_seed(&[i as u8])).collect();
        for p in &peers {
            mesh.join(*p);
        }
        let plan = mesh.outbound_plan(&peers[0], 100);
        assert_eq!(plan.direct_peers, cfg.fanout);
        assert!(plan.copies > plan.direct_peers, "relays must add copies");
        assert_eq!(plan.total_bytes, plan.copies * 100);
        assert!(!plan.exceeds_budget);
    }

    #[test]
    fn single_subscriber_produces_no_outbound() {
        let mut mesh = TopicMesh::new(region_topic(&g(1), r(1)), MeshConfig::default());
        let me = PeerId::from_seed(b"me");
        mesh.join(me);
        let plan = mesh.outbound_plan(&me, 64);
        assert_eq!(plan.copies, 0);
        assert_eq!(plan.total_bytes, 0);
    }

    #[test]
    fn topic_plan_downgrades_when_budget_exceeded() {
        // 30×30 = 900 个区域，精确 topic 必超 100；4×4 合并后 9 个大区。
        let mut regions: BTreeSet<RegionId> = BTreeSet::new();
        for cx in 0..30i32 {
            for cy in 0..30i32 {
                regions.insert(RegionId::cell(cx, cy).expect("in range"));
            }
        }
        let plan = plan_topics(&g(1), &regions, 100);
        assert!(plan.downgraded);
        assert_eq!(plan.level, TopicLevel::SuperRegion);
        assert!(plan.topics.len() <= 100, "downgrade must fit budget, got {}", plan.topics.len());
        // 30 个 cell 按 4 格一档 → ceil(30/4)=8 档，8×8=64 个大区 topic。
        assert_eq!(plan.topics.len(), 64);

        let small: BTreeSet<RegionId> = (0..50u64).map(RegionId::from_raw).collect();
        let exact = plan_topics(&g(1), &small, 100);
        assert!(!exact.downgraded);
        assert_eq!(exact.topics.len(), 50);
    }

    #[test]
    fn deduplicator_rejects_repeats_and_evicts_oldest() {
        let mut d = Deduplicator::new(3);
        assert!(d.accept([1; 32]));
        assert!(!d.accept([1; 32]));
        assert!(d.accept([2; 32]));
        assert!(d.accept([3; 32]));
        assert_eq!(d.len(), 3);

        // 淘汰最旧的 1
        assert!(d.accept([4; 32]));
        assert_eq!(d.len(), 3);
        assert!(d.accept([1; 32]), "evicted id may be accepted again");
    }

    #[test]
    fn bandwidth_model_matches_architecture_doc() {
        let m = BandwidthModel::default();
        // 文档：出站/玩家 = 10 × 0.05 × 200 × 12 = 1200 B/s ≈ 9.6 kbps
        assert_eq!(m.per_player_outbound(), 1200);
        assert_eq!(BandwidthModel::kbps(m.per_player_outbound()), 9);

        // 文档：100 玩家区域 ≈ 1.2 MB/s ≈ 9.6 Mbps
        assert_eq!(m.region_outbound(100), 1_200_000);
        assert_eq!(BandwidthModel::kbps(m.region_outbound(100)), 9600);
    }

    #[test]
    fn bandwidth_scales_linearly_with_players() {
        let m = BandwidthModel::default();
        assert_eq!(m.region_outbound(200), 2 * m.region_outbound(100));
        assert_eq!(m.region_outbound(0), 0);
    }
}
