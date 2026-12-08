//! wrp-region — 区域运行时：空间网格、AOI 兴趣集、分裂与合并、区域状态机。
//!
//! 设计约束：区域是**逻辑划分**，不是机器绑定。同一个 RegionId 可以在任意节点上重建，
//! 因为其状态完全由「事件前缀 + 规则」决定。
//!
//! 分裂的核心不变量：**分裂后合并必须还原同一个状态根**。合并不是「拼接」而是
//! 「去重合并」——同 ID 同内容保留一份，同 ID 不同内容视为冲突并拒绝。
//!
//! **本 crate 里有两套切分，不要用错**（ADR-037）：
//! - [`plan_split_disjoint`]：每个实体**只属于一侧**。**权威状态用这一版**，
//!   `wrp-world` 的分裂走它。
//! - [`plan_split`]：边界带内的实体两侧各留一份镜像。它只服务「切换期间两边都看得见」
//!   的可见性场景；作为权威状态会立刻产生两个副本，合并必然冲突，且破坏归属唯一。
//!   目前只被 `wrp-cli split` 演示与本 crate 单测使用。

use std::collections::{BTreeMap, BTreeSet};
use wrp_kernel::{Entity, State};
use wrp_spec::{Fixed64, RegionId};

/// 空间网格。cell 尺寸决定区域粒度。
#[derive(Clone, Copy, Debug)]
pub struct RegionGrid {
    pub cell_size: Fixed64,
}

impl RegionGrid {
    pub fn new(cell_size: Fixed64) -> Self {
        Self { cell_size }
    }

    /// 默认：1 单位 = 1 米，cell = 256 米。
    pub fn default_grid() -> Self {
        Self::new(Fixed64(256i64 << 32))
    }

    /// 坐标所在的 cell。使用 floor 除法（`div_euclid`）：向零截断会让
    /// cell 0 的宽度变成两倍，破坏分区均匀性。
    pub fn cell_of(&self, x: Fixed64, y: Fixed64) -> (i32, i32) {
        let size = self.cell_size.0.max(1);
        (
            (x.0.div_euclid(size)) as i32,
            (y.0.div_euclid(size)) as i32,
        )
    }

    /// cell → RegionId。可逆、稳定、无哈希碰撞。
    ///
    /// 越界（负坐标或超过 `CELL_LIMIT`）返回 `None`：这些编号已经留给
    /// 分裂产生的子区域，**夹取会静默把远处坐标折叠到边缘**。
    pub fn region_id(&self, cell: (i32, i32)) -> Option<RegionId> {
        RegionId::cell(cell.0, cell.1)
    }

    /// 仅用于**空间网格**区域。子区域没有坐标，返回 `None`。
    pub fn decode_region(id: RegionId) -> Option<(i32, i32)> {
        id.cell_coords()
    }

    /// 八邻域。用于 AOI 跨 cell 查询与覆盖网格订阅。
    pub fn neighbors(cell: (i32, i32)) -> [(i32, i32); 8] {
        [
            (cell.0 - 1, cell.1 - 1),
            (cell.0 - 1, cell.1),
            (cell.0 - 1, cell.1 + 1),
            (cell.0, cell.1 - 1),
            (cell.0, cell.1 + 1),
            (cell.0 + 1, cell.1 - 1),
            (cell.0 + 1, cell.1),
            (cell.0 + 1, cell.1 + 1),
        ]
    }

    /// 把状态按 cell 分组。
    ///
    /// 世界边界之外的实体**不会**被分到任何区域。这是防御性行为而不是正常路径：
    /// `World::join` 在越界时已经返回 `OutOfWorld`，所以合法状态里不该有这种实体。
    /// 用 [`Self::unassigned`] 可以查出来。
    pub fn assign(&self, state: &State) -> BTreeMap<RegionId, Vec<u64>> {
        let mut out: BTreeMap<RegionId, Vec<u64>> = BTreeMap::new();
        for entity in state.entities.values() {
            if let Some(id) = self.region_id(self.cell_of(entity.x, entity.y)) {
                out.entry(id).or_default().push(entity.id);
            }
        }
        out
    }

    /// 落在世界边界之外、无法归属任何区域的实体 ID。
    pub fn unassigned(&self, state: &State) -> Vec<u64> {
        state
            .entities
            .values()
            .filter(|e| self.region_id(self.cell_of(e.x, e.y)).is_none())
            .map(|e| e.id)
            .collect()
    }
}

/// 平方距离，避免开方进入裁决路径。
fn dist2(a: Fixed64, b: Fixed64) -> Option<Fixed64> {
    let d = a.checked_sub(b)?;
    d.checked_mul(d)
}

/// AOI 兴趣集：返回以 `center` 为圆心、`radius` 为半径内的实体 ID（按 ID 升序）。
/// 全部用定点数运算，因此跨平台结果一致。
pub fn aoi_entities(state: &State, center: (Fixed64, Fixed64), radius: Fixed64) -> Vec<u64> {
    let r2 = match radius.checked_mul(radius) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for entity in state.entities.values() {
        let (dx2, dy2) = match (dist2(entity.x, center.0), dist2(entity.y, center.1)) {
            (Some(a), Some(b)) => (a, b),
            _ => continue,
        };
        let total = match dx2.checked_add(dy2) {
            Some(v) => v,
            None => continue,
        };
        if total.0 <= r2.0 {
            out.push(entity.id);
        }
    }
    out
}

/// 分裂轴。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    X,
    Y,
}

/// 分裂方案。`pivot` 是分界坐标，`band` 是边界带半宽。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPlan {
    pub axis: Axis,
    pub pivot: Fixed64,
    pub low_ids: Vec<u64>,
    pub high_ids: Vec<u64>,
    /// 边界带内两侧都保留的镜像实体。
    pub mirrored_ids: Vec<u64>,
}

/// 生成分裂方案：按指定轴排序取中位数为分界，边界带内的实体两侧镜像。
pub fn plan_split(state: &State, axis: Axis, band: Fixed64) -> Option<SplitPlan> {
    if state.len() < 2 {
        return None;
    }
    let key = |e: &Entity| match axis {
        Axis::X => e.x,
        Axis::Y => e.y,
    };

    let mut ordered: Vec<&Entity> = state.entities.values().collect();
    ordered.sort_by(|a, b| key(a).cmp(&key(b)).then(a.id.cmp(&b.id)));

    let mid = ordered.len() / 2;
    let pivot = key(ordered[mid]);

    let lo = pivot.checked_sub(band)?;
    let hi = pivot.checked_add(band)?;

    let mut low: BTreeSet<u64> = BTreeSet::new();
    let mut high: BTreeSet<u64> = BTreeSet::new();
    let mut mirrored: Vec<u64> = Vec::new();

    for entity in &ordered {
        let k = key(entity);
        let in_band = k.0 >= lo.0 && k.0 <= hi.0;
        if in_band {
            mirrored.push(entity.id);
            low.insert(entity.id);
            high.insert(entity.id);
        } else if k < pivot {
            low.insert(entity.id);
        } else {
            high.insert(entity.id);
        }
    }

    Some(SplitPlan {
        axis,
        pivot,
        low_ids: low.into_iter().collect(),
        high_ids: high.into_iter().collect(),
        mirrored_ids: mirrored,
    })
}

/// 不镜像的切分方案：每个实体**只属于一侧**。
///
/// 与 [`plan_split`] 的区别是边界带不双写。双写适合「切换期间两边都要看得见」
/// 的可见性场景，但作为**权威状态**会立刻产生两个副本：两边各自演化后，
/// 合并时必然冲突，而且同一实体同时属于两个区域，本身就破坏了归属唯一性。
///
/// 分裂要的是归属唯一，所以用这一版。分界线上的实体按 `(坐标, id)` 全序切开，
/// 因此结果与输入顺序无关，且两侧都非空（否则返回 `None`）。
pub fn plan_split_disjoint(state: &State, axis: Axis) -> Option<SplitPlan> {
    if state.len() < 2 {
        return None;
    }
    let key = |e: &Entity| match axis {
        Axis::X => e.x,
        Axis::Y => e.y,
    };

    let mut ordered: Vec<&Entity> = state.entities.values().collect();
    ordered.sort_by(|a, b| key(a).cmp(&key(b)).then(a.id.cmp(&b.id)));

    let mid = ordered.len() / 2;
    let pivot = key(ordered[mid]);

    let mut low: BTreeSet<u64> = BTreeSet::new();
    let mut high: BTreeSet<u64> = BTreeSet::new();
    for entity in &ordered {
        if key(entity) < pivot {
            low.insert(entity.id);
        } else {
            high.insert(entity.id);
        }
    }

    // 全部实体挤在同一个坐标上时，按 id 也无法把它们分到两侧。
    if low.is_empty() || high.is_empty() {
        return None;
    }

    Some(SplitPlan {
        axis,
        pivot,
        low_ids: low.into_iter().collect(),
        high_ids: high.into_iter().collect(),
        mirrored_ids: Vec::new(),
    })
}

/// 按方案切出两个子状态。
pub fn split_states(state: &State, plan: &SplitPlan) -> (State, State) {
    let pick = |ids: &[u64]| -> State {
        let mut out = State::empty();
        for id in ids {
            if let Some(e) = state.entities.get(id) {
                out.entities.insert(*id, e.clone());
            }
        }
        out
    };
    (pick(&plan.low_ids), pick(&plan.high_ids))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub id: u64,
}

impl std::fmt::Display for MergeConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "conflicting mirror for entity {}", self.id)
    }
}

/// 合并两个子状态。同 ID 同内容视为镜像去重；同 ID 不同内容为冲突。
pub fn merge_states(left: &State, right: &State) -> Result<State, MergeConflict> {
    let mut out = left.clone();
    for (id, entity) in &right.entities {
        match out.entities.get(id) {
            None => {
                out.entities.insert(*id, entity.clone());
            }
            Some(existing) if existing == entity => {}
            Some(_) => return Err(MergeConflict { id: *id }),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- 状态机

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionPhase {
    /// 无活动，状态可从检查点重建。
    Dormant,
    /// 正在重放/预热，不接受输入。
    Activating,
    /// 正常接受输入。
    Active,
    /// 分裂进行中，输入暂停。
    Splitting,
    /// 玩家低于下限，等待归档。
    Draining,
    /// 信任面失效，只读。
    Frozen,
}

#[derive(Clone, Copy, Debug)]
pub struct RegionPolicy {
    /// 玩家数超过此值考虑分裂。
    pub split_at: u32,
    /// 玩家数低于此值持续 `drain_ticks` 后进入 Draining。
    pub drain_below: u32,
    pub drain_ticks: u64,
    /// 激活后预热 tick 数。
    pub warmup_ticks: u64,
}

impl Default for RegionPolicy {
    fn default() -> Self {
        Self { split_at: 80, drain_below: 2, drain_ticks: 30, warmup_ticks: 2 }
    }
}

impl RegionPolicy {
    /// 不等待：空区域下一个 tick 就能归档。测试与「最小调度」用。
    pub fn immediate() -> Self {
        Self { drain_ticks: 0, warmup_ticks: 0, ..Self::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegionEvent {
    None,
    Activated,
    SplitRequested,
    DrainingStarted,
    Archived,
    Frozen,
    Resumed,
}

#[derive(Clone, Debug)]
pub struct RegionRuntime {
    pub id: RegionId,
    pub phase: RegionPhase,
    pub players: u32,
    pub entered_tick: u64,
    pub quiet_since: Option<u64>,
}

impl RegionRuntime {
    pub fn new(id: RegionId) -> Self {
        Self { id, phase: RegionPhase::Dormant, players: 0, entered_tick: 0, quiet_since: None }
    }

    /// 推进一个 tick。所有转换都由「玩家数 + tick」决定，不含墙钟。
    pub fn tick(&mut self, players: u32, tick: u64, policy: &RegionPolicy) -> RegionEvent {
        self.players = players;

        match self.phase {
            RegionPhase::Dormant => {
                if players > 0 {
                    self.phase = RegionPhase::Activating;
                    self.entered_tick = tick;
                    RegionEvent::None
                } else {
                    RegionEvent::None
                }
            }
            RegionPhase::Activating => {
                // 预热期间玩家走光：回到 Dormant，而不是「激活一个空区域」。
                // 少了这一条，一个刚建就被放弃的区域会先变成 Active 再走 drain，
                // 白白多活 `drain_ticks`，也让「活跃区域数」在观测上失真。
                if players == 0 {
                    self.phase = RegionPhase::Dormant;
                    self.entered_tick = tick;
                    RegionEvent::None
                } else if tick.saturating_sub(self.entered_tick) >= policy.warmup_ticks {
                    self.phase = RegionPhase::Active;
                    RegionEvent::Activated
                } else {
                    RegionEvent::None
                }
            }
            RegionPhase::Active => {
                if players >= policy.split_at {
                    self.phase = RegionPhase::Splitting;
                    RegionEvent::SplitRequested
                } else if players < policy.drain_below {
                    let since = *self.quiet_since.get_or_insert(tick);
                    if tick.saturating_sub(since) >= policy.drain_ticks {
                        self.phase = RegionPhase::Draining;
                        RegionEvent::DrainingStarted
                    } else {
                        RegionEvent::None
                    }
                } else {
                    self.quiet_since = None;
                    RegionEvent::None
                }
            }
            RegionPhase::Splitting => {
                // 分裂完成由外部显式调用 `finish_split`，这里不自动推进。
                RegionEvent::None
            }
            RegionPhase::Draining => {
                if players >= policy.drain_below {
                    // 玩家回流：直接回到 Active，避免反复激活。
                    self.phase = RegionPhase::Active;
                    self.quiet_since = None;
                    RegionEvent::Resumed
                } else {
                    RegionEvent::None
                }
            }
            RegionPhase::Frozen => {
                if players > 0 {
                    RegionEvent::Frozen
                } else {
                    RegionEvent::None
                }
            }
        }
    }

    /// 分裂完成，子区域接管。父区域回到 Dormant。
    pub fn finish_split(&mut self) -> RegionEvent {
        if self.phase == RegionPhase::Splitting {
            self.phase = RegionPhase::Dormant;
            self.players = 0;
            self.quiet_since = None;
            RegionEvent::Archived
        } else {
            RegionEvent::None
        }
    }

    pub fn freeze(&mut self) -> RegionEvent {
        self.phase = RegionPhase::Frozen;
        RegionEvent::Frozen
    }

    pub fn accepts_input(&self) -> bool {
        self.phase == RegionPhase::Active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entity(id: u64, x: i64, y: i64) -> Entity {
        Entity {
            id,
            x: Fixed64(x << 32),
            y: Fixed64(y << 32),
            hp: 100,
        }
    }

    fn sample_state() -> State {
        let mut state = State::empty();
        for i in 0..100u64 {
            // 铺成 10×10，坐标 0..90
            state.entities.insert(i + 1, entity(i + 1, (i % 10) as i64 * 10, (i / 10) as i64 * 10));
        }
        state
    }

    #[test]
    fn region_id_is_reversible_and_stable() {
        let grid = RegionGrid::default_grid();
        // 世界边界：0 <= x, y < 65536。范围内必须可逆。
        for cell in [(0, 0), (1, 5), (1234, 5678), (65535, 65535)] {
            let id = grid.region_id(cell).expect("in range");
            assert_eq!(RegionGrid::decode_region(id), Some(cell), "cell {:?}", cell);
        }
        // 越界必须拒绝，而不是夹取到边缘：夹取会把远处坐标悄悄折进边缘区域。
        for cell in [(-1, 5), (65536, 0), (0, -1), (i32::MAX, i32::MIN)] {
            assert!(grid.region_id(cell).is_none(), "越界 cell {:?} 必须被拒", cell);
        }
    }

    #[test]
    fn cell_assignment_is_monotonic() {
        let grid = RegionGrid::new(Fixed64(10i64 << 32));
        assert_eq!(grid.cell_of(Fixed64(0), Fixed64(0)), (0, 0));
        assert_eq!(grid.cell_of(Fixed64(9i64 << 32), Fixed64(0)), (0, 0));
        assert_eq!(grid.cell_of(Fixed64(10i64 << 32), Fixed64(0)), (1, 0));
        assert_eq!(grid.cell_of(Fixed64(-1i64 << 32), Fixed64(0)), (-1, 0));
    }

    #[test]
    fn aoi_returns_exact_radius_set() {
        let mut state = State::empty();
        state.entities.insert(1, entity(1, 0, 0));
        state.entities.insert(2, entity(2, 3, 4)); // 距离 5
        state.entities.insert(3, entity(3, 6, 8)); // 距离 10
        state.entities.insert(4, entity(4, -3, -4)); // 距离 5

        let got = aoi_entities(&state, (Fixed64::ZERO, Fixed64::ZERO), Fixed64(5i64 << 32));
        assert_eq!(got, vec![1, 2, 4], "边界(5)包含，10 排除");

        let none = aoi_entities(&state, (Fixed64(100i64 << 32), Fixed64::ZERO), Fixed64(1i64 << 32));
        assert!(none.is_empty());
    }

    #[test]
    fn aoi_uses_fixed_point_so_results_are_exact() {
        // 3-4-5 勾股：半径 5 必须精确包含 (3,4)，不因浮点误差漂移。
        let mut state = State::empty();
        state.entities.insert(9, entity(9, 3, 4));
        let got = aoi_entities(&state, (Fixed64::ZERO, Fixed64::ZERO), Fixed64(5i64 << 32));
        assert_eq!(got, vec![9]);
    }

    #[test]
    fn split_then_merge_restores_same_root() {
        let state = sample_state();
        let original_root = state.root();

        for axis in [Axis::X, Axis::Y] {
            let plan = plan_split(&state, axis, Fixed64(5i64 << 32)).expect("plan");
            let (low, high) = split_states(&state, &plan);
            assert!(!low.is_empty() && !high.is_empty());
            let merged = merge_states(&low, &high).expect("merge");
            assert_eq!(merged.root(), original_root, "axis {:?}", axis);
        }
    }

    #[test]
    fn mirrored_entities_exist_on_both_sides() {
        let state = sample_state();
        let plan = plan_split(&state, Axis::X, Fixed64(15i64 << 32)).expect("plan");
        assert!(!plan.mirrored_ids.is_empty(), "wide band must mirror entities");
        let (low, high) = split_states(&state, &plan);
        for id in &plan.mirrored_ids {
            assert!(low.entities.contains_key(id));
            assert!(high.entities.contains_key(id));
        }
    }

    #[test]
    fn conflicting_mirror_is_rejected_not_silently_overwritten() {
        let state = sample_state();
        let plan = plan_split(&state, Axis::X, Fixed64(15i64 << 32)).expect("plan");
        let (low, mut high) = split_states(&state, &plan);
        let id = plan.mirrored_ids[0];
        high.entities.get_mut(&id).unwrap().hp = 1;
        assert_eq!(merge_states(&low, &high), Err(MergeConflict { id }));
    }

    #[test]
    fn split_requires_at_least_two_entities() {
        let mut state = State::empty();
        state.entities.insert(1, entity(1, 0, 0));
        assert!(plan_split(&state, Axis::X, Fixed64::ZERO).is_none());
    }

    #[test]
    fn grid_assignment_covers_every_entity_once() {
        let state = sample_state();
        let grid = RegionGrid::new(Fixed64(30i64 << 32));
        let map = grid.assign(&state);
        let total: usize = map.values().map(|v| v.len()).sum();
        assert_eq!(total, state.len(), "每个实体恰好归属一个 cell");
    }

    #[test]
    fn lifecycle_activation_and_draining_with_hysteresis() {
        let policy = RegionPolicy::default();
        let mut r = RegionRuntime::new(RegionId::from_raw(1));

        assert_eq!(r.tick(5, 1, &policy), RegionEvent::None);
        assert_eq!(r.phase, RegionPhase::Activating);
        assert!(!r.accepts_input());

        assert_eq!(r.tick(5, 3, &policy), RegionEvent::Activated);
        assert_eq!(r.phase, RegionPhase::Active);
        assert!(r.accepts_input());

        // 低于 drain_below 但未满 drain_ticks：不转换
        assert_eq!(r.tick(0, 4, &policy), RegionEvent::None);
        assert_eq!(r.phase, RegionPhase::Active);
        assert_eq!(r.tick(0, 34, &policy), RegionEvent::DrainingStarted);
        assert_eq!(r.phase, RegionPhase::Draining);

        // 玩家回流：恢复到 Active，而不是重新激活
        assert_eq!(r.tick(10, 35, &policy), RegionEvent::Resumed);
        assert_eq!(r.phase, RegionPhase::Active);
    }

    #[test]
    fn split_is_requested_at_threshold_and_finishes_to_dormant() {
        let policy = RegionPolicy::default();
        let mut r = RegionRuntime::new(RegionId::from_raw(1));
        r.phase = RegionPhase::Active;

        assert_eq!(r.tick(policy.split_at, 10, &policy), RegionEvent::SplitRequested);
        assert_eq!(r.phase, RegionPhase::Splitting);
        assert!(!r.accepts_input(), "分裂期不接受输入");

        assert_eq!(r.finish_split(), RegionEvent::Archived);
        assert_eq!(r.phase, RegionPhase::Dormant);
    }

    #[test]
    fn frozen_region_never_accepts_input() {
        let policy = RegionPolicy::default();
        let mut r = RegionRuntime::new(RegionId::from_raw(1));
        r.phase = RegionPhase::Active;
        r.freeze();
        assert!(!r.accepts_input());
        assert_eq!(r.tick(10, 1, &policy), RegionEvent::Frozen);
        assert_eq!(r.phase, RegionPhase::Frozen);
    }

    #[test]
    fn a_region_abandoned_during_warmup_never_activates() {
        // 真实缺陷回归：预热期间玩家走光，旧实现仍会在预热结束后进入 Active，
        // 于是一个「刚建就没人」的区域白白活到 drain 结束，活跃区域数也被虚报。
        let policy = RegionPolicy { warmup_ticks: 3, ..RegionPolicy::default() };
        let mut r = RegionRuntime::new(RegionId::from_raw(1));
        r.tick(1, 0, &policy); // Dormant -> Activating
        assert_eq!(r.phase, RegionPhase::Activating);

        r.tick(0, 1, &policy); // 人走光
        assert_eq!(r.phase, RegionPhase::Dormant, "预热期走光必须回到 Dormant");

        // 后续 tick 不再自己变 Active
        for t in 2..6 {
            r.tick(0, t, &policy);
            assert_ne!(r.phase, RegionPhase::Active, "没有人的区域不能自己激活");
        }
    }

    #[test]
    fn immediate_policy_archives_without_waiting() {
        let policy = RegionPolicy::immediate();
        assert_eq!(policy.drain_ticks, 0);
        let mut r = RegionRuntime::new(RegionId::from_raw(1));
        r.tick(1, 0, &policy); // Dormant -> Activating
        r.tick(1, 1, &policy); // -> Active
        assert_eq!(r.phase, RegionPhase::Active);
        assert_eq!(r.tick(0, 2, &policy), RegionEvent::DrainingStarted);
    }
}
