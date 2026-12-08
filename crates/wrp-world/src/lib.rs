//! wrp-world — 多区域世界运行时。
//!
//! 把「区域网格 + 定序器 + 检查点 + 玩家会话」串成一个可运行的世界：
//! - 玩家按位置归属区域，区域在**首次有人进入时创建**，无人后**归档**；
//! - 归档保存检查点与日志，重新进入时从检查点恢复，不重放全历史；
//! - 跨区域移动走「源区 Despawn + 目标区 Spawn」两条系统事件。
//!
//! 诚实的边界：
//! - 跨区域迁移**不是原子的**。两条事件落在两个独立日志里，中间崩溃会留下
//!   「源区已删、目标区未建」的窗口。补偿逻辑（重试/回滚）未实装——恢复后该补提交
//!   还是回滚由上层按业务语义决定，这里只提供 `detect_duplicates` 与
//!   `pending_migration` 两个输入，不替业务做决定。
//! - **已接入 `RegionRuntime` 生命周期**（ADR-033）：空区域先走 drain 窗口，
//!   窗口内回流则取消归档。`warmup_ticks` 仍不阻塞输入——区域状态是同步载入的，
//!   没有异步加载可等。
//! - 分裂请求只是**请求**：`WorldTick.splits` 显式返回，由调用方调 `split_region`
//!   执行（ADR-037/038）。按什么信号自动触发分裂，未做。
//! - 系统身份（`authority`）用单签，与检查点单签阶段一致；多运营者需要门限。
//! - **不依赖 `wrp-root`**：租约到期、乐观模式、冻结只读都不在这一层，
//!   `RegionPhase::Frozen` 目前没有任何触发路径。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use wrp_crypto::{InputSigner, InputVerifier, RootSigner};
use wrp_kernel::{InputPayload, RuleKernel, SignedInput, State};
use wrp_log::{EventLog, ReplayError};
use wrp_region::{
    merge_states, plan_split_disjoint, Axis, RegionEvent, RegionGrid, RegionPhase, RegionPolicy,
    RegionRuntime,
};
use wrp_seq::{SeqError, Sequencer, SequencerConfig, TickOutcome};
use wrp_spec::{Checkpoint, Fixed64, GenesisId, Hash32, PubKey, RegionId};

/// 分裂后的路由：父 cell 内的坐标按分界线落到两个子区域之一。
///
/// 只支持一级：子区域本身不再分裂。多级分裂需要把路由做成链，
/// 且「父区域的父区域」在归档语义上会变得含糊——那是另一个决定。
#[derive(Clone, Copy, Debug)]
struct SplitRoute {
    axis: Axis,
    pivot: Fixed64,
    low: RegionId,
    high: RegionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeReceipt {
    pub parent: RegionId,
    /// 被折叠回父区域的子区域。
    pub folded: RegionId,
    /// 合并后父区域的实体数。
    pub entities: usize,
    /// 为了重建合并状态而补发的事件数。
    pub replayed_events: usize,
    pub tick: u64,
}

/// 世界侧句柄：瞬时值描述「现在多大」，计数器描述「发生过多少次」。
///
/// 两者不能互相替代：区域活跃数掉到 0 可能是正常归档，也可能是事故，
/// 只有配上「归档总数」和「分裂/合并次数」才能分辨。
struct WorldMetrics {
    regions_active: wrp_obs::Gauge,
    regions_archived: wrp_obs::Gauge,
    players: wrp_obs::Gauge,
    archived_total: wrp_obs::Counter,
    splits: wrp_obs::Counter,
    merges: wrp_obs::Counter,
    tick: wrp_obs::Gauge,
    /// 一次 advance 的耗时。tick 预算 5ms 的实测依据就在这里。
    advance: wrp_obs::Histogram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitReceipt {
    pub parent: RegionId,
    pub low: RegionId,
    pub high: RegionId,
    /// 被改派到高半边的玩家数。
    pub moved_players: usize,
    /// 分裂生效的 tick。
    pub tick: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct WorldConfig {
    pub grid: RegionGrid,
    pub seq: SequencerConfig,
    /// 新进入世界的实体初始生命值。
    pub spawn_hp: i64,
    /// 区域生命周期策略。
    ///
    /// `drain_ticks == 0` 表示不做等待，空区域在下一个 tick 就归档（旧语义）。
    /// `> 0` 时区域要先进入 `Draining` 才允许归档——这是**防抖**：
    /// 玩家掉线一个 tick 就归档再重建，会让会话抖动直接放大成检查点风暴。
    /// 预热（`warmup_ticks`）当前不阻塞输入：区域状态是从检查点**同步**载入的，
    /// 没有异步加载可等；等真做了异步载入再让它生效。
    pub region_policy: RegionPolicy,
}

impl Default for WorldConfig {
    fn default() -> Self {
        Self {
            grid: RegionGrid::default_grid(),
            seq: SequencerConfig::default(),
            spawn_hp: 100,
            region_policy: RegionPolicy { warmup_ticks: 0, ..RegionPolicy::default() },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorldError {
    UnknownPlayer { player: PubKey },
    AlreadyJoined { player: PubKey },
    /// 玩家提交的输入必须由玩家本人签名。
    ActorMismatch { expected: PubKey, got: PubKey },
    /// 实体尚未在区域内落地（例如刚 join 但还没推进 tick）。
    EntityNotMaterialized { player: PubKey },
    /// 系统身份的签名无法通过自检——说明 authority 与 genesis 不匹配。
    AuthoritySignature,
    /// 目标区域与当前区域相同，不算迁移。
    SameRegion { region: RegionId },
    /// 该玩家已有未完成的迁移。
    MigrationPending { player: PubKey, ticket: u64 },
    UnknownTicket { id: u64 },
    /// 快照的创世 ID 与当前内核不一致。
    GenesisMismatch { expected: GenesisId, got: GenesisId },
    /// 快照内容损坏：日志解不开、状态根对不上。
    SnapshotCorrupt { detail: &'static str },
    /// 坐标落在世界边界之外（cell 坐标必须是 `0..65536`）。
    OutOfWorld { x: Fixed64, y: Fixed64 },
    /// 要分裂的区域不在活跃集合里。
    RegionNotActive { region: RegionId },
    /// 该区域已经分裂过（当前只支持一级分裂）。
    AlreadySplit { region: RegionId },
    /// 状态不足以切分：实体太少，或全部挤在同一个坐标上。
    CannotSplit { region: RegionId },
    /// 该区域没有分裂过，无从合并。
    NotSplit { region: RegionId },
    /// 两半对同一个实体给出了不同状态，合并不能替任何一方做决定。
    MergeConflict { region: RegionId, entity: u64 },
    /// 世界目录构造失败（同一区域出现两次，说明 active/archived 不再互斥）。
    Directory(wrp_spec::directory::DirectoryError),
    Seq(SeqError),
    Replay(ReplayError),
}

impl From<SeqError> for WorldError {
    fn from(e: SeqError) -> Self {
        Self::Seq(e)
    }
}

impl std::fmt::Display for WorldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownPlayer { player } => write!(f, "unknown player {}", wrp_spec::hex(&player[..4])),
            Self::RegionNotActive { region } => write!(f, "region {} is not active", region),
            Self::AlreadySplit { region } => write!(f, "region {} is already split", region),
            Self::CannotSplit { region } => {
                write!(f, "region {} cannot be split (too few or coincident entities)", region)
            }
            Self::NotSplit { region } => write!(f, "region {} was never split", region),
            Self::MergeConflict { region, entity } => write!(
                f,
                "region {} cannot merge: both halves disagree on entity {}",
                region, entity
            ),
            Self::OutOfWorld { x, y } => write!(
                f,
                "position outside world bounds: ({}, {})",
                x.0 as f64 / (1u64 << 32) as f64,
                y.0 as f64 / (1u64 << 32) as f64
            ),
            Self::AlreadyJoined { player } => write!(f, "player already joined {}", wrp_spec::hex(&player[..4])),
            Self::ActorMismatch { expected, got } => write!(
                f,
                "actor mismatch: expected {}, got {}",
                wrp_spec::hex(&expected[..4]),
                wrp_spec::hex(&got[..4])
            ),
            Self::EntityNotMaterialized { .. } => write!(f, "entity not materialized yet"),
            Self::AuthoritySignature => write!(f, "authority signature rejected"),
            Self::SameRegion { region } => write!(f, "target region {} is already current", region),
            Self::MigrationPending { ticket, .. } => {
                write!(f, "migration already pending (ticket {})", ticket)
            }
            Self::UnknownTicket { id } => write!(f, "unknown migration ticket {}", id),
            Self::GenesisMismatch { .. } => write!(f, "snapshot genesis mismatch"),
            Self::SnapshotCorrupt { detail } => write!(f, "corrupt snapshot: {}", detail),
            Self::Directory(e) => write!(f, "region directory: {}", e),
            Self::Seq(e) => write!(f, "sequencer: {:?}", e),
            Self::Replay(e) => write!(f, "replay: {:?}", e),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlayerSession {
    pub player: PubKey,
    pub entity_id: u64,
    pub region: RegionId,
    pub position: (Fixed64, Fixed64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinReceipt {
    pub player: PubKey,
    pub entity_id: u64,
    pub region: RegionId,
    /// 该区域是否因这次 join 而被重新激活。
    pub region_activated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaveReceipt {
    pub region: RegionId,
    /// 离开后区域是否已无玩家（将在 tick 推进后归档）。
    pub region_empty: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationReceipt {
    pub from: RegionId,
    pub to: RegionId,
    pub entity_id: u64,
    /// 是否真正跨区。同区只更新位置。
    pub migrated: bool,
}

/// 两阶段迁移的阶段。
///
/// `Prepared` 是**有意留下的双份窗口**：实体同时在源区与目标区存在。
/// 双份可以被 `detect_duplicates` 发现并修复；丢实体则无法恢复。
/// 因此顺序必须是「先建后删」，不能反过来。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationStage {
    /// 目标区已创建，源区尚未删除。此刻实体是双份。
    Prepared,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationTicket {
    pub id: u64,
    pub player: PubKey,
    pub entity_id: u64,
    pub from: RegionId,
    pub to: RegionId,
    pub position: (Fixed64, Fixed64),
    pub stage: MigrationStage,
}

#[derive(Clone, Debug)]
pub struct WorldTick {
    pub tick: u64,
    pub regions: Vec<(RegionId, TickOutcome)>,
    /// 本 tick 归档的区域。
    pub archived: Vec<RegionId>,
    /// 本 tick 请求分裂的区域。
    ///
    /// **只是请求**：真正的分裂由调用方显式调 `split_region` 完成
    /// （按轴切分、事件迁移、路由改道、玩家改派，ADR-037）。
    /// 自动触发器（按什么信号决定分裂）未做，所以这里显式返回而不是静默忽略——
    /// 静默忽略会让人以为分裂已经生效。
    pub splits: Vec<RegionId>,
}

struct ArchivedRegion {
    log: EventLog,
    checkpoint: Checkpoint,
    state: wrp_kernel::State,
}

/// 单个区域的持久化形态：日志 + 状态快照 + 锚点检查点。
///
/// 检查点可能**未签名**（该区域还没到出块周期）。恢复只依赖它的
/// `state_root` 做一致性校验，签名验证是上层的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionSnapshot {
    pub region: RegionId,
    pub log: Vec<u8>,
    pub state: Vec<u8>,
    pub checkpoint: Checkpoint,
    /// true 表示该区域已归档。恢复时必须回到 archived，而不是当成活跃区域继续推进。
    pub archived: bool,
}

/// 世界快照。用于崩溃恢复：重建后从各区域的检查点续跑，不重放全历史。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldSnapshot {
    pub version: u16,
    pub genesis_id: GenesisId,
    pub tick: u64,
    pub system_seq: u64,
    pub next_ticket: u64,
    /// 世界检查点链头。恢复后继续产出世界检查点时，`prev` 必须接上。
    pub world_head: wrp_spec::Hash32,
    pub players: Vec<PlayerSession>,
    pub tickets: Vec<MigrationTicket>,
    pub regions: Vec<RegionSnapshot>,
}

const SNAPSHOT_MAGIC: &[u8; 9] = b"WRPSNAP\x00\x02";
const MAX_SNAPSHOT_BLOB: usize = 64 * 1024 * 1024;
const MAX_SNAPSHOT_ITEMS: u32 = 1_000_000;

impl WorldSnapshot {
    pub const VERSION: u16 = 2;

    pub fn encode(&self) -> Vec<u8> {
        let mut c = wrp_spec::Canon::new();
        c.u16(self.version)
            .hash(&self.genesis_id)
            .u64(self.tick)
            .u64(self.system_seq)
            .u64(self.next_ticket)
            .hash(&self.world_head);

        c.u32(self.players.len() as u32);
        for p in &self.players {
            c.hash(&p.player)
                .u64(p.entity_id)
                .region(p.region)
                .i64(p.position.0 .0)
                .i64(p.position.1 .0);
        }

        c.u32(self.tickets.len() as u32);
        for t in &self.tickets {
            c.u64(t.id)
                .hash(&t.player)
                .u64(t.entity_id)
                .region(t.from)
                .region(t.to)
                .i64(t.position.0 .0)
                .i64(t.position.1 .0)
                .u8(0); // stage: 目前只有 Prepared
        }

        c.u32(self.regions.len() as u32);
        for r in &self.regions {
            c.region(r.region)
                .u8(r.archived as u8)
                .blob(&r.log)
                .blob(&r.state)
                .blob(&r.checkpoint.canonical_bytes());
        }

        let mut out = Vec::with_capacity(8 + 64);
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&c.finish());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = wrp_spec::Reader::new(bytes);
        if r.take(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
            return None;
        }
        let version = r.u16()?;
        let genesis_id = r.hash()?;
        let tick = r.u64()?;
        let system_seq = r.u64()?;
        let next_ticket = r.u64()?;
        let world_head = r.hash()?;

        let player_count = r.u32()?;
        if player_count > MAX_SNAPSHOT_ITEMS {
            return None;
        }
        let mut players = Vec::with_capacity(player_count as usize);
        for _ in 0..player_count {
            players.push(PlayerSession {
                player: r.hash()?,
                entity_id: r.u64()?,
                region: r.region()?,
                position: (Fixed64(r.i64()?), Fixed64(r.i64()?)),
            });
        }

        let ticket_count = r.u32()?;
        if ticket_count > MAX_SNAPSHOT_ITEMS {
            return None;
        }
        let mut tickets = Vec::with_capacity(ticket_count as usize);
        for _ in 0..ticket_count {
            let id = r.u64()?;
            let player = r.hash()?;
            let entity_id = r.u64()?;
            let from = r.region()?;
            let to = r.region()?;
            let position = (Fixed64(r.i64()?), Fixed64(r.i64()?));
            match r.u8()? {
                0 => {}
                _ => return None,
            }
            tickets.push(MigrationTicket {
                id,
                player,
                entity_id,
                from,
                to,
                position,
                stage: MigrationStage::Prepared,
            });
        }

        let region_count = r.u32()?;
        if region_count > MAX_SNAPSHOT_ITEMS {
            return None;
        }
        let mut regions = Vec::with_capacity(region_count as usize);
        for _ in 0..region_count {
            let region = r.region()?;
            let archived = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let log = r.blob(MAX_SNAPSHOT_BLOB)?.to_vec();
            let state = r.blob(MAX_SNAPSHOT_BLOB)?.to_vec();
            let checkpoint = Checkpoint::from_bytes(r.blob(MAX_SNAPSHOT_BLOB)?)?;
            regions.push(RegionSnapshot { region, log, state, checkpoint, archived });
        }

        r.finish()?;
        Some(Self {
            version,
            genesis_id,
            tick,
            system_seq,
            next_ticket,
            world_head,
            players,
            tickets,
            regions,
        })
    }
}

pub struct World {
    genesis_id: GenesisId,
    config: WorldConfig,
    kernel: Arc<dyn RuleKernel>,
    /// 系统身份：签 Spawn/Despawn 这类世界自己发起的事件。
    authority: InputSigner,
    verifier: InputVerifier,
    signer: Option<RootSigner>,
    active: BTreeMap<RegionId, Sequencer>,
    archived: BTreeMap<RegionId, ArchivedRegion>,
    /// 最近一次已签检查点。签名是有状态操作，不能由只读查询现算。
    latest_checkpoints: BTreeMap<RegionId, Checkpoint>,
    players: BTreeMap<PubKey, PlayerSession>,
    /// 已无人但还在等最后一个 tick 执行完的区域。
    pending_archive: BTreeSet<RegionId>,
    /// 每个活跃区域的生命周期状态机。归档后移除（下次进入重新从 Dormant 开始）。
    lifecycles: BTreeMap<RegionId, RegionRuntime>,
    /// 已分裂的 cell → 路由。键是**父 cell**，不是子区域。
    splits: BTreeMap<RegionId, SplitRoute>,
    /// 下一个子区域编号。单调递增，不复用：复用会让旧证据指认到新区域。
    next_child: u32,
    /// 未完成的迁移。键是票号，不是玩家——同一玩家同时只允许一张。
    tickets: BTreeMap<u64, MigrationTicket>,
    next_ticket: u64,
    tick: u64,
    system_seq: u64,
    /// 打点句柄。`None` = 不观测。
    metrics: Option<WorldMetrics>,
    /// 上一个世界检查点的哈希；创世为全零。用于世界级承诺链。
    world_head: wrp_spec::Hash32,
}

impl World {
    pub fn new(
        genesis_id: GenesisId,
        config: WorldConfig,
        kernel: Arc<dyn RuleKernel>,
        authority: InputSigner,
        signer: Option<RootSigner>,
    ) -> Self {
        Self {
            genesis_id,
            config,
            kernel,
            authority,
            verifier: InputVerifier::new(genesis_id),
            signer,
            active: BTreeMap::new(),
            archived: BTreeMap::new(),
            latest_checkpoints: BTreeMap::new(),
            players: BTreeMap::new(),
            pending_archive: BTreeSet::new(),
            lifecycles: BTreeMap::new(),
            splits: BTreeMap::new(),
            next_child: 0,
            tickets: BTreeMap::new(),
            next_ticket: 0,
            tick: 0,
            system_seq: 0,
            metrics: None,
            world_head: [0u8; 32],
        }
    }

    /// 挂载指标注册表。显式注入：一个进程里可能同时跑多个世界。
    pub fn attach_metrics(&mut self, metrics: &std::sync::Arc<wrp_obs::Metrics>) {
        self.metrics = Some(WorldMetrics {
            regions_active: metrics.gauge("world.regions.active"),
            regions_archived: metrics.gauge("world.regions.archived"),
            players: metrics.gauge("world.players"),
            archived_total: metrics.counter("world.regions.archived_total"),
            splits: metrics.counter("world.splits"),
            merges: metrics.counter("world.merges"),
            tick: metrics.gauge("world.tick"),
            advance: metrics.histogram("world.advance.duration_us"),
        });
        self.publish_gauges();
    }

    /// 瞬时值在每次推进后重算。它们必须反映**当前**，不能累加——
    /// 累加出来的是「历史上曾经活跃过多少区域」，那是另一个指标。
    fn publish_gauges(&self) {
        if let Some(m) = &self.metrics {
            m.regions_active.set(self.active.len() as i64);
            m.regions_archived.set(self.archived.len() as i64);
            m.players.set(self.players.len() as i64);
            // tick 用瞬时值而不是计数器：split/merge 也会推进时间，
            // 用「advance 调用次数」当 tick 会与实际高度不一致。
            m.tick.set(self.tick as i64);
        }
    }

    /// 玩家进入世界：在对应区域落一个实体。
    pub fn join(
        &mut self,
        player: PubKey,
        position: (Fixed64, Fixed64),
    ) -> Result<JoinReceipt, WorldError> {
        if self.players.contains_key(&player) {
            return Err(WorldError::AlreadyJoined { player });
        }
        let region = self.region_of(position)?;
        let entity_id = derive_entity_id(&player);
        let activated = !self.active.contains_key(&region);

        self.submit_system(
            region,
            InputPayload::Spawn {
                entity_id,
                x: position.0,
                y: position.1,
                hp: self.config.spawn_hp,
            },
        )?;

        self.players.insert(
            player,
            PlayerSession { player, entity_id, region, position },
        );
        self.pending_archive.remove(&region);

        Ok(JoinReceipt { player, entity_id, region, region_activated: activated })
    }

    /// 玩家离开：实体从区域移除；区域无人时排队归档。
    pub fn leave(&mut self, player: &PubKey) -> Result<LeaveReceipt, WorldError> {
        let session = self
            .players
            .remove(player)
            .ok_or(WorldError::UnknownPlayer { player: *player })?;
        self.submit_system(session.region, InputPayload::Despawn { entity_id: session.entity_id })?;

        let empty = !self.players.values().any(|s| s.region == session.region);
        if empty {
            self.pending_archive.insert(session.region);
        }
        Ok(LeaveReceipt { region: session.region, region_empty: empty })
    }

    /// 提交玩家输入。必须由玩家本人签名。
    pub fn submit(
        &mut self,
        player: &PubKey,
        input: SignedInput,
        arrival_tick: u64,
    ) -> Result<wrp_seq::SubmitReceipt, WorldError> {
        if input.actor != *player {
            return Err(WorldError::ActorMismatch { expected: *player, got: input.actor });
        }
        let region = self
            .players
            .get(player)
            .ok_or(WorldError::UnknownPlayer { player: *player })?
            .region;
        let seq = self.ensure_active(region)?;
        Ok(seq.submit(input, arrival_tick)?)
    }

    /// 跨区域移动的便捷入口：等价于 `begin_migrate` + `commit_migrate`。
    ///
    /// 需要强一致时请直接用两阶段 API——这条便捷路径在两步之间仍可被中断，
    /// 只是中断后会留下可检测的双份，而不是丢实体。
    pub fn migrate(
        &mut self,
        player: &PubKey,
        new_position: (Fixed64, Fixed64),
    ) -> Result<MigrationReceipt, WorldError> {
        let old_region = self
            .players
            .get(player)
            .ok_or(WorldError::UnknownPlayer { player: *player })?
            .region;

        let new_region = self.region_of(new_position)?;
        if new_region == old_region {
            let entity_id = self
                .players
                .get(player)
                .ok_or(WorldError::UnknownPlayer { player: *player })?
                .entity_id;
            if let Some(s) = self.players.get_mut(player) {
                s.position = new_position;
            }
            return Ok(MigrationReceipt {
                from: old_region,
                to: old_region,
                entity_id,
                migrated: false,
            });
        }

        let ticket = self.begin_migrate(player, new_position)?;
        let entity_id = ticket.entity_id;
        self.commit_migrate(ticket.id)?;
        Ok(MigrationReceipt {
            from: old_region,
            to: new_region,
            entity_id,
            migrated: true,
        })
    }

    /// **阶段一**：在目标区创建实体。此刻实体在源区与目标区**同时存在**。
    ///
    /// 这个双份窗口是刻意设计的：双份可被 `detect_duplicates` 发现并修复，
    /// 而「先删后建」一旦中断就是不可恢复的丢失。
    pub fn begin_migrate(
        &mut self,
        player: &PubKey,
        new_position: (Fixed64, Fixed64),
    ) -> Result<MigrationTicket, WorldError> {
        if let Some(existing) = self.tickets.values().find(|t| t.player == *player) {
            return Err(WorldError::MigrationPending { player: *player, ticket: existing.id });
        }

        let (old_region, entity_id, hp) = self.snapshot_player(player)?;
        let new_region = self.region_of(new_position)?;
        if new_region == old_region {
            return Err(WorldError::SameRegion { region: old_region });
        }

        self.submit_system(
            new_region,
            InputPayload::Spawn {
                entity_id,
                x: new_position.0,
                y: new_position.1,
                hp,
            },
        )?;

        self.next_ticket += 1;
        let ticket = MigrationTicket {
            id: self.next_ticket,
            player: *player,
            entity_id,
            from: old_region,
            to: new_region,
            position: new_position,
            stage: MigrationStage::Prepared,
        };
        self.tickets.insert(ticket.id, ticket.clone());
        self.pending_archive.remove(&new_region);
        Ok(ticket)
    }

    /// **阶段二**：删除源区实体，会话切到目标区。
    pub fn commit_migrate(&mut self, ticket_id: u64) -> Result<(), WorldError> {
        let ticket = self
            .tickets
            .get(&ticket_id)
            .ok_or(WorldError::UnknownTicket { id: ticket_id })?
            .clone();

        self.submit_system(
            ticket.from,
            InputPayload::Despawn { entity_id: ticket.entity_id },
        )?;

        if let Some(session) = self.players.get_mut(&ticket.player) {
            session.region = ticket.to;
            session.position = ticket.position;
        }
        let empty = !self.players.values().any(|s| s.region == ticket.from);
        if empty {
            self.pending_archive.insert(ticket.from);
        }

        self.tickets.remove(&ticket_id);
        Ok(())
    }

    /// 回滚阶段一：删除目标区刚建的实体，源区保持不变。
    pub fn abort_migrate(&mut self, ticket_id: u64) -> Result<(), WorldError> {
        let ticket = self
            .tickets
            .get(&ticket_id)
            .ok_or(WorldError::UnknownTicket { id: ticket_id })?
            .clone();

        self.submit_system(
            ticket.to,
            InputPayload::Despawn { entity_id: ticket.entity_id },
        )?;
        self.tickets.remove(&ticket_id);
        Ok(())
    }

    /// 扫描「同一实体出现在多个活跃区域」的情况。返回空表示一致。
    ///
    /// 这是迁移中断后的**可观测证据**：只要 `begin` 过而没 `commit`，
    /// 这里就一定能看到双份，据此可以决定补提交还是回滚。
    pub fn detect_duplicates(&self) -> Vec<(u64, Vec<RegionId>)> {
        let mut seen: BTreeMap<u64, Vec<RegionId>> = BTreeMap::new();
        for (region, seq) in &self.active {
            for id in seq.state().entities.keys() {
                seen.entry(*id).or_default().push(*region);
            }
        }
        seen.into_iter()
            .filter(|(_, regions)| regions.len() > 1)
            .collect()
    }

    pub fn pending_migration(&self, player: &PubKey) -> Option<&MigrationTicket> {
        self.tickets.values().find(|t| t.player == *player)
    }

    pub fn open_tickets(&self) -> usize {
        self.tickets.len()
    }

    /// 取玩家当前实体状态：区域、实体 ID、生命值。
    fn snapshot_player(&self, player: &PubKey) -> Result<(RegionId, u64, i64), WorldError> {
        let session = self
            .players
            .get(player)
            .ok_or(WorldError::UnknownPlayer { player: *player })?;
        let hp = self
            .active
            .get(&session.region)
            .and_then(|s| s.state().entities.get(&session.entity_id))
            .map(|e| e.hp)
            .ok_or(WorldError::EntityNotMaterialized { player: *player })?;
        Ok((session.region, session.entity_id, hp))
    }

    /// 推进世界一个 tick：所有活跃区域对齐到同一 tick。
    /// 把一个过载区域一分为二。
    ///
    /// ## 为什么用事件而不是「状态交接」
    ///
    /// 子区域的历史必须**自包含**：审计是从空状态重放日志、再比对状态根。
    /// 如果子区域直接继承父区域的内存状态，它的日志里没有任何事件能重建这个状态，
    /// 于是它自己的诚实检查点会被判成造假——把整条信任链挖掉一块。
    ///
    /// 所以迁移走普通事件：父区域 `Despawn`、子区域 `Spawn`，两条日志各自可重放。
    /// 代价是**每个被迁移的实体两条事件**，一个上万实体的区域会产生两万条事件；
    /// 这条成本是真实的，不该被「分裂很快」这种说法盖过去。
    ///
    /// ## 前置条件
    ///
    /// 区域必须活跃、未分裂过、且状态能切开（实体 ≥ 2 且不全在同一坐标）。
    /// 分裂占用一个 tick；期间若有输入正好作用于被迁移的实体，内核会报错而不是
    /// 悄悄分叉——**失败要响亮**。
    pub fn split_region(
        &mut self,
        parent: RegionId,
        axis: Axis,
    ) -> Result<SplitReceipt, WorldError> {
        // 先判存在性：对一个从未激活的区域说「已经分裂过」会把人带偏。
        if !self.active.contains_key(&parent) {
            return Err(WorldError::RegionNotActive { region: parent });
        }
        if self.splits.contains_key(&parent) || parent.is_child() {
            return Err(WorldError::AlreadySplit { region: parent });
        }

        let state = self
            .active
            .get(&parent)
            .expect("checked above")
            .state()
            .clone();
        let plan = plan_split_disjoint(&state, axis)
            .ok_or(WorldError::CannotSplit { region: parent })?;

        // 分裂占用一个 tick：迁移事件必须在同一次推进里执行完，
        // 否则会出现「路由已改、实体还没搬」的窗口。
        self.tick += 1;
        let target = self.tick;
        let child = RegionId::child(self.next_child);
        self.next_child = self.next_child.saturating_add(1);

        // 子区域从空日志起跑：它的历史从这一刻开始，且完全由事件构成。
        self.ensure_active(child)?;

        // `arrival + buffer == target`，与 buffer 配置无关。
        let arrival = target.saturating_sub(self.config.seq.buffer_ticks);
        for id in &plan.high_ids {
            let Some(entity) = state.entities.get(id).cloned() else {
                return Err(WorldError::CannotSplit { region: parent });
            };
            self.submit_system_at(parent, InputPayload::Despawn { entity_id: *id }, arrival)?;
            self.submit_system_at(
                child,
                InputPayload::Spawn {
                    entity_id: *id,
                    x: entity.x,
                    y: entity.y,
                    hp: entity.hp,
                },
                arrival,
            )?;
        }

        for region in [parent, child] {
            let outcome = {
                let seq = self
                    .active
                    .get_mut(&region)
                    .expect("both regions are active");
                seq.advance_to(target)?
            };
            if let Some(cp) = outcome.checkpoint {
                self.latest_checkpoints.insert(region, cp);
            }
        }

        // 路由与玩家改派必须在事件落地**之后**：否则玩家会被指到一个还没有实体的区域。
        self.splits.insert(
            parent,
            SplitRoute { axis, pivot: plan.pivot, low: parent, high: child },
        );
        let mut moved_players = 0usize;
        for session in self.players.values_mut() {
            if session.region != parent {
                continue;
            }
            let key = match axis {
                Axis::X => session.position.0,
                Axis::Y => session.position.1,
            };
            if key >= plan.pivot {
                session.region = child;
                moved_players += 1;
            }
        }

        if let Some(m) = &self.metrics {
            m.splits.inc();
        }
        self.publish_gauges();

        Ok(SplitReceipt {
            parent,
            low: parent,
            high: child,
            moved_players,
            tick: target,
        })
    }

    /// 把一个分裂出来的子区域折叠回父区域。
    ///
    /// ## 与分裂对称的做法
    ///
    /// 子区域的实体用 `Spawn` 事件重新写进父区域，因此父区域的日志**仍然自包含**：
    /// 从空状态重放，能重建合并后的状态。若改成「直接把内存状态拼起来」，
    /// 父区域的日志重建不出合并结果，它自己的检查点就会被审计判成造假
    /// ——与分裂时不能做状态交接是同一个理由。
    ///
    /// ## 冲突不替任何人做决定
    ///
    /// 两半对同一实体给出不同状态时返回 `MergeConflict`，**不选边**。
    /// 选边等于让「谁先合并谁说了算」，而这正是分裂时用不镜像切分避免的事。
    ///
    /// ## 前置条件
    ///
    /// 父区域与子区域都必须活跃（子区域已被 drain 归档时不能合并）。
    /// 合并占用一个 tick，与分裂相同。
    pub fn merge_region(&mut self, parent: RegionId) -> Result<MergeReceipt, WorldError> {
        let route = *self
            .splits
            .get(&parent)
            .ok_or(WorldError::NotSplit { region: parent })?;

        let low_state = self
            .active
            .get(&parent)
            .ok_or(WorldError::RegionNotActive { region: parent })?
            .state()
            .clone();
        let high_state = self
            .active
            .get(&route.high)
            .ok_or(WorldError::RegionNotActive { region: route.high })?
            .state()
            .clone();

        let merged = merge_states(&low_state, &high_state).map_err(|c| {
            WorldError::MergeConflict { region: parent, entity: c.id }
        })?;

        self.tick += 1;
        let target = self.tick;
        let arrival = target.saturating_sub(self.config.seq.buffer_ticks);

        // 只补发「合并后有、父区域当前没有」的实体。
        // 两边都有的实体值必然相同（merge_states 已经保证），不需要事件。
        let mut replayed = 0usize;
        for (id, entity) in &merged.entities {
            if low_state.entities.contains_key(id) {
                continue;
            }
            self.submit_system_at(
                parent,
                InputPayload::Spawn {
                    entity_id: *id,
                    x: entity.x,
                    y: entity.y,
                    hp: entity.hp,
                },
                arrival,
            )?;
            replayed += 1;
        }

        let outcome = {
            let seq = self
                .active
                .get_mut(&parent)
                .expect("parent checked above");
            seq.advance_to(target)?
        };
        if let Some(cp) = outcome.checkpoint {
            self.latest_checkpoints.insert(parent, cp);
        }

        // 子区域归档：它确实存在过，历史要留着。
        self.archive(route.high);
        self.lifecycles.remove(&route.high);
        self.pending_archive.remove(&route.high);
        self.splits.remove(&parent);

        // 玩家回到父区域。合并后路由已撤，`region_of` 会重新返回父区域。
        for session in self.players.values_mut() {
            if session.region == route.high {
                session.region = parent;
            }
        }

        if let Some(m) = &self.metrics {
            m.merges.inc();
            // 合并也归档了一个区域。不记的话，`archived` 是 1 而 `archived_total` 是 0——
            // 两个指标互相矛盾，看板比没有还糟。
            m.archived_total.add(1);
        }
        self.publish_gauges();

        Ok(MergeReceipt {
            parent,
            folded: route.high,
            entities: merged.len(),
            replayed_events: replayed,
            tick: target,
        })
    }

    /// 推进一步，并记录耗时。
    ///
    /// 记为**所有调用**的耗时（包括失败的那些）：失败前也照样跑了规则。
    /// 因此 `count` 等于 `advance` 被调用的次数，不是「成功推进的 tick 数」。
    pub fn advance(&mut self) -> Result<WorldTick, WorldError> {
        let started = std::time::Instant::now();
        let result = self.advance_inner();
        if let Some(m) = &self.metrics {
            m.advance.observe_duration(started.elapsed());
        }
        result
    }

    fn advance_inner(&mut self) -> Result<WorldTick, WorldError> {
        self.tick += 1;
        let target = self.tick;
        let regions: Vec<RegionId> = self.active.keys().copied().collect();
        let mut outcomes = Vec::new();

        for region in regions {
            let outcome = {
                let seq = self
                    .active
                    .get_mut(&region)
                    .expect("region listed as active");
                if seq.current_tick() >= target {
                    continue;
                }
                seq.advance_to(target)?
            };
            if let Some(cp) = &outcome.checkpoint {
                self.latest_checkpoints.insert(region, cp.clone());
            }
            outcomes.push((region, outcome));
        }

        // 生命周期推进：只在这里判定，不散落在 join/leave 里。
        // 一个区域「是否该消失」是随时间演化的判断，写在事件处理里必然会漏掉
        // 「离开后没人再触发」的那条路径。
        let mut splits: Vec<RegionId> = Vec::new();
        let regions: Vec<RegionId> = self.active.keys().copied().collect();
        for region in regions {
            let players = self
                .players
                .values()
                .filter(|s| s.region == region)
                .count() as u32;
            let policy = self.config.region_policy;
            let life = self
                .lifecycles
                .entry(region)
                .or_insert_with(|| RegionRuntime::new(region));
            match life.tick(players, target, &policy) {
                RegionEvent::DrainingStarted => {
                    self.pending_archive.insert(region);
                }
                // 玩家在 drain 窗口内回流：取消归档，而不是先归档再重建。
                RegionEvent::Resumed => {
                    self.pending_archive.remove(&region);
                }
                RegionEvent::SplitRequested => splits.push(region),
                _ => {}
            }
        }

        // `drain_ticks == 0` 时不做等待，保留旧语义（空即归档）。
        let wait_for_drain = self.config.region_policy.drain_ticks > 0;
        let to_archive: Vec<RegionId> = self
            .pending_archive
            .iter()
            .copied()
            .filter(|region| {
                if self.players.values().any(|s| s.region == *region) {
                    return false;
                }
                if self.active.get(region).map(|s| s.pending() != 0).unwrap_or(false) {
                    return false;
                }
                if wait_for_drain {
                    // 只有真正走完 drain 窗口才允许归档。
                    let draining = self
                        .lifecycles
                        .get(region)
                        .map(|l| l.phase == RegionPhase::Draining)
                        .unwrap_or(false);
                    if !draining {
                        return false;
                    }
                }
                true
            })
            .collect();
        for region in &to_archive {
            self.archive(*region);
            self.pending_archive.remove(region);
            self.lifecycles.remove(region);
        }

        if let Some(m) = &self.metrics {
            m.archived_total.add(to_archive.len() as u64);
        }
        self.publish_gauges();

        Ok(WorldTick { tick: self.tick, regions: outcomes, archived: to_archive, splits })
    }

    // ------------------------------------------------------------ 查询

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.genesis_id
    }

    pub fn active_regions(&self) -> Vec<RegionId> {
        self.active.keys().copied().collect()
    }

    pub fn archived_regions(&self) -> Vec<RegionId> {
        self.archived.keys().copied().collect()
    }

    pub fn session(&self, player: &PubKey) -> Option<&PlayerSession> {
        self.players.get(player)
    }

    pub fn player_count(&self) -> usize {
        self.players.len()
    }

    pub fn region_root(&self, region: RegionId) -> Option<Hash32> {
        self.active.get(&region).map(|s| s.state().root())
    }

    /// 活跃区域的状态。分裂测试与运维排查用；不暴露定序器本身。
    pub fn active_region_state(&self, region: RegionId) -> Option<&State> {
        self.active.get(&region).map(|s| s.state())
    }

    /// 活跃区域的日志与其状态根。用于「只凭日志能否重建状态」的自检。
    pub fn region_log_and_root(&self, region: RegionId) -> Option<(EventLog, Hash32)> {
        self.active
            .get(&region)
            .map(|s| (s.log().clone(), s.state().root()))
    }

    /// 世界目录：每个区域 → 它最近一次检查点哈希。
    ///
    /// 只收录**已有检查点**的区域。活跃但还没出块的区域不在目录里——
    /// 不能为一个尚未签名的东西作证。`world_checkpoint` 会先补齐检查点再取目录，
    /// 所以正常情况下不会漏。归档区域**照常收录**：它们状态冻结，但仍属于这个世界。
    pub fn directory(&self) -> Result<wrp_spec::directory::RegionDirectory, WorldError> {
        let mut entries = Vec::with_capacity(self.active.len() + self.archived.len());
        for region in self.active.keys() {
            if let Some(cp) = self.latest_checkpoints.get(region) {
                entries.push((*region, cp.hash()));
            }
        }
        for (region, archived) in &self.archived {
            entries.push((*region, archived.checkpoint.hash()));
        }
        wrp_spec::directory::RegionDirectory::new(&entries).map_err(WorldError::Directory)
    }

    /// 产出世界检查点，并把 `world_head` 推进一格。
    ///
    /// 产出前先给所有还没出块的活跃区域补一个检查点，避免目录静默漏掉某个区域。
    /// 这不是「为了让测试通过」的补齐——世界级承诺漏掉一个区域，
    /// 等于让该区域在世界的视野里不存在。
    ///
    /// 返回的结构**未签名**；签名用根集群对 `wc.hash()` 出门限证明。
    pub fn world_checkpoint(&mut self) -> Result<wrp_spec::directory::WorldCheckpoint, WorldError> {
        let regions: Vec<RegionId> = self.active.keys().copied().collect();
        for region in regions {
            if self.latest_checkpoints.contains_key(&region) {
                continue;
            }
            if let Some(seq) = self.active.get_mut(&region) {
                let checkpoint = seq.make_checkpoint();
                self.latest_checkpoints.insert(region, checkpoint);
            }
        }

        let directory = self.directory()?;
        let wc = wrp_spec::directory::WorldCheckpoint {
            version: wrp_spec::directory::WorldCheckpoint::VERSION,
            height: self.tick,
            genesis_id: self.genesis_id,
            directory_root: directory.root(),
            prev_world_checkpoint: self.world_head,
        };
        self.world_head = wc.hash();
        Ok(wc)
    }

    pub fn world_head(&self) -> Hash32 {
        self.world_head
    }

    /// 「区域 R 在这个世界根下」的包含证明。
    pub fn region_proof(
        &self,
        region: RegionId,
    ) -> Result<Option<wrp_spec::directory::RegionProof>, WorldError> {
        Ok(self.directory()?.proof(region))
    }

    /// 最近一次已签检查点。没有到期检查点时返回 None，而不是现造一个未签的。
    pub fn region_checkpoint(&self, region: RegionId) -> Option<Checkpoint> {
        self.latest_checkpoints
            .get(&region)
            .cloned()
            .or_else(|| self.archived.get(&region).map(|a| a.checkpoint.clone()))
    }

    /// 区域状态只读快照，用于断言与调试。
    pub fn region_state(&self, region: RegionId) -> Option<&wrp_kernel::State> {
        self.active.get(&region).map(|s| s.state())
    }

    // ------------------------------------------------------------ 内部

    /// 位置 → 区域。越出世界边界返回 `OutOfWorld`，**不夹取**：
    /// 夹取会把边界外的玩家悄悄塞进边缘区域，比拒绝更难排查。
    fn region_of(&self, position: (Fixed64, Fixed64)) -> Result<RegionId, WorldError> {
        let cell = self.config.grid.cell_of(position.0, position.1);
        let base = self
            .config
            .grid
            .region_id(cell)
            .ok_or(WorldError::OutOfWorld { x: position.0, y: position.1 })?;
        Ok(self.route(base, position))
    }

    /// 已分裂的 cell 按分界线改道；未分裂的原样返回。
    fn route(&self, base: RegionId, position: (Fixed64, Fixed64)) -> RegionId {
        match self.splits.get(&base) {
            None => base,
            Some(r) => {
                let key = match r.axis {
                    Axis::X => position.0,
                    Axis::Y => position.1,
                };
                if key < r.pivot {
                    r.low
                } else {
                    r.high
                }
            }
        }
    }

    /// 某 cell 分裂后的两个子区域。未分裂返回 `None`。
    pub fn split_of(&self, base: RegionId) -> Option<(RegionId, RegionId)> {
        self.splits.get(&base).map(|r| (r.low, r.high))
    }

    fn ensure_active(&mut self, region: RegionId) -> Result<&mut Sequencer, WorldError> {
        if !self.active.contains_key(&region) {
            let seq = match self.archived.remove(&region) {
                Some(archived) => Sequencer::recover(
                    self.config.seq,
                    self.kernel.clone(),
                    archived.log,
                    &archived.checkpoint,
                    &archived.state,
                    self.signer.clone(),
                )
                .map_err(WorldError::Replay)?,
                None => Sequencer::new(
                    self.config.seq,
                    self.genesis_id,
                    region,
                    self.kernel.clone(),
                    self.signer.clone(),
                ),
            };
            self.active.insert(region, seq);
        }
        Ok(self.active.get_mut(&region).expect("just inserted"))
    }

    fn submit_system(
        &mut self,
        region: RegionId,
        payload: InputPayload,
    ) -> Result<(), WorldError> {
        let tick = self.tick;
        self.submit_system_at(region, payload, tick)
    }

    /// 指定到达 tick 的系统事件。分裂要在**同一次推进**里把迁移事件排进去，
    /// 所以需要显式控制到达时刻（`arrival + buffer` 才是执行 tick）。
    fn submit_system_at(
        &mut self,
        region: RegionId,
        payload: InputPayload,
        arrival: u64,
    ) -> Result<(), WorldError> {
        self.system_seq += 1;
        let envelope = self
            .authority
            .sign(region, arrival, self.system_seq, payload);
        let input = self
            .verifier
            .verify(&envelope)
            .map_err(|_| WorldError::AuthoritySignature)?;
        let seq = self.ensure_active(region)?;
        seq.submit(input, arrival)?;
        Ok(())
    }

    fn archive(&mut self, region: RegionId) {
        if let Some(mut seq) = self.active.remove(&region) {
            let checkpoint = seq.make_checkpoint();
            // 目录只认「当前活着」或「归档里那份」，陈旧缓存必须清掉，
            // 否则重新激活后世界根会引用一个更旧的检查点。
            self.latest_checkpoints.remove(&region);
            self.archived.insert(
                region,
                ArchivedRegion {
                    log: seq.log().clone(),
                    checkpoint,
                    state: seq.state().clone(),
                },
            );
        }
    }
}

// ---------------------------------------------------------------- 快照与恢复

impl World {
    /// 导出世界快照。活跃区域与归档区域都要包含，否则重启后历史断裂。
    pub fn snapshot(&self) -> WorldSnapshot {
        let mut regions: Vec<RegionSnapshot> = Vec::new();

        for (region, seq) in &self.active {
            // 未到出块周期时现场造一个：它的 state_root 仍然正确，
            // 只是没有签名。恢复只拿它做锚点，签名验证归上层。
            let checkpoint = self
                .latest_checkpoints
                .get(region)
                .cloned()
                .unwrap_or_else(|| seq.log().checkpoint(seq.state(), [0u8; 32]));
            regions.push(RegionSnapshot {
                region: *region,
                log: seq.log().encode(),
                state: seq.state().encode(),
                checkpoint,
                archived: false,
            });
        }

        for (region, archived) in &self.archived {
            regions.push(RegionSnapshot {
                region: *region,
                log: archived.log.encode(),
                state: archived.state.encode(),
                checkpoint: archived.checkpoint.clone(),
                archived: true,
            });
        }

        WorldSnapshot {
            version: WorldSnapshot::VERSION,
            genesis_id: self.genesis_id,
            tick: self.tick,
            system_seq: self.system_seq,
            next_ticket: self.next_ticket,
            world_head: self.world_head,
            players: self.players.values().cloned().collect(),
            tickets: self.tickets.values().cloned().collect(),
            regions,
        }
    }

    /// 从快照重建世界。
    ///
    /// 每个区域都做三重校验：日志能解码、状态能解码、状态根与检查点一致。
    /// 任一不符即拒绝——宁可拒绝启动，也不带着错状态继续跑。
    pub fn restore(
        snapshot: &WorldSnapshot,
        config: WorldConfig,
        kernel: Arc<dyn RuleKernel>,
        authority: InputSigner,
        signer: Option<RootSigner>,
    ) -> Result<Self, WorldError> {
        if snapshot.version != WorldSnapshot::VERSION {
            return Err(WorldError::SnapshotCorrupt { detail: "version" });
        }
        if snapshot.genesis_id != kernel.genesis_id() {
            return Err(WorldError::GenesisMismatch {
                expected: kernel.genesis_id(),
                got: snapshot.genesis_id,
            });
        }

        let mut world = Self::new(snapshot.genesis_id, config, kernel, authority, signer);
        world.tick = snapshot.tick;
        world.system_seq = snapshot.system_seq;
        world.next_ticket = snapshot.next_ticket;
        world.world_head = snapshot.world_head;
        for player in &snapshot.players {
            world.players.insert(player.player, player.clone());
        }
        for ticket in &snapshot.tickets {
            world.tickets.insert(ticket.id, ticket.clone());
        }

        for region_snapshot in &snapshot.regions {
            let log = EventLog::decode(&region_snapshot.log)
                .ok_or(WorldError::SnapshotCorrupt { detail: "log" })?;
            let state = State::decode(&region_snapshot.state)
                .ok_or(WorldError::SnapshotCorrupt { detail: "state" })?;
            if state.root() != region_snapshot.checkpoint.state_root {
                return Err(WorldError::SnapshotCorrupt { detail: "state_root" });
            }

            if region_snapshot.archived {
                world.archived.insert(
                    region_snapshot.region,
                    ArchivedRegion {
                        log,
                        checkpoint: region_snapshot.checkpoint.clone(),
                        state,
                    },
                );
                continue;
            }

            let sequencer = Sequencer::recover(
                config.seq,
                world.kernel.clone(),
                log,
                &region_snapshot.checkpoint,
                &state,
                world.signer.clone(),
            )
            .map_err(WorldError::Replay)?;
            world.active.insert(region_snapshot.region, sequencer);
            world
                .latest_checkpoints
                .insert(region_snapshot.region, region_snapshot.checkpoint.clone());
        }

        Ok(world)
    }
}

/// 实体 ID 由公钥派生：同一玩家在同一世界永远拿到同一 ID，跨节点一致。
fn derive_entity_id(player: &PubKey) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&player[0..8]);
    // 0 作为保留值，避免与「未分配」混淆
    u64::from_le_bytes(bytes) | 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_crypto::{verify_checkpoint_signature, InputSigner};
    use wrp_kernel::ReferenceKernel;
    use wrp_spec::{GenesisSpec, RegionId};

    const ROOT_SEED: [u8; 32] = [0x31; 32];

    fn spec_with_signer() -> (GenesisSpec, RootSigner) {
        let mut g = GenesisSpec::demo();
        g.initial_root_set = vec![[0u8; 32]];
        g.threshold_m = 1;
        g.threshold_n = 1;
        let probe = RootSigner::from_seed(ROOT_SEED, g.id());
        g.initial_root_set = vec![probe.public_key()];
        let signer = RootSigner::from_seed(ROOT_SEED, g.id());
        (g, signer)
    }

    /// 100 米一格，便于构造跨区。
    fn world() -> (World, GenesisSpec, InputSigner) {
        let (spec, signer) = spec_with_signer();
        let config = WorldConfig {
            grid: RegionGrid::new(Fixed64(100i64 << 32)),
            seq: SequencerConfig { buffer_ticks: 0, checkpoint_every: 5, ..Default::default() },
            spawn_hp: 100,
            // 这些用例测归档机制本身，不需要 drain 等待，显式声明。
            region_policy: RegionPolicy::immediate(),
        };
        let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(spec.id(), 10_000_000));
        let authority = InputSigner::from_passphrase("world-authority", spec.id());
        let world = World::new(spec.id(), config, kernel, authority, Some(signer));
        let alice = InputSigner::from_passphrase("alice", spec.id());
        (world, spec, alice)
    }

    fn pos(x: i64, y: i64) -> (Fixed64, Fixed64) {
        (Fixed64(x << 32), Fixed64(y << 32))
    }

    /// 带 drain 窗口的世界：用于验证「短暂掉线不触发归档再重建」。
    fn world_with_policy(policy: RegionPolicy) -> (World, InputSigner) {
        let (spec, signer) = spec_with_signer();
        let config = WorldConfig {
            grid: RegionGrid::new(Fixed64(100i64 << 32)),
            seq: SequencerConfig { buffer_ticks: 0, checkpoint_every: 5, ..Default::default() },
            spawn_hp: 100,
            region_policy: policy,
        };
        let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(spec.id(), 10_000_000));
        let authority = InputSigner::from_passphrase("world-authority", spec.id());
        let world = World::new(spec.id(), config, kernel, authority, Some(signer));
        let alice = InputSigner::from_passphrase("alice", spec.id());
        (world, alice)
    }

    #[test]
    fn join_creates_region_and_entity() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        assert!(r.region_activated);

        world.advance().unwrap();
        let state = world.region_state(r.region).expect("region active");
        assert_eq!(state.len(), 1);
        assert!(state.entities.contains_key(&r.entity_id));
        assert_eq!(state.entities[&r.entity_id].hp, 100);
    }

    #[test]
    fn second_join_in_same_cell_reuses_region() {
        let (mut world, _, alice) = world();
        let bob = InputSigner::from_passphrase("bob", world.genesis_id());
        let a = world.join(alice.public_key(), pos(10, 10)).unwrap();
        let b = world.join(bob.public_key(), pos(20, 20)).unwrap();

        assert_eq!(a.region, b.region, "同一 cell 必须复用区域");
        assert!(!b.region_activated);
        world.advance().unwrap();
        assert_eq!(world.region_state(a.region).unwrap().len(), 2);
    }

    #[test]
    fn players_in_different_cells_are_isolated() {
        let (mut world, _, alice) = world();
        let bob = InputSigner::from_passphrase("bob", world.genesis_id());
        let a = world.join(alice.public_key(), pos(10, 10)).unwrap();
        let b = world.join(bob.public_key(), pos(500, 500)).unwrap();
        assert_ne!(a.region, b.region);

        world.advance().unwrap();
        assert_eq!(world.region_state(a.region).unwrap().len(), 1);
        assert_eq!(world.region_state(b.region).unwrap().len(), 1);
        assert_ne!(
            world.region_root(a.region).unwrap(),
            world.region_root(b.region).unwrap()
        );
    }

    #[test]
    fn migration_moves_entity_between_regions() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        let entity_id = r.entity_id;
        assert_eq!(world.region_state(r.region).unwrap().len(), 1);

        let mig = world.migrate(&alice.public_key(), pos(500, 500)).unwrap();
        assert!(mig.migrated);
        assert_eq!(mig.entity_id, entity_id);
        assert_ne!(mig.from, mig.to);
        assert_eq!(world.session(&alice.public_key()).unwrap().region, mig.to);

        world.advance().unwrap();
        // 目标区有实体，源区已空
        let to_state = world.region_state(mig.to).expect("target active");
        assert_eq!(to_state.len(), 1);
        assert!(to_state.entities.contains_key(&entity_id));
        // 源区可能已归档（无人）
        if let Some(from_state) = world.region_state(mig.from) {
            assert_eq!(from_state.len(), 0, "源区实体必须被移除");
        } else {
            assert!(world.archived_regions().contains(&mig.from));
        }
    }

    #[test]
    fn migration_within_same_region_only_updates_position() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let mig = world.migrate(&alice.public_key(), pos(20, 20)).unwrap();
        assert!(!mig.migrated);
        assert_eq!(mig.from, r.region);
        assert_eq!(mig.to, r.region);
        assert_eq!(world.session(&alice.public_key()).unwrap().position, pos(20, 20));
    }

    #[test]
    fn empty_region_is_archived_and_can_be_reactivated() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        let root_before = world.region_root(r.region).unwrap();

        world.leave(&alice.public_key()).unwrap();
        world.advance().unwrap();
        assert!(
            world.archived_regions().contains(&r.region),
            "无人后必须归档"
        );

        // 重新进入：从检查点恢复，状态继续累加而不是重置
        let again = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        let root_after = world.region_root(again.region).unwrap();
        // 归档 → 恢复 → 重建同一内容，必须得到同一状态根：这才是「无损归档」的证据。
        assert_ne!(root_after, [0u8; 32]);
        assert_eq!(
            root_after, root_before,
            "无损归档：重建后状态根必须与离开前一致"
        );
    }

    #[test]
    fn player_input_is_routed_to_own_region_and_requires_own_signature() {
        let (mut world, spec, alice) = world();
        let bob = InputSigner::from_passphrase("bob", spec.id());
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let verifier = InputVerifier::new(spec.id());
        let env = alice.sign(r.region, 1, 1, InputPayload::Move {
            entity_id: r.entity_id,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        });
        let input = verifier.verify(&env).unwrap();
        let now = world.tick();
        world.submit(&alice.public_key(), input.clone(), now).unwrap();

        // 别人拿 alice 的已签输入来提交，必须被拒绝
        assert_eq!(
            world.submit(&bob.public_key(), input, now),
            Err(WorldError::ActorMismatch {
                expected: bob.public_key(),
                got: alice.public_key()
            })
        );

        world.advance().unwrap();
        let state = world.region_state(r.region).unwrap();
        // 出生点 x=10，Move +1 → 11
        assert_eq!(state.entities[&r.entity_id].x.to_f64(), 11.0);
    }

    #[test]
    fn unknown_player_operations_are_rejected() {
        let (mut world, _, _) = world();
        let ghost = [0xab; 32];
        assert!(matches!(
            world.leave(&ghost),
            Err(WorldError::UnknownPlayer { .. })
        ));
        assert!(matches!(
            world.migrate(&ghost, pos(1, 1)),
            Err(WorldError::UnknownPlayer { .. })
        ));
    }

    #[test]
    fn duplicate_join_is_rejected() {
        let (mut world, _, alice) = world();
        world.join(alice.public_key(), pos(1, 1)).unwrap();
        assert_eq!(
            world.join(alice.public_key(), pos(2, 2)),
            Err(WorldError::AlreadyJoined { player: alice.public_key() })
        );
    }

    #[test]
    fn checkpoints_are_signed_in_active_regions() {
        let (mut world, spec, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        for _ in 0..5 {
            world.advance().unwrap();
        }
        let cp = world.region_checkpoint(r.region).expect("checkpoint");
        assert_eq!(cp.height, world.tick());
        assert_eq!(verify_checkpoint_signature(&cp, &spec), Ok(()));
    }

    #[test]
    fn world_is_deterministic_across_identical_runs() {
        fn run() -> (Vec<(RegionId, Hash32)>, u64) {
            let (mut world, _, alice) = world();
            let bob = InputSigner::from_passphrase("bob", world.genesis_id());
            world.join(alice.public_key(), pos(10, 10)).unwrap();
            world.join(bob.public_key(), pos(900, 900)).unwrap();
            for _ in 0..3 {
                world.advance().unwrap();
            }
            world.migrate(&alice.public_key(), pos(950, 950)).unwrap();
            world.advance().unwrap();
            let roots = world
                .active_regions()
                .into_iter()
                .map(|r| (r, world.region_root(r).unwrap()))
                .collect();
            (roots, world.tick())
        }
        assert_eq!(run(), run(), "相同操作序列必须得到相同世界状态");
    }

    // ------------------------------------------------------ 两阶段迁移

    #[test]
    fn begin_creates_detectable_duplicate_then_commit_dedupes() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let ticket = world.begin_migrate(&alice.public_key(), pos(500, 500)).unwrap();
        assert_eq!(ticket.stage, MigrationStage::Prepared);
        world.advance().unwrap();

        // 双份：两个区域同时持有同一实体，这是可检测的中间态
        let duplicates = world.detect_duplicates();
        assert_eq!(duplicates.len(), 1, "prepared 状态必须留下可见的双份");
        assert_eq!(duplicates[0].0, ticket.entity_id);
        assert_eq!(duplicates[0].1.len(), 2);

        // 会话仍在源区——commit 之前不算完成迁移
        assert_eq!(world.session(&alice.public_key()).unwrap().region, ticket.from);

        world.commit_migrate(ticket.id).unwrap();
        world.advance().unwrap();

        assert!(world.detect_duplicates().is_empty(), "提交后双份必须消失");
        assert_eq!(world.session(&alice.public_key()).unwrap().region, ticket.to);
        assert_eq!(r.region, ticket.from);
        assert!(world
            .region_state(ticket.to)
            .unwrap()
            .entities
            .contains_key(&ticket.entity_id));
    }

    #[test]
    fn abort_removes_target_and_restores_source_root() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        let root_before = world.region_root(r.region).unwrap();

        let ticket = world.begin_migrate(&alice.public_key(), pos(500, 500)).unwrap();
        world.advance().unwrap();
        assert_eq!(world.detect_duplicates().len(), 1);

        world.abort_migrate(ticket.id).unwrap();
        world.advance().unwrap();

        assert!(world.detect_duplicates().is_empty(), "回滚后不得残留双份");
        assert_eq!(world.session(&alice.public_key()).unwrap().region, ticket.from);
        assert_eq!(
            world.region_root(ticket.from).unwrap(),
            root_before,
            "回滚必须让源区状态回到原样"
        );
    }

    #[test]
    fn commit_twice_is_rejected() {
        let (mut world, _, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let ticket = world.begin_migrate(&alice.public_key(), pos(500, 500)).unwrap();
        world.commit_migrate(ticket.id).unwrap();
        assert_eq!(
            world.commit_migrate(ticket.id),
            Err(WorldError::UnknownTicket { id: ticket.id })
        );
    }

    #[test]
    fn second_begin_is_blocked_while_ticket_open() {
        let (mut world, _, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let ticket = world.begin_migrate(&alice.public_key(), pos(500, 500)).unwrap();
        assert_eq!(world.open_tickets(), 1);
        assert_eq!(
            world.begin_migrate(&alice.public_key(), pos(900, 900)),
            Err(WorldError::MigrationPending {
                player: alice.public_key(),
                ticket: ticket.id
            })
        );
        assert_eq!(world.pending_migration(&alice.public_key()).unwrap().id, ticket.id);
    }

    #[test]
    fn begin_within_same_region_is_rejected() {
        let (mut world, _, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        assert_eq!(
            world.begin_migrate(&alice.public_key(), pos(20, 20)),
            Err(WorldError::SameRegion { region: r.region })
        );
    }

    // ------------------------------------------------------ 快照与恢复

    fn world_config() -> WorldConfig {
        WorldConfig {
            grid: RegionGrid::new(Fixed64(100i64 << 32)),
            seq: SequencerConfig { buffer_ticks: 0, checkpoint_every: 5, ..Default::default() },
            spawn_hp: 100,
            region_policy: RegionPolicy::immediate(),
        }
    }

    /// 模拟进程重启：全新的内核、authority、signer，只靠快照恢复。
    fn restore_from(snapshot: &WorldSnapshot, spec: &GenesisSpec) -> Result<World, WorldError> {
        let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(spec.id(), 10_000_000));
        let authority = InputSigner::from_passphrase("world-authority", spec.id());
        let signer = RootSigner::from_seed(ROOT_SEED, spec.id());
        World::restore(snapshot, world_config(), kernel, authority, Some(signer))
    }

    #[test]
    fn snapshot_roundtrips_through_bytes() {
        let (mut world, _, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        world.advance().unwrap();

        let snapshot = world.snapshot();
        let bytes = snapshot.encode();
        let decoded = WorldSnapshot::decode(&bytes).expect("decode");
        assert_eq!(snapshot, decoded, "快照编码必须字节稳定");
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn restore_preserves_state_and_continues_identically() {
        let (mut world, spec, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        for _ in 0..3 {
            world.advance().unwrap();
        }

        let bytes = world.snapshot().encode();
        let snapshot = WorldSnapshot::decode(&bytes).expect("decode");
        let mut restored = restore_from(&snapshot, &spec).expect("restore");

        assert_eq!(restored.tick(), world.tick());
        assert_eq!(restored.player_count(), 1);
        assert_eq!(restored.region_root(r.region), world.region_root(r.region));

        // 恢复后继续推进，两个世界必须保持同步
        world.advance().unwrap();
        restored.advance().unwrap();
        assert_eq!(
            restored.region_root(r.region),
            world.region_root(r.region),
            "恢复后继续推进必须与未中断的世界一致"
        );
        assert_eq!(restored.tick(), world.tick());
    }

    #[test]
    fn restore_preserves_pending_migration_and_can_commit() {
        let (mut world, spec, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let ticket = world.begin_migrate(&alice.public_key(), pos(500, 500)).unwrap();
        world.advance().unwrap();
        assert_eq!(world.detect_duplicates().len(), 1);

        let snapshot = WorldSnapshot::decode(&world.snapshot().encode()).expect("decode");
        assert_eq!(snapshot.tickets.len(), 1, "未完成的迁移必须进快照");

        let mut restored = restore_from(&snapshot, &spec).expect("restore");
        assert_eq!(restored.open_tickets(), 1, "恢复后票号必须还在");
        assert_eq!(
            restored.pending_migration(&alice.public_key()).unwrap().id,
            ticket.id
        );
        // 恢复后仍能看到双份，说明可继续决策
        assert_eq!(restored.detect_duplicates().len(), 1);

        // 继续完成迁移
        restored.commit_migrate(ticket.id).expect("commit after restore");
        restored.advance().unwrap();
        assert_eq!(restored.session(&alice.public_key()).unwrap().region, ticket.to);
        assert!(restored.detect_duplicates().is_empty());
    }

    #[test]
    fn restore_rejects_tampered_state_root() {
        let (mut world, spec, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let mut snapshot = world.snapshot();
        snapshot.regions[0].checkpoint.state_root = [0xee; 32];
        match restore_from(&snapshot, &spec) {
            Err(WorldError::SnapshotCorrupt { detail }) => assert_eq!(detail, "state_root"),
            other => panic!("expected SnapshotCorrupt, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn restore_rejects_wrong_genesis() {
        let (mut world, _, alice) = world();
        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let snapshot = world.snapshot();
        let other_kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new([0x99; 32], 1_000_000));
        let authority = InputSigner::from_passphrase("world-authority", [0x99; 32]);
        let result = World::restore(&snapshot, world_config(), other_kernel, authority, None);
        assert!(matches!(result, Err(WorldError::GenesisMismatch { .. })));
    }

    #[test]
    fn archived_region_survives_snapshot() {
        let (mut world, spec, alice) = world();
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        world.leave(&alice.public_key()).unwrap();
        world.advance().unwrap();
        assert!(world.archived_regions().contains(&r.region));

        let snapshot = WorldSnapshot::decode(&world.snapshot().encode()).expect("decode");
        let restored = restore_from(&snapshot, &spec).expect("restore");
        assert!(
            restored.archived_regions().contains(&r.region),
            "归档区域必须随快照保留，否则历史断裂"
        );
    }

    // ------------------------------------------------ 世界目录与世界检查点

    fn two_regions() -> (World, InputSigner, InputSigner, RegionId, RegionId) {
        let (mut world, _, alice) = world();
        let bob = InputSigner::from_passphrase("bob", world.genesis_id());
        let a = world.join(alice.public_key(), pos(10, 10)).unwrap();
        let b = world.join(bob.public_key(), pos(9000, 9000)).unwrap();
        world.advance().unwrap();
        assert_ne!(a.region, b.region, "前提：两个玩家在不同区域");
        (world, alice, bob, a.region, b.region)
    }

    #[test]
    fn world_checkpoint_covers_every_region() {
        let (mut world, _, _, ra, rb) = two_regions();

        // 出块周期是 5，此时两个区域都还没有已签检查点 → 目录为空
        assert!(
            world.directory().unwrap().is_empty(),
            "没有检查点的区域不该出现在目录里"
        );

        let wc = world.world_checkpoint().unwrap();
        let directory = world.directory().unwrap();
        assert_eq!(directory.len(), 2, "两个区域都必须进目录");
        assert_eq!(wc.directory_root, directory.root());
        assert_eq!(wc.height, world.tick());

        for region in [ra, rb] {
            let proof = world.region_proof(region).unwrap().expect("proof");
            assert!(
                proof.verify(&wc.directory_root),
                "区域 {} 的世界成员证明必须可验证",
                region
            );
        }
    }

    #[test]
    fn world_checkpoint_chains_and_snapshot_preserves_the_head() {
        let (mut world, _, _, _, _) = two_regions();
        let first = world.world_checkpoint().unwrap();
        world.advance().unwrap();
        let second = world.world_checkpoint().unwrap();

        assert_eq!(second.prev_world_checkpoint, first.hash(), "世界链必须接上");
        assert_ne!(second.hash(), first.hash());

        // 快照往返后继续出块，prev 仍要接上原来的头
        let bytes = world.snapshot().encode();
        let snapshot = WorldSnapshot::decode(&bytes).expect("decode");
        let kernel: Arc<dyn RuleKernel> =
            Arc::new(ReferenceKernel::new(world.genesis_id(), 10_000_000));
        let authority = InputSigner::from_passphrase("world-authority", world.genesis_id());
        let (_spec, signer) = spec_with_signer();
        let mut restored = World::restore(
            &snapshot,
            world.config,
            kernel,
            authority,
            Some(signer),
        )
        .inspect(|w| {
            assert_eq!(w.world_head(), second.hash(), "世界链头必须随快照恢复");
        })
        .expect("restore");

        let third = restored.world_checkpoint();
        // 恢复后区域都还没出新检查点，但 world_head 已接上，prev 必须指向 second
        let third = third.expect("world checkpoint");
        assert_eq!(third.prev_world_checkpoint, second.hash());
    }

    #[test]
    fn archived_region_stays_in_the_directory() {
        let (mut world, alice, _, ra, _) = two_regions();
        let first = world.world_checkpoint().unwrap();

        // alice 走到 bob 的区域，源区变空 → 归档
        let mig = world.migrate(&alice.public_key(), pos(9000, 9000)).unwrap();
        world.advance().unwrap();
        assert_eq!(mig.from, ra);
        assert!(world.archived_regions().contains(&ra), "源区应已归档");

        let second = world.world_checkpoint().unwrap();
        let proof = world.region_proof(ra).unwrap().expect("归档区域仍须可证明");
        assert!(
            proof.verify(&second.directory_root),
            "归档不等于不存在，世界根必须仍然覆盖它"
        );
        assert_ne!(first.directory_root, second.directory_root);
    }

    #[test]
    fn region_proof_does_not_verify_against_another_world_root() {
        let (mut world, _, _, ra, _) = two_regions();
        let first = world.world_checkpoint().unwrap();
        let proof = world.region_proof(ra).unwrap().expect("proof");
        assert!(proof.verify(&first.directory_root));

        // 推到下一个出块周期（checkpoint_every = 5），区域才会产生新检查点。
        // 只推进 1 tick 时世界根本就不该变——那时证明仍然有效是正确行为。
        for _ in 0..5 {
            world.advance().unwrap();
        }
        let second = world.world_checkpoint().unwrap();
        assert_ne!(first.directory_root, second.directory_root, "前提：世界根已变");

        assert!(
            !proof.verify(&second.directory_root),
            "旧证明不能在新世界根下成立，否则等于允许回滚"
        );
    }

    // ------------------------------------------------------ 区域生命周期

    #[test]
    fn a_region_waits_for_the_drain_window_before_archiving() {
        let policy = RegionPolicy {
            warmup_ticks: 0,
            drain_ticks: 3,
            drain_below: 1,
            split_at: 100,
        };
        let (mut world, alice) = world_with_policy(policy);
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        // 两次推进：Dormant → Activating → Active
        world.advance().unwrap();
        world.advance().unwrap();
        world.leave(&alice.public_key()).unwrap();

        // drain_ticks = 3：前两个 tick 必须还在（quiet_since 从离开后的第一个 tick 起算）
        world.advance().unwrap();
        world.advance().unwrap();
        assert!(
            world.archived_regions().is_empty(),
            "drain 窗口内不能归档，否则掉线一个 tick 就重建一次区域"
        );
        assert!(world.active_regions().contains(&r.region));

        // 走满窗口后归档：离开后的第 3 个 tick 才到 Draining（quiet_since 从第 1 个 tick 起算）
        world.advance().unwrap();
        world.advance().unwrap();
        assert!(
            world.archived_regions().contains(&r.region),
            "drain 窗口结束后必须归档，否则空区域永远占着定序器"
        );
    }

    #[test]
    fn a_player_returning_inside_the_drain_window_cancels_the_archive() {
        let policy = RegionPolicy {
            warmup_ticks: 0,
            drain_ticks: 3,
            drain_below: 1,
            split_at: 100,
        };
        let (mut world, alice) = world_with_policy(policy);
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        world.advance().unwrap();
        world.leave(&alice.public_key()).unwrap();
        world.advance().unwrap();

        // 窗口内回流
        let back = world.join(alice.public_key(), pos(11, 11)).unwrap();
        assert_eq!(back.region, r.region, "应回到同一个区域");
        world.advance().unwrap();

        assert!(
            world.archived_regions().is_empty(),
            "回流必须取消归档：先归档再重建等于把一次掉线放大成一次状态迁移"
        );
        assert!(world.active_regions().contains(&r.region));
    }

    #[test]
    fn a_crowded_region_requests_a_split_but_does_not_silently_split() {
        let policy = RegionPolicy {
            warmup_ticks: 0,
            drain_ticks: 0,
            drain_below: 1,
            split_at: 1,
        };
        let (mut world, alice) = world_with_policy(policy);
        let r = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap(); // Dormant -> Activating
        world.advance().unwrap(); // Activating -> Active
        let tick = world.advance().unwrap(); // Active -> SplitRequested

        assert!(
            tick.splits.contains(&r.region),
            "过载区域必须上报分裂请求，而不是静默忽略"
        );
        assert!(
            world.active_regions().contains(&r.region),
            "分裂未实装：请求之后区域仍应存在，不能假装已经切开"
        );
    }

    #[test]
    fn a_position_outside_the_world_is_rejected_not_clamped() {
        // 夹取会把边界外的玩家悄悄塞进边缘区域，比拒绝更难排查。
        let (mut world, _, alice) = world();
        let err = world
            .join(alice.public_key(), (Fixed64(-1i64 << 32), Fixed64(0)))
            .expect_err("负坐标必须被拒");
        assert!(matches!(err, WorldError::OutOfWorld { .. }), "{:?}", err);
    }

    // ------------------------------------------------------ 区域分裂

    /// 同一 cell 里放两个玩家：分裂才有东西可切。
    fn crowded() -> (World, InputSigner, InputSigner, RegionId) {
        let (mut world, spec, alice) = world();
        let bob = InputSigner::from_passphrase("bob", spec.id());
        let a = world.join(alice.public_key(), pos(10, 10)).unwrap();
        let b = world.join(bob.public_key(), pos(20, 20)).unwrap();
        world.advance().unwrap();
        assert_eq!(a.region, b.region, "前提：两个玩家在同一个区域");
        (world, alice, bob, a.region)
    }

    #[test]
    fn splitting_moves_the_high_half_into_a_child_region() {
        let (mut world, alice, bob, parent) = crowded();
        let receipt = world.split_region(parent, Axis::X).expect("split");

        assert_eq!(receipt.parent, parent);
        assert_ne!(receipt.high, parent);
        assert!(receipt.high.is_child(), "高半边必须是子区域");
        assert_eq!(receipt.moved_players, 1);

        // 归属唯一：父区只剩低半边，子区只有高半边
        assert_eq!(world.region_root(parent), world.region_root(parent));
        let parent_state_len = world
            .active_region_state(parent)
            .map(|s| s.len())
            .unwrap_or(0);
        let child_len = world
            .active_region_state(receipt.high)
            .map(|s| s.len())
            .unwrap_or(0);
        assert_eq!(parent_state_len + child_len, 2, "分裂不能复制或丢失实体");
        assert_eq!(parent_state_len, 1);
        assert_eq!(child_len, 1);

        // 玩家改派：bob 在高半边
        assert_eq!(world.session(&alice.public_key()).unwrap().region, parent);
        assert_eq!(world.session(&bob.public_key()).unwrap().region, receipt.high);
    }

    #[test]
    fn both_halves_stay_auditable_from_their_own_logs() {
        // 这是分裂最关键的一条：子区域的历史必须自包含。
        // 若子区域直接继承内存状态而没有对应事件，它自己的诚实检查点
        // 会被审计判成「检查点说谎」——信任链被挖掉一块。
        let (mut world, _, _, parent) = crowded();
        let receipt = world.split_region(parent, Axis::X).expect("split");
        let kernel = ReferenceKernel::new(world.genesis_id(), 10_000_000);

        for region in [parent, receipt.high] {
            let (log, root) = world.region_log_and_root(region).expect("region");
            let height = log.last_tick().unwrap_or(0);
            let replayed = log
                .replay(&kernel, &State::empty(), height)
                .expect("重放必须成功");
            assert_eq!(
                replayed.root(),
                root,
                "区域 {} 的日志必须能重建它自己的状态根",
                region
            );
        }
    }

    #[test]
    fn a_new_player_on_the_high_side_lands_in_the_child() {
        let (mut world, _, _, parent) = crowded();
        let receipt = world.split_region(parent, Axis::X).expect("split");

        let carol = InputSigner::from_passphrase("carol", world.genesis_id());
        let joined = world.join(carol.public_key(), pos(90, 90)).unwrap();
        assert_eq!(
            joined.region, receipt.high,
            "路由必须按分界线改道，否则新玩家会回到一个已经不完整的父区域"
        );
    }

    #[test]
    fn splitting_twice_is_rejected() {
        let (mut world, _, _, parent) = crowded();
        let receipt = world.split_region(parent, Axis::X).expect("split");
        assert!(matches!(
            world.split_region(parent, Axis::X),
            Err(WorldError::AlreadySplit { .. })
        ));
        assert!(matches!(
            world.split_region(receipt.high, Axis::X),
            Err(WorldError::AlreadySplit { .. })
        ));
    }

    #[test]
    fn a_region_with_too_few_entities_cannot_split() {
        let (mut world, _, alice) = world();
        let a = world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();
        assert!(matches!(
            world.split_region(a.region, Axis::X),
            Err(WorldError::CannotSplit { .. })
        ));
    }

    #[test]
    fn splitting_a_region_that_is_not_active_is_rejected() {
        let (mut world, _, _, parent) = crowded();
        let receipt = world.split_region(parent, Axis::X).expect("split");
        // 子区域是活跃的；随便构造一个从未激活的区域
        assert!(matches!(
            world.split_region(RegionId::child(999), Axis::X),
            Err(WorldError::RegionNotActive { .. })
        ));
        assert!(world.active_regions().contains(&receipt.high));
    }

    #[test]
    fn merging_restores_the_pre_split_state_exactly() {
        // 分裂再合并、中间没有输入：状态必须**逐字节回到原样**。
        // 这条把「分裂 + 合并」当成一个恒等操作来验证。
        let (mut world, _, _, parent) = crowded();
        let before = world.region_root(parent).expect("root");

        let split = world.split_region(parent, Axis::X).expect("split");
        let merged = world.merge_region(parent).expect("merge");

        assert_eq!(merged.parent, parent);
        assert_eq!(merged.folded, split.high);
        assert_eq!(merged.entities, 2);
        assert_eq!(
            world.region_root(parent),
            Some(before),
            "分裂再合并必须回到同一个状态根"
        );
        assert!(!world.active_regions().contains(&split.high), "子区域应已归档");
        assert!(world.archived_regions().contains(&split.high), "子区域的历史要留着");
        assert_eq!(world.split_of(parent), None, "路由必须撤销");
    }

    #[test]
    fn the_merged_parent_is_still_auditable_from_its_own_log() {
        let (mut world, _, _, parent) = crowded();
        let split = world.split_region(parent, Axis::X).expect("split");
        let _ = world.merge_region(parent).expect("merge");
        let kernel = ReferenceKernel::new(world.genesis_id(), 10_000_000);

        let (log, root) = world.region_log_and_root(parent).expect("region");
        let height = log.last_tick().unwrap_or(0);
        let replayed = log
            .replay(&kernel, &State::empty(), height)
            .expect("重放必须成功");
        assert_eq!(
            replayed.root(),
            root,
            "合并后的父区域必须只凭自己的日志重建状态，否则它的检查点会被判造假"
        );
        // 子区域的日志也要还在（历史不能因为合并就消失）
        assert!(world.archived_regions().contains(&split.high));
    }

    #[test]
    fn players_return_to_the_parent_after_merge() {
        let (mut world, _, bob, parent) = crowded();
        let split = world.split_region(parent, Axis::X).expect("split");
        assert_eq!(world.session(&bob.public_key()).unwrap().region, split.high);

        let _ = world.merge_region(parent).expect("merge");
        assert_eq!(
            world.session(&bob.public_key()).unwrap().region,
            parent,
            "合并后玩家必须回到父区域"
        );

        // 路由已撤：新玩家也回到父区域
        let dave = InputSigner::from_passphrase("dave", world.genesis_id());
        let joined = world.join(dave.public_key(), pos(90, 90)).unwrap();
        assert_eq!(joined.region, parent);
    }

    #[test]
    fn merging_a_region_that_was_never_split_is_rejected() {
        let (mut world, _, _, parent) = crowded();
        assert!(matches!(
            world.merge_region(parent),
            Err(WorldError::NotSplit { .. })
        ));
    }

    #[test]
    fn merging_after_the_child_was_archived_is_rejected() {
        // 子区域被 drain 归档后，它已不在活跃集合里，合并不能凭空复活它。
        let (mut world, _, bob, parent) = crowded();
        let split = world.split_region(parent, Axis::X).expect("split");
        world.leave(&bob.public_key()).unwrap();
        world.advance().unwrap();
        assert!(world.archived_regions().contains(&split.high), "前提：子区域已归档");

        assert!(matches!(
            world.merge_region(parent),
            Err(WorldError::RegionNotActive { .. })
        ));
    }

    #[test]
    fn world_metrics_track_regions_through_split_and_merge() {
        let (mut world, _, _, parent) = crowded();
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        world.attach_metrics(&metrics);

        // 挂载时先报当前状态：一个「刚接上监控就显示 0 个区域」的世界
        // 会让看板在头一分钟里撒谎。
        assert_eq!(metrics.snapshot().get("world.regions.active"), Some(1));
        assert_eq!(metrics.snapshot().get("world.players"), Some(2));

        let _ = world.split_region(parent, Axis::X).expect("split");
        let snap = metrics.snapshot();
        assert_eq!(snap.get("world.splits"), Some(1));
        assert_eq!(snap.get("world.regions.active"), Some(2));

        let _ = world.merge_region(parent).expect("merge");
        let snap = metrics.snapshot();
        assert_eq!(snap.get("world.merges"), Some(1));
        assert_eq!(snap.get("world.regions.active"), Some(1));
        assert_eq!(snap.get("world.regions.archived"), Some(1));
    }

    #[test]
    fn advance_duration_is_measured_so_the_tick_budget_can_be_checked() {
        // tick 预算是 5ms，但此前只有 wall-clock 的 benchmark 脚本，
        // 运行中的节点自己看不到自己慢在哪。
        let (mut world, _, alice) = world();
        let metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        world.attach_metrics(&metrics);

        world.join(alice.public_key(), pos(10, 10)).unwrap();
        world.advance().unwrap();

        let snap = metrics.snapshot();
        let histogram = snap
            .histogram("world.advance.duration_us")
            .expect("直方图必须存在");
        assert_eq!(histogram.count, 1);
        assert!(histogram.max_us >= 1, "亚微秒会被记成 1µs，不能是 0");
        assert!(histogram.quantile(1.0).is_some());
    }
}
