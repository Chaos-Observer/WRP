//! wrp-world — 多区域世界运行时。
//!
//! 把「区域网格 + 定序器 + 检查点 + 玩家会话」串成一个可运行的世界：
//! - 玩家按位置归属区域，区域在**首次有人进入时创建**，无人后**归档**；
//! - 归档保存检查点与日志，重新进入时从检查点恢复，不重放全历史；
//! - 跨区域移动走「源区 Despawn + 目标区 Spawn」两条系统事件。
//!
//! 诚实的边界：
//! - 跨区域迁移**不是原子的**。两条事件落在两个独立日志里，中间崩溃会留下
//!   「源区已删、目标区未建」的窗口。补偿逻辑（重试/回滚）未实装。
//! - 未接入 `RegionRuntime` 的完整状态机（warmup / draining / splitting），
//!   World 采用「有人即活跃、无人即归档」的简化调度。原因见 `03-implementation.md` §9.1。
//! - 系统身份（`authority`）用单签，与检查点单签阶段一致；多运营者需要门限。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use wrp_crypto::{InputSigner, InputVerifier, RootSigner};
use wrp_kernel::{InputPayload, RuleKernel, SignedInput};
use wrp_log::{EventLog, ReplayError};
use wrp_region::RegionGrid;
use wrp_seq::{SeqError, Sequencer, SequencerConfig, TickOutcome};
use wrp_spec::{Checkpoint, Fixed64, GenesisId, Hash32, PubKey, RegionId};

#[derive(Clone, Copy, Debug)]
pub struct WorldConfig {
    pub grid: RegionGrid,
    pub seq: SequencerConfig,
    /// 新进入世界的实体初始生命值。
    pub spawn_hp: i64,
}

impl Default for WorldConfig {
    fn default() -> Self {
        Self {
            grid: RegionGrid::default_grid(),
            seq: SequencerConfig::default(),
            spawn_hp: 100,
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
            Self::AlreadyJoined { player } => write!(f, "player already joined {}", wrp_spec::hex(&player[..4])),
            Self::ActorMismatch { expected, got } => write!(
                f,
                "actor mismatch: expected {}, got {}",
                wrp_spec::hex(&expected[..4]),
                wrp_spec::hex(&got[..4])
            ),
            Self::EntityNotMaterialized { .. } => write!(f, "entity not materialized yet"),
            Self::AuthoritySignature => write!(f, "authority signature rejected"),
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

#[derive(Clone, Debug)]
pub struct WorldTick {
    pub tick: u64,
    pub regions: Vec<(RegionId, TickOutcome)>,
    /// 本 tick 归档的区域。
    pub archived: Vec<RegionId>,
}

struct ArchivedRegion {
    log: EventLog,
    checkpoint: Checkpoint,
    state: wrp_kernel::State,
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
    tick: u64,
    system_seq: u64,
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
            tick: 0,
            system_seq: 0,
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
        let region = self.region_of(position);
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

    /// 跨区域移动。同区只更新位置，不产生事件。
    pub fn migrate(
        &mut self,
        player: &PubKey,
        new_position: (Fixed64, Fixed64),
    ) -> Result<MigrationReceipt, WorldError> {
        let (old_region, entity_id, hp) = {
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
            (session.region, session.entity_id, hp)
        };

        let new_region = self.region_of(new_position);
        if new_region == old_region {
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

        // 先删源区，再在目标区建。顺序固定，保证重放一致。
        self.submit_system(old_region, InputPayload::Despawn { entity_id })?;
        self.submit_system(
            new_region,
            InputPayload::Spawn {
                entity_id,
                x: new_position.0,
                y: new_position.1,
                hp,
            },
        )?;

        if let Some(s) = self.players.get_mut(player) {
            s.region = new_region;
            s.position = new_position;
        }
        self.pending_archive.remove(&new_region);

        let empty = !self.players.values().any(|s| s.region == old_region);
        if empty {
            self.pending_archive.insert(old_region);
        }

        Ok(MigrationReceipt { from: old_region, to: new_region, entity_id, migrated: true })
    }

    /// 推进世界一个 tick：所有活跃区域对齐到同一 tick。
    pub fn advance(&mut self) -> Result<WorldTick, WorldError> {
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

        let to_archive: Vec<RegionId> = self
            .pending_archive
            .iter()
            .copied()
            .filter(|region| {
                !self.players.values().any(|s| s.region == *region)
                    && self.active.get(region).map(|s| s.pending() == 0).unwrap_or(true)
            })
            .collect();
        for region in &to_archive {
            self.archive(*region);
            self.pending_archive.remove(region);
        }

        Ok(WorldTick { tick: self.tick, regions: outcomes, archived: to_archive })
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

    fn region_of(&self, position: (Fixed64, Fixed64)) -> RegionId {
        let cell = self.config.grid.cell_of(position.0, position.1);
        self.config.grid.region_id(cell)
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
        // 先取出 tick，避免后续 &mut 借用期间再读 self。
        let tick = self.tick;
        self.system_seq += 1;
        let envelope = self.authority.sign(region, tick, self.system_seq, payload);
        let input = self
            .verifier
            .verify(&envelope)
            .map_err(|_| WorldError::AuthoritySignature)?;
        let seq = self.ensure_active(region)?;
        seq.submit(input, tick)?;
        Ok(())
    }

    fn archive(&mut self, region: RegionId) {
        if let Some(mut seq) = self.active.remove(&region) {
            let checkpoint = seq.make_checkpoint();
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
}
