# 03 · 功能实现细节

> 对应冻结总纲 §8–§10。本文是给实现者的契约：模块边界、数据结构、trait 签名、算法、fail-safe、验收。
> 状态：设计契约，**尚未写一行代码**。所有签名在 Phase 0 允许按需微调，但语义不得漂移。

## 1. 实现顺序原则

先做**可证伪的最小闭环**，再做分布式：

```
P0.1 spec → P0.2 kernel → P0.3 log → P0.4 双机回放门禁
        ↓
P1 区域运行时 + 单 PC 定序 + 网络
        ↓
P2 根角色迁移 → P3 可验证性 → P4 框架化
```

P0 的验收只有一条：删光本地状态后，从 `GenesisSpec + 检查点 + 事件` 重放出同一个 `state_root`，且篡改任一事件能被定位到具体 tick。**这条不过，后面全是空中楼阁。**

## 2. Crate 边界

| Crate | 依赖 | 禁止依赖 | 核心职责 |
|---|---|---|---|
| `wrp-spec` | 无（仅 hash/编码） | 任何运行时 crate | 类型定义、canonical 编码、哈希 |
| `wrp-kernel` | spec | net / settle / root | WASM 运行时、tick、定点数、RNG、状态哈希 |
| `wrp-region` | spec, kernel | net（通过 trait 反向调用） | 区域生命周期、AOI、激活/休眠、分裂合并 |
| `wrp-seq` | spec | kernel 内部实现 | 定序、seq_no、检查点生成 |
| `wrp-root` | spec, seq | seq 的具体实现 | 租约、门限签名、迁移状态机、罚没证据 |
| `wrp-log` | spec | root / net | Merkle 事件日志、快照、重放器 |
| `wrp-net` | spec | kernel 内部 | libp2p、region topic、relay、DHT |
| `wrp-verify` | spec, log | net 具体实现 | 哈希校验、挑战、ZK 适配器 |
| `wrp-settle` | spec | 全部 | 结算 / DA 插件接口，默认 no-op |
| `wrp-obs` | 无 | 全部 | 指标、追踪、告警 |
| `wrp-cli` | 全部 | — | 运维与验收脚本入口 |

## 3. 核心数据结构

```rust
// wrp-spec
pub type Hash32 = [u8; 32];
pub type GenesisId = Hash32;
pub type RegionId = u64;
pub type SeqNo = u64;

#[derive(Clone, PartialEq, Eq)]
pub struct Fixed64(pub i64);          // Q32.32；禁止 f32/f64 进入裁决路径

#[derive(Clone, PartialEq, Eq)]
pub struct GenesisSpec {
    pub version: u16,
    pub world_seed: u64,
    pub rule_wasm_hash: Hash32,
    pub tick_rate: u32,               // 默认 10
    pub dt: Fixed64,
    pub constants_hash: Hash32,
    pub initial_root_set: Vec<PubKey>,
    pub threshold: Threshold,
    pub challenge_window: Duration,
}

impl GenesisSpec {
    /// 唯一 canonical 字节序列；哈希只能对它的结果计算。
    pub fn canonical_bytes(&self) -> Vec<u8>;
    pub fn id(&self) -> GenesisId { blake3(&self.canonical_bytes()) }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Event {
    pub event_id: Hash32,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub tick: u64,
    pub actor: PubKey,
    pub payload: Vec<u8>,
    pub prev_event_root: Hash32,
    pub worker_sig: Signature,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub genesis_id: GenesisId,
    pub event_root: Hash32,
    pub state_root: Hash32,
    pub region_directory_root: Hash32,
    pub prev_checkpoint: Hash32,
    pub signers: Vec<PubKey>,         // 长度与阈值必须可验证
    pub aggregate_sig: Signature,
}

#[derive(Clone)]
pub struct Lease {
    pub holder: PubKey,
    pub epoch: u64,
    pub expires_at_tick: u64,
    pub sig: Signature,
}
```

**不变量**（由构造函数保证，不允许任意 struct 字面量绕过）：

- `Event.tick` 单调递增；`prev_event_root` 必须等于前序事件的 Merkle 根。
- `Checkpoint.signers` 去重且满足 `threshold`；`aggregate_sig` 对 canonical bytes 验证通过。
- `Fixed64` 的加减乘必须显式检查溢出，溢出返回错误而不是环绕。

## 4. 关键 trait 签名

```rust
// wrp-kernel —— 纯函数语义：同样的入参必须得到同样的输出
pub trait RuleKernel: Send + Sync {
    fn genesis_id(&self) -> GenesisId;
    fn step(
        &self,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<(State, StepReceipt), KernelError>;
    fn hash(&self, state: &State) -> Hash32;
    fn delta(&self, prev: &State, next: &State) -> StateDiff;
}

// wrp-region
pub trait RegionRuntime: Send + Sync {
    fn activate(&mut self, req: ActivateReq) -> Result<RegionHandle, RegionError>;
    fn deactivate(&mut self, id: RegionId) -> Result<Digest, RegionError>;
    fn apply(&mut self, h: &RegionHandle, tick: u64, inputs: &[SignedInput])
        -> Result<StateDiff, RegionError>;
    fn aoi_query(&self, h: &RegionHandle, player: PubKey) -> RegionSet;
}

// wrp-seq
pub trait Sequencer: Send + Sync {
    fn submit(&self, batch: EventBatch) -> Result<Vec<SeqNo>, SeqError>;
    fn checkpoint(&self, height: u64) -> Result<Checkpoint, SeqError>;
    fn current_directory(&self) -> RegionDirectory;
}

// wrp-root
pub trait RootRole: Send + Sync {
    fn lease(&self) -> Lease;
    fn rotate(&self, set: Vec<PubKey>, threshold: Threshold) -> Result<Receipt, RootError>;
    fn double_sign_proof(&self, a: &Checkpoint, b: &Checkpoint)
        -> Option<SlashingProof>;
    fn handover(&self, cp: &Checkpoint) -> Result<(), RootError>;
}

// wrp-log
pub trait Archive: Send + Sync {
    fn append(&mut self, batch: &EventBatch) -> Result<MerkleRoot, LogError>;
    fn publish(&mut self, cp: &Checkpoint) -> Result<Receipt, LogError>;
    /// 从检查点重放；遇到第一处分叉立即返回具体 tick。
    fn replay(&self, from: &Checkpoint, until: u64) -> Result<State, ReplayError>;
}

// wrp-net
pub trait Network: Send + Sync {
    fn join_topic(&mut self, region: RegionId) -> Result<TopicHandle, NetError>;
    fn publish_delta(&self, h: &TopicHandle, diff: &StateDiff) -> Result<(), NetError>;
    fn announce_checkpoint(&self, cp: &Checkpoint) -> Result<(), NetError>;
    fn resolve_root(&self) -> Result<Endpoint, NetError>;
}

// wrp-verify
pub trait Verifier: Send + Sync {
    fn verify_checkpoint(&self, cp: &Checkpoint) -> Result<(), VerifyError>;
    fn verify_challenge(&self, proof: &ChallengeProof) -> ChallengeVerdict;
}
```

## 5. 关键算法伪代码

### 5.1 确定性 tick 循环

```
loop:
    tick = next_tick()
    inputs = collect_inputs(tick)              // 按签名与 seq_no 去重
    sorted = sort_by(inputs, key=(seq_no, actor))   // 稳定排序，禁止用指针/哈希桶顺序
    (next, receipt) = kernel.step(state, sorted, tick)   // fuel 限额；禁墙钟/系统RNG
    new_hash = kernel.hash(next)
    if new_hash != expected_hash(tick):
        rollback_and_flag(tick)                // 不自动修复，保留现场
        continue
    events = build_events(sorted, new_hash)
    log.append(events)
    diff = kernel.delta(state, next)
    net.publish_delta(aoi_topic(region), diff)
    state = next
    if tick % CHECKPOINT_EVERY == 0:
        seq.checkpoint(tick / CHECKPOINT_EVERY)
```

### 5.2 稳定排序（回放分叉的高发点）

```
key = (seq_no, actor_bytes, payload_hash)
assert key 全序且无重复                       // 重复输入直接拒绝
sort stable by key                             // 禁止 unstable_sort
物理接触对: (min(id_a,id_b), max(id_a,id_b), feature_id)   // 宽相哈希后必须排序
```

### 5.3 区域激活

```
activate(req):
    digest = archive.digest_of(req.region_id)
    if digest == Dormant:
        state = kernel.rebuild(genesis, digest.last_checkpoint, digest.delta_root)
        warmup(state)                            // 预热到可交互，不产出新事件
        register_in_directory(region, worker_endpoint)
        net.announce_region(region, topic)
    handle = RegionHandle(state, epoch)
    return handle
```

滞回：进入半径 `R_in`、退出半径 `R_out`，`R_out > R_in`，避免边界抖动。

### 5.4 AOI 查询与差分生成

```
aoi_query(handle, player):
    cells = spatial_hash.cells_within(player.pos, R_in)
    return cells ∩ player.subscriptions          // 订阅过滤优先于网格遍历

delta(prev, next):
    changed = diff_entities(prev, next)          // 只输出实际变化的实体字段
    return encode(changed, canonical_order)      // 排序后再编码，保证字节级一致
```

### 5.5 Merkle 差分与重建

```
merkle_root(events) = build_tree(sorted events by (tick, event_id))
replay(checkpoint, until):
    state = load(checkpoint.state_root)
    for tick in checkpoint.tick+1 ..= until:
        events = load_events(tick)
        (next, _) = kernel.step(state, events, tick)
        if kernel.hash(next) != expected_hash(tick):
            return Err(ReplayError::Diverged { tick })
        state = next
    return state
```

**关键**：`expected_hash(tick)` 来自检查点/事件承诺，不是重放时重算的哈希——否则校验变成自证。

### 5.6 检查点生成

```
checkpoint(height):
    state_root = merkle(region_state_roots)
    dir_root   = merkle(active_region_directory)
    ev_root    = log.event_root_since(prev.height)
    cp = Checkpoint { height, state_root, dir_root, ev_root, ... }
    cp.aggregate_sig = threshold_sign(cp.canonical_bytes(), m, n)
    assert verify(cp)
    archive.publish(cp)                          // 未发布到 ≥2 副本的检查点视为不存在
```

### 5.7 挑战验证

```
verify_challenge(proof):
    cp = proof.checkpoint
    base = load(cp.prev_checkpoint)
    replayed = replay(base, cp.height)
    if hash(replayed) == cp.state_root:
        return Valid
    if proof.contains_valid_fraud_evidence(replayed):
        return InvalidWithSlashing
    return InsufficientEvidence
```

### 5.8 租约迁移

```
on_tick:
    if now > lease.expires_at_tick && !renewed:
        mode = Optimistic                        // 数据面继续，标记未确认
    if now > lease.expires_at_tick + grace:
        candidates = eligible_set()
        if threshold_sign(handover_vote) >= m:
            new_root.load_latest_checkpoint()
            new_root.issue_lease()
        else:
            mode = FrozenReadOnly                 // 不是"死亡"，但绝不自称存活
```

## 6. 错误语义与 fail-safe

| 错误 | 触发 | 行为 | 是否告警 |
|---|---|---|---|
| `KernelTrap` / fuel 耗尽 | 规则执行异常 | 拒绝该输入集，区域不崩溃，记录 `invalid_event` | 是 |
| `DeterminismDivergence` | 回放哈希不匹配 | 停该区域、保留现场快照、禁止自动修复 | 立即告警 |
| `SeqConflict` | 同 tick 两个 seq_no | 回滚到上一一致 tick，重放冲突集 | 是 |
| `ArchiveUnavailable` | 存档节点离线 | 本地磁盘暂存，恢复后补传；不阻塞数据面 | 是 |
| `RootLeaseExpired` | 根失联 | 进入乐观模式，所有结果标记"未确认" | 是 |
| `NoCandidate` | 无合格接管者 | 冻结只读，允许查询与重建，拒绝新写入 | 立即告警 |
| `GossipStorm` | IWANT/IHAVE 异常升高 | 出站限流 + 降级 relay 单播 | 是 |
| `SettlementUnavailable` | 外部链/DA 不可用 | 本地继续，延后锚定 | 否（可预期） |

**统一原则**：任何 fail-safe 路径都不得把"未确认"伪装成"已确认"；宁可冻结也不假装权威。

## 7. 可观测指标

| 指标 | 含义 | 告警阈值（初值，Phase 1 校准） |
|---|---|---|
| `wrp_tick_step_duration_ms` | 单 tick step 耗时 p99 | > 5ms |
| `wrp_state_hash_divergence_total` | 分叉次数 | > 0 立即告警 |
| `wrp_gossipsub_iwant_ratio` | IWANT/IHAVE 比 | > 0.3 |
| `wrp_gossip_redundancy` | 消息冗余系数 | > 15 |
| `wrp_region_activate_seconds` | 区域激活耗时 p99 | > 2s |
| `wrp_checkpoint_signers` | 检查点签名人数 | < threshold |
| `wrp_lease_expiry_total` | 租约超时次数 | > 0 |
| `wrp_archive_replicas` | 事件副本数 | < 2 |
| `wrp_replay_ticks_per_sec` | 重建吞吐 | 低于基线 50% |

## 8. 产品级验收测试矩阵

> 每条必须是端到端断言，不接受"函数返回 Ok"。CI 跑不全的标注手动执行。

| ID | 测试 | 断言 | 阶段 |
|---|---|---|---|
| T-01 | 双机回放：x86_64 与 aarch64 | 同一 GenesisSpec + 输入序列 → `state_root` 逐 tick 相同 | P0，CI |
| T-02 | 篡改检测：翻转一个事件字节 | 重放在该 tick 报 `Diverged { tick }`，且 tick 正确 | P0，CI |
| T-03 | 编码稳定性：固定向量快照 | canonical bytes 与基线字节完全一致 | P0，CI |
| T-04 | fuel 上限：注入无限循环 WASM | step 返回 `KernelTrap`，区域仍可处理下一 tick | P0，CI |
| T-05 | 区域隔离 | 激活/休眠 A 区不改变 B 区的 state_root | P1，CI |
| T-06 | 热点分裂 | 分裂前后世界状态哈希一致；边界实体双份且标记镜像 | P1，CI |
| T-07 | 定序冲突 | 同 tick 两个冲突输入只有一个 seq_no 胜出，重放收敛 | P1，CI |
| T-08 | 根接管：kill -9 根进程 | 候选在租约超时后接管，状态连续，无双签 | P2，手动 |
| T-09 | 双签罚没 | 构造两个不同检查点 → 生成有效 `SlashingProof` | P2，CI |
| T-10 | 挑战回滚 | 注入恶意检查点 → 观察节点发现并回滚 | P3，CI |
| T-11 | DA 缺失 | 删除一份存档副本 → 从另一副本重建成功 | P3，手动 |
| T-12 | 冗余风暴 | 注入恶意 PRUNE 控制消息 → 限流生效，进程不 panic | P2，手动 |
| T-13 | 外部开发者接入 | 不改框架代码接入新世界，并通过 T-01/T-02 | P4，手动 |

## 9. Phase 0 任务分解

| 任务 | 产出 | 依赖 | 退出条件 |
|---|---|---|---|
| P0.1 `wrp-spec` | 类型定义 + canonical 编码 + 哈希 + 固定测试向量 | 无 | T-03 通过 |
| P0.2 `wrp-kernel` | WASM 运行时 + fuel + Q32.32 + ChaCha8 + step 纯函数 | P0.1 | T-01、T-04 通过 |
| P0.3 `wrp-log` | 事件日志 + Merkle + 重放器 + redb 索引 | P0.1, P0.2 | T-02 通过 |
| P0.4 验收 CLI | 双机回放脚本 + CI 门禁 | P0.1–P0.3 | 三条测试在 CI 全绿 |

**明确不在 Phase 0**：网络、区域、定序、根角色、挑战、结算、ZK、UI。任何一个提前混进来，都会让可重建性门禁变得不可证伪。

## 10. 实现红线

- 不用 `unstable_sort`；不用指针/内存地址作排序键。
- 不把 `std::time`/`SystemTime` 引入 `wrp-spec` / `wrp-kernel` 的裁决路径。
- 不在回放器里"重算期望哈希"——期望值必须来自独立承诺。
- 不在 fail-safe 路径上把未确认结果标记为已确认。
- 不在任何测试中 mock 掉确定性校验来"让测试通过"。
