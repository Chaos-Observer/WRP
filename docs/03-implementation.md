# 03 · 功能实现细节

> 对应冻结总纲 §8–§10。本文是给实现者的契约：模块边界、数据结构、trait 签名、算法、fail-safe、验收。
> 状态：设计契约 + 实装记录。Phase 0 的 T-01..T-43 全部实装，测试计数只在本册 §9 维护
> （**不要把计数抄进别的文档**——它每轮都会过期，抄一次就多一处谎话）。
> 签名仍允许按需微调，但语义不得漂移。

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

依赖方向严格单向，禁止反向依赖，禁止裁决 crate 引入 IO（已用 grep 核过：
`wrp-spec` / `wrp-kernel` / `wrp-crypto` / `wrp-log` / `wrp-seq` / `wrp-threshold`
里没有任何 `std::fs` / `std::time` / `SystemTime` / `Instant`）。

实际方向比「spec ← kernel ← crypto/log ← cli」多两条边，**必须写出来**：
`wrp-crypto → wrp-threshold`（检查点可携带 BLS 证明，验签必须能验它）
与 `wrp-obs`（被 verify / settle / world / p2p / observer 各自显式注入）。
前者不构成环（threshold 只依赖 spec）。

| Crate | 依赖 | 核心职责 | 实装 |
|---|---|---|---|
| `wrp-spec` | blake3 | 类型、canonical 编解码、域分隔哈希、Merkle 树与证明、区域目录 | 已实装 |
| `wrp-kernel` | spec, wasmtime(feature) | Merkle 状态、`ReferenceKernel` / `WasmKernel`、fuel | 已实装 |
| `wrp-threshold` | spec, bls12_381 | BLS12-381 m-of-n 签名、聚合、证明、**Feldman VSS DKG**、份额刷新 | 已实装（DKG 取代可信分发） |
| `wrp-crypto` | spec, kernel, **threshold**, ed25519-dalek | 输入信封、确定性签名、验签边界、检查点证明校验 | 已实装 |
| `wrp-log` | spec, kernel, crypto | 链式事件日志、检查点、重放、落盘编解码 | 已实装 |
| `wrp-region` | spec, kernel | 空间网格、AOI、分裂/合并、区域状态机 | 模型（无真实调度） |
| `wrp-net` | spec | topic 规划、relay 选路、带宽预算、去重 | 模型（无真实传输） |
| `wrp-seq` | spec, kernel, crypto, log | 单 PC 定序：tick 归属、tick 内顺序、队列准入、检查点触发 | 已实装（无网络接入） |
| `wrp-world` | spec, kernel, crypto, log, seq, region, **obs** | 多区域世界：玩家会话、区域分配、跨区迁移、归档与恢复 | 已实装（最小调度） |
| `wrp-root` | spec, crypto, **threshold** | 根租约、候选集、接管、双签证据、门限根集群、跨区域委派 | 已实装（世界级根 + 组根） |
| `wrp-verify` | spec, kernel, log, **obs** | 检查点审计、欺诈证据、回滚点选择 | 已实装（证据自包含，无传播层） |
| `wrp-settle` | spec, kernel, crypto, verify, root, **obs** | 裁决、归责、押金账本、双签结算、原子落盘 | 已实装（本地账本，无链上结算） |
| `wrp-sdk` | spec, kernel, crypto, log, seq | 世界定义、创世构造、定序接线、检查点/恢复、一致性判据 | 已实装（输入字母表固定） |
| `wrp-p2p` | spec, **net**, verify, **obs**, libp2p | 检查点与挑战的跨节点广播（TCP+Noise+Yamux+Gossipsub） | 已实装（单机环回；无 DHT/relay/NAT） |
| `wrp-observer` | spec, kernel, log, verify, **obs** | 入站检查点审计、证据构造、回滚点、幂等判定 | 已实装（需本地日志） |
| `wrp-da` | spec, kernel, log | 自包含 bundle、多副本写入、可用性判定、重建 | 已实装（同机多目录） |
| `wrp-obs` | 各子系统打点 | 指标注册表、确定性文本导出 | 已实装（计数+瞬时值+直方图） |
| `wrp-cli` | 全部 | 验收入口。**子命令数会漂移，不在这里写**——以 `main.rs` 的 usage 串为准，由 `docs.rs` 逐条核它是否都被 `scripts/verify.sh` 覆盖 | 已实装 |

**为什么 `wrp-crypto` 独立于 `wrp-kernel`**：内核只接收已验证输入，验签语义不属于规则执行。
若把签名塞进内核，签名格式变更就会污染状态哈希的兼容性。

## 3. 核心数据结构

> 本节是**实装事实**，不是设计草稿。字段名与 `crates/wrp-spec/src/lib.rs`、
> `crates/wrp-root/src/lib.rs` 逐字段对应；改这里必须同步改代码，反之亦然。
> （`docs.rs` 不检查代码块内容——机器只认结构，语义靠这条约定与人。）

```rust
// wrp-spec
pub type Hash32 = [u8; 32];
pub type GenesisId = Hash32;
pub type PubKey = Hash32;
pub type SeqNo = u64;

/// 区域标识是 newtype，**不是** `u64` 别名（ADR-036）。
/// cell = `x<<32 | y`，坐标限定 `0..65536`；child = 高 16 位 `0xFFFF`。
pub struct RegionId(u64);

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
    pub threshold_m: u16,
    pub threshold_n: u16,
    /// BLS 门限公钥（G1 压缩点）。必须由创世锚定：只放在检查点里，
    /// 攻击者就能自带公钥 + 配套签名，验证方无从判断那是谁。
    pub threshold_public_key: Option<[u8; 48]>,
    pub challenge_window_ticks: u64,  // 单位是 **tick**，不是墙钟
}

impl GenesisSpec {
    /// 唯一 canonical 字节序列；哈希只能对它的结果计算。
    pub fn canonical_bytes(&self) -> Vec<u8>;
    pub fn id(&self) -> GenesisId { domain_hash(GENESIS_DOMAIN, &self.canonical_bytes()) }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Event {
    pub event_id: Hash32,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub tick: u64,
    pub actor: PubKey,
    pub seq_no: SeqNo,
    pub payload: Vec<u8>,
    /// 同区域前一事件的 `event_id`；首事件指向 `genesis_id`。
    pub prev_event_id: Hash32,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u16,
    pub height: u64,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub state_root: Hash32,
    pub event_root: Hash32,
    pub region_directory_root: Hash32, // 保留位，必须为零
    pub prev_checkpoint: Hash32,
    pub proof: CheckpointProof,        // 带标签：Unsigned / Ed25519 / Bls
}

// 签名方案写进类型，非法组合（如 BLS 标签 + 64 字节签名）在解码期被拒
pub enum CheckpointProof {
    Unsigned,
    Ed25519 { signers: Vec<PubKey>, signature: Vec<u8> },
    Bls { public_key: [u8; 48], participants: Vec<u16>, signature: [u8; 96] },
}

// 世界级承诺是独立结构，不是区域检查点的字段（ADR-022）
pub struct WorldCheckpoint {
    pub version: u16,
    pub height: u64,
    pub genesis_id: GenesisId,
    pub directory_root: Hash32,       // RegionId → 区域检查点哈希 的 Merkle 根
    pub prev_world_checkpoint: Hash32,
}

// wrp-root —— 租约**不自带签名**：谁能签由 `RootState::authorize` 判定，
// 不靠租约对象里挂一个 sig。
#[derive(Clone)]
pub struct Lease {
    pub holder: PubKey,
    pub region: RegionId,
    pub generation: u64,              // 每次接管 +1；旧代不得复活
    pub start_tick: u64,
    pub end_tick: u64,                // 不含
}
```

**不变量**（由构造函数与校验入口保证，不允许任意 struct 字面量绕过）：

- `Event.tick` 单调递增；`prev_event_id` 必须等于同区域前一事件的 `event_id`。
- `Checkpoint.region_directory_root` 必须为零；世界级承诺只能走 `WorldCheckpoint`。
- `Checkpoint.proof` 的标签决定签名方案，标签与字节长度不符在**解码期**被拒。
- `Fixed64` 的加减乘显式检查溢出，溢出返回 `None` 而不是环绕。

## 4. 扩展点：全仓只有一个 trait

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
}
```

**这条必须写清楚，因为它曾经是错的。** 上一版 §4 声明了 7 个 trait
（`RuleKernel` 还带 `hash` / `delta`，另有 `RegionRuntime` / `Sequencer` /
`RootRole` / `Archive` / `Network` / `Verifier`）。**实际全仓只有上面这一个**，
其余都是具体类型，`StateDiff` / `RegionHandle` / `SlashingProof` / `TopicHandle`
这些类型在代码里根本不存在。

总纲 §8.2 把 6 个接口写成「稳定契约」，并据此承诺「定序、区域计算、存储、网络均可替换」。
**实装只兑现了规则内核这一条。** 逐条对照：

| 总纲 §8.2 接口 | 实际形态 | 可替换？ |
|---|---|---|
| `RuleKernel` | `pub trait RuleKernel` | ✅ 唯一扩展点，SDK 与示例世界都靠它 |
| `RegionRuntime` | `wrp_region::RegionRuntime`（struct）+ 一组自由函数 | ❌ 换实现要改调用方 |
| `Sequencer` | `wrp_seq::Sequencer`（struct） | ❌ |
| `RootRole` | `wrp_root::{RootState, RootCluster}`（struct） | ❌ |
| `Archive` | `wrp_log::EventLog` / `wrp_da::ReplicaStore`（struct） | ❌ |
| `Network` | `wrp_p2p::Node`（struct）；`wrp_net` 只有决策函数 | ❌ |
| （`Verifier`） | `wrp_verify::Auditor`（struct） | ❌ |

**这不是「忘了做」，是当前阶段的取舍**——先证明每个机制自身正确，再谈把边界抽成接口。
但它必须显式记在这里，否则「应用只依赖稳定接口」这句话会被当成已成立。

**因此 `docs.rs` 加了一条检查**：本节代码块里出现的每个 `pub trait <名字>`，
都必须在 `crates/*/src` 里真实存在。声明了却找不到 = 文档在说谎，直接判红。

**要抽接口时的顺序**（按收益，不是按总纲编号）：`Network` → `Archive` → `Sequencer`。
理由：`Network` 的两端（决策层 `wrp-net` / 传输层 `wrp-p2p`）已经各有一半，
接口最自然；`Sequencer` 被 `wrp-world` 直接持有，抽出来要连带改世界运行时。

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

### 5.2b 队列准入（按身份配额）

```
submit(input):
    if pending_total >= max_pending:            → QueueFull
    if pending_of(input.actor) >= max_pending_per_actor:
                                                → ActorQueueFull
    pending[target_tick] += input; counters += 1

drain(tick):
    for input in pending[..=tick]:
        counters -= 1                           // 配额跟着出队归还
```

只有全局上限是不够的：一个客户端把队列填满，其余人全部 `QueueFull`——
不需要任何漏洞，只要肯发包。`max_pending_per_actor` 把共享预算变成每人一份预算。
配额在**执行**时归还，不是在接受时归还：接受即归还会让「先塞满→立刻再塞」
绕过上限。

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

**区域检查点**（每个区域独立产生，不需要知道其他区域）：

```
region_checkpoint(region, height):
    state_root = merkle(region_state_entries)
    ev_root    = log.event_root_since(prev.height)
    cp = Checkpoint { region_id, height, state_root, ev_root,
                      region_directory_root = 0,      // 保留位
                      prev_checkpoint = prev.hash() }
    cp = sign(cp)                                    // 单签或门限旁挂证明
    assert verify(cp)
    archive.publish(cp)                              // 未发布到 ≥2 副本的检查点视为不存在
```

**世界检查点**（世界级，覆盖全部区域）：

```
world_checkpoint(height):
    for region in active_regions:                    // 补齐还没出块的区域
        if no_checkpoint(region): make_checkpoint(region)
    directory = RegionDirectory { region → latest_checkpoint(region).hash() }
    wc = WorldCheckpoint { height, directory_root = directory.root(),
                           prev_world_checkpoint = world_head }
    world_head = wc.hash()
    attest(wc.hash(), m, n)                          // 由根集群合签
```

**为什么世界根不在区域检查点里**：区域定序器看不到其他区域，要算出世界根就得每块全局协调，
区域随即失去「可独立运营」的性质。所以 `region_directory_root` 退化为保留位，
由 `has_world_root()` + 验签/链校验拒绝非零值；世界承诺走独立结构（ADR-022）。

### 5.7 检查点审计（`wrp-verify`）

```
audit(log, cp):
    # 先做廉价校验，再做昂贵重放：畸形检查点不该让人白跑一遍历史
    version / genesis / region / has_world_root   -> 不符即 AuditError
    if cp.height > log.last_tick:                  -> HeightBeyondLog（无法判定，不是有罪）
    if log.event_root_until(cp.height) != cp.event_root:
                                                   -> EvidenceMismatch（证据不成立，不得定罪）
    match log.replay(kernel, empty, cp.height):
        Err(reason) -> LogUnsound(reason)           # 日志被改过/断链/伪造事件
        Ok(state)   -> state.root() == cp.state_root ? Valid
                                                    : CheckpointLies{claimed, computed}

rollback_point(chain):
    for cp in chain:                                # 必须按高度升序
        if audit(cp) != Valid: return Rollback{trusted: 上一个通过的高度, rejected: cp.height}
```

**为什么 `EvidenceMismatch` 单独一类**：检查点承诺了 `event_root`，日志能独立算出同一高度的事件根。
两者不等说明挑战者拿的是另一段历史——此时**不能**判出块者造假，只能判「证据不成立」。
少了这条，任何人都能拿一份随便的日志去诬告。

**审计验证不了什么**：它只看「检查点是否忠实于这份日志」。若运营者伪造了一份自洽的日志
（承诺也一致），审计会通过；那种欺诈要靠同一高度两份不同检查点（`DoubleSignProof`）来抓。
另外审计**不验证签名**——「谁说的」与「说得对不对」分开做，合在一起会让两类错误互相掩盖。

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

### 5.9 接入一个新世界（SDK）

外部开发者接入的最小路径，全部经由 `wrp-sdk`，**不改框架代码**：

```
1. 定义世界（数据，不是代码路径）
   WorldDefinition::new("settlement", RulesIdentity::Native { name, version })
       .with_seed(..).with_constants(..).with_roots(.., m, n)
   → genesis() / genesis_id()

2. 实现规则
   impl RuleKernel for MyKernel { fn step(&self, state, inputs, tick) -> (State, StepReceipt) }

3. 起世界
   World::start(definition, Arc::new(kernel), SequencerConfig::default())
   // start 会核对 kernel.genesis_id() == definition.genesis_id()，
   // 拿错内核在这里就炸，而不是等到状态根对不上

4. 跑脚本
   world.submit(&signer, seq_no, payload)?;   // arrival = 当前 tick
   world.pump()?;                             // 推进到 buffer_ticks + 1 之后

5. 自检（对应 T-01/T-02）
   conformance(&definition, factory, config, &script)?
   → 两实例状态根/事件根一致、日志重放一致、检查点恢复一致
```

**为什么规则身份必须进创世**：否则两个种子相同、规则不同的世界会算出同一个 `GenesisId`，
检查点、欺诈证据、世界根全部可以互相冒充。原生内核的规则身份是**声明**
（`hash("native" + name + version)`），改代码不改版本号时 SDK 发现不了；
要密码学绑定就用 `RulesIdentity::Wasm { module_hash }`。

**输入字母表固定**：`Spawn/Move/Damage/Despawn` 是传输与冲突检测的公共面，
SDK v1 不允许新增输入类型。新世界靠「对这些输入定义不同规则」接入。
新增输入类型会改动 canonical 编码与全部历史向量，那种改动只能由框架统一做。

参考实现：`examples/settlement`（只依赖 `wrp-sdk`，自带生长与实体间竞争规则，
`cargo run -q -p wrp-example-settlement` 输出可逐字节 diff 的固定向量）。

### 5.10 区域标识：cell 与 child

```
cell(x, y)  = x << 32 | y            // 0 <= x,y < 65536，与旧版逐字节相同
child(n)    = 0xFFFF_0000_0000_0000 | n
kind(id)    = if id & 0xFFFF_0000_0000_0000 == 0xFFFF_0000_0000_0000 { Child } else { Cell }
```

为什么不是 `kind + u64` 的 9 字节编码：那会改动事件体、检查点、世界目录与 topic，
而分裂还不是唯一用途。保留 8 字节 + 高 16 位前缀，可以让**既有 cell 编号逐字节不变**
（固定向量因此不动），代价是世界坐标必须非负且有界。

越界（负坐标或 ≥ 65536）返回 `None` → `WorldError::OutOfWorld`。
**不夹取**：夹取会把边界外的玩家悄悄折进边缘区域，比拒绝更难排查。
子区域的 `cell_coords()` 返回 `None`，空间聚合（`wrp-net`）对它退化为 0 档。

### 5.11 区域分裂（一级）

```
split_region(parent, axis):
    assert parent 活跃且未分裂
    plan = plan_split_disjoint(state(parent), axis)      // 不镜像，归属唯一
    tick += 1                                            // 分裂占用一个 tick
    child = RegionId::child(next_child++)                // 单调递增，不复用
    for id in plan.high_ids:
        submit(parent, Despawn{id}, arrival = tick - buffer)
        submit(child,  Spawn{id, x, y, hp}, arrival)     // 子区从空日志起跑
    advance_to(parent, tick); advance_to(child, tick)
    splits[parent] = Route{axis, pivot, low=parent, high=child}
    reassign(players where region == parent && coord >= pivot -> child)
```

**为什么不是状态交接**：审计从空状态重放日志再比状态根。子区域若只继承内存状态，
它的日志重建不出该状态，它自己的诚实检查点会被判成造假。用事件迁移，
两半各自可重放、可审计（T-37 直接断言这一条）。

**成本**：每个迁移实体两条事件。上万实体的区域 = 两万条事件，
这是分裂的真实代价，不隐藏。

### 5.12 区域合并（一级）

```
merge_region(parent):
    route = splits[parent]                     // 没分裂过 -> NotSplit
    merged = merge_states(state(parent), state(route.high))   // 冲突 -> MergeConflict，不选边
    tick += 1
    for id in merged - state(parent):
        submit(parent, Spawn{id, x, y, hp}, arrival = tick - buffer)
    advance_to(parent, tick)
    archive(route.high)                        // 归档而不是删除：历史要留着
    splits.remove(parent); reassign(players from high -> parent)
```

与分裂对称：**用事件重建状态**，不拼接内存。父区域的日志因此仍能
从空状态重放并得到合并后的根——否则它自己的检查点会被审计判成造假。

分裂 + 合并（中间无输入）= 恒等：状态根逐字节回到原样（T-38 断言）。
冲突时返回 `MergeConflict`，**不选边**：选边等于「谁先合并谁说了算」。

### 5.13 跨区域根委派

```
delegation = Delegation::new(genesis, regions（排序去重）, delegate_key, m, n, t0, t1)
subject    = delegation.signing_subject()
attestation = world_root.authorize_delegation(&delegation, partials, now)
              // 与出块同一套租约规则：持有者必须参与

verify_delegated_checkpoint(cp, delegation, attestation, spec, now_tick):
    1. delegation 自洽（区域非空、窗口正、m<=n）
    2. delegation.genesis_id == spec.id()
    3. attestation.subject == delegation.signing_subject()
    4. attestation.public_key == spec.threshold_public_key     // 创世锚点
    5. attestation 参与者 >= spec.threshold_m 且签名有效
    6. cp.region ∈ delegation.regions
    7. now_tick ∈ [t0, t1]                                      // 用验证方的 tick
    8. cp 的 BLS 签名用 delegation.delegate_key 验，参与者 >= delegate_m
```

顺序是硬要求：**先验「谁授权」，再验「授了什么」，最后验签名**。
反过来先验签名，会让人把「签名有效」误当成「有权签」。

窗口用验证方的 `now_tick` 而不是 `cp.height`：否则过期委派靠伪造 height 就能续命。

### 5.14 份额刷新（proactive refresh）

```
每个成员 i:  f_i(x) = 0 + a_1 x + … + a_{m-1} x^{m-1}      // 常数项为 0
            承诺 C_k = g1·a_k          (k = 1..m-1)
            delta_j = f_i(j)           (j = 1..n)

校验（每个 j 独立）: g1·delta_j == Σ_k C_k · j^k

新份额: s'_j = s_j + Σ_i f_i(j)
自检:   public_key_from_shares(new) == public_key_from_shares(old)   // 逐字节
```

常数项必须为 0：否则主秘密漂移、公钥改变，所有锚定它的检查点与委派书一起失效。
代码里从新份额**重算**公钥再比对，而不是把旧值抄过来——抄过来的话，
「公钥没变」只是一句声明，不是被验证过的事实。

`threshold == 1` 直接拒绝：1-of-n 的份额就是主秘密，任何非零增量都在换钥匙。

**它不是撤销**：旧份额仍然能签出有效签名。真正的性质是跨轮不能凑份额
（不同轮多项式不同，混用插值出的不是主秘密）。集群层会拒收刷新前的部分签名，
但外部验证方无法区分——同一个公钥。

### 5.15 可观测导出

```
let registry = Arc::new(Metrics::new());

world.attach_metrics(&registry);          // world.regions.active / splits / merges
Auditor::new(g, &k).with_metrics(&reg)    // verify.verdict.{valid,checkpoint_lies,...}
settlement.attach_metrics(&registry);     // settle.slash.{applied,already_settled,...}
victim.attach_metrics(&registry);         // p2p.flood.dropped / messages.accepted

registry.snapshot().to_text()             // 按名字排序，一行 `name value`
```

**指标是值，不是全局单例**：同进程多节点必须各算各的（双节点测试就是）。
句柄在挂载时取一次并缓存——`Metrics::counter` 要拿锁，放在每秒上万次的入站路径上会成为瓶颈。

计数器答「发生过多少次」，gauge 答「现在多大」，两者不能互相替代。
导出按名字排序，逐字节稳定，便于 diff。

验收（T-42）不只看「有指标」，而是看**四个子系统各自的关键计数确实变了**：
分裂/合并、审计判出造假、罚没实际扣款、配额丢弃。只加空钩子会让断言全红。

### 5.16 延迟直方图

```
LATENCY_BUCKETS_US = [50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000,
                      25_000, 50_000, 100_000, 250_000, 500_000,
                      1_000_000, 2_500_000, 5_000_000]   // 单位 µs，含上界
观测:   histogram.observe_duration(elapsed)
内部:   非累计桶计数（各桶之和 == count，一眼可查）
导出:   <name>.le<b> / .le_inf / .count / .sum_us / .max_us
```

**为什么固定桶**：动态分位更准，但两个节点压缩出的结构不同，导出无法逐字节 diff。
本项目的所有比对都建立在「同输入同字节」上，指标也不例外。
桶边界还是**全局常量**——各配一套的话，两台机器的导出直接对不上。

**分位数是桶上界，系统性偏高，最多高一个桶宽**。从桶计数只能知道「落在哪一格」。
这条写进了函数注释与测试；不写清楚会有人拿它当精确 p99 对 SLA。

亚微秒记为 1µs 而不是 0：0 会让「观测过但极快」与「从未观测」撞在一起。

当前接入两处成本中心：`verify.audit.duration_us`（全量重放，随高度线性）
与 `world.advance.duration_us`（tick 推进）。两者都**为所有调用计时**，
包括失败的那些，因此 `count` 会略大于成功次数之和。

### 5.17 验收 CLI 的结构

27 个演示子命令原先各自复制粘贴同一套骨架：取值的 `match`（`Ok`/`Err` 四行）、
构造世界的六行、创世占位的七行、检查点字面量的九行。全文件 3700 行里约 20% 是这种重复。

现在骨架收在三处：

| 名字 | 替代什么 | 为什么值得收 |
|---|---|---|
| `fail!` | `eprintln!` + `return ExitCode::FAILURE`（176 处） | 展开成语句，既能放 `if` 块也能放 `match` 分支 |
| `must!` / `must_debug!` / `must_some!` | `let x = match … { Ok(v) => v, Err(e) => fail!(..) }`（88 处） | 错误文本用 `concat!` 拼，与手写逐字一致 |
| `single_root_spec` / `demo_world` / `checkpoint_at` | 创世占位、世界接线、空白检查点 | 这几个结构的**字段顺序由序列化定义**，抄错一个字段就换了一个对象，且不报错 |

**结构调整的判据是「输出逐字节不变」**，不是「看起来更短」。做法：
① 先把 27 个命令的输出固化成文件；② 再改；③ 逐字节 diff。

其中 `flood` 与 `metrics` **按设计不可逐字节比**：前者是已知的窗口抖动
（跨窗口边界时丢弃数会差几条，验收里用的是区间断言），后者输出墙钟耗时。
这两个改为比对「非时序字段」，其完整行为仍由 T-32 / T-42 / T-43 各自守着。

改完：`main.rs` 3699 → 2951 行（-**20.2%**），24 个确定性命令输出逐字节相同，
测试全绿（计数见 §9），固定向量未变。

## 6. 错误语义与 fail-safe

| 错误 | 触发 | 行为 | 是否告警 | 实装 |
|---|---|---|---|---|
| `KernelTrap` / fuel 耗尽 | 规则执行异常 | 拒绝该输入集，区域不崩溃，记录 `invalid_event` | 是 | ✅ |
| `DeterminismDivergence` | 回放哈希不匹配 | 停该区域、保留现场快照、禁止自动修复 | 立即告警 | ✅ `ReplayError` |
| `SeqConflict` | 同 tick 两个 seq_no | 回滚到上一致 tick，重放冲突集 | 是 | ⚠️ 只**报告**不仲裁（ADR-015） |
| `ArchiveUnavailable` | 存档节点离线 | 本地磁盘暂存，恢复后补传；不阻塞数据面 | 是 | ⚠️ 只在 `wrp-da` 内判定，无补传 |
| `RootLeaseExpired` | 根失联 | 进入乐观模式，所有结果标记"未确认" | 是 | ❌ **未实装**：`wrp-root` 到期只转 `Expired` 只读；`wrp-world` 不依赖 `wrp-root`，照常推进。全仓没有「乐观模式」 |
| `NoCandidate` | 无合格接管者 | 冻结只读，允许查询与重建，拒绝新写入 | 立即告警 | ⚠️ `RegionPhase::Frozen` 存在但**无触发路径**；`wrp-root` 侧只做到「不自动接管」 |
| `GossipStorm` | IWANT/IHAVE 异常升高 | 出站限流 + 降级 relay 单播 | 是 | ❌ 只有入站配额与指标，出站限流/relay 降级未做 |
| `SettlementUnavailable` | 外部链/DA 不可用 | 本地继续，延后锚定 | 否（可预期） | ✅ 默认 no-op |

**统一原则**：任何 fail-safe 路径都不得把"未确认"伪装成"已确认"；宁可冻结也不假装权威。

**这张表加了「实装」列，因为它此前是纯承诺。** 其中三行（乐观模式、冻结触发、出站限流）
在代码里没有对应实现，而总纲 §4.6 与架构 §6 都把「乐观一致」列为**已提供**的保证。
它们不是「待办」，是「文档先行」——但只要没实装，就必须标出来，否则读者会按已成立来依赖。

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

> 每条必须是端到端断言，不接受「函数返回 Ok」。
> **测试函数名与 ID 的对应关系不是「全在 acceptance.rs」**：
> 多数在 `crates/wrp-cli/tests/acceptance.rs`（`tNN_` 前缀），
> T-33 在 `examples/settlement/tests/conformance.rs`，
> T-29 的双签判定由 `wrp-settle` 单测 + `slash` 子命令共同覆盖，**没有独立的 `t29_` 函数**。
> 改函数名必须同步本表；`docs.rs` 会交叉核对两边的编号集合。

**已实装并通过（T-01..T-43，`cargo test --workspace` 全绿）**

| ID | 测试 | 断言 | 对应命令 |
|---|---|---|---|
| T-01 | 双进程向量一致 | 两个独立进程 stdout 逐字节相同 | `vector` |
| T-02 | 篡改定位 | 改 tick 2 的事件 → 报 `tick=2`，不是笼统「不一致」 | `tamper` |
| T-03 | 固定向量 | `SPEC_ID/FINAL_STATE/EVENT_ROOT/RULES_HASH` 与固化值一致 | `vector` |
| T-04 | fuel 耗尽 | 参考内核与 WASM 内核都返回 `FuelExhausted`，进程不崩溃 | 库内 + `wasm` |
| T-05 | 日志落盘读回 | encode → decode → 重放，最终根与原状态相同；截断被拒 | 库内 |
| T-06 | 检查点续跑 | 检查点序列化后仍可续跑；`state_root` 被篡改则拒绝 | `checkpoint` |
| T-07 | 分裂合并 | `merge(split(S)).root == S.root`；边界带确有镜像 | `split` |
| T-08 | 双内核 A/B | `REF_ROOT == WASM_ROOT`，逐字节 | `wasm` |
| T-09 | 包含证明 | 所有实体证明可验证；篡改实体后拒绝 | `proof` |
| T-10 | 验签边界 | 篡改 payload / 跨世界 / 跨区域 均 `BadSignature` | 库内 |
| T-11 | 重放防护 | 重复 `(actor, seq_no)` 被拒，且不留下半截事件 | 库内 |
| T-12 | topic 预算 | 900 区域降级为 64 个大区 topic，不超 100 | `net` |
| T-13 | 解码严格性 | `payload/spec/event/checkpoint` 尾随字节与伪造 ID 均拒绝 | 库内 |
| T-14 | 检查点链 | 断链报 `BrokenLink{index}`；空链报 `Empty` | 库内 |
| T-15 | 区域隔离 | 两个区域各自推进，状态根互不相同、实体数互不污染 | `seq` |
| T-16 | 冲突确定性 | 同 tick 双 actor 写同一实体，**到达顺序不影响结果** | 库内 |
| T-17 | 检查点签名 | 签名可验证；篡改 `state_root` 被拒；单签数必须为 1 | `seq` |
| T-18 | 世界生命周期 | 两玩家分区；跨区迁移后会话跟随、源区归档、目标区已签检查点 | `world` |
| T-19 | 实体删除 | `Despawn` 后状态为空，重放结果一致 | 库内 |
| T-20 | 崩溃恢复 | 世界快照 → 字节 → 全新进程恢复 → 继续推进，根与 tick 一致 | `recover` |
| T-21 | 根租约与接管 | 到期转只读、候选接管世代 +1、旧签名被拒、双签留证且证据可验证 | `root` |
| T-22 | 门限签名 | 任意 m 份恢复同一签名、不足 m 份拒绝、换消息拒绝、证明可验证 | `threshold` |
| T-23 | 门限根集群 | 持有者必须合签、绕过持有者被拒、到期禁签、接管后新持有者可签 | `cluster` |
| T-24 | 跨进程门限签名 | 两个独立进程各自持份额，经 TCP 交换部分签名后聚合验证通过 | `node` |
| T-25 | DKG | 三方联合公钥一致、份额互异、任意两份可聚合、单份被拒、作弊份额当场发现、DKG 密钥可直接驱动根集群出块 | `dkg` |
| T-26 | 世界根与区域成员证明 | 一个世界根覆盖全部区域、每区可出证明、改区域号失效、世界链成链、旧证明在新根下失效、世界检查点可门限合签 | `worldroot` |
| T-27 | 检查点内嵌门限证明 | 出块前 Unsigned、合签后标签为 BLS、参与者数达标、只凭检查点+创世验证通过、篡改体/自带密钥/份额不足全部被拒、编解码往返仍有效 | `thresholdcp` |
| T-28 | 检查点审计与回滚 | 诚实检查点通过、伪造状态根判 lies 并报出真实根、错历史证据只能判 evidence-mismatch、篡改日志判 unsound 且定位 tick、回滚点选到最后一个可信高度、证据自包含可离线复核 | `challenge` |
| T-30 | 检查点与证据传播 | 两个独立进程经真实 libp2p（TCP+Noise+Yamux+Gossipsub）互联，检查点与挑战的哈希在接收端与发送端一致；跨世界检查点被显式拒绝且不交付 | `p2p` |
| T-34 | 观察者闭环 | 先建立可信基线，再抓伪造检查点：判定 fraud、回滚到基线高度、证据经网络广播、接收方独立复核为欺诈、可信高度未被假检查点推进 | `watch` |
| T-31 | 数据可用性 | 3 份副本丢 1 份仍可读；坏副本被识别并跳过；健康份数低于法定值时明确拒绝服务；从幸存副本重建的状态根与检查点及实时状态一致 | `da` |
| T-32 | 入站配额 | 40 条突发单窗口只放行配额值 4 条；超限逐条上报 Flood；单次突发只丢不断连；持续刷屏才断连；刷屏后新接入的正常节点照常送达 | `flood` |
| T-29 | 双签罚没 | 同一签名者在同一高度签两个结果 → 归责并实际扣减押金；换提交顺序不产生第二笔；两个不同签名者不算双签、不扣款；同一份检查点提交两次被结构校验拒绝 | `slash` |
| T-43 | 延迟直方图 | 每次审计都被计时（含被拒绝的输入）；每份观测落进正确的含上界桶；各桶之和不丢观测；导出为累计语义且 le_inf==count；分位是真实桶上界；max<=sum | `metrics` |
| T-42 | 可观测导出 | 世界/审计/罚没/传输四个子系统各自的关键计数均 > 0；扣款总额与放行条数符合事实；归档瞬时值与累计值不矛盾；导出按名字排序且行数与声明一致 | `metrics` |
| T-41 | 份额刷新 | 刷新后公钥逐字节不变；每份份额都变；新份额用旧公钥验证通过；新旧份额混用被拒；旧份额仍有效（诚实边界）；集群拒收刷新前的部分签名；租约不变 | `refresh` |
| T-40 | 跨区域根委派 | 世界根 2-of-3 签发委派书；组根在授权区域与窗口内签的检查点通过；越界区域/过期窗口/他组签名/篡改体全部被拒；验证只需创世+委派书+证明 | `delegate` |
| T-39 | 订阅预算 | 900 区域 / 预算 100 → 降级到大区、topic 数落回预算内；决策层结论原样传到传输层；同大区邻居可互通、不同大区不互通；子区域在粗粒度下仍精确可达 | `net` / p2p |
| T-38 | 区域合并 | 分裂后合并回到原状态根（逐字节）；合并后父区域仍只凭自己日志可重建；子区域归档但历史保留；路由撤销、玩家回父区域；未分裂/子区域已归档的合并被拒 | `coalesce` |
| T-37 | 区域分裂 | 两实体同区 → 分裂为 1+1（不复制不丢失）；两半都能只凭各自日志重建状态根；玩家按分界线改派；新玩家在高半边落到子区域；重复分裂/实体不足/区域不活跃全部拒绝 | `hotregion` |
| T-36 | 账本持久化 | 落盘再读回：余额/总额/已结算记录一致；重启后重复举证仍被拒；篡改/截断/尾随字节/负余额全部拒绝 | `slash` |
| T-35 | 罚没执行 | 诚实检查点不罚；签名过的假检查点罚签名者而非举报者；重复提交不二次扣款；错历史/未签名不扣；余额不足不记为已结算 | `slash` |
| T-33 | 外部接入 | 独立 crate 只依赖 `wrp-sdk` 即可接入新世界；两个进程输出逐字节一致；两实例状态根与事件根一致；日志重放与检查点恢复一致；示例世界的规则确实在改状态（非空转）；改规则常量即换创世 | `settlement` |

**未实装（保留编号，不得删除）**

截至本轮，T-01..T-43 全部实装，本表为空。新增缺口仍须按此格式登记，
不得因为「还没做」就从文档里消失。

## 9. Phase 0 完成情况与偏差

| 任务 | 产出 | 状态 | 证据 |
|---|---|---|---|
| P0.1 `wrp-spec` | 类型 + canonical 编解码 + 域分隔哈希 + Merkle 树/证明 | 完成 | T-03 |
| P0.2a `wrp-kernel` 参考实现 | 纯函数 step、Merkle 状态、fuel | 完成 | 见 §9 |
| P0.2b `wrp-kernel` WASM 内核 | WAT 规则 + wasmtime fuel + A/B | 完成 | T-08 |
| P0.3 `wrp-crypto` | ed25519 输入信封 + 验签边界 | 完成 | T-10 |
| P0.4 `wrp-log` | 链式日志 + 检查点 + 重放 + 落盘编解码 | 完成 | T-05/T-06 |
| P0.5 区域与网络模型 | 网格/AOI/分裂合并/状态机；topic/relay/带宽/去重 | 完成（模型） | 12 + T-07/T-12 |
| P0.6 `wrp-seq` | 单 PC 定序、冲突报告、按身份队列配额、检查点签名 | 完成 | T-15/T-16/T-17 |
| P0.7 `wrp-world` | 多区域世界、两阶段迁移、快照与崩溃恢复、**世界检查点/成员证明** | 完成 | T-18/T-19/T-20/T-26 |
| P0.8 `wrp-root` | 租约、候选集、接管、双签证据、门限根集群、**DKG 装配**、**任意主体合签** | 完成 | T-21/T-23 |
| P0.9 `wrp-threshold` | BLS12-381 m-of-n 签名、聚合、证明、**Feldman VSS DKG** | 完成 | T-22/T-25 |
| P0.10 `wrp-spec` 世界目录 | 区域目录、区域成员证明、世界检查点 | 完成 | T-26 |
| P0.11 检查点内嵌门限证明 | `CheckpointProof` 联合体、创世锚定门限公钥、统一签名主体 | 完成 | crypto 21 + root T-27 |
| P0.12 `wrp-verify` | 检查点审计、欺诈证据、回滚点选择、挑战窗口 | 完成 | T-28 |
| P0.13 `wrp-p2p` | libp2p 最小传输（TCP+Noise+Yamux+Gossipsub）、线上信封、入站校验 | 完成 | T-30 |
| P0.14 `wrp-observer` | 观察者判定、幂等与回滚、证据广播 | 完成 | T-34 |
| P0.15 `wrp-da` | 自包含 bundle、多副本、法定份数、重建 | 完成 | T-31 |
| P0.16 `wrp-p2p` 入站配额 | 对端/全局两级窗口、三级裁决、断连升级 | 完成 | T-32 |
| P0.17 `wrp-sdk` | 世界定义、World 接线、conformance 判据 | 完成 | 见 §9 |
| P0.18 外部示例世界 | `examples/settlement`，只依赖 SDK | 完成 | T-33 |
| P0.20 `wrp-settle` | 验签→审计→归责、押金账本、罪行去重、双签 | 完成 | T-29/T-35 |
| P0.21 `wrp-world` 生命周期 | drain 窗口、回流取消、分裂请求上报 | 完成 | 见 §9 |
| P0.23 `wrp-settle` 持久化 | 原子落盘、内容哈希、去重表同存 | 完成 | T-36 |
| P0.24 `wrp-p2p` 多区域订阅 | topic 由消息决定、订阅集合校验 | 完成 | 见 §9 |
| P0.26 `RegionId` 带 kind | cell/child 区分、既有编号不变、越界显式拒绝 | 完成 | 见 §9 |
| P0.28 `wrp-world` 分裂执行 | 不镜像切分、事件迁移、路由改道、玩家改派 | 完成 | T-37 |
| P0.30 `wrp-world` 合并 | 补偿事件、并集语义、冲突不选边、子区归档 | 完成 | T-38 |
| P0.32 `wrp-p2p` 订阅粒度 | `with_plan` 接决策层、大区订阅、子区域精确 | 完成 | T-39 |
| P0.34 `wrp-spec` 委派书 | 规范化、编解码、覆盖判定 | 完成 | 见 §9 |
| P0.35 `wrp-root` 委派验证 | 先授权后签名、窗口、锚点校验 | 完成 | T-40 |
| P0.37 `wrp-threshold` 刷新 | 零常数多项式、Feldman 承诺、公钥自检 | 完成 | 见 §9 |
| P0.38 `wrp-root` 集群刷新 | `refresh_deal` / `refresh_shares`、拒收旧部分签名 | 完成 | T-41 |
| P0.40 `wrp-obs` | 指标注册表、确定性导出、并发安全 | 完成 | 见 §9 |
| P0.41 四子系统打点 | p2p / verify / settle / world 显式注入 | 完成 | T-42 |
| P0.42 验收 CLI | 30 个子命令 | 完成 | 见 §9 |
| P0.43 审计轮修补 | 观察者接打点、结算累计值从账本初始化 | 完成 | 见 §9 |
| P0.44 文档断言检查 | ADR 状态/编号/引用、矩阵↔磁盘、T 编号、计数唯一 | 完成 | 见 §9 |
| P0.45 延迟直方图 | 固定桶、累计导出、分位数、审计/advance 接入 | 完成 | 见 §9 |
| P0.46 哈希路径去分配 | 栈上组字节、双缓冲建树、逐字节对拍 | 完成 | 见 §9 |

合计 **441 项测试，0 失败**（含外部示例世界与文档检查）。

### 9.1 实装偏差记录（必须显式，不许淡化）

> **规则**：每条偏差记的是**写下时**的事实。后来解决了，必须在条目末尾标注
> `→ 已解决：ADR-xxx`，不能只删不记——删掉会让人以为它从未存在过，
> 而留着一句“未实装”会变成谎话。两者都不行，所以要求就地标注。

1. **规则用 WAT 手写，不是 Rust → wasm32 编译**。原因是避免额外 target 与构建脚本。
   代价：规则表达力受限于手写指令，复杂数据结构（动态数组、哈希表）不可用。
   Phase 1 若规则复杂度上升，应改为独立 crate 编译到 `wasm32-unknown-unknown`，
   并把 `rule_wasm_hash` 指向真实构建产物。
2. **燃料耗尽走规则自检而非 trap**（ADR-012）。实测 trap 在 Windows/debug 下 abort 进程。
   这是平台事实，不是设计偏好。
3. **状态根每次 step 全量重建叶层**，复杂度 O(n log n)。
   → **部分优化：ADR-044** 去掉了哈希路径上的全部分配（5000 实体 `root()` 2.41ms→1.02ms，
   step 2.51ms→1.10ms），但**结构没变**，仍是全量重建。真正的增量更新仍未做：
   当前树的形状（按叶序建、落单节点原样上提）不支持局部更新，
   要增量必须改成定容填充树，那会改变状态根并重固化全部向量——这是一个独立决定。
4. **`seq_no` 去重表仅存内存**，进程重启后从事件重建。尚未做持久化索引，
   意味着「已用序号」在重启窗口内依赖日志完整性。
5. ~~**检查点只有单签，没有门限**~~。ed25519 单签已实装并验证（ADR-014），
   多签名者会被显式拒绝（`UnsupportedAggregation`）。
   → **已解决：ADR-020/021/024**。检查点的 `proof` 现在是带标签联合体，
   `CheckpointProof::Bls` 直接承载 m-of-n 证明，验证方只需检查点 + 创世。
   单签路径仍保留，用于 `threshold_m == 1` 的世界；`UnsupportedAggregation`
   仍然拒绝「用 ed25519 假装聚合」。
6. **未接 redb**。落盘是 `Vec<u8>`，可由调用方写入文件；嵌入式索引与 MVCC 尚未接入。
7. **`wrp-net` 不含真实 socket**。`TopicMesh` / `plan_topics` / `Deduplicator` 是决策层，
   libp2p 接入时只需把这些决策翻译成订阅/转发调用。
8. **`RegionPolicy::split_at = 80` 是占位值**，不是实测阈值；也没有跨进程的区域归属协商。
   T-15 已覆盖「两个区域互不污染」。
   → **部分解决**：draining 已由 ADR-033 补上（空区域先走 drain 窗口，回流取消归档），
   splitting 已由 ADR-037/038 补上（一级分裂与合并）。**warmup 仍未做**——
   区域状态是同步载入的，没有异步加载可等；`split_at` 仍是占位值。
9. **跨区迁移与崩溃恢复已闭环**（ADR-017）。票号进快照、双份可扫、`commit`/`abort` 都能收敛，
   T-20 验证「快照 → 新进程 → 继续推进」后根与 tick 一致。
   仍未做的是**自动判定**：恢复后该补提交还是回滚，需要上层按业务语义决定；
   代码只提供 `detect_duplicates` 与 `pending_migration` 两个输入，不替业务做决定。
10. ~~**`World` 不接入 `RegionRuntime`**~~。
    → **已解决：ADR-033**。`World` 现在按 `RegionPolicy` 推进生命周期：
    空区域先 `Draining` 再归档，窗口内回流则 `Resumed` 取消。
    顺带修掉一个真实缺陷：预热期玩家走光时，旧实现仍会「激活一个空区域」。
    `warmup_ticks` 仍不阻塞输入（状态同步载入）。
11. **根租约是「世界级、单区域、不自动接管」**。`RootState` 的 `region` 固定为 0；
    租约到期只转只读，**接管必须由候选显式发起**——否则会出现「没人愿意接管、但状态自己前进」
    的假象。跨区域的根委派**已由 ADR-040 实装**（世界根门限签名授权区域组根，
    组根自己签区域检查点，验证方离线可验整条链；无撤销）。另外检查点里没有 `generation` 字段，
    「旧代不能复活」靠 `authorize`（签名者必须是当前持有者）+ 高度严格递增两道防线，
    而不是把世代写进签名对象。
12. **门限签名已与租约打通，密钥生成已改为 DKG**。
    ~~但未接入 `Checkpoint`~~ → **已解决：ADR-024**（`CheckpointProof::Bls` 内嵌证明）。
    `RootCluster` 把候选集、BLS 份额、签名者绑到同一组 ed25519 身份上，
    合签必须包含当前租约持有者（绕过持有者的私下合签被拒），到期后任何人都不能签。
    密钥来源有两条路：`bootstrap` 用可信分发的 dealer（**保留但不再推荐**），
    `from_dkg` 用 Feldman VSS 的产物——后者没有任何一方知道主秘密。
    DKG 自身的边界：**合格集合 Q 必须链下共识**（不同 Q 会得到不同联合公钥）、
    传输未认证、无份额刷新与成员增减的 resharing。
    门限证明**已并入检查点**（`CheckpointProof::Bls`），验证方只需检查点 + 创世
    （创世 v3 锚定 `threshold_public_key`）。`ThresholdAttestation` 保留给任意主体，
    例如世界检查点的哈希。
13. **跨进程只用本地 TCP 模拟，不是真实 P2P**。`wrp-cli node` 用行协议交换部分签名，
    验证了「份额可分散持有」这条，但两边仍在同一台机器、用同一个种子在本地重建份额。
    真部署需要安全的份额分发（DKG 已可用）与真实传输层（libp2p 未接）。
    行协议没有任何认证与加密。
14. **`from_dkg` 里「索引 1」不等于「默认持有者」**。`CandidateSet` 内部按公钥排序，
    `bootstrap` 因为先排序再编号所以两者重合；DKG 的身份是声明的，不能假设重合。
    份额值绑定在 x 上，重新编号等于伪造份额，所以只能由调用方从
    `state().current_holder()` 取真实持有者。测试 `dkg_holder_is_the_smallest_key_not_index_one` 锁住。
15. **世界根不在区域检查点里，而在独立的 `WorldCheckpoint` 里**（ADR-022）。
    `Checkpoint.region_directory_root` 是保留位，必须为零——区域定序器看不到其他区域，
    要它算世界根就得每块全局协调，区域随即失去可独立运营的性质。
    世界级承诺走 `WorldCheckpoint`，`subject = wc.hash()` 由根集群合签。
    代价：世界检查点**不含签名段**，证明是旁挂的 `ThresholdAttestation`；
    世界链头进快照（`WRPSNAP v2`），否则恢复后 `prev` 会断。
    快照格式因此从 v1 升到 v2，**旧快照不可读**（`WRPSNAP\x00\x01` 会被拒绝）——
    Phase 0 无部署数据，选择直接升版本而不是写兼容迁移。
16. **检查点编码升 v3，创世升 v3，固定向量已重固化**（ADR-024）。
    `Checkpoint.signers/aggregate_sig` 被 `CheckpointProof` 联合体取代；
    `GenesisSpec` 增加 `threshold_public_key` 锚点（BLS 检查点必须能对上一个
    创世里声明的公钥，否则「自带公钥 + 配套签名」无法被识别为伪造）。
    影响：`SPEC_ID` / `GENESIS_ID` / `EVENT_ROOT` 变化，`FINAL_STATE` 不变
    （状态层未触动）。**旧检查点字节不可读**，`Checkpoint::from_bytes` 不认 v2。
    另外全系统统一签名主体为 `signing_subject()`：此前 `partial_for` 签 `hash()`、
    内嵌证明签 `signing_payload()`，两处各算一遍必然验不过——现在由逐份校验兜住。
17. **审计只在「给定日志」内自洽，不能判定日志的唯一性**（ADR-025）。
    `wrp-verify` 能抓「检查点与自己引用的日志对不上」（`CheckpointLies`），
    也能抓「日志本身被改过」（`LogUnsound`）。
    但若运营者伪造了一份**完全自洽**的日志（事件、承诺、根全对上），审计会通过——
    那种历史分叉只能靠同一高度两份不同检查点（`DoubleSignProof`）来抓。
    另外证据当前携带整段日志（自包含、可离线复核），体积随高度线性增长；
    真实部署应改为「切片 + DA 引用」，那是 T-31 之后的事。
18. **传输只覆盖「单机环回」，且只广播两类消息**（ADR-026）。
    `wrp-p2p` 用 TCP+Noise+Yamux+Gossipsub，验证了两进程之间检查点与挑战可达。
    **未做**：DHT、relay、NAT 穿透、peer discovery、连接管理、限流、peer score 策略。
    因此「跨公网两台机器互通」**没有验证过**，不能对外说已支持。
    `wrp-net`（topic 规划 / relay 选路 / 带宽预算）与 `wrp-p2p`（实际发送）
    在 **topic 命名上已统一**（都由 `wrp_spec::topic` 给出，含创世），
    但**订阅规划与 relay 选路仍未接入发送路径**：这是刻意的，先证明能送达，再谈按预算选路。
    另一个运维陷阱：Windows 的 Git Bash 会把 `/ip4/...` 当路径转换成
    `D:/Programs/.../ip4/...`，手动传 multiaddr 时要设 `MSYS_NO_PATHCONV=1`；
    验收测试直接用 `Command` 传参、不过 shell，所以不受影响。

19. **DA 的副本在同一台机器上**（ADR-029）。`wrp-da` 把 bundle 写 N 份到不同目录，
    丢一份仍可读、坏副本不冒充、健康份数不足时拒绝服务。
    但**磁盘坏了全没**——这不是异地冗余；也没有副本修复协议与副本间一致性协议。
    单文件上限 256 MiB，更大的日志需要分片（未实现）。
    另外写路径在 Windows 上「先删后改名」有极短窗口目标缺失，读方会看到 `Missing`
    而不是半截数据：这是刻意的取舍，缺失可恢复，半截会骗人。

20. **入站配额是固定窗口**（ADR-030）。窗口边界处最多放过 2 倍瞬时量，不是令牌桶；
    peer score 仍用默认值，本层是接收侧硬上限，不影响转发决策。
    断连不做黑名单（对端可立即重连）。
    **消息尺寸有三套上限，必须说清哪套先生效**（此前这里只写了 1 MiB，掩盖了不一致）：
    ① `Config::max_transmit_size` 默认 **1 MiB** —— gossipsub 层，**实际先生效**；
    ② `limit.rs` 字节配额 **4 MiB/对端、32 MiB/全局**每窗口 —— 单条 1 MiB 消息只占 1/4；
    ③ `wire::MAX_BODY` = **64 MiB** —— 解码层，**永远不可达**（gossipsub 先拒）。
    ③ 是个死常量：它看起来像「允许大挑战」，实际不生效。
    挑战携带整段日志，历史一长就会撞到 ① 的 1 MiB 天花板——这是**真正的限制**。

21. **SDK 的规则身份对原生内核只是「声明」**（ADR-031）。`RulesIdentity::Native` 把
    `name + version` 哈希进创世，因此改名或升版本会换世界；但**改了内核代码却不改版本号，
    `GenesisId` 不变**，SDK 无从发现。要密码学绑定只能用 `RulesIdentity::Wasm`（模块哈希）。
    另外 `conformance()` 只证明「两次运行一致」，不证明内核是纯的：
    读时钟但每次返回同值的内核会通过。
    输入字母表（`Spawn/Move/Damage/Despawn`）在 SDK v1 内固定，新增类型必须由框架统一做——
    它会改动 canonical 编码与全部历史向量。

22. **罚没是本地账本**（ADR-032/034）。没有跨节点共识、没有争议期、没有提款流程，
    罚没收益也不分给举报者。双签只在 `wrp-settle` 里结算，与根集群的租约历史
    尚未打通——「谁在该高度有权出块」仍由调用方判断，不由账本判断。
    账本已原子落盘（单文件、无副本）：磁盘损坏没有冗余，也没有多节点对账。

23. **订阅粒度固定为 4×4 大区**（ADR-039）。`plan_topics` 的结论已进发送路径，
    但大区尺寸是常量，不能按世界调整；降级后同大区内相邻区域无法再区分，
    订阅数上限仍由调用方控制。**粒度必须全网一致**——混用会让网络静默分成互不相通的几块。

24. **世界坐标必须非负且有界**（ADR-036）。cell 坐标限定在 `0..65536`，
    负坐标返回 `OutOfWorld`。这是为了让高 16 位留给子区域、同时保持既有编号不变。
    256 米/格时可用面积约 1670 万平方公里；需要更大或需要负坐标，就得改成
    `kind + u64` 的 9 字节编码，并接受全部向量重固化。

25. **分裂与合并都用事件，成本随实体数线性增长**（ADR-037/038）。分裂每个迁移实体
    两条事件，合并只补发「父区没有的」实体。上万实体就是上万到两万条事件；
    分裂期间作用于同一实体的输入会让内核报错（响亮失败，不是静默分叉）。
    **只支持一级**：孙区域既不支持再分裂也不支持合并。
    合并要求子区域仍活跃——已被 drain 归档的子区域不能合并（不能凭空复活它）。
    合并冲突时不选边，调用方必须先解决分歧。

26. **委派没有撤销机制**（ADR-040）。窗口到期是唯一的收回手段；提前撤销需要
    世界根再签一份撤销声明，并且验证方必须知道它存在——那是传播问题，未做。
    委派也不限制数量：一个区域可以被多份委派覆盖，冲突靠双签证据发现，
    而不是靠委派本身阻止。区域组内部怎么选持有者、怎么轮换，不在委派语义里。

27. **份额刷新不改变成员集合，也不是撤销**（ADR-041）。成员进出需要
    「带成员变更的 resharing」，那要合格集合共识与份额重分配，未做。
    刷新保留主秘密，因此**旧份额仍然能签出有效签名**；要真正作废旧份额只能
    重新 DKG，那时公钥会变、所有锚点都要更新。刷新只保证「跨轮攒份额无效」。
    另外刷新的贡献需要认证传输（谁发的），当前由调用方保证——传输层不认签名。

28. **可观测：计数、瞬时值、固定桶直方图**（ADR-042/043）。
    直方图边界是全局常量、不可按世界调整；没有滑动窗口/指数衰减（看趋势需外部按时间采样快照）；
    没有推送式导出器，没有跨进程聚合。指标不参与任何判定——只观察，绝不改变行为。
    按 peer/区域细分被**刻意排除**：那会造成基数爆炸，需要细分时应导事件而不是建计数器。
    分位数是**桶上界**，系统性偏高最多一个桶宽——不能当精确 p99 用。
    「区域增量 p99 < 250ms」这条契约**仍不是实测值**：直方图给了测量手段，数值要等真实负载。

29. **区域生命周期：归档判定 + 一级分裂/合并**（ADR-033/037/038）。
    `warmup_ticks` 不阻塞输入（区域状态是同步载入的，没有异步加载可等）。
    `WorldTick.splits` 仍是**请求**而不是自动执行——自动触发器（按什么信号决定分裂）
    未做，调用方显式调 `split_region`。分裂/合并只支持一级，孙区域既不支持再分裂也不支持合并。
    `drain_ticks == 0` 保留旧语义（空即归档），默认值是 30。
    分裂成本随实体数线性增长（每实体 2 条事件）。

### 9.2 下一阶段入口条件

Phase 0 的四条入口条件，三条已满足：

- ~~门限签名（BLS 聚合）~~ **已完成**：ADR-020/021/024，m-of-n 检查点验证（T-22）。
- **`seq_no` 去重表落盘** — **仍未做**：当前仅内存，重启后从事件重建，
  「已用序号」在重启窗口内依赖日志完整性。
- **跨架构回放** — **仍未做**：同机 x86_64 已由 T-08 覆盖，aarch64 对照未做。
- **状态树增量更新** — **仍未做**：触发条件见 §10，未触发前不做。

原「仍未实装」清单（真实网络传输、根角色租约与接管、挑战/欺诈证明、结算与 DA）
**已全部实装**。仍未实装的只剩：ZK、UI，以及 §9.1 里标注「仍未做」的各条
（去重表落盘、跨架构回放、增量状态树、warmup、带成员变更的 resharing、委派撤销）。

### 9.3 文档断言的机器校验

两轮审查各抓出一批「文档写着的事实已经不成立」：ADR-016 明写「`RegionRuntime` 不接入 World」
而它早就接上了；偏差清单六条「未实装」全部已实装；实现册开头还写着「尚未写一行代码」，
下面躺着两万行。这些不是笔误，是**结构性的**——文档 append-only，功能往前走，只会越差越远。

所以把能在文本上判定的规则变成断言（`crates/wrp-cli/tests/docs.rs`，随 `cargo test` 一起跑）：

| 检查 | 抓什么 |
|---|---|
| ADR 状态完整 | 新增 ADR 忘了写 `**状态**`（ADR-016 就漏了） |
| ADR 编号连续 | 删/重编号留下的空洞 |
| ADR 引用可解析 | 引用了不存在的 ADR |
| ADR 内不写测试计数 | 计数每轮过期；ADR 是决策记录不是报表 |
| 全局只有一处计数 | 同一个数写在两处，就多一处会错的地方 |
| 组件矩阵 ↔ 磁盘 | 新 crate 没进矩阵，或矩阵里留着已删的 |
| T 编号连续 | 测试编号跳号、重复 |
| 范围短语与实际一致 | 正文写「T-01..旧最大值」而矩阵已经往后加了（**逐处校验**，不只第一处） |
| 子命令全覆盖 | 新增了子命令却没登记进 `scripts/verify.sh` —— 等于新增了「没人跑」的代码 |
| 入门文档 | 缺「它不保证什么」一节，或里面提到的命令根本不存在 |

**判不了的不要假装能判**：像「这条边界描述是否仍然准确」机器读不懂语义，就不写进来。
检查器只覆盖结构性事实，帮助的是「不漏」，不是「全对」。

**每条检查都有负样本**：只写「真实文档通过」不够——一个永远返回 `Ok` 的检查器也通过。
所以每条都配合成坏样本断言必须报错，另加一段非平凡性断言（解析到的 ADR/矩阵行/T 行数量下限），
防止解析器悄悄失效后对着空集合通过。

### 9.4 计数只有一个来源

测试总数只允许出现在两处：本册 §9 的合计行、README 的状态行；**两者必须相等**（机器校验）。
ADR 与技术栈文档里不允许出现计数；P0 进度表的每行也不写计数，改为「见 §9」。
理由很简单：同一个数抄两遍，就多一个会过期的地方——上一轮 `02-tech-stack.md` 里
两处「87 项」就是这么留下来的。

## 10. 性能实测（2026-12-07 复测）

测量命令：`cargo run --release -p wrp-cli -- bench`。
计时使用墙钟，**只用于容量判断，绝不进入裁决路径**。

`bench` 现在把 `root()` 拆成两列（算叶 / 建树），否则无法判断优化该往哪边使力。

| 实体数 | 算叶 | 建树 | `root()` | step（原生） | step（WASM） | 相对 5ms 预算 |
|---|---|---|---|---|---|---|
| 50 | 3.2µs | 5.0µs | 8.0µs | 10.0µs | 14.4µs | 余量 500× |
| 200 | 14.6µs | 21.5µs | 32.7µs | 37.9µs | 39.9µs | 余量 132× |
| 1000 | 62.1µs | 103.4µs | 164.7µs | 223.5µs | 284.7µs | 余量 22× |
| 5000 | 368.1µs | 613.2µs | 1022µs | 1096µs | 1532µs | 余量 4.6× |

### 10.0 本轮优化：哈希路径去分配（ADR-044）

两次测量的**唯一**变量是「每次哈希是否分配」。语义、编码、状态根全部未变
（固定向量 `SPEC_ID` / `FINAL_STATE` / `EVENT_ROOT` 逐字节相同）。

| 实体数 | `root()` 前 | `root()` 后 | 提升 | step（原生）前 | 后 | 提升 |
|---|---|---|---|---|---|---|
| 50 | 21.5µs | 8.0µs | 2.7× | 21.9µs | 10.0µs | 2.2× |
| 200 | 83.4µs | 32.7µs | 2.5× | 86.5µs | 37.9µs | 2.3× |
| 1000 | 426µs | 165µs | 2.6× | 502µs | 224µs | 2.2× |
| 5000 | 2.41ms | 1.02ms | **2.4×** | 2.51ms | 1.10ms | **2.3×** |

改动只有三处，且都是「同一字节序列换个写法」：
① `leaf_hash` / `inner_hash` 在栈上组字节，不再每个节点新建 `Canon`（其 `Vec` 从 0 增长要扩容约 6 次）；
② `merkle_root` 双缓冲，不再每层新建 `Vec`；
③ `entity_leaf` 把 24 字节的实体体直接写在栈上。
三处都有与 `Canon` 路径的**逐字节对拍测试**——手写编码最怕与定义分叉。

**这不是增量更新。** 结构仍是每次 step 全量重建 O(n log n)，只是常数变小了。
真正的增量要缓存子树，而当前的树是「按叶序建、落单节点原样上提」的形状，
增删一个叶会改变其后所有叶的路径——要增量就得改成定容填充树，
那会**改变状态根**，等于重固化全部向量。见 ADR-044。

### 10.1 本轮优化：WASM 执行单元池化（ADR-019）

池化前后对比：

| 实体数 | 池化前 | 池化后 | 提升 |
|---|---|---|---|
| 50 | 106.5µs | 26.0µs | 4.1× |
| 200 | 255.9µs | 100.3µs | 2.6× |
| 1000 | 1318µs | 645µs | 2.0× |
| 5000 | 6830µs | 3244µs | 2.1× |

WASM 与原生实现的差距从 **3.5× 收敛到 1.1×**。
池化前 5000 实体 6.8ms **超出 5ms 预算**，池化后回到 3.24ms。

### 10.2 结论

1. **5ms 单 tick 目标在 5000 实体下达成**，余量 1.5×。
   但 debug 构建 5000 实体约 8.5ms，**不达标**——性能结论必须用 release。
2. **`root()` 占 step 的 93%**（200 实体：93/95）。全量重建叶层是唯一剩下的单点热点。
3. **WASM 固定开销从 82µs 降到约 2.5µs**（50 实体时 26.0 − 23.6）。
4. 仍未做增量状态树：当前余量够，且增量要求把 `BTreeMap` 换成固定槽位结构，
   属于结构性重构，应和「多区域调度」一起做。

### 10.3 触发优化的条件（满足任一即启动）

- 单区域实体数 > 5000 **且** tick 率 > 10Hz；
- 同进程区域数 > 20；
- `step` p99 超过 2.5ms（预算的一半）。

## 11. 实现红线

- 不用 `unstable_sort`；不用指针/内存地址作排序键。
- 不把 `std::time`/`SystemTime` 引入 `wrp-spec` / `wrp-kernel` 的裁决路径。
- 不在回放器里"重算期望哈希"——期望值必须来自独立承诺。
- 不在 fail-safe 路径上把未确认结果标记为已确认。
- 不在任何测试中 mock 掉确定性校验来"让测试通过"。
- 不拿 debug 构建的性能数字做容量结论。
- 不接受多签名者的检查点来「假装」门限已成立（ADR-014）。
- 不在文档里声明源码中不存在的 trait / 类型 / 字段（`docs.rs` 会判红）。
