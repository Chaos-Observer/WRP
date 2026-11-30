# WRP / OASIS 弱服务器权威架构：完整技术方案与框架规范 v1

> 基线输入：DeepSeek 分享对话 6 轮（分布式存储/计算、确定性生成、增量修改链、IPv6、单 PC 根权威、Spark/Tachyon/Hadoop、区域计算与动态激活、LOD、根服务器必要性）
> 状态：**设计基线 / 可评审**（尚未实装，本文所有可行性结论均标注边界与证据）
> 日期：2026-11-30

---

## 0. 结论先行

1. **架构思想可行，但原对话的网络层假设不成立**：IPv6 协议支持组播（`ff00::/8`、MLDv2、PIM-SSM），但**公网全球组播事实上不存在**。SIGCOMM 2025 的研究明确写道，组播"未被广泛部署，局限于 IPTV 等域内场景"，跨域受"鸡生蛋"与"全有或全无"困局阻碍；AMT / Flexicast QUIC 到 2025 年仍是研究性部署。**必须放弃以 IP 组播作为全球分发原语**。
2. **"弱服务器"应拆成三个平面**：数据面（区域工作者，毫秒级）、控制面（根权威/定序器，低频排序）、信任面（哈希承诺/挑战/ZK，异步）。原对话把三者混为一谈，这是它最大的结构性缺陷。
3. **"增量修改链"的准确形态是事件溯源 + Merkle DAG**，不是区块链共识。`S(n+1) = f(S(n), e(n))`，链只提供防篡改证据；区块链仅在需要陌生人之间最小化信任时才进入结算层。
4. **"根服务器"直觉是对的，但必须定义成角色而非机器**：它本质是 **sequencer + notary + directory**（定序者 + 公证人 + 目录服务），与 L2 rollup 的定序器同构。单 PC 可以是创世根，但协议不得绑定特定机器身份。
5. **"只要有玩家就不会死亡"要改写**：数据不死、规则不死可以做到；**活性不死做不到自动保证**——玩家全是纯客户端时无人愿意接管定序。正确表述见 §6.2。
6. **全量 ZK 不可行**：Blade Games 实测 1 秒 WASM 产生约 100 万行轨迹 × 40 字节 = 40 MB/s；5000 玩家每日 2 小时，10 倍压缩后仍需约 144 TB/天、归档成本约 9 万美元/月。采用"哈希承诺 → 抽样挑战 → 关键转移 ZK"三级策略。
7. **历史是警告而不是背书**：SpatialOS 曾被视为"正在建造绿洲"，但多个基于它的项目（Worlds Adrift、Lazarus、Mavericks、Nostos）相继取消，Unity GDK 于 2022 归档、Unreal GDK 于 2024 归档，Improbable 2023 年转向 venture builder。**技术可行 ≠ 产品可行**，框架的首要目标是让开发者做得动。
8. **因此交付物是一个分层框架 WRP Core**，而不是一套"万能分布式框架"。应用只依赖稳定接口，定序、区域计算、存储、网络均可替换。

---

## 1. 对原对话的审查：7 处必须修正

| # | 原对话论断 | 问题 | 修正 | 证据 |
|---|---|---|---|---|
| 1 | "IPv6 提供点对点可达性"，隐含组播可用 | 把寻址能力等同于分发能力；完全跳过用户的组播提问 | IPv6 只解决地址；全球组播需 overlay/AMT/relay，且必须假设不可达并设计回退 | SIGCOMM 2025 poster；Huawei IPv6 PIM 文档（明确 PIM 是**域内**协议） |
| 2 | "区块链作为算力激励形成自强化网络" | 把代币激励当作算力供给的充分条件，无安全模型 | DePIN 激励只能吸引供给，不能防止女巫/作恶；需押金、抽样验证、欺诈证明 | 原对话自身也承认瓶颈，但未给出约束机制 |
| 3 | "单 PC 作为根权威" | 未区分根角色与根机器；未定义接管协议 | 定义 Genesis Root / Current Root / Candidate / Cold Root 四种角色与租约迁移 | §4.6 |
| 4 | "确定性生成保证规则可复现，增量链保证状态权威" | 忽略确定性本身极脆弱 | 固定 tick、定点数、排序稳定的接触表、WASM 规范运行时；跨平台浮点锁步不可靠 | 确定性同步综述：x87/SSE/FMA/GPU 物理几乎无法一致 |
| 5 | "Spark 做宏观分析、Alluxio 做热缓存" | 分层方向对，但未说明 Alluxio 不提供一致性裁决 | Alluxio 只加速读取；权威顺序只能来自定序器 | Alluxio 定位为数据编排层；原对话引用已承认 |
| 6 | "LOD/动态加载让区域计算量很小" | UE5 World Partition 的流送**默认只在客户端**；服务端流送需显式开启与自研 | 服务端区域激活是独立系统工程，不能直接套用客户端 LOD | `wp.Runtime.EnableServerStreaming 1` 需手动开启；HLOD/DataLayer 属客户端工具 |
| 7 | "只要有玩家就不会死亡" | 混淆 durability / safety / liveness | 分解为三个可独立验证的条件，liveness 需显式运营者集合 | §6.2 |

**另外两处证据时效性修正**：原对话引用 Improbable/SpatialOS 作为"现实技术雏形"（2018 年语境）。截至 2026 年，SpatialOS 已不在 Improbable 官网产品列表中，GDK 仓库归档，继任者 MSquared 报告的最大规模活动为 7,000 并发用户——这是**当前可验证的密度上限参考**，不是百万级。

---

## 2. 回答分享末尾的未答问题

### 2.1 IPv6 可以做组播吗？需要全球组播吗？

**能做，但不能指望它。** 分三层回答：

- **协议层：可以。** IPv6 地址空间 `ff00::/8` 专用于组播，scope 字段限定范围；主机用 MLDv2 声明加入，路由器用 PIM-SM（ASM，需 RP）或 PIM-SSM（无需 RP，源认证更好）构建分发树。
- **运营层：公网不可依赖。** IPv6 PIM 被明确定义为**域内（intra-domain）组播路由协议**。跨域需要 MSDP / MBGP 等额外机制，而研究指出互操作困难、部署率极低，原因是"鸡生蛋"（没应用就不部署，没部署就没应用）和"全有或全无"（部分部署无收益）。AMT（Automatic Multicast Tunneling）与 Flexicast QUIC 是 2025 年仍在推进的解决方案。
- **结论：绿洲不需要"全球组播"这个原语。** 真正需要的是"**把同一区域的增量发给所有感兴趣的成员**"，这可以通过分区 topic 上的 overlay 组播 + 高带宽中继 + 单播兜底实现，且天然支持异构网络。把全球 IP 组播当基础设施，等于把世界活性押注在运营商不愿部署的协议上。

### 2.2 整体架构

见 §3（分层图）、§4（数据模型与协议）、§5（网络层）。一句话版本：

> **确定性规则内核（WASM）定义世界是什么；区域工作者池决定世界在哪算；定序器/根角色决定增量以什么顺序成为历史；Merkle 事件日志与检查点让世界可被任何人重建；链只在需要跨陌生人结算时出现；网络层按区域 topic 做覆盖组播，IPv6 只负责寻址与直连。**

### 2.3 现有元宇宙、区块链、游戏技术对我们有帮助吗？

有，但**帮助方式是"借机制"，不是"借平台"**。详见 §7 的复用/慎用/禁用表。核心判断：

- **游戏引擎**：UE5 World Partition / HLOD / DataLayer / OFPA / LWC 是世界内容与客户端流送的优秀工具，但服务端权威分区必须自建。
- **分布式游戏平台**：SpatialOS 的 worker/authority/负载均衡思想值得继承；其商业失败说明不要把世界绑死在闭源平台上。
- **自治世界框架**：MUD（Solidity/STORE）、Dojo（Cairo/可验证引擎/Torii/Katana）、World Engine + Cardinal（Go ECS、tick 驱动分片）提供了 ECS + tick + 结算的成熟范式，可直接作为规则层与结算层的参考实现。
- **区块链**：只做资产/身份/争议的最终结算与 DA 锚定；不做实时状态。
- **大数据栈**：Spark 只做离线分析与宏观负载预测；Alluxio 只做缓存；Hadoop/HDFS 只做冷归档。

### 2.4 能否完善成一个框架，让绿洲宇宙基于其上构建应用？

**可以，且这是唯一可行的路径。** 原对话停在"架构愿景"，缺的是**稳定接口边界**。框架必须提供三条硬契约：

1. **规则可移植契约**：任何世界必须以 WASM 模块 + 固定 tick + 定点数语义提交规则内核；`genesis_id = hash(spec)` 唯一标识世界。
2. **状态可重建契约**：任何节点拿到 `GenesisSpec + 检查点 + 后续事件` 必须能独立重放出相同 `state_root`；这条是可测试的，不能靠承诺。
3. **根角色可迁移契约**：协议只认识"持有有效租约与门限签名的角色"，不认识 IP 或机器名；任何候选者按 §4.6 都能接管。

框架规范见 §8。

---

## 3. 架构总览

### 3.1 分层

```mermaid
flowchart TB
  L6["L6 应用层 · 世界/游戏/经济应用<br/>只依赖稳定 SDK"]
  L5["L5 规则内核层 · WASM 确定性规则<br/>GenesisSpec / tick 函数 / 定点数 / 版本化"]
  L4["L4 区域运行时层 · 工作者池<br/>AOI / 动态激活 / 预测回滚 / 状态哈希"]
  L3["L3 定序与根角色层<br/>增量定序 / 检查点 / 目录 / 租约迁移 / 门限签名"]
  L2["L2 事件与状态层<br/>Merkle DAG 增量日志 / 快照 / DA 锚定"]
  L1["L1 结算层（可选插件）<br/>资产 / 身份 / 争议裁决 / 锚定"]
  L0["L0 网络层<br/>libp2p / IPv6+IPv4 双栈 / region-topic mesh / relay / DHT"]

  L6 --> L5 --> L4 --> L3 --> L2 --> L1
  L4 -.状态同步.-> L0
  L3 -.目录与检查点广播.-> L0
  L2 -.DA.-> L1
```

横向切面（贯穿所有层）：**可验证性**（状态哈希、挑战、选择性 ZK）、**治理**（规则升级与版本）、**激励**（存档节点与区域运营者）、**可观测性**（tick 延迟、分叉、冗余率）。

### 3.2 三平面分离（关键设计）

| 平面 |  latency 目标 | 谁负责 | 失败模式 | 失败后语义 |
|---|---|---|---|---|
| **数据面** | 10–100 ms | 区域工作者（可动态激活） | 单区域崩溃 | 该区域冻结，其他区域继续 |
| **控制面** | 100 ms – 数秒 | 根角色/定序器 | 定序器失联 | 进入乐观模式：本地预排序继续，最终确认暂停 |
| **信任面** | 秒 – 天 | 挑战者、观察节点、结算链 | 无人挑战 | 检查点按挑战窗口后成为事实最终 |

**不变量（Invariants）**——任何实现都不得违反：

- **I1 确定性**：相同 `genesis_id + tick 序列 + 输入序列` ⇒ 相同 `state_root`，与硬件/地域/实现版本无关。
- **I2 可重建**：任何持有 `GenesisSpec + 检查点 + 后续事件` 的节点可独立重建状态；重建不需要信任任何在线节点。
- **I3 单一定序**：同一 `(region, tick)` 的冲突输入只有一个全局接受顺序；区域本地预排序不得冒充最终顺序。
- **I4 根可替换**：协议状态中不存在不可替换的机器身份；根角色通过租约与门限签名定义。
- **I5 分层隔离**：L0–L2 任何组件故障不得导致 L5 规则语义改变；结算层不可用不得阻断区域数据面。

---

## 4. 核心数据模型与协议

### 4.1 创世规范（GenesisSpec）

```
GenesisSpec {
  version: u16,
  world_seed: u64,              // 确定性生成基底
  rule_wasm_hash: Hash32,       // 规则内核代码承诺
  tick_rate: u32,               // 逻辑 tick/秒，固定
  dt: Fixed64,                  // 定点步长，禁止浮点 dt
  constants_hash: Hash32,
  initial_root_set: Vec<PubKey>,// 初始候选根
  threshold: (m, n),
  challenge_window: Duration,
}
genesis_id = hash(canonical_encode(GenesisSpec))
```

`rule_wasm_hash` 选型理由：WASM 提供规范化的确定性执行边界，且已有 zkWASM 生态可承接后续可验证计算；**禁止**客户端本地浮点物理参与权威判定。

### 4.2 事件与 Merkle DAG

```
Event {
  event_id: Hash32,
  genesis_id: Hash32,
  region_id: RegionId,
  tick: u64,
  actor: PubKey,
  payload: Bytes,               // 已签名输入/改变
  prev_event_root: Hash32,      // 区域级前驱承诺
  seq_no: u64,                  // 全局定序序号（由根角色赋）
  worker_sig: Signature,
}
```

- 热层：事件进入区域工作者的本地日志，毫秒级可用。
- 冷层：按 epoch 批量计算 `event_root = merkle(events)`，写入检查点；**只有低频、高价值的改变**（永久建筑、稀有资产、跨世界传送）需要进入结算层。
- 关键区分：**`seq_no` 是全局稀缺资源，必须由根角色发放**；区域工作者只能发 `worker_sig` 证明"我按规则处理过"。

### 4.3 检查点

```
Checkpoint {
  height: u64,
  genesis_id: Hash32,
  event_root: Hash32,
  state_root: Hash32,           // 各区域 state_root 的 Merkle 根
  region_directory_root: Hash32,// 哪些区域活跃/休眠/由谁服务
  prev_checkpoint: Hash32,
  signers: Vec<PubKey>,         // ≥ threshold 的门限签名
}
```

检查点是**世界重建的信任起点**和**根迁移的交接点**。每个检查点必须同步到：≥N 个候选节点 + DA/存档层；仅存在根权威本地的检查点视为不存在。

### 4.4 区域激活协议

```mermaid
sequenceDiagram
  participant C as 客户端
  participant R as 根角色(目录)
  participant W as 区域工作者池
  participant DA as 存档/DA

  C->>R: Join(region_id, player_id)
  R->>R: 查目录：活跃 / 休眠 / 未知
  alt 区域休眠
    R->>W: Activate(genesis_id, seed, delta_root, epoch)
    W->>DA: 拉取该区域增量包与快照
    W->>W: 确定性重建 + 预热(warmup)
    W-->>R: Ready(state_root, endpoint)
    R->>R: 更新 region_directory 并广播 topic 通告
  else 区域活跃
    R-->>W: 查询当前工作者
  end
  R-->>C: endpoint + region_topic + epoch + 当前 seq_no
  C->>W: Input(tick, signed)
  W-->>C: Delta / StateDiff（按 tick 推送）
  W->>R: 批量提交事件（本地预排序）
```

**冷区降精度**：休眠区域只保留摘要状态（如"该星球有一处基地"），靠近时按 `seed + delta` 唤醒到完整精度。这就是用户设想的"准时制存在"，但它是**服务端状态机**而非渲染 LOD。

### 4.5 增量提交与挑战协议

```mermaid
sequenceDiagram
  participant W as 区域工作者
  participant R as 定序器(根角色)
  participant O as 观察/挑战节点
  participant S as 结算层(可选)

  W->>R: Batch(events, local_state_root)
  R->>R: 全局定序 → seq_no → event_root
  R->>O: 发布 Checkpoint(含 state_root)
  Note over O: 挑战窗口内重放事件、校验 state_root
  alt 发现不一致
    O->>S: 提交挑战(检查点 + 事件前缀 + 证据)
    S->>S: 重放裁决 → 罚没 / 回滚
  else 窗口内无挑战
    S->>S: 检查点成为事实最终
  end
  R->>DA: 锚定检查点与事件批次
```

**三级可验证策略**（按价值递增选择，不搞一刀切）：

| 级别 | 机制 | 成本 | 适用 |
|---|---|---|---|
| L0 | 状态哈希承诺（每检查点） | 极低 | 所有区域，默认开启 |
| L1 | 抽样重放 + 欺诈挑战窗口 | 低 | 高价值/有争议区域 |
| L2 | ZK 有效性证明 | 高（见下） | 稀有资产转移、跨世界传送、竞技结果 |

**L2 成本现实**（来自 Blade Games / zkWASM / ETHstorage 实测）：1 秒 WASM ≈ 100 万行轨迹 × 40 B ≈ 40 MB；RTX 4090 证明 100 万行约 25 秒；5000 玩家 × 2 小时/天，即使 10 倍压缩仍约 144 TB/天，归档存储约 9 万美元/月。**因此 L2 只对极低频高价值事件启用。**

### 4.6 根角色迁移协议

```mermaid
stateDiagram-v2
  [*] --> Active: 取得租约(门限签名)
  Active --> Standby: 主动移交(移交检查点)
  Active --> Suspicious: 心跳超时 / 双签证据
  Suspicious --> Active: 租约续期 / 提交反驳证据
  Suspicious --> Handover: 候选集门限签名达成
  Handover --> Active: 新根加载最新检查点继续定序
  Handover --> Frozen: 无合格候选 / 数据不足
  Frozen --> Active: 人工/治理恢复 + 从检查点重启
  Standby --> [*]: 退出候选集
```

规则要点：

- **租约（lease）而非永久身份**：根角色周期性续租；候选节点监督。
- **双签即罚没**：同一 height 签出两个不同检查点，构成可验证故障证据。
- **乐观运行**：根失联期间区域工作者继续本地预排序，玩家不中断；`seq_no` 缺口在恢复后批量追认或回滚冲突增量。
- **冻结语义**：无候选可接管时世界进入只读（可重建、可查询、不可接受新改变），**这不是"死亡"，但不能自称活着**。

---

## 5. 网络层：放弃全球组播后的设计

### 5.1 三层分发策略

| 场景 | 机制 | 说明 |
|---|---|---|
| 同一区域、同一 AOI 的高频增量 | **region-topic overlay mesh**（GossipSub 类） | 每个区域/兴趣区一个 topic，mesh 有界度数；只传增量与状态差，不传完整快照 |
| 热点区域 / 跨运营商 | **高带宽 relay 节点**（数据中心或社区骨干）作为分发根 | 客户端从 relay 拉取，避免纯家庭节点的扩散延迟 |
| 控制面（检查点、目录、根公告） | **单播 + DHT rendezvous + 多副本拉取** | 可靠性优先，不追求组播效率 |
| 纯 IPv6 不可达用户 | **双栈 + relay 回退** | IPv6 只作直连优化，不作可达性前提 |

### 5.2 必须正视的 overlay 组播边界

GossipSub 通过有界度数控制放大，但实测显示：

- 某区块链网络的消息冗余度达到 **8.7×–22.8×**（SyncMsg 最高 22.8×）——带宽成本不可忽略。
- 在 500 节点、度 70、mesh 度 8、家庭 50/100 Mbps 链路的模拟中，全部家庭节点时 1 MiB 负载扩散 p50 达 **4.89 秒**，及时接收者中位数仅 **5%**；只要有 20% 数据中心节点，中位数降到 2.90 秒。

**设计后果**：

1. topic 必须按区域/AOI 细分，禁止"全球世界 topic"。
2. 状态数据用 Merkle 差分 + 增量，禁止广播全量状态。
3. 热点区域必须有专业 relay；纯玩家 P2P mesh 只适合低密度冷区。
4. 关键控制消息必须可重传、可从 DHT/检查点补拉，不依赖单次 gossip 送达。

### 5.3 IPv6 的正确定位

- ✅ 解决 NAT 下的**直接寻址与端到端连接**，降低 relay 依赖。
- ✅ 与 libp2p 结合，用 DHT rendezvous 发现区域工作者与候选根。
- ❌ 不作为全球组播基础；AMT/Flexicast QUIC 仅列为观察项，不作为架构依赖。
- ⚠️ 仍需双栈与中继：部分 ISP/路由器限制自托管，纯 IPv6 对部分玩家不可达。

---

## 6. 可行性与诚实边界

### 6.1 三级可行域

| 级别 | 能力 | 关键条件 | 已知上限 / 代价 |
|---|---|---|---|
| **Tier A（今天可实装）** | 单 PC 作为创世根 + 确定性 WASM 规则 + 区域工作者 + Merkle 事件日志 + 检查点本地/IPFS + 双栈直连 | 小社群、研究原型、持久化沙盒 | 单进程实测 200–500 活跃玩家为稳定上限；超过 1000 基本崩溃 |
| **Tier B（需工程投入）** | 根角色门限签名、候选接管、挑战窗口、DA 锚定、专业 relay | 长期在线的社区节点与存档节点 | 热点密度仍是硬上限；成本与运营复杂度显著上升 |
| **Tier C（研究/高成本）** | 无许可区域计算、全量可验证执行、跨世界原子互操作 | ZK 硬件加速、成熟经济模型 | 全量 ZK 约 9 万美元/月（5000 玩家量级）；不建议作为初始目标 |

### 6.2 "只要有玩家就不会死亡"的精确定义

把"不死亡"拆成四个可独立验证的条件：

| 条件 | 能否做到 | 机制 | 诚实边界 |
|---|---|---|---|
| **数据不死** | ✅ | 事件日志多副本 + 检查点 + DA 锚定 | 需至少一个节点保存最新检查点；全员离线时数据仍在，但无人服务 |
| **规则不死** | ✅ | GenesisSpec 不可变 + 规则 WASM 哈希公开 | 规则升级必须走治理，否则产生分叉 |
| **一致性不死** | ✅（有条件） | 挑战窗口 + 分叉选择规则 + 门限签名 | 需要观察节点真的在挑战；无人挑战时"事实最终"不等于"正确" |
| **活性不死** | ⚠️ **有条件** | 候选根集合 + 租约接管 + 激励 | **"有玩家"不等于"有愿意运行的定序者"**。纯客户端玩家无法提供活性。 |

**修正后的表述**：

> 只要有**足够多的存档节点**持有检查点与事件日志，并且**至少有一个合格候选者愿意接管定序角色**，世界就可以在新节点上重建并继续运行。玩家身份本身不自动提供活性，因此必须显式维护一组有激励的运营/存档节点。

### 6.3 单点故障的迁移

原对话担心"单 PC 离线导致权威消失"。在设计上：

- 单 PC 离线 ⇒ 数据面继续（区域工作者本地预排序），控制面进入乐观模式。
- 超过租约超时 ⇒ 候选集门限签名接管，从最新检查点继续。
- 无候选可接管 ⇒ 世界**冻结为只读**，可重建可查询，不可接受新改变。
- 创世根永久离线 ⇒ 世界仍可从 GenesisSpec 重建，但根角色必须重新选举（影响治理合法性，不影响数据完整性）。

---

## 7. 技术栈选型：复用 / 慎用 / 禁用

| 技术 | 定位 | 判断 | 理由 |
|---|---|---|---|
| **WASM 规则内核** | 确定性执行边界 | **复用（核心）** | 跨平台确定性、可审计、可接 zkWASM；规则版本由 hash 标识 |
| **libp2p / GossipSub** | 网络与覆盖组播 | **复用（限域）** | 有界度数、成熟实现；必须限定 region topic + relay + 冗余监控 |
| **IPv6** | 寻址与直连 | **复用（非组播）** | 消除 NAT；组播不作为依赖 |
| **UE5 World Partition / HLOD / DataLayer / LWC** | 世界内容与客户端流送 | **复用概念** | 服务端流送默认关闭，需 `wp.Runtime.EnableServerStreaming`，且权威分区需自建 |
| **MUD / Dojo / World Engine (Cardinal)** | ECS + tick + 结算范式 | **复用（参考实现）** | 自治世界的成熟模式；Dojo 可验证、Cardinal 是 Go ECS tick 驱动分片 |
| **IPFS / Arweave / 对象存储 / DA 层** | 事件日志与检查点归档 | **复用（冷层）** | 提供数据可用性；注意检索延迟与成本 |
| **Merkle DAG / CRDT** | 增量日志结构 | **复用（按场景）** | Merkle DAG 适合可验证历史；CRDT 适合无冲突冷数据（如玩家签名设置） |
| **Spark** | 离线分析与负载预测 | **慎用（仅控制面）** | 亚秒级 p99 可用于会话/负载宏观分析；不能做世界物理 |
| **Alluxio / Tachyon** | 热状态缓存 | **慎用（仅加速）** | 亚毫秒读取，但不提供权威一致性裁决 |
| **Hadoop / HDFS** | 冷归档 | **慎用（仅归档）** | 明确不适合随机访问与数千并发用户 |
| **区块链共识** | 结算 / DA / 争议 | **慎用（插件化）** | 秒级最终性无法承载实时交互；仅低频高价值使用 |
| **原生 IP 组播（含 IPv6）** | 全球分发 | **禁用为架构依赖** | 公网跨域不可依赖；仅可在可控内网或实验环境优化 |
| **共享定序器网络** | 根角色外部化 | **禁用为初始依赖** | 行业仍有生灭（Astria 于 2025-12 关停）；先把定序器做成可插拔接口 |
| **全量 ZK 验证每个 tick** | 可验证性 | **禁用** | 成本见 §4.5；仅对关键转移启用 |

### 历史教训：SpatialOS

SpatialOS 的 worker/authority/负载均衡思想是本方案的重要参照，但其商业记录是反面教材：多个项目取消、两套 GDK 归档、公司转型。截至 2026 年，继任平台 MSquared 公开的最大规模活动约 **7,000 并发用户**。这说明：**瓶颈不在分布式系统本身，而在开发者体验、成本与生态**。因此 WRP Core 的第一优先级是接口简洁与可验证重建，而不是追求理论上的无限扩展。

---

## 8. WRP Core 框架规范

### 8.1 模块边界

```
wrp-core/
  spec/          GenesisSpec、事件、检查点、RegionId 的 canonical 编码与哈希
  kernel/        WASM 运行时适配、tick 驱动、定点数、确定性 RNG、状态哈希
  region/        区域生命周期、AOI、激活/休眠、工作者分配、预测回滚
  sequencer/     定序器接口、批量排序、seq_no 发放、检查点生成
  root/          租约、门限签名、候选集、迁移状态机、双签罚没证据
  log/           Merkle DAG 事件日志、快照、重建器(rebuilder)
  net/           libp2p transport、region-topic mesh、relay、DHT rendezvous
  verify/        状态哈希校验、挑战协议、选择性 ZK 适配器
  settlement/    结算层插件接口（可选，默认 no-op）
  observe/       指标、追踪、分叉告警、冗余率监控
```

### 8.2 核心接口（稳定契约，伪 IDL）

```text
interface RuleKernel {
  genesis_id() -> Hash32
  step(state: State, inputs: [SignedInput], tick: u64) -> State   // 必须纯函数
  hash(state: State) -> Hash32
  delta(prev: State, next: State) -> StateDiff
}

interface RegionRuntime {
  activate(genesis_id, region_id, seed, delta_root, epoch) -> RegionHandle
  deactivate(region_id) -> Digest                 // 产出可归档摘要
  apply(handle, tick, inputs) -> StateDiff
  aoi_query(handle, player_id) -> RegionSet
}

interface Sequencer {
  submit(batch: EventBatch) -> Receipt            // 返回 seq_no 区间
  checkpoint(height) -> Checkpoint
  current_directory() -> RegionDirectory
}

interface RootRole {
  lease() -> Lease
  rotate(new_set: Vec<PubKey>, threshold: (m,n)) -> Receipt
  evidence_of_double_sign(a: Checkpoint, b: Checkpoint) -> SlashingProof
  handover(checkpoint: Checkpoint) -> Result
}

interface Archive {
  append(events: EventBatch) -> MerkleRoot
  publish(checkpoint: Checkpoint) -> Receipt
  replay(from: Checkpoint, until: u64) -> State    // 用于独立验证
}

interface Network {
  join_topic(region_id) -> TopicHandle
  publish_delta(handle, diff: StateDiff) -> Result
  announce_checkpoint(cp: Checkpoint) -> Result
  resolve_root() -> Endpoint                       // DHT/域名/链上解析
}
```

### 8.3 应用接入契约

一个新世界接入 WRP Core 只需提供：

1. `GenesisSpec`（种子、规则 WASM、tick 率、常量、初始根集）。
2. 规则模块实现 `RuleKernel`（纯函数 step，定点数，禁止系统时间与本地随机）。
3. 区域划分与 AOI 策略（决定 topic 粒度与激活阈值）。
4. 挑战策略（哪些区域启用 L1 抽样重放、哪些事件启用 L2 ZK）。

框架负责：确定性执行、区域生命周期、定序、检查点、事件日志、重建、网络分发、根迁移、可观测性。**应用不接触共识细节。**

---

## 9. 分阶段路线与产品级验收

> 原则：**按退出条件推进，不按时间推进**。每阶段必须有"任务到完成"的可运行产物，不以机制级证明代替产品级完成。

### Phase 0 — 确定性内核与可重建性（Tier A 地基）

- 交付：WASM 规则内核、固定 tick、定点数、状态哈希；事件日志 + 检查点；**独立重建器**。
- **退出条件（可测）**：同一 `GenesisSpec + 输入序列` 在两台不同机器重放出相同 `state_root`；删除本地全部状态后，仅凭 GenesisSpec + 检查点 + 事件能重建至同一哈希；回放中注入一个被篡改事件必须被哈希校验抓出。
- 明确不做：网络、多节点、代币。

### Phase 1 — 单 PC 根权威 + 区域激活

- 交付：单 PC 定序器；区域工作者（至少两个可动态激活的进程）；region-topic mesh；检查点复制到 ≥2 个存档节点。
- **退出条件**：两个区域内玩家互不干扰；热点区域激活后延迟稳定；根进程被强制杀死后，区域继续乐观运行 ≥5 分钟不丢输入。
- 明确不做：根迁移、挑战、结算。

### Phase 2 — 根角色可迁移

- 交付：租约、门限签名、候选集、迁移状态机、双签罚没证据；从最新检查点接管的自动化脚本。
- **退出条件**：在真实网络中断场景下，候选节点在挑战窗口内接管并继续定序；重放验证接管前后状态连续；人为制造双签可被证据裁决。

### Phase 3 — 可验证性与 DA 锚定

- 交付：抽样重放挑战协议；检查点锚定到 DA/存档层；关键事件的 ZK 适配器（可先 no-op 占位但需明确标注）。
- **退出条件**：恶意检查点被观察节点发现并触发回滚；挑战窗口过后最终性语义清晰；ZK 部分标注真实成本与能力边界，不以"已接入"冒充"已验证"。

### Phase 4 — 框架化与应用接入

- 交付：WRP Core SDK、示例世界、接入文档、 Chaos/压力测试基线。
- **退出条件**：第三个独立开发者在不修改框架代码的前提下接入一个新世界，并通过 Phase 0 的确定性重建验收。

---

## 10. 风险登记

| 风险 | 等级 | 缓解 |
|---|---|---|
| 跨平台确定性失效（浮点、线程顺序、RNG） | 高 | WASM 规范运行时 + 定点数 + 稳定排序 + Phase 0 双机回放门禁 |
| 热点区域密度超上限 | 高 | 区域分裂 / 迁移（参考 Matrix 的 600 人热点分裂）；根角色只做仲裁不做逐帧 |
| GossipSub 冗余与长尾延迟 | 中高 | topic 细分、增量压缩、专业 relay、冗余率告警 |
| 根角色失联 / 无人接管 | 高 | 租约 + 候选集 + 激励；无候选则冻结只读，绝不假装存活 |
| 挑战者沉默导致"事实最终≠正确" | 中高 | 观察节点激励、随机抽样、关键事件 ZK |
| 女巫攻击占用区域算力 | 中高 | 押金、身份验证、抽样验证、欺诈证明（渐进引入） |
| 依赖外部平台/共享定序器 | 中 | 全部插件化，默认本地实现；禁用不可替换依赖 |
| 成本失控（DA / ZK / 带宽） | 中 | 冷热分层；ZK 仅关键事件；量化预算门禁 |

---

## 11. 参考证据（本文结论的依据）

| 主题 | 来源 | 支撑结论 |
|---|---|---|
| IPv6 PIM 是域内协议、SSM/ASM 区分 | Huawei CloudEngine IPv6 PIM 配置文档 | §2.1、§5 |
| 公网组播未广泛部署、跨域鸡生蛋困境、AMT/Flexicast QUIC | ACM SIGCOMM 2025 Posters & Demos, Navarre & Bonaventure | §0、§2.1、§5 |
| GossipSub 有界度数 mesh、放大控制 | Protocol Labs / libp2p GossipSub 技术报告 | §5.2 |
| 全家庭网络下负载扩散 p50 4.89s、及时率 5%；数据中心节点改善 | 以太坊执行负载广播研究（Prysm + go-libp2p-pubsub 模拟） | §5.2 |
| 消息冗余 8.7×–22.8× | MINA P2 广播网络定制改造实践 | §5.2 |
| 确定性与网络同步：固定 dt、排序、跨平台浮点不可靠 | 确定性同步综述 / 帧同步与状态同步对比 | §1、§4.1 |
| ZK 轨迹成本：1s WASM≈100 万行×40B；4090 证明 25s；144TB/天、约 9 万美元/月 | Blade Games ZK 游戏引擎分析（zKWASM / ETHstorage / BNB Greenfield） | §0、§4.5 |
| 状态哈希作为检查点/欺诈证明/DA 基础 | Game State Hash 综述（Autonomous Worlds / Rollup） | §4.3、§4.5 |
| 单进程 200–500 活跃玩家上限；CPU 是瓶颈 | 游戏服务端大地图架构分析；Quake III 服务器分析 | §6.1 |
| Matrix 在 600 人热点时分裂子服务器 | IBM Research, middleware05 | §10 |
| UE5 World Partition 服务端流送需显式开启；HLOD/DataLayer/LWC 定位 | UE 官方博客 + World Partition 工程解析 | §1、§7 |
| SpatialOS 项目取消、GDK 归档、MSquared 7000 并发 | Improbable 公告 / vrarwiki SpatialOS 状态 / MSquared 2025 博客 | §0、§7 |
| Dojo / MUD / World Engine / Cardinal 框架定位 | Dojo README、Argus World Engine 描述、DAW 框架综述 | §2.3、§7 |
| 共享定序器生态现状（Espresso Mainnet 1、Astria 2025-12 关停） | 共享定序器行业综述 | §7 |
| 根角色与定序器同构、乐观确认与原子包含≠原子执行 | 共享定序器技术综述 | §0、§4.6 |

---

## 12. 下一步建议

本文是设计基线，不是完成品。优先级建议：

1. **先做 Phase 0 的可重建性门禁**：这是整个构想的真假分水岭。如果做不到"删光本地状态后从 GenesisSpec + 检查点 + 事件重放出同一哈希"，后面所有分布式设计都是空中楼阁。
2. **再定区域激活的具体阈值与 AOI 策略**：这决定单 PC 能撑多少玩家，需用真实负载测量而非引用别人的数字。
3. **网络层先按"无组播"实现**：把 region-topic mesh + relay + 单播兜底跑通，再评估 AMT 是否值得作为优化。

需要我把 Phase 0 落成可运行代码骨架（含双机回放验收脚本）时，直接说。
