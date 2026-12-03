# WRP · 绿洲后端架构工作区

> 目标：在没有 VR/体感的前提下，验证并实装一套「弱服务器权威、确定可重建、区域按需激活」的持久世界后端框架。
>
> 当前状态：**Phase 0 已完成并有可外部复核的实装证据**（14 个 crate / 264 项测试全绿 / clippy 零警告）。
> release 基准：200 实体 step 95µs、5000 实体 3.24ms（预算 5ms）；WASM 与原生差距 1.1×。
> 已实装：确定性编解码与域分隔、Merkle 状态树与包含证明、ed25519 验签边界、链式事件日志、
> 检查点生成/序列化/续跑/**内嵌门限证明**、WASM 规则内核（fuel 计量 + **执行单元池化**）与原生参考内核的 A/B 一致性、
> 区域空间网格/AOI/分裂合并、region-topic 覆盖网格与带宽预算模型、**单 PC 定序器**、
> **多区域世界运行时**（会话、分区、**两阶段迁移**、归档、**快照与崩溃恢复**）、
> **根租约/候选集/接管/双签证据**、**BLS12-381 门限签名**、**门限根集群**（持有者必须合签）、
> **跨进程门限签名**（份额分散在两个独立进程）、**Feldman VSS DKG**（无 dealer，无单点持有主秘密）、
> **世界检查点与区域成员证明**（一个 32 字节世界根覆盖全部区域）、**按身份队列配额**（防单点饥饿）、
> **检查点审计与回滚**（伪造状态根可发现、可定位、可回滚，证据自包含可离线复核）、
> **libp2p 传输**（TCP+Noise+Yamux+Gossipsub，检查点与挑战可跨进程广播）、
> **观察者闭环**（收到检查点即审计，抓到造假就广播证据并回滚）。
> Topic 命名统一由 `wrp-spec` 给出，决策层与传输层共用一份（含创世，跨世界不混）。
> 检查点的 `proof` 是带标签的联合体（未签名 / ed25519 / BLS 门限），**只凭检查点 + 创世即可验证**，
> 创世锚定门限公钥——不再需要旁挂的证明结构。
>
> **未实装**：DHT / relay / NAT 穿透 / peer discovery（**跨公网未验证**）、**跨区域根委派**、
> **双签罚没执行**、DA 与结算适配器、区域 warmup/draining/splitting 调度、
> 迁移恢复的**自动判定**、**份额刷新与成员变更的 resharing**。
> 诚实边界见 `docs/03-implementation.md` §9。

## 快速验证

```bash
cargo test --workspace                  # 264 项：30 验收 + 234 单元
cargo run -q -p wrp-cli -- vector       # 固定向量，跨机器 diff 此输出
cargo run -q -p wrp-cli -- replay       # 删光状态后从事件重建
cargo run -q -p wrp-cli -- tamper       # 篡改必须报 tick=2
cargo run -q -p wrp-cli -- wasm         # 原生 vs WASM 内核根一致（AB_CONSISTENT）
cargo run -q -p wrp-cli -- checkpoint   # 检查点序列化 + 续跑（CHECKPOINT_OK）
cargo run -q -p wrp-cli -- proof        # 每个实体出具包含证明（PROOF_OK）
cargo run -q -p wrp-cli -- split        # 分裂后合并还原同一状态根（SPLIT_OK）
cargo run -q -p wrp-cli -- net          # topic 预算降级 + 带宽模型（NET_OK）
cargo run -q -p wrp-cli -- seq          # 双区域定序 + 检查点签名（SEQ_OK）
cargo run -q -p wrp-cli -- world        # 分区 → 迁移 → 归档 → 已签检查点（WORLD_OK）
cargo run -q -p wrp-cli -- recover      # 快照 → 新进程恢复 → 继续推进一致（RECOVER_OK）
cargo run -q -p wrp-cli -- root         # 租约到期 → 接管 → 旧签名被拒 → 双签留证（ROOT_OK）
cargo run -q -p wrp-cli -- threshold    # 2-of-3 任意两组恢复同一签名（THRESHOLD_OK）
cargo run -q -p wrp-cli -- cluster      # 租约持有者必须合签，绕过被拒（CLUSTER_OK）
cargo run -q -p wrp-cli -- dkg          # 三轮 DKG → 联合公钥一致 → 装配根集群出块（DKG_OK）
cargo run -q -p wrp-cli -- worldroot    # 世界根覆盖全部区域 + 区域成员证明 + 门限合签（WORLDROOT_OK）
cargo run -q -p wrp-cli -- thresholdcp  # 检查点内嵌 2-of-3 证明，只凭创世验证（THRESHOLDCP_OK）
cargo run -q -p wrp-cli -- challenge    # 伪造状态根被发现 + 定位 + 回滚点（CHALLENGE_OK）
cargo run -q -p wrp-cli -- watch        # 收到假检查点 → 审计 → 广播证据 → 对方复核（WATCH_OK）
# 真实 libp2p 传输：两个进程，一个监听一个广播（检查点 + 挑战）
#   wrp-cli p2p listen --port 0            # 打印 LISTEN=/ip4/.../p2p/<peer>，等消息
#   wrp-cli p2p send --addr <上面的地址>    # 拨号并广播；Git Bash 下需 MSYS_NO_PATHCONV=1
# 跨进程门限签名（份额分散在两个独立进程，本地 TCP）
#   wrp-cli node leader --threshold 2 --total 3 --seed <64位hex>
#   wrp-cli node worker --port <上一步输出> --index 2 --threshold 2 --total 3 --seed <同 seed>
cargo run --release -p wrp-cli -- bench # 延迟基准，必须用 release
```

固定向量（2026-12-03 创世编码升 v3 后重新固化；改编码必须显式重审并更新 `t03`）：

```
SPEC_ID    = de33875fca6f2f2db77e84345d10f74522feaea8544b5f78e7ce9abb8605ea74
FINAL_STATE= 6a61a21e11d5174c3a65af71cd8cdeebba97e70bdfa72771f00c65fc149b8709
EVENT_ROOT = 4957484d85b8543272c7552a8b3d93d1ca78b9f391160bd6b6cd014cc678a1ef
RULES_HASH = 9ebefacd0ec01efe0f063a6fd0c71e6ba42d03e0e780bf12ce82e8a68fd7c21a
```

`GENESIS_ID` 必须等于 `SPEC_ID`——创世 ID 由 `GenesisSpec` 内容派生，这是「世界身份不可篡改」的最小证据。

## 文档地图

| 文件 | 职责 | 状态 |
|---|---|---|
| `OASIS-技术方案与框架规范-v1.md` | **冻结总纲**：可行性结论、原对话审查、证据表 | 冻结，不再修改 |
| `docs/01-architecture.md` | **架构设计**：ADR、组件矩阵、延迟/容量模型、一致性/安全、红线 | 当前基线 |
| `docs/02-tech-stack.md` | **技术选型**：候选矩阵、版本与 CVE 下界、退出条件、禁用清单 | 当前基线 |
| `docs/03-implementation.md` | **实现细节**：crate 边界、数据结构、trait、算法、fail-safe、验收矩阵 | 当前基线 |
| `.workbuddy/memory/YYYY-MM-DD.md` | 工作日志与决策留痕 | 追加式 |

**维护纪律**：一份决策只在一册详述，其余引用。文档中的容量数字由 `wrp-net` 的 `BandwidthModel` 测试锁定，
两者不一致时以测试为准并修文档。

## 决策快照

| # | 决策 | 一句话理由 |
|---|---|---|
| 1 | IPv6 只用于寻址，不作全球组播依赖 | 公网跨域组播至今未广泛部署 |
| 2 | 三平面分离：数据 / 控制 / 信任 | 弱服务器 = 职责薄，不是性能弱 |
| 3 | 增量修改链 = 事件溯源 + **链式** Merkle 日志 | 同 tick 内也有因果，篡改会级联 |
| 4 | 根角色 = 租约 + 门限签名的角色 | 与 L2 定序器同构，不绑定机器 |
| 5 | 规则内核放 WASM 沙箱，定点数 + 固定 tick | 确定性重建是真假分水岭 |
| 6 | 裁决用 fuel 计量；耗尽由**规则自检**返回 | trap 在部分平台无法安全传播 |
| 7 | 状态用 **Merkle 树**而非整体哈希 | 否则无法出包含证明、无法验证分裂边界 |
| 8 | 验签发生在入日志之前，签名不进状态哈希 | 类型上隔离「未验证输入」 |
| 9 | 可验证性三级：哈希 → 挑战 → 关键 ZK | 全量 ZK 约 9 万美元/月（5000 玩家量级） |
| 10 | 结算层插件化，默认 no-op | 实时数据面不能依赖秒级最终性 |
| 11 | region topic 覆盖网格 + relay + 单播兜底 | 实测家庭节点 diffuse p50 4.89s、及时率 5% |
| 12 | 活性不死有条件 | 纯客户端玩家不提供活性，需显式激励运营者 |
| 13 | 门限签名实装前检查点用单签，多签一律拒绝 | ed25519 不能聚合，接受多签等于假装门限成立 |
| 14 | 定序器只决定顺序，不判定合法性 | 规则判定归内核，冲突只报告不仲裁 |
| 15 | 世界先用最小调度：有人即活跃、无人即归档 | 完整状态机需要调度器决策，两者硬凑会出半成品 |
| 16 | 跨区迁移两阶段：先建后删，宁可双份不可丢失 | 双份可检测可修复，丢失不可恢复 |
| 17 | 根租约到期只转只读，不自动接管 | 没人愿意接管时状态不该自己前进 |
| 18 | 双签判定比较签名对象，不比较检查点哈希 | 哈希含签名，签名者不同会误伤正常重复广播 |
| 19 | 门限签名用 BLS | ed25519 不能聚合；聚合能力无法后补 |
| 20 | 门限证明独立于 Checkpoint，暂不合并 | signers 是 32 字节，装不下 48 字节 BLS 公钥；合并要改编码 |
| 21 | 合签必须包含当前租约持有者 | 否则少数候选能绕过持有者私下出块，租约形同虚设 |
| 22 | 密钥生成用 Feldman VSS DKG，去掉 dealer | 「分发后销毁」不可验证；dealer 留一份就能单独签名 |
| 23 | DKG 的合格集合由链下共识决定，库只出证据 | 不同集合会算出不同联合公钥，库不能替业务选 |
| 24 | `from_dkg` 不假设「索引 1 = 持有者」 | 候选集按公钥排序，DKG 身份是声明的；重编号等于伪造份额 |
| 25 | 世界检查点独立于区域检查点 | 区域定序器看不到其他区域；要它算世界根就得每块全局协调 |
| 26 | 区域检查点的 `region_directory_root` 是保留位，必须为零 | 一个字段两个语义，迟早会被塞进错的东西 |
| 27 | 世界根覆盖归档区域 | 「睡着」不等于「不存在」，否则历史区域无法被证明 |
| 28 | 队列准入按身份配额，不只设全局上限 | 全局上限可被单个客户端占满，正常玩家全被拒 |
| 29 | 检查点的签名是带标签的联合体，不是一个槽位 | 「签名字段非空」不等于「门限成立」，32 字节也装不下 48 字节公钥 |
| 30 | 门限公钥由创世锚定，不能只放检查点里 | 否则攻击者自带公钥和配套签名，验证方无从判断那是谁 |
| 31 | 检查点与 BLS 份额统一签 `signing_subject()` | 两条路各算一次主体，聚合签名永远验不过 |
| 32 | 审计分四类判定，欺诈只是一种 | 「日志坏了」指控提供者，「证据不成立」不指控任何人，混成一个 bool 会冤枉人 |
| 33 | 证据在重放前先绑定 `event_root` | 否则任何人拿一份随便的日志就能诬告运营者 |
| 34 | 传输先只做两条 topic（检查点 + 挑战），不做 DHT/relay/打洞 | 出问题时必须能区分「协议错」还是「路由错」 |
| 35 | Topic 命名归 spec 所有，决策层与传输层共用 | 同一个概念定义两遍必然分叉；且决策层哈希漏了创世，跨世界会撞 |
| 36 | 观察者本地日志坏了只能「判不了」，不能指控 | 用坏尺子量人，等于给了任何人诬告的能力 |

## 未决问题

1. ~~区域 topic 粒度~~ **已裁定并实装**：超预算时按 4×4 合并为大区 topic（`wrp_net::plan_topics`，见 T-12）。
   精确控制仍在 AOI 层做过滤，不增加订阅数。
2. **区域分裂阈值**：release 实测单 tick step 在 200 实体为 95µs、5000 实体为 2.80ms，
   5ms 预算内。因此分裂阈值不该由「算不过来」决定，而应由「单区域玩家交互密度」决定。
   `RegionPolicy::split_at=80` 仍是占位值，等真实负载数据。
3. ~~门限签名聚合~~ **已实装**：BLS12-381 m-of-n，任意 m 份聚合出**逐字节相同**的签名（T-22），
   并与租约绑定为门限根集群（T-23）；密钥生成已由 Feldman VSS DKG 取代可信分发（T-25）。
   仍未做的是**把门限签名并入 `Checkpoint`**（编码冲突），以及**份额刷新/成员变更**的 resharing。
4. **激励模型**：存档节点与候选定序者靠什么付费？这是 liveness 的前提，目前只有机制没有经济设计。
5. **迁移恢复的自动判定**：两阶段与崩溃恢复已闭环（票号进快照，T-20）。
   剩下的判断是「恢复后补提交还是回滚」——这依赖业务语义（玩家是否真的想走），
   代码只给 `detect_duplicates` 与 `pending_migration` 两个输入，不替业务决定。

## 工程前置

- Rust 工具链：`channel = "stable"`（本机 1.97.1）；MSRV 1.95（Wasmtime 27 的下界）。
  **不要**在 `rust-toolchain.toml` 里声明 `components`/`profile`——会触发 rustup 重装并可能损坏已有工具链。
- 目标平台：开发 Windows，部署 Linux x86_64；aarch64 作为确定性回放的对照架构。
- 依赖策略：核心裁决路径零重依赖；`wasmtime` 仅 `wrp-kernel` 的 `wasm` feature 引入。
- 测试纪律：每阶段退出条件都是产品级断言，不用「机制已实现」代替「任务已完成」。

## 变更纪律

- 每次架构决策变更必须新增或修订 ADR 编号，不静默覆盖。
- 编码/哈希/状态布局变更 ⇒ 必须重新固化 `t03` 向量，并在提交信息里写明原因。
- 修改文档后必须 grep 复核交叉引用；工具报成功不等于内容落盘。
- 每轮收工核对「进程启动时刻 vs 脚本最后修改时刻」，避免改了未生效。
