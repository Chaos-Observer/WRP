# WRP 能力与验证范围

全项目候选范围以 [v1.2 总体设计](architecture/README.md)与[机器需求清单](../../specs/architecture/v1.2.json)统一追踪。本表仍说明既有实验覆盖，未来契约尚未完成的部分保留明确标记。

WRP 按协议能力组织研发与发布。协议定义可交换的数据及其版本，规约定义实现必须表现出的行为和适用前提，框架提供可复用机制。验证套件和代表实例为上述交付提供证据。实例使用的具体配方、地形算法、角色或容量参数只在对应配置内生效。

[从多人交互反推并发、跨区与容量要求](worlds/interaction-study.md)附本地实验和模型。

| 能力 | 规则来源 | 现有证据 | 尚未覆盖 |
| --- | --- | --- | --- |
| 消息编码与签名 | [核心消息第 3 至 5 节](../v0.6/core-profile.md) | [Python](../../conformance/check_core_vector.py) 与 [Node.js](../../conformance/node/check_core_vector.mjs) 复算固定向量 | 完整消息族与实际密钥发现 |
| 账户与设备连续性 | [I1 实验规约](../v0.6/identity.md) | [状态转换](../../wrp/identity.py)、[本地向量](../../conformance/check_identity.py)、[双机验证](../../conformance/ssh_identity.py) | 外部可信位置、真实委托撤权与恢复仲裁 |
| I1 设备与 H1 工坊 | [设备证明与提交时撤权](../v0.6/device-session.md) | [32 步交互](../../conformance/check_device_session.py)、[双机 SSH](../../conformance/ssh_identity.py) | 跨库并发与公网传输 |
| 跨库身份检查点 | [IC1](../v0.6/identity-checkpoint.md) | [签名与挑战](../../conformance/identity_checkpoint.py)、[双库验证](../../conformance/check_checkpoint.py)、[双机 SSH](../../conformance/ssh_identity.py) | 签发者轮换、跨域严格排序、独立运营者 |
| 代理委托与预算 | [A1 直接委托](../v0.6/agent-budget.md) | [共享池](../../wrp/budget.py)、[多进程](../../conformance/check_budget.py)、[Node.js](../../conformance/node/check_budget.mjs)、[双机 SSH](../../conformance/ssh_identity.py) | I1 换钥集成、代理转授、跨权威额度划分 |
| 分区预留与额度转移 | [E1](../v0.6/escrow.md) | [额度日志](../../wrp/escrow.py)、[固定向量](../../specs/v0.6/escrow-1.json)、[双机验证](../../conformance/ssh_identity.py) | 回滚后停写、独立运营者、恶意签发 |
| 区域历史见证与接管 | [W1](../v0.6/witness.md) | [见证日志](../../wrp/witness.py)、[四任期恢复](../../conformance/check_witness.py)、[有限枚举](../../conformance/models/check_witness_model.py)、[Node.js 证明](../../conformance/node/check_witness.mjs) | 见证自身防回滚、动态成员与在线跨实现 |
| 分段封存与增量恢复 | [W2](../v0.6/segments.md) | [归档](../../wrp/segments.py)、[接管](../../conformance/check_segments.py)、[独立验证](../../conformance/node/check_segments.mjs)、[双机记录](../history/reviews/segments-review.md) | 活动投票日志防回滚、在线跨语言互通，分块另见 W3 |
| 封存锚点与容量准入 | [W2 安全恢复](../v0.6/segment-safety.md) | [八个安装中断点、并发与容量](../../conformance/recovery/check_segment_safety.py) | 独立锚点存储的回退保护、控制操作容量预留、断电测试 |
| 活动投票日志保护 | [W3-G1](../v0.6/active-guard.md) | [存储实现](../../wrp/active_guard.py)、[中断与接管](../../conformance/recovery/check_active_guard.py)、[只读复算](../../conformance/node/audit_active.mjs)、[评审](../history/reviews/active-guard-review.md) | 保护库自身回退、真实断电、硬件单调源和跨机部署 |
| 撤权与封存容量预留 | [W3-C1](../v0.6/control-capacity.md) | [通用归档](../../wrp/capacity.py)、[三任期与合成边界](../../conformance/check_control_capacity.py)、[独立复算](../../conformance/node/check_chunks.mjs)、[评审](../history/reviews/control-capacity-review.md) | 物理磁盘、跨节点容量、连续撤权与累计状态演进 |
| 候选保留与安全回收 | [W3-R1](../v0.6/retention.md) | [归档](../../wrp/retention.py)、[接管和进程中断](../../conformance/check_retention.py)、[证据](../history/reviews/retention-review.md) | 活动段容量、长期读者清理、跨库并发与回退保护 |
| 分块快照与断点恢复 | [W3](../v0.6/chunks.md) | [分块归档](../../wrp/chunks.py)、[245 条记录与六个中断点](../../conformance/recovery/check_chunks.py)、[Node.js](../../conformance/node/check_chunks.mjs)、[IPv6 回环 mTLS](../../conformance/scenarios/check_chunk_transport.py) | 基础归档无回收、公网及多机 W3、在线跨语言、版本迁移 |
| 剖面与能力协商 | [H1 双向签名握手](../v0.6/handshake.md) | [Python 与 Node.js 向量及 IPv6 回环双向 TLS](../../conformance/check_handshake.py)、[选择接口](../../wrp/negotiation.py) | 通道绑定、实际身份、多请求与公网互通 |
| 握手后制作与回执 | [h1-craft-1](../v0.6/craft-session.md) | [五次连接与库存核对](../../conformance/scenarios/check_craft_session.py)、[五帧向量](../../specs/v0.6/craft-session-1.json) | 单机实验、固定角色，待验证多域授权与跨节点恢复 |
| 归档接续与个人凭证 | [C2](../v0.6/archive-sync.md) | [账户与恢复](../../wrp/continuity.py)、[实测](../history/reviews/archive-sync-review.md) | 远端 QUIC、公网穿透、自动修复和持久化切换 |
| 同帧交互与重放 | [F1](../v0.6/frames.md) | [状态转换](../../wrp/frames.py)、[三机实测](../history/reviews/frames-review.md) | 输入完整性、跨域与实时性能 |
| 输入接纳与完整封帧 | [F2](../v0.6/ingress.md) | [回执与换主](../history/reviews/ingress-review.md)、[54 组接管](../../conformance/recovery/check_ingress_recovery.py) | 接纳前遗漏、封帧活性、跨段与公网延迟 |
| 有序交互跨段恢复 | [FS1](../v0.6/frame-stream.md) | [三次封存与两次强制退出](../history/reviews/frame-stream-review.md)、[Node.js 独立审计](../../conformance/node/audit_frame_stream.mjs) | 需每席跨帧递增编号，旧证书归档、网络追赶、账户换钥尚未接入 |
| 原始操作回执与跨段追赶 | [FS1-R1](../v0.6/frame-archive.md) | [三次封存前中断](../history/reviews/frame-archive-review.md)、本机 TLS 追赶（本地 `artifacts/frame-archive/platform.log`） | 浏览器接入、历史隐私和公网多机 |
| 归档复核成本 | [FS1-R12](../v0.6/frame-cost.md) | 六档本机实测和故障对照（本地 `artifacts/frame-cost/review.md`） | 1 至 128 段，仍需逐段重放 |
| 多段见证历史回收 | [FS1-R11](../v0.6/frame-retire.md) | 三机清理中断和重试（本地 `artifacts/frame-retire/review.md`） | 需要三份确认，保留完整归档与数据库文件 |
| 多段追赶与轮换 | [FS1-R10](../v0.6/frame-catchup.md) | 三机追赶中断和多数轮换（本地 `artifacts/frame-catchup/review.md`） | 两个来源进度一致，保留旧日志，验证三段缺口 |
| 归档进度不一与活动段接管 | [FS1-R9](../v0.6/frame-lineage.md) | 三机单段修复与资源结算（本地 `artifacts/frame-lineage/review.md`） | 最多 24 个封存头，演示单段缺口 |
| 协调端丢失封存检查点 | [FS1-R8](../v0.6/frame-discovery.md) | 两份远端签名报告与三机恢复（本地 `artifacts/frame-discovery/review.md`） | 两份检查点必须一致，未封存尾部仍依赖 W1 |
| 归档、安装与清理的任期检查 | [FS1-R7](../v0.6/frame-control.md) | 三机接管与回执丢失（本地 `artifacts/frame-control/review.md`） | 三个安装确认后清理，内网 SSH，协调端保留检查点 |
| 见证端协调者任期 | [FS1-R6](../v0.6/frame-fence.md) | 三进程 IPv6 回环（本地 `artifacts/frame-fence/review.md`） | 固定成员、独立投票入口，跨机安装与清理待验证 |
| 协调者中断接管 | [FS1-R5](../v0.6/frame-takeover.md) | 双候选进程与安装中断（本地 `artifacts/frame-takeover/review.md`） | 受信任的本机管理者、共享日志，显式启用 |
| 离线见证追赶 | [FS1-R4](../v0.6/frame-rejoin.md) | 多数轮换与追赶中断（本地 `artifacts/frame-rejoin/review.md`） | 固定席位、共享本机日志、显式指定离线成员 |
| 分段切换中断恢复 | [FS1-R3](../v0.6/frame-coordination.md) | 五次封存和四处进程中断（本地 `artifacts/frame-coordination/review.md`） | 单机共享协调日志，等待全部三个见证，本机固定成员组 |
| 安装和清理前的双归档复核 | [FS1-R2](../v0.6/frame-retention.md) | 旧段丢失、进程中断与单归档重建（本地 `artifacts/frame-retention/review.md`） | 需要显式启用。跨机故障域、生产协调器和长历史性能待验证 |
| 只读回放 | [F2 证书投影](../history/reviews/projection-review.md) | [导出工具](../../tools/project_ingress.py)、[反例检查](../../conformance/scenarios/check_projection.py) | 仅固定历史，未接入在线身份、持续订阅和跨域资产 |
| 断线续接与任期推进 | [F2-R1](../v0.6/subscription.md) | [SQLite 游标](../../wrp/subscription.py)、[IPv6 回环和跨语言复核](../history/reviews/subscription-review.md) | 跨段、外部防回退、实时新鲜度 |
| 只读实时观察 | [F2-R1](../v0.6/subscription.md) | [网关和 Chrome 实测](../history/reviews/observation-review.md) | 公开实验、本机回环，未接入个人身份、跨段、公网或独立节点 |
| 清理后的历史回执 | [O1-RC1](../v0.6/receipts.md) | [归档库](../../wrp/receipts.py)、[签名核验](../../conformance/receipt_wire.py)、[评审](../history/reviews/receipts-review.md) | 归档跨机修复、生产授权、密钥轮换 |
| 有序流的交付确认与历史压缩 | [O1](../v0.6/ordered.md) | [通用状态](../../wrp/ordered.py)、[本地三副本](../../conformance/check_ordered.py)、[独立重放](../../conformance/node/check_ordered.mjs)、[结果](../history/reviews/ordered-review.md) | 流身份唯一性、密钥变更、真实交付及多机验证 |
| 连续序号下的历史压缩 | [独立实验](../../experiments/ordered-replay/README.md) | [有限模型](../../experiments/ordered-replay/check_model.py)、[SQLite](../../experiments/ordered-replay/check_sqlite.py) | 有序流身份、丢号处理、累计基线、跨机证明和状态迁移 |
| 操作重试与回执 | [核心第 6 至 7 节及 R1 至 R10](../v0.6/replay.md) | [跨实例复用](../../conformance/scenarios/check_replay.py)、[Python 与 Node.js 对照](../../conformance/scenarios/check_decisions.py)、[事务接口](../../wrp/decisions.py) | 多机历史缺口、密钥恢复与真实委托撤权 |
| 授权与状态变化 | [核心第 7 节](../v0.6/core-profile.md) | [制作实验](../../conformance/check_craft.py) 覆盖测试授权撤销与拒读 | 真实设备、委托恢复与跨域撤销 |
| 权威连续性 | [恢复规约](../v0.6/authority-recovery.md) | [选举与交付](../v0.6/automatic-failover.md)、[甲板接管](../v0.6/orbit-handoff.md) | 不同实验的选举方式和持久化格式尚未统一，缺少通用节点接口 |
| 内容重建与版本 | [甲板生成剖面](../v0.6/orbit-peer.md) | [双语言复算](../../conformance/check_orbit_peer.py) 限于基础甲板 | 工坊扩展的独立复算、生成器迁移 |
| 全球传输 | [全球网络草案](../v0.6/global-network.md) | [双路径实验](../../conformance/scenarios/check_paths.py) 与 IPv6 回环测试 | 公网跨运营商、QUIC、中继实测 |

## 代表实例如何选取

工坊检验资源守恒、授权及重试。雾岬港检验不同客户端对同一状态的观察。轨道城检验可复算基线、持久变化与协调权接管。副本恢复实验用于隔离网络和进程故障。河流共创仍是设计案例，后续可用于检验跨域观测、来源和时间语义。各实例的运行方法见[发布清单](publication.md)。

涉及协议行为的变更应给出条款、版本、输入前提、预期结果、反例和对应验证。只在一个实例中出现的规则先保留在该实例。发现第二个领域有相同需求时，对照两者的失败语义，再考虑提出通用接口。分别报告同一实现的回归、多个实例对框架的复用、独立实现之间的互操作。

下一轮优先处理累计状态达到上限时的演进和遗留保留记录的运维恢复，补齐在线传输、版本迁移和独立保护库防回退证据，继续区分本地事务保证和副本组保证。
