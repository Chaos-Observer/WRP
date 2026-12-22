# 首版设计审查与实测缺口

本次统一设计见 [v1.2 总体架构](architecture/README.md)与[40 项需求追踪](architecture/coverage.md)。下表保留历史 D01 至 D12 的验收缺口；新 [A01 至 A24](architecture/scenarios.md)细化故障条件，既有局部通过不代替整项验收。

[持续运行与三方分裂增量](../v0.6/mesh-continuity.md) · [共同运行实验与十项边界](../v0.6/mesh.md)。三机互验与真实公网验收分别记录，分发暂停。

[跨机保管交接实验](../v0.6/custody.md) · [个人服务与授权顺序](domains/personal-service-contracts.md) · 三机实测链（本地 `artifacts/design-fw1/three-host.json`）

[跨域信任与恢复契约](domains/federation-contracts.md) · [12 项端到端验收设计](distributed-acceptance.md) · 三域交接模型结果（本地 `artifacts/design-fw1/model.json`）

结论为暂停分发。[整体设计](first-distributed-design.md)与[交接决定表](../history/lab/handoff-design.md)是审查基线。覆盖代码、模型推演、真实设备和独立运营者分别取证。以下每行列出尚需通过的场景。所有行均有缺口，禁止用其中一项的通过替代另一项。

| 编号与负责组件 | 当前依据 | 验收操作与失败判据 |
| --- | --- | --- |
| D01 协议与兼容 | [消息](../v0.6/core-profile.md)、[既有向量](../../specs/v0.6) | 两套独立实现交换域清单、意图和回执。未知必要扩展、同键异参、过期配置必须拒绝，旧客户端可读取兼容投影 |
| D02 身份与发现 | [身份](../v0.6/identity.md)、[设备](../v0.6/device-session.md) | 断开全部官方服务，从独立邀请加入，在新设备恢复并撤销旧设备。若官方仍可冒用身份或旧设备可执行新授权则失败 |
| D03 网络与 P2P | [网络](../v0.6/global-network.md)、[自签名公钥固定与多数确认撤权](../v0.6/mesh-continuity.md) | 完成公网直连、换网、受限网络中继和断点恢复。以独立核对的节点 SPKI 公钥为身份依据，CA 单独失陷不能替换获准节点。路径重复不能增加票数，重发不能重复消费 |
| D04 持续运行 | 三机数据（本地 `artifacts/pilot-01/cluster.json`）、[12 域并行漏席及恢复摘要](evidence/mesh-scale-36.json)、[进程退出及换届](../../conformance/mesh/check_mesh_cli.py) | 终止一个运营者全部进程，验证多数接管、旧协调者回归、成员轮换、分区恢复和磁盘不足。逐个核对所有已确认操作 |
| D05 多写入者与容量 | [交互研究](worlds/interaction-study.md)、[并发写者与版本冲突](../../conformance/mesh/check_mesh_writers.py) | 同帧抢占、跨区竞争最后一份额度、撤权与执行竞争。持续增加热点负载，保留队列、错误和分位数。超预算时明确拒绝且可以恢复 |
| D06 资产与许可 | 双域 52 条决定（本地 `artifacts/design-fw1/mesh-three-host-final.json`）、[交接模型](../history/lab/handoff-design.md)、[三机固定密钥组及本地换届实验](../v0.6/custody.md) | 三个独立域完成多跳交接、撤销、丢回执与旧快照恢复。任一时刻同时可用两份即失败。接受与拒绝均有外部可核验证据 |
| D07 人、社交与通信 | [社交规划](../history/proposals/WRP-分布式社交与即时通讯-v0.3.md) | 异地用户建立关系、跨服务群聊、离线补投、退群、屏蔽和迁移。退群后不得收到新私密消息 |
| D08 创作与 AI | [委托预算](../v0.6/agent-budget.md)、[撤权与补投模型](domains/personal-service-contracts.md) | 模型超时、调度重复、撤销和工具调用交错。检查预算、隐私与作品来源，更换模型仍能重放已有结果 |
| D09 3D 与仿真 | [空间设计](../v0.6/federated-worlds.md) | 跨区域移动、切换表现细节、离线后回归，实体仅由一侧模拟。非游戏实例重复输入时不得重复履约 |
| D10 SDK 和门户 | [独立节点](../../wrp_runtime/node.py)、[门户退出测试](https://github.com/Chaos-Observer/WRP-Platform/blob/main/tests/portal_independence.py) | 在无门户、无测试源码、无原工作区的环境安装运行库。第三方客户端完成加入、恢复、订阅与证明核验 |
| D11 长期治理与升级 | [发布计划](publication.md) | 冻结字段和向量、声明弃用窗口、影子重放、滚动升级、中断后恢复。保留可复算的历史规则与依赖许可 |
| D12 运行数据与隐私 | 旧实验记录（本地 `artifacts/pilot-01/README.md`） | 用真实多网络样本验证用户选择、去重、损坏处理和统计口径，关闭采集后仍可使用全部运行能力 |

## 决策流程

1. 设计阶段先从 D01、D02、D04 和 D06 固定跨域消息、信任起点、成员更换和恢复规则。明确参与者可接受的故障模型、设备负载和操作时延预算。任何未决冲突记录在对应编号。
2. 实现阶段分别保留源码版本、运行参数、拓扑、故障注入、观测值、预期结果、失败样本和复现命令。用多个客户端和独立节点进行互验。不得把本机回环、SSH 管道或逻辑节点数写成公网实测。
3. 审查阶段按能力标记已通过、未通过和未验证。首版范围、兼容窗口和剩余限制需明确。用户要求先完成全面设计，再考虑分发包。当前未进入打包阶段。
