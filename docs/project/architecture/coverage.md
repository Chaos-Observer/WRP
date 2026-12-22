# v1.2 需求追踪表

本表由同目录设计对应的机器清单生成。partial 表示有现存契约、测试或归档可作局部依据，design_candidate 表示设计候选。两种状态均没有宣称完整实现或整体通过验收。

| 需求 | 责任组件 | 接口 | 场景 | 里程碑 | 状态 | 设计 |
| --- | --- | --- | --- | --- | --- | --- |
| R01 协议编码与证明互通 | C01 | I01, I04 | A01 | M01 | partial | [protocol](protocol.md) |
| R02 能力扩展与兼容协商 | C01, C16 | I01, I16 | A01, A19 | M01 | design_candidate | [protocol](protocol.md) |
| R03 域信任与治理边界 | C01, C04, C16 | I01, I16 | A08, A11 | M01 | partial | [system](system.md) |
| R04 全球传输与地址无关身份 | C06 | I01, I04 | A10 | M05 | partial | [network](network.md) |
| R05 发现、中继与局域网加速 | C06, C15 | I01, I15 | A02, A10 | M05 | design_candidate | [network](network.md) |
| R06 统一主体与可选别名 | C02, C12 | I02, I14 | A02, A03, A14 | M03 | partial | [personal](personal.md) |
| R07 多设备恢复与控制代次 | C02 | I02, I14 | A03, A13 | M03 | partial | [personal](personal.md) |
| R08 委托、用途与严格撤权 | C03, C04 | I03, I04 | A04, A15 | M02 | partial | [state](state.md) |
| R09 共享额度与资源计量 | C03, C08, C10 | I03, I08, I12 | A05, A06 | M02 | partial | [state](state.md) |
| R10 确定性多写入者协调 | C04, C05 | I04 | A05, A06, A07 | M02 | partial | [state](state.md) |
| R11 持久收件、待发箱与未知恢复 | C04, C05, C13 | I04, I05, I06 | A07, A23 | M02 | partial | [state](state.md) |
| R12 成员切换与退役 | C04, C06 | I01, I04, I16 | A08 | M02 | partial | [state](state.md) |
| R13 故障模型与 BFT 可插拔 | C01, C04 | I01, I04 | A11 | M07 | design_candidate | [network](network.md) |
| R14 有界历史、归档与去重 | C05 | I05, I06 | A09 | M02 | partial | [state](state.md) |
| R15 备份、防回滚与磁盘压力 | C05, C15 | I06, I15 | A09, A20 | M02 | design_candidate | [network](network.md) |
| R16 内容可用性与许可分离 | C07 | I07, I14 | A24 | M03 | design_candidate | [personal](personal.md) |
| R17 可积累的个人资产库 | C12, C08 | I07, I08, I14 | A03, A14, A24 | M03 | design_candidate | [personal](personal.md) |
| R18 物品、库存、资源与制作 | C08 | I08 | A05, A23 | M03 | partial | [personal](personal.md) |
| R19 原子交易与可选结算适配 | C08, C04 | I08, I09 | A05, A12 | M03 | design_candidate | [state](state.md) |
| R20 跨域唯一权利交接 | C08, C04, C05 | I09 | A12, A23 | M03 | partial | [state](state.md) |
| R21 社交、社区治理与关系 | C09 | I10 | A13, A14, A23 | M03 | design_candidate | [personal](personal.md) |
| R22 成熟 E2EE 与多设备群组 | C09, C02 | I02, I10 | A13 | M03 | design_candidate | [personal](personal.md) |
| R23 离线投递、屏蔽与托管迁移 | C09, C12 | I05, I10, I14 | A13, A14 | M03 | design_candidate | [personal](personal.md) |
| R24 共同创作、版本与发布 | C10, C07 | I11, I07 | A17, A23, A24 | M03 | design_candidate | [personal](personal.md) |
| R25 AI 委托、候选与任务生命周期 | C10, C03 | I03, I12 | A06, A15, A23 | M03 | partial | [personal](personal.md) |
| R26 沙箱、工具与现实副作用 | C10, C03 | I03, I12 | A15 | M03 | design_candidate | [personal](personal.md) |
| R27 开放算力与来源可核验性 | C10, C07 | I07, I12 | A15, A24 | M07 | design_candidate | [personal](personal.md) |
| R28 层级时空与长期世界表示 | C11 | I13 | A16, A17, A20 | M04 | design_candidate | [worlds](worlds.md) |
| R29 物理交互与区域责任迁移 | C11, C04 | I04, I13 | A05, A16 | M04 | design_candidate | [worlds](worlds.md) |
| R30 可扩展程序生成与编辑分层 | C11, C10 | I11, I13 | A17 | M04 | design_candidate | [worlds](worlds.md) |
| R31 容量、兴趣管理与背压 | C11, C06, C15 | I05, I13, I15 | A10, A18 | M04 | partial | [worlds](worlds.md) |
| R32 星港、社区与孪生三个参考实例 | C11, C09, C10, C08 | I08, I10, I12, I13 | A16, A22, A23 | M04 | design_candidate | [worlds](worlds.md) |
| R33 独立 SDK 与第三方客户端 | C13 | I04, I05, I14 | A01, A02, A22 | M03 | partial | [protocol](protocol.md) |
| R34 可替换门户与开放入口 | C14, C13 | I01, I04, I14 | A02, A22, A23 | M05 | design_candidate | [system](system.md) |
| R35 规则、存储、协议与体验独立演进 | C16 | I16, I06 | A01, A19 | M07 | partial | [delivery](delivery.md) |
| R36 停运、导出、分支与长期解释 | C16, C05, C12 | I14, I16 | A09, A19, A20 | M07 | design_candidate | [delivery](delivery.md) |
| R37 隐私、观测与用户控制 | C15, C12 | I14, I15 | A21 | M05 | design_candidate | [network](network.md) |
| R38 可复现构建、供应链与许可证 | C15, C16 | I15, I16 | A22 | M06 | partial | [delivery](delivery.md) |
| R39 仓库、贡献、规约与发布治理 | C16, C14 | I01, I16 | A19, A20, A22 | M06 | partial | [system](system.md) |
| R40 无障碍、多端与持续体验 | C13, C14 | I04, I05, I10, I13, I14 | A02, A21, A22 | M04 | design_candidate | [personal](personal.md) |

## 局部依据与限制

- R01 的[既有依据](../../../conformance/check_core_vector.py)支持的局部范围为既有核心剖面固定向量，未覆盖未来统一线协议。
- R03 的[既有依据](../../../docs/v0.6/decentralization.md)支持的局部范围为现有去中心化约束，未完成新域清单全部消息。
- R04 的[既有依据](../../../conformance/scenarios/check_paths.py)支持的局部范围为路径实验不能替代当前候选公网跨网络验收。
- R06 的[既有依据](../../../conformance/check_identity.py)支持的局部范围为身份状态转换实验，未覆盖完整个人服务连续性。
- R07 的[既有依据](../../../conformance/check_device_session.py)支持的局部范围为设备与工坊实验，不等于全部服务已集成。
- R08 的[既有依据](../domains/personal-service-contracts.md)支持的局部范围为既有授权顺序模型和契约，跨域统一执行仍待实现。
- R09 的[既有依据](../../../conformance/check_budget.py)支持的局部范围为本地共享池和多进程预算验证，未覆盖所有作业工具。
- R10 的[既有依据](../../../conformance/mesh/check_mesh_writers.py)支持的局部范围为MESH 三席多写入者实验仍有已声明活性边界。另有 [MESH-2S 三机摘要](../evidence/mesh-2s-three-host-20261220.json)，限当时的私网环境。
- R11 的[归档摘要](../evidence/mesh-lifecycle.json)支持的局部范围为历史本机生命周期与未知恢复证据，仅其源码和剖面范围。
- R12 的[既有依据](../../../conformance/mesh/check_mesh_dynamic_cli.py)支持的局部范围为固定可信候选集中的三席 2T 轮换，非开放成员机制。
- R14 的[既有依据](../../../docs/v0.6/frame-retention.md)支持的局部范围为旧帧剖面归档机制，不代表 MESH 长历史已集成。
- R18 的[既有依据](../../../conformance/check_items.py)支持的局部范围为物品状态机实验，尚非全部服务统一实现。
- R20 的[既有依据](../../../docs/v0.6/custody.md)支持的局部范围为旧 accept/reject 交接实验，与新源终局候选不能混用。
- R25 的[既有依据](../../../docs/v0.6/agent-budget.md)支持的局部范围为预算委托实验不等于完整调度及执行平台。
- R31 的[归档摘要](../evidence/mesh-scale-36.json)支持的局部范围为历史多域逻辑节点实验，不能推导单区人口或公网容量。
- R33 的[既有依据](../../history/lab/mesh-source-install.md)支持的局部范围为MESH 源码安装入口，不覆盖未来全部统一接口。
- R35 的[既有依据](../../../conformance/models/check_governance.py)支持的局部范围为既有治理模型，未验证未来统一运行时滚动升级。
- R38 的[归档摘要](../evidence/mesh-source-install.json)支持的局部范围为历史本机干净源码安装，未含所有目标平台及新设计模块。
- R39 的[既有依据](../../../docs/project/publication.md)支持的局部范围为已有代码许可和发布范围声明，文档及素材许可仍需独立界定。

- R20 的[源终局模型](../../../conformance/models/check_transfer_source_final_model.py)支持单事务诚实域的有限状态检查，不含证明验证、多跳或运行时集成。

## 调用与读取增量依据

- R01 的[候选依据](../../../specs/architecture/call-observation-1.schema.json)支持以下局部范围。逻辑结构 schema，不是线编码或密码证明。
- R01 的[候选依据](../../../specs/architecture/call-observation-1.json)支持以下局部范围。候选逻辑向量，引用均为测试标签。
- R08 的[候选依据](../../../conformance/models/check_read_permit_model.py)支持以下局部范围。单请求诚实授权与数据服务读取许可的有限模型，未集成运行时。
- R11 的[候选依据](../../../conformance/models/check_call_contract.py)支持以下局部范围。候选结果结构、证据回调和单调合并，不含源剖面证明验证。
- R33 的[候选依据](../../../wrp_runtime/call_contract.py)支持以下局部范围。可复用逻辑观察检查组件，尚未接入现有 SDK、门户或网络。

- R08 的[读取许可实现候选](../../../wrp_runtime/read_permit.py)绑定受众、设备、查询、快照、过滤器与资源预算。其[契约检查](../../../conformance/models/check_read_permit_contract.py)覆盖摘要绑定负例；两者都没有实现密码验证或接入生产授权路径。
- R11 的读取许可检查只验证逻辑范围绑定。持久许可日志、原子写入、崩溃后重放和交付回执仍未实现。
- R01 的[实验线解码器](../../../wrp_lab/wire.py)使用已支持的 cbor2 解码 API，并在有界输入后检查类型、深度和规范重编码。它只覆盖 trial-1 wire 边界，不能替代统一 WRP 编码规约。
- R38 的[项目配置](../../../pyproject.toml)将 cbor2、cryptography 与 JSON Schema 检查器列为可选测试依赖。依赖声明没有验证构建可复现性或供应链信任。
- R08 与 R11 的[读取响应日志候选](../../../wrp_runtime/read_permit_store.py)将已授权单页响应原子写入本地 SQLite，并在同一许可下拒绝改写为不同内容。[专门检查](../../../conformance/models/check_read_permit_store.py)覆盖提交后进程退出、失败写入回滚、并发竞争及持久数据篡改。该证据只适用于单服务节点的本地存储，不证明跨节点复制或多运营者持久性。
- R08 与 R11 的[跨节点响应证明候选](../../../wrp_runtime/read_permit_replica.py)使用 WRP-READ-RESPONSE-CERT-2 将固定响应记录摘要、规范化成员清单摘要及阈值共同绑定到 Ed25519 签名，再安装到单节点响应日志。[专门检查](../../../conformance/models/check_read_permit_replica.py)覆盖二取三证明、配置替换和降阈值重放拒绝、改写记录、重复签名、错误成员、伪造配置摘要、阈值不足、载荷不匹配和持久安装。它不排序授权事件、不复制历史、不选举成员，也不提供 BFT 保证。

- R11 与 R38 的[证书恢复增量](../runtime/response-proof-recovery.md)包含响应和证明的原子安装、旧日志迁移、重启后按固定成员配置重新核验，以及带原始字节日志的通用验证记录工具和确定性 SPDX 2.3 源码 SBOM。该增量仍限定单机持久存储与本地验收，SBOM 不构成锁定依赖、漏洞扫描或构建来源证明。

## Rust 工坊与通用代理

- R09、R25 有[共享委托本机记录](shared-agent-local-20261222.json)。三个回环副本验证共享额度、审批、撤权和迟到回执，尚未运行外部工具或模型。
- R10、R11 有[工坊三机记录](workshop-journal-physical-20261222.json)。同一工坊中并发制作、切主和原键查询由三台固定互信机器承担。客户端日志与同步在 Windows 上运行，限单服务。
- [历史摘要](../evidence/README.md)只摘录当时的部分观测。清单不依赖本机原始报告即可检查，完整验收仍需逐个场景验证。
