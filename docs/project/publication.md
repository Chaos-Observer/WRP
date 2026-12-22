# WRP 发布计划与仓库决策

[首版分布式设计基线](first-distributed-design.md) · [设计与实测缺口](design-review.md)。当前暂停分发，旧单机包仅供内部回归。

目标读者是协议实现者、节点运营者和世界作者。第一份可供外部评审的版本建议命名为 spec-v0.6-draft.1。该名称是计划，尚未打标签。架构稿 v1.1、实验剖面 v0.6、Rust 指标实验 0.1.0 与世界内容版本独立管理。

| 交付物 | 给使用者的承诺 | 首批可交付范围 | 发布前还要补齐 |
| --- | --- | --- | --- |
| 协议 | 独立实现可以构造和核验同一消息 | [核心消息](../v0.6/core-profile.md)、[向量](../../specs/v0.6) | 字段注册表、[单次制作会话](../v0.6/craft-session.md)之外的业务流集成、[身份检查点](../v0.6/identity-checkpoint.md)的多权威互认、扩展兼容性 |
| 规约与兼容测试 | 每个能力有前提、错误、恢复和证据 | [物品](../v0.6/asset-interaction.md)、[接管](../v0.6/authority-recovery.md)、[一致性脚本](../../conformance) | 公布逐项适用的测试编号、版本与未覆盖项 |
| 运行框架 | 开发者可接入自己的世界和存储 | [分段归档](../../wrp/segments.py)、[分块归档](../../wrp/chunks.py)、[见证日志](../../wrp/witness.py)、[共享预算](../../wrp/budget.py)、[区域额度](../../wrp/escrow.py)、[Python 实验](../../wrp_lab/README.md)、[Node.js 制作域](../../conformance/node/craft_node.mjs) | 稳定配置接口、独立运行及自动恢复 |
| SDK 和 CLI | 世界作者可以使用稳定库和诊断命令 | [个人工坊 0.1.0a1](workshop.md) 提供本地 Python API、CLI 和 wheel 构建 | 独立消费者工程、能力发现、兼容声明、发布包复测 |
| 代表实例 | 能复现各层的实际约束 | 下表四项 | 独立打包、数据许可、可重复演示 |
| 官网与贡献入口 | 一处找到规范、版本、源代码和证据 | [首页](../../README.md)、[贡献指引](../../CONTRIBUTING.md) | 域名、HTTPS、版本归档、发布签名及负责方 |

## 验证材料与代表实例

[能力与验证范围](capabilities.md)按协议能力列出证据。实例与测试套件随草案提供，实例的功能数量不作为协议成熟度指标。

| 实例 | 面向谁 | 可复核行为 | 限制 |
| --- | --- | --- | --- |
| [舱板工坊](../v0.6/craft-recovery.md) | SDK 开发者 | 三份材料生成一块舱板，重复提交、撤权与崩溃恢复 | [可安装工坊](workshop.md)使用本地身份和固定配方，签名实验另用测试身份 |
| [副本恢复](../v0.6/peer-recovery.md) | 节点运营者 | 两个成员直连，第三个成员验签后重放 | 固定成员，另有[自动接管实验](../v0.6/orbit-handoff.md) |
| [雾岬港与轨道城](../../wrp_lab/harbor.md) | 个人与创作者 | 双端试航、观察授予写入权和 WebGL 场景 | 3D 姿态和物品权威尚未集成 |
| [河流共创](../history/proposals/WRP-跨世界共创案例-v0.3.md) | 研究者、社区与 AI 开发者 | 计划将观测、模拟和公共展示分域运行 | 设计案例，尚不能运行 |

## 仓库边界与合并方式

沿用 [Chaos-Observer/WRP](https://github.com/Chaos-Observer/WRP) 与提交历史。新版以 specs、conformance、wrp_lab 和版本化 docs 为主，独立实验放在 experiments。旧组件按[审查表](../history/reviews/legacy-review.md)选取。

- 协议、规约、向量和最小实例在一个变更中评审。SDK、节点二进制和规范使用独立标签、变更记录与兼容表。首个节点版本只承诺已验证的剖面。
- 一种实现只有在维护团队、权限、依赖或发版节奏独立，且能通过版本化测试包与主库对接时才拆仓。独立运营产品、私有部署和生产密钥与公共仓库分离。官网文档初期从仓库生成。URM 保持独立依赖。
- 现有仓库基线为 [2fcc4ad](https://github.com/Chaos-Observer/WRP/commit/2fcc4ad060b4a4d8ca2b7d904a27db1be89bfec3)。整合补丁应在干净分支先做 git apply --check，再检查新版验证和独立 Rust 指标实验。保留旧分支历史，不用强制推送。
- 发布草案附来源提交、适用剖面、测试环境、失败反例、已知限制、依赖与许可。稳定版需要外部独立实现、密钥恢复与撤权、无指定提案者接管、迁移和安全审查证据。回撤发布保留原始制品和勘误。

## 恢复能力的评审工件

[C2 归档接续评审](../history/reviews/archive-sync-review.md)对应 artifacts/continuity，含三机结果及可选 QUIC 实验。

[O1-RC1 回执评审](../history/reviews/receipts-review.md)对应 artifacts/o1-receipts，含独立签名样例和本地离线包。

[O1 有序资源流评审](../history/reviews/ordered-review.md)对应 artifacts/o1，包含独立业务格式和签名向量，在 W3-G1 上验证历史关闭、换写者和余额守恒。原有自由操作号及 E1 数据表保持不变。

[W3-G1 活动投票保护评审](../history/reviews/active-guard-review.md)对应 artifacts/w3-guard。新建见证可用独立保护记录核对本地日志。包含故障复核与离线只读工具，保护库的可信持久性由部署方保证。

[W3-C1 控制容量评审](../history/reviews/control-capacity-review.md)对应 artifacts/w3-capacity。使用独立本地存储模式及固定向量，含 Python 认证接纳和 Node.js 轨迹复算。逻辑配额仍需部署侧磁盘与多机可用性验证。

[W3-R1 保留与回收评审](../history/reviews/retention-review.md)对应 artifacts/w3-retention。新增本地存储策略，仅支持新建保留库。相同版本号的实验 wheel 以各目录的 SHA256SUMS 区分。

[W3 分块恢复评审](../history/reviews/chunks-review.md)记录分块库存、进程中断续传、超过单帧大小的业务状态及独立复算。工件位于 artifacts/w3。该版本的基础归档没有垃圾回收，IPv6 传输仅通过本机回环验证。


[W2 安全恢复评审](../history/reviews/segment-safety-review.md)记录独立封存锚点、容量准入及安装过程的中断验证。评审包放在 artifacts/w2-safety，早期工件保留。尚未打标签或对外发布。

## 授权范围

本版 WRP 自有代码采用 [Apache License 2.0](../../LICENSE)，SPDX 标识为 Apache-2.0。范围包括自有运行实现、实验代码、工具、测试脚本、示例程序和自有前端代码。再分发时随附许可正文，保留适用的版权、署名和 NOTICE 信息，修改过的文件按许可标记变更。

旧 Rust 工作区的历史版本保留原 Apache-2.0 OR MIT 声明。引入指标代码时选用其 Apache-2.0 选项。[Three.js](../../wrp_lab/orbit/vendor/LICENSE) 继续适用自己的许可。外部依赖与单独授权的作品按各自条款处理。规范正文、独立测试数据、美术素材及商标未随本次代码许可决定重新授权。

## 官网

初期可通过公开仓库的 GitHub Pages 发布静态文档，无需先购域名。自定义域名优先比较 wrpshare.com、wrpshare.online 和 wrp-share.online，按首年费用加四次续费核算五年成本，排除高价溢价域名。上线前核实注册资格、续费和名称冲突。主页展示实例，/spec 提供版本、勘误与摘要，/docs 放 SDK 和操作指南，/community 链接贡献与治理。用户上传的脚本须在隔离源执行。域名负责发现与分发，协议仍依赖独立的可信签名根。
