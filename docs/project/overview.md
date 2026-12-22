# WRP 项目总览与交付清单

WRP 的主实现是 [Rust 工作区](../../Cargo.toml)。[文档索引](../README.md)按任务导航，[模块映射](architecture/module-index.md)列出每项职责的实现与验证边界。[交付与验收记录](current-acceptance.md)保存按时间归档的进展。

[首版分布式设计基线](first-distributed-design.md) · [设计与实测缺口](design-review.md)。[Link 预发布](link-field-trial.md)供小范围互联验证。完整分布式首版仍有待验收项。

[完整工程设计与首版验收交接包](release-design/README.md)包含账户/资产/消息/AI/世界的跨模块接口、全球部署、故障语义、长期运行、版本演进和多层验证门槛。与已有 profile 冲突时保留历史实验含义，采用明确的新候选版本，禁止混合不同终局证明。需求、依赖与当前状态可读 [机器清单](../../specs/release/v1-design-plan.json)。

[全项目集中设计进度与边界](../history/20261221/release-design-progress-20261221.md)记录新增内容、结构验证和仍未满足的实现/网络证据。

**受控 alpha 的验证有明确范围。** [固定成员三机服务](replica-physical-20261222.json)与[协作工坊](architecture/workshop-journal-physical-20261222.json)有私网 QUIC 记录。Link 使用临时身份和独立选路。门户不参与业务定序。v0.6、FW1 与 Python 工坊保留各自的实验约束。

## 从哪里开始

| 你要解决的问题 | 入口 | 证据与边界 |
| --- | --- | --- |
| 节点如何互相理解 | [核心消息](../v0.6/core-profile.md) · [向量目录](../../specs/v0.6) | Python 和 Node.js 有交叉验证。每个实现仍需声明采用的能力和版本 |
| 写入者如何协调 | [交互研究](worlds/interaction-study.md) · [行为与证据矩阵](capabilities.md) | 冲突操作按帧裁决。区域并行取决于共享约束，不能从测试人数推算世界容量 |
| 见证崩溃后怎样继续 | [接管](../v0.6/authority-recovery.md) · [历史追赶](../v0.6/frame-catchup.md) · [归档成本](../v0.6/frame-cost.md) | 有进程和历史三机实验。服务长期切换、跨机独立密钥托管待验收 |
| 独立开发者如何使用 | [Rust 节点](../../crates/wrp-node/README.md) · [原生工坊](architecture/workshop-service.md) · [Python 参考工坊](workshop.md) | 先跑 Rust 工作区与互操作向量。Python 的运行和合规检查另有依赖 |
| 身份、资产与 AI 怎样组合 | [联邦候选规约](../v0.6/federated-worlds.md) · [星港](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/live/port.md) | 两个世界、三个账户、每世界 20 帧。资产迁移在单一信任域，签名导出只覆盖采集 |
| 怎样接入系统 | [平台概览](https://github.com/Chaos-Observer/WRP-Platform/blob/main/README.md) · [Web 产品](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/web-product.md) | 星港验证交互，Live 验证节点故障，回放和监控用于观察历史。社交与创作者平台仍有独立交付任务 |
| 怎么复核与发布 | [联合验证](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/verification.md) · [发布规则](publication.md) · [历史审查](../history/reviews/legacy-review.md) | 以提交、依赖锁、运行配置和输入摘要复核。发布包单独声明所含功能 |

## 仓库组织

保留 WRP 与 WRP-Platform 两个边界。WRP 是全球去中心化运行系统。身份、社交、通信、资产、AI、世界与节点治理全部属于分布式系统。WRP-Platform 仅是可替换的官方门户，提供交互界面、展示、发现和访问适配。任何实现都可以直接接入。参见[去中心化运行边界](../v0.6/decentralization.md)。本地双仓库验证按两边的版本记录复验。

旧平台记录中的 reviewed_revision 只标识历史审查对象。发布前分别核对两个仓库的提交、许可与向量摘要。历史验证不能直接赋予新构建。

## 交付顺序与退出条件

| 顺序 | 工作与负责人范围 | 怎样才算完成 |
| --- | --- | --- |
| 1 · 评审基线 | WRP 冻结运行契约，门户独立记录兼容范围 | 有可取回的版本、依赖锁、兼容矩阵和 CI。空白机器可按文档复验，明确规范、测试数据和第三方授权 |
| 2 · 运行库边界 | 核心提取星港正在使用的签名、投票、封存和恢复接口 | 运行节点只依赖发行包和公开接口，离开 conformance 目录仍可从空库启动、崩溃恢复和导出 |
| 3 · 跨域信任 | 核心定义交接与撤销向量，独立节点分别保管签发权 | A 锁定、B 入库、A 确认均有可验证证明。重复、乱序、掉电、换钥和回滚时同一物品最多一份可用。第三方能独立复算 |
| 4 · 持续运行 | 核心与运维验证多数接管和升级 | 节点独立保管密钥，整机断电、旧主回归、滚动升级、磁盘耗尽和长时分区都不丢已确认写入。记录恢复时间与资源增长 |
| 5 · 全球网络与容量 | 网络适配和测量 | 两个运营商实测 IPv6、双栈、NAT、中继、路径变更。报告硬件、实体密度、写入冲突率、帧预算、延迟分位数、带宽和退化策略 |
| 6 · 个人服务 | 分布式身份、社交、社区和即时通讯 | 跨设备登录恢复、权限撤回、私信与群组、离线补投、拉黑、举报和数据导出均有跨服务测试 |
| 7 · 创作与代理 | 代理节点、创作节点和 SDK | 世界包版本、来源、协作审阅、授权、模型插件、预算与隐私隔离可验证。代理停机或撤销后不能继续动用用户资源 |
| 8 · 代表性实现 | 3D 世界、仿真与非游戏场景 | 行星分块、边界交接、兴趣订阅与异构设备复现。至少一个非游戏实现复用同一套协议和运行库 |
| 9 · 公布与运营 | 文档、站点与治理 | 发布兼容声明、勘误、升级和弃用窗口、支持边界、安全响应及回退演练记录。域名与公开发布另行决策 |

阶段 1 与 2 可以并行。跨域资产依赖身份和见证信任，不能用 UI 数量代替。社交、内容和 3D 可用固定接口先做本地验证。跨运营商和长时间运行必须积累真实观测，短时回归无法替代。
