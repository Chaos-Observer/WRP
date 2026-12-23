# WRP 开发者手册

先读[分布式运行基线](current/first-distributed-design.md)，再按任务选择入口。工程以域为决定边界。身份、授权、资产、消息和世界状态由用户选择的节点维护。官方门户可以替换或关闭。

| 任务 | 契约与操作 | 对应实现 |
| --- | --- | --- |
| 体验和反馈 | [试用指南](../tools/release/preview-readme.md) · [报告格式](../specs/validation/trial-report-v1.json) | [原生启动器](../crates/wrp-node/src/bin/wrp-trial/) · [离线汇总](../tools/evidence/trial.py) |
| 运行一个节点或三个副本 | [运行手册](current/operations/node-guide.md) | [Rust 节点](../crates/wrp-node/) |
| 扩展一个模块 | [工程边界](current/architecture/modules.md) · [系统责任](current/architecture/system.md) · [实现组合与实例剖面](current/architecture/implementation-composition.md) | [模块到代码](current/architecture/module-index.md) |
| 实现兼容客户端 | [协议与状态](current/architecture/protocol.md) · [原操作恢复](current/runtime/client-recovery.md) | [机器规约](../specs/) · [一致性检查](../conformance/) |
| 接入个人服务 | [身份与资产库](current/architecture/personal.md) · [社交与消息](current/domains/social.md) | [账户](../crates/wrp-core/src/account.rs) · [社交](../crates/wrp-social/) |
| 处理物品和交易 | [资产交互](current/domains/assets.md) · [跨域终局](current/architecture/state.md) | [交接协调器](../crates/wrp-core/src/transfer.rs) |
| 运行 AI 共同创作 | [委托、额度与工具回执](current/domains/agents.md) | [代理](../crates/wrp-core/src/agent/) · [工坊](../crates/wrp-node/src/services/workshop/) |
| 创建区域或世界 | [时空、生成与内容](current/architecture/worlds.md) | [世界规则](../crates/wrp-world/) · [门户客户端](https://github.com/Chaos-Observer/WRP-Platform/tree/main/src/worlds) |
| 协调多个写入者 | [排序与故障](current/runtime/distributed-write-semantics-v1.md) · [成员变更提案](current/runtime/membership-transition-v1.md) | [复制](../crates/wrp-replication/) |
| 连接独立主机 | [发现、路由与撤销](current/architecture/network.md) · [真机验证](current/operations/real-machine-validation-and-observability-v1.md) | [多机测试](../tools/multihost/README.md) |
| 准备可分发版本 | [验收](current/acceptance.md) · [发布策略](current/release-design/README.md) · [打包](current/release-design/artifact-procedure.md) | [工具](../tools/) · [依赖矩阵](../specs/release/v1-design-plan.json) |

[可核对的架构清单](current/architecture/traceability.md)包含 16 个组件、16 个接口、40 项需求与 24 个验收场景。接口描述的是逻辑边界，线上互操作必须使用已选剖面的确切编码、版本和测试向量。

Python 源码只属于[验证层](../conformance/python/README.md)，供模型、向量和实验夹具使用。生产节点和世界服务属于 Rust 工作区。
