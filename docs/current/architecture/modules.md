# 模块与源码导航

WRP 用 27 个逻辑模块表达责任边界。当前 Rust 主工作区有 10 个 crate。一个模块可以跨越多个 crate，只有部署隔离、信任边界或版本节奏独立时才需要拆分进程或仓库。

| 责任 | 逻辑模块 | 实现入口 |
| --- | --- | --- |
| 接入与协议 | Protocol、Security、IO、Connection、Identity | [协议](../../../crates/wrp-protocol/)、[QUIC](../../../crates/wrp-transport-quic/)、[端点](../../../crates/wrp-node/src/connection/) |
| 决定与恢复 | Domain、State、Authorization、Event、Store、Replication、Runtime | [核心状态机](../../../crates/wrp-core/)、[存储](../../../crates/wrp-store/)、[复制](../../../crates/wrp-replication/)、[运行组](../../../crates/wrp-node/src/runtime/) |
| 资源与计算 | Content、Compute、Asset、Things | [物品](../../../crates/wrp-core/src/asset_instance.rs)、[资产客户端](../../../crates/wrp-node/src/clients/)、[计算实验](../../../experiments/wrp-link/) |
| 应用 | Interaction、Social、IM、Agent、Arbitration、World | [社交](../../../crates/wrp-social/)、[社交存储](../../../crates/wrp-social-store/)、[世界](../../../crates/wrp-world/)、[世界存储](../../../crates/wrp-world-store/)、[代理](../../../crates/wrp-core/src/agent/) |
| 接入与演进 | Vault、SDK、Ops、Evolution、Examples | [个人索引](../../../crates/wrp-core/src/vault.rs)、[节点](../../../crates/wrp-node/)、[多机验证](../../../tools/multihost/)、[实例](worlds.md) |

## 变更入口

- 新增状态动作时，先明确[冲突顺序、原操作键和恢复规则](state.md)。确定性逻辑放在领域 crate，持久化、认证和网络留在适配器。
- 修改消息时，同时更新[机器规约](../../../specs/)、[独立向量](../../../conformance/)和[协议边界](protocol.md)。只改变页面或输入方式时在独立门户仓库处理。
- 添加服务时，在 [wrp-node](../../../crates/wrp-node/README.md) 中分离命令行、客户端、服务与运行组。用同一场景验证直接客户端、门户退出和故障恢复。
- 新测试按职责进入 [conformance](../../../conformance/README.md) 或 [tools](../../../tools/README.md)。发布数据只允许使用去除私密信息的[验证记录](../../../specs/validation/)。
- 调整职责先改[模块清单](../../../specs/architecture/module-map-v1.json)，运行 `python tools/verify_module_map.py --write`。变更架构清单时另运行 `python tools/verify_architecture.py --write`。

## 能力与证据

[模块索引](module-index.md)列出每项能力的源码、责任人、依赖、验证范围和下一项验收。[追踪表](traceability.md)将具体架构决策、场景和要求关联起来。两份索引由机器清单生成。仲裁仍处于设计阶段，完整 I/O 适配和长期版本演进尚需统一。一个模块的某项三机检查通过只支持对应场景。

模块怎样组合成可运行实例见[实现组合与实例剖面](implementation-composition.md)。其中的 Rust 组合是当前首版实现边界，Python 代码集中在 `conformance/python/`，只承担模型预言、协议向量和实验夹具。它不提供生产节点运行时。
