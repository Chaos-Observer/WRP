# Rust 工作区与逻辑模块边界

WRP 有 27 个逻辑协议模块，但当前 Rust workspace 有 12 个 crate。两者没有一一对应关系。逻辑模块说明标准责任和互操作边界，crate 说明代码依赖、编译和发布边界。把每个逻辑模块机械拆成独立 crate 会制造循环依赖风险、版本负担和大量胶水接口。

每个逻辑模块必须有清楚的代码路径和状态证据。等它有稳定 API、独立安全边界、独立替换价值或第三方实现需求时，再决定拆成 crate。

## 当前 workspace

| Crate | 责任 | 代表模块 | 可依赖边界 |
| --- | --- | --- | --- |
| `wrp-core` | 纯确定性领域类型与状态转换 | Account、Authorization 原语、Asset、Things、Compute、Agent、Arbitration、Vault | 不依赖网络、存储和 Runtime |
| `wrp-protocol` | 传输无关的线协议、身份通告、互操作和成员证明 | Protocol、Identity、Domain、Connection、Evolution | 不持有服务端业务状态 |
| `wrp-framework` | 角色契约、模板组合、工作流和本地模块生命周期抽象 | Framework 与 Runtime composition | 纯本地计划，不启动网络服务 |
| `wrp-replication` | 领域应用接入复制组、检查点、成员变更和恢复 | Replication、State、Event、Account、Asset、Community、Compute | 当前主要是 crash-fault 复制，不能当作 Byzantine 协议 |
| `wrp-node` | 参考节点可执行程序、服务端、SDK 客户端和本地 Runtime | Node、Runtime、IO、Ops、SDK、Connection adapters | 编排其他 crate，不决定通用标准语义 |
| `wrp-transport-quic` | QUIC、TLS 身份绑定、路径迁移 | Security transport、Connection | 不隐含账户和业务授权 |
| `wrp-store` | 通用本地日志、效果队列和维护适配器 | Store、Event adapters | 单机本地持久化，不声明自己具备共识 |
| `wrp-world` | Helios、Alpine、运动、区域接缝和世界状态 | World、Interaction | 世界规则域内有效，不定义全网时钟 |
| `wrp-world-store` | 世界参考实例的本地 SQLite 存储 | World store adapter | 运营者本地格式，尚非通用跨语言 schema |
| `wrp-social` | 同意、社区、审核、内容引用和视图模型 | Social、IM envelope integration | 模型本身不实现完整端到端加密 |
| `wrp-social-store` | 社交域的本地持久化适配 | Social store adapter | 不提供复制或联邦 |
| `wrp-im` | MLS 绑定与设备密钥备份 profile | IM | 现有备份 profile 是 experimental，需要独立安全审查 |

`wrp-framework` 已成为 workspace crate，并由 `wrp-node` 使用。它读取仓库内受审的候选模块契约，生成部署组合计划和调用门槛。`wrp-node/src/runtime/assembly.rs` 将实际服务注册与候选角色关联，但该映射主要用于验证和展示。Node 的服务启动仍由类型化代码显式装配，尚未成为可替换插件运行时。Runtime 的实现位于 `wrp-node/src/runtime/`，当前没有单独的 `wrp-runtime` crate。

## 分层映射

```text
WRP Standard profiles and vectors
             ↓ implemented by
wrp-protocol + wrp-core + wrp-framework
             ↓ assembled inside
wrp-node Runtime + storage + transport adapters
             ↓ hosts multiple independent
DomainInstance / ReplicaGroup
             ↑ accessed through
SDK, Web, desktop, mobile, 3D client or other portal
```

`WRP-Platform` 是独立的门户应用和 Web 客户端工程，不是 WRP 的中心授权点。门户关闭或替换后，用户仍应能从其他客户端验证身份、连接自己选择的域并查询原始操作结果。

## 为什么只看到少数模块文件夹

很多模块目前是 `wrp-core`、`wrp-protocol`、`wrp-replication` 和 `wrp-node` 内的文件或子模块。例如 `Account` 在 `wrp-core/src/account.rs`，协议互操作在 `wrp-protocol/src/interop.rs`，社区状态在 `wrp-social/src/community.rs`。模块目录没有按 27 个逻辑名字全部复制出来。这样做可以保持分层依赖，避免模块之间用文件夹名称制造假隔离。

查看每个逻辑模块的源码路径与现有映射，应使用 [module-map-v1.json](../../../specs/architecture/module-map-v1.json)。它同时列出契约、依赖、系统责任、发布要求和已有测试入口。`module-contracts-v2-candidate.json` 覆盖 27 个目录条目、55 个角色和 151 个候选操作。生成追踪表中有 167 组角色与操作，其中 16 组仍未定位实现或运行验收。其余测试链接也不能解释为所有业务行为已完成。候选逻辑操作更不是 151 个已稳定或已部署的 wire 端点。

## crate 拆分触发条件

完整的模块所有权、公开 facade、层级依赖和拆分规则见[模块边界与演进策略](module-boundary-policy.md)及机器可读的[module-boundaries-v1.json](../../../specs/architecture/module-boundaries-v1.json)。运行 `python tools/verify_module_boundaries.py` 可以检查 27 个逻辑模块是否都有唯一主要所有者、参与 crate 和公开 facade。这个检查解决的是边界可追踪性，不会把模块自动变成独立服务，也不会把当前候选契约提升为已完成实现。

当某模块同时满足以下条件时再拆出独立 crate。

- 有独立于参考 Node 的稳定公共 API
- 有独立的 profile 版本和一致性向量
- crate 的信任或安全边界与当前宿主不同
- 由独立维护者或多个实现复用
- 依赖图可以保持单向且不会复制同一套核心类型
- 单独发布能明确升级和漏洞响应策略

## 发布标记解释

模块映射中的 `physical` 表示存在至少一条归档三机试验引用，`local` 表示没有三机引用。两者不是代码完成等级，也不表示三机试验覆盖该模块全部角色、操作或当前版本。逐项源码、测试与三机范围分别查看模块索引。每项发布能力还要报告设计状态、实现状态、测试证据级别、部署范围和开放风险。当前模块状态与真实边界见 [module-status.md](module-status.md) 和 [account-authorization.md](account-authorization.md)。
