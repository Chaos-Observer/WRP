# WRP 工程与规范文档入口

这份索引是 WRP 当前首版的文档入口。标准、Framework、Runtime、Node 和 Platform 分属不同层次。账户、权限、资产、消息和世界状态由用户选择的域维护，官方门户只是可替换客户端。

## 首版核心文档

| 主题 | 文档 |
| --- | --- |
| 首版完成度、发布门槛和缺口 | [首版发布梳理](current/architecture/first-release-readiness.md) |
| 非公网能力验收矩阵 | [非公网能力矩阵](current/architecture/nonpublic-readiness.md) |
| 模块与 crate 边界 | [工作区边界](current/architecture/workspace-boundaries.md)、[模块边界策略](current/architecture/module-boundary-policy.md) |
| 模块契约与角色 | [模块功能与契约](current/architecture/module-functions.md)、[模块状态](current/architecture/module-status.md) |
| 标准体系与版本演进 | [WRP 1.0 基线标准](../specs/standards/WRP-1.0-baseline.md)、[发布设计](../specs/release/v1-design-plan.json) |
| 账户、设备和权限 | [账户授权边界](current/architecture/account-authorization.md)、[身份规范](../specs/identity/) |
| 分布式写入与成员变更 | [分布式写入语义](current/runtime/distributed-write-semantics-v1.md)、[成员变更](current/runtime/membership-transition-v1.md) |
| 世界、区域和跨世界 | [世界架构](current/architecture/worlds.md)、[网络架构](current/architecture/network.md) |
| 发布与验收 | [双仓检查与包核对](current/architecture/first-release-verification.md)、 [首版验收](current/acceptance.md)、[发布过程](current/release-design/artifact-procedure.md) |
| 全量工程审查 | [仓库审查与整理记录](current/architecture/repository-audit-20261225.md) |

## 工程实现

- `crates/wrp-framework` 提供无副作用的模块目录、角色契约、装配计划和演进检查。
- `crates/wrp-node/src/runtime` 提供节点本地 Runtime，包括输入、效果、活动、迁移、故障恢复和生命周期。
- `crates/wrp-protocol`、`wrp-transport-quic` 和 `wrp-replication` 提供线协议、连接和复制参考实现。
- `crates/wrp-core`、`wrp-world`、`wrp-social`、`wrp-im` 和 `wrp-store` 提供账户、世界、社交、消息和持久化边界。
- `WRP-Platform` 提供可替换 Web 门户、运行工作台、3D 世界客户端和创作入口。

## 验证命令

在 WRP 仓库根目录执行模块、标准和契约检查。

```powershell
python tools/verify_module_boundaries.py
python tools/verify_module_contracts.py
python tools/verify_standard_baseline.py
```

在安装 Rust 1.89 后执行完整 Rust 工作区测试。

```powershell
cargo +1.89.0 test --workspace --all-targets --locked
```

Web 门户的测试、构建、清单和静态发布检查在 `WRP-Platform` 仓库执行。

```powershell
pnpm check
```

## 发布声明

当前版本可以作为小范围受控技术预览分发。它不应被描述为全球生产平台，除非同时提供独立运营者、公网 IPv6/QUIC、跨域信任、端到端加密审计、签名包来源和长期运行数据。任何示例世界的视觉状态都不能代替 WRP DomainInstance 的签名回执。
