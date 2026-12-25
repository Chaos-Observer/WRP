# WRP 工程全量审查与整理记录

审查时间为 2026-12-25。审查范围包括 `WRP`、`WRP-Platform`、本地受控预览目录、隔离 Rust 验证工作区、文档入口、机器契约、验证工具和可重建缓存。

## 审查结论

当前工程已经形成清晰的双仓库边界。

- `WRP` 是标准、规约、Rust 参考运行时、复制适配器、节点程序、验证工具和发布定义的主仓库。
- `WRP-Platform` 是可替换的 Web 门户、3D 客户端、运行工作台和浏览器验证工程。
- 门户不持有域权威、账户私钥、资产铸造权或世界状态决定权。
- 27 个逻辑模块由 12 个 Rust crate 分层承载，模块与 crate 不做机械一一对应。
- 当前两个 Git 工作区都干净，并且分支与远程同步。
- 当前发布目录只保留 `0.1.0-alpha.13` 受控预览。

当前版本仍然是受控技术预览。它适合小范围分发、单机多进程验证、私有网络实验和浏览器验收，不应描述为全球公网生产平台。

## 仓库边界

### WRP

| 路径 | 责任 | 发布地位 |
| --- | --- | --- |
| `crates/wrp-core` | 确定性身份、账户、授权、资产、Agent、仲裁和状态原语 | Rust 核心库 |
| `crates/wrp-protocol` | 线协议、身份文档、证明、互操作和演进 profile | 规范参考实现 |
| `crates/wrp-framework` | 角色契约、模块目录、组合计划和生命周期抽象 | 本地 Framework |
| `crates/wrp-replication` | OpenRaft 应用、检查点、恢复和复制适配器 | crash-fault 参考适配器 |
| `crates/wrp-node` | 节点、服务、客户端、Runtime 和可执行程序 | 参考 Node |
| `crates/wrp-transport-quic` | QUIC、TLS、证书 pin 和路径适配 | 传输适配器 |
| `crates/wrp-store` | 本地日志、效果队列和存储生命周期 | 本地存储适配器 |
| `crates/wrp-world` | Helios、Alpine、交互、区域和世界规则 | 参考世界规则 |
| `crates/wrp-world-store` | 世界 SQLite 适配器 | 运营者本地格式 |
| `crates/wrp-social` | 社交状态、同意、房间、内容和 IM envelope 边界 | 社交核心 |
| `crates/wrp-social-store` | 社交 journal 和 checkpoint | 社交本地存储 |
| `crates/wrp-im` | MLS 绑定、设备密钥和备份 profile | experimental |
| `specs` | 规范、schema、向量、发布矩阵和验证记录 | 规范事实源 |
| `docs/current` | 当前设计、运行手册和发布边界 | 当前文档事实源 |
| `tools` | 结构检查、conformance、发布和多机验证工具 | 验证工具 |
| `experiments` | WRP-Link 和离线实验 | 非生产实验 |

### WRP-Platform

| 路径 | 责任 |
| --- | --- |
| `src/shell` | 导航、目录、账户入口和平台布局 |
| `src/platform` | 节点、域、角色、能力和活动工作台 |
| `src/worlds` | Helios、Alpine、Pelagos 和 Orionis 客户端 |
| `src/content` | 内容清单、生成器和创作入口 |
| `src/protocol` | 浏览器侧 schema、恢复和 companion 边界 |
| `src/social` | 社交和消息体验适配 |
| `src/assets` | 账户资产和持仓视图 |
| `tests` | Vitest、Playwright、集成和 portal independence 验证 |
| `tools` | 静态站点、发布清单、下载和验证工具 |
| `deploy` | `openwrp.space` 的托管配置 |
| `labs` | 隔离的观察和回放实验，不进入 Web 构建 |

## 逻辑模块整理

WRP 当前有 27 个逻辑模块。它们由 Framework 契约描述，再由多个 crate 组合实现。

| 模块组 | 模块 |
| --- | --- |
| 基础协议 | Protocol、Security、IO、Connection、Evolution |
| 身份与权限 | Identity、Domain、Authorization、Vault |
| 状态与运行 | State、Event、Store、Replication、Runtime、Ops |
| 计算与内容 | Content、Compute、Agent、SDK |
| 资产与事物 | Asset、Things、Interaction |
| 社交与通信 | Social、IM、Arbitration |
| 世界与实例 | World、Examples |

详细源码映射继续由 [`module-map-v1.json`](../../../specs/architecture/module-map-v1.json) 维护。模块状态和候选操作继续由 [`module-status.md`](module-status.md) 和 [`module-functions.md`](module-functions.md) 维护。这里不再复制一份容易过期的模块清单。

## 文档治理

文档按四个层次保留。

1. `specs` 保存规范、schema、向量和机器可读发布门槛。
2. `docs/current` 保存当前架构、运行、域模型和操作手册。
3. `README` 文件只提供入口、边界和最短运行路径。
4. `experiments` 和验证记录保存实验范围，不得被引用为稳定协议能力。

仓库内没有继续维护一套旧版文档目录。历史验证记录只保留在 `specs/validation`，并且每条记录必须写明时间、代码版本、传输范围、成员范围和未覆盖条件。

## 已执行的整理

本次只删除可重建或明确失效的内容。

- 删除 WRP 根目录和工具目录中的 Python `__pycache__`。
- 删除 WRP `.pytest_cache`。
- 删除 Platform `reports` 和 `test-results` 临时输出。
- 删除隔离 Rust 工作区的 `target` 构建缓存。隔离源码、Cargo 清单和锁文件保留。
- 删除 `WRP-Pilot-Release` 中 alpha.1、alpha.10、失败构建、`distribute` 和 `rc2` 残留。
- 保留 `WRP-Pilot-Release/0.1.0-alpha.13` 的完整受控预览，因为它仍是当前可审计发布工件。
- 保留 `.venv`、`node_modules`、`dist`、`artifacts` 和当前预览包，便于后续验证和分发。
- 未修改主工作区中的加密或非 UTF-8 文件。

## 当前验证基线

### WRP

```text
module boundaries       27 modules, 12 crates, 6 split triggers
structural traceability 27 catalog entries, 12 workspace members + Link
architecture            16 components, 16 interfaces, 16 decisions
module contracts        55 roles, 151 candidate operations, 134 dependencies
standard baseline       23 profiles, 27 modules, 9 release gates
Python test suite       212 passed, 377 subtests passed
```

### WRP-Platform

```text
Vitest                  26 files, 190 tests passed
Vite build              passed
release manifest        53 static files
dist verification       13 routes, 29 hashed assets
browser acceptance      19 passed
```

### Rust 边界

`wrp-node` 和 `wrp-replication` 的 Cargo 检查与控制迁移定向测试在解码后的隔离工作区通过。主 WRP workspace 仍不能直接完成完整 Cargo 构建，因为 `crates/wrp-im/Cargo.toml` 在当前工作区视图中不是标准 UTF-8 文本。这个限制已在发布材料中显式记录，不能将隔离结果写成主 workspace 完整构建结果。

## 发布工件审计

当前保留的 `0.1.0-alpha.13` 是受控预览，不是生产发布。

- Web 包版本为 alpha.13。
- 原生包仍标记为 alpha.11 的已检查载荷。
- 工件未签名。
- 包内记录的源提交早于当前 WRP 最新提交。
- 因此该包应被视为历史可审计预览，不能直接代表当前源码的完整重建结果。

下一次正式分发前必须重新构建 alpha.14 或更高版本，并同时更新 Web、native、源提交、SBOM、SHA-256 清单和验证报告。不能只替换 `verification.json` 中的提交号。

## 未完成能力

以下项目仍然是发布阻塞项或局部实现项。

- 真实 QUIC/TLS 会话安装到账户目录和角色目录
- 复制组自动注入 durable checkpoint
- 控制迁移接入真实 OpenRaft host runner
- 动态成员、撤销、替换和节点传输
- 账户关闭、恢复和迁移失败恢复的端到端流程
- IM MLS pending outbox 的 crash-safe 持久化和独立审计
- Agent 的 OS 级 sandbox 和委托撤销
- 统一备份、冷恢复和在线迁移
- DomainInstance 权威接入两个完整 3D 世界
- Platform 对真实账户、资产、IM、社交和世界服务的完整连接
- 第二套独立 wire 实现
- 公网 IPv6、全球独立运营者互信和零配置全球中继
- 生产密钥托管、签名发布、SBOM 签名和可复现构建
- 法律、隐私、治理和生产安全审查

## 后续顺序

### P0

1. 解决 `wrp-im/Cargo.toml` 的受控解码和主 workspace 构建链路。
2. 重新构建一套与当前两个仓库提交完全一致的 alpha.14 受控预览。
3. 将账户服务和角色服务接入真实 QUIC session binding。
4. 将复制 host 的 durable checkpoint 自动注入账户和控制迁移服务。

### P1

1. 完成控制迁移 OpenRaft host adapter。
2. 增加账户关闭、恢复、迁移失败和冷恢复的跨进程演练。
3. 完成 IM pending outbox crash recovery。
4. 增加 Python 或其他语言的 wire-level conformance 实现。
5. 将至少两个示例世界接入真实 DomainInstance 权威状态。

### P2

1. 进行真实三机 IPv6/QUIC 测量。
2. 引入中继、地址迁移和零配置路径的独立运营者测试。
3. 完成生产密钥、SBOM、签名、回滚和安全响应流程。
4. 进行独立的 MLS/E2EE、隐私和治理审查。

## 可复核入口

- [WRP 文档入口](../README.md)
- [模块状态](module-status.md)
- [工作区边界](workspace-boundaries.md)
- [非公网 readiness](nonpublic-readiness.md)
- [发布流程](../release-design/artifact-procedure.md)
- [机器可读审计记录](../../../specs/validation/runs/repository-audit-20261225.json)
- [Platform 文档入口](https://github.com/Chaos-Observer/WRP-Platform/tree/main/docs)
