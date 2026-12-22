# WRP 工程目录布局 v1

这个布局把协议、运行时、实例、规约、验证和门户边界分开。目录名是协作约束，Rust crate 名称和已有 profile 保持兼容。

## 稳定源码

| 目录 | 内容 | 可以依赖 |
| --- | --- | --- |
| `crates/wrp-core` | 与网络和存储无关的确定性状态机，例如账户、资产实例、跨域转移和个人资产索引 | 仅工作区基础依赖 |
| `crates/wrp-protocol` | 帧、消息、发现记录和公开边界类型 | `wrp-core` |
| `crates/wrp-transport-quic` | QUIC、TLS 和有界请求传输 | `wrp-core`、`wrp-protocol` |
| `crates/wrp-replication` | 应用状态机、Raft 组、检查点和恢复 | 核心状态机与协议 |
| `crates/wrp-store`、`wrp-world-store`、`wrp-social-store` | 单机持久化和领域存储适配 | 对应领域 crate |
| `crates/wrp-world`、`wrp-social` | 世界与社交的确定性规则 | `wrp-core` |
| `crates/wrp-node` | 节点、服务、客户端、运行组和命令行入口 | 工作区运行 crate |
| `experiments/wrp-link` | 独立的 Link 试验工作区 | 只能复用已发布的核心接口，不反向成为节点依赖 |

`wrp-node` 内部按连接、客户端、运行时、服务和二进制分层。账户资产服务的 wire、journal、verify 和 diagnostics 保持在各自边界内。共享的 QUIC、Raft、SQLite 和生命周期装配放在 `runtime/group`，避免各服务复制一套启动语义。

## 机器规约与验证

- `specs/` 保存 profile、JSON Schema、跨语言向量、架构清单和发布计划。这里的文件是协议输入，变更需要新的 profile 或迁移说明。
- `conformance/` 保存无网络的 Python、Node.js 参考检查和状态模型。它不能代替 Rust 运行节点。
- `tools/` 保存验证编排、三副本试验、证据脱敏、发布检查和实验工具。三机脚本不得读取源码库中的凭据。
- `docs/project/architecture/` 保存职责边界、故障矩阵、模块索引和公开证据摘要。
- `docs/project/domains/` 保存账户、资产、社交、AI 和物品语义。
- `docs/project/runtime/` 保存运行时、写入、恢复和跨域协调设计。
- `docs/project/worlds/` 保存可玩世界和数字孪生实例说明。
- `docs/project/operations/` 保存部署、观测、真机验证和故障处理。

## 生成物与隐私边界

`target*/`、`build/`、`artifacts/`、`*.egg-info/`、本地 SQLite 文件、密钥和临时诊断属于工作区生成物。它们不会进入源码提交。公开证据只能放在 `docs/project/architecture/` 或 `docs/project/evidence/`，并且必须去除地址、证书、私钥、邀请、原始请求和个人内容。

门户仓库 `WRP-Platform` 保持独立。它可以调用受限的本机伴随接口和公开客户端格式，不能成为账户、资产、社交或世界的业务权威。门户退出后，原生客户端和节点仍应能继续运行。

## 变更规则

1. 先修改 `specs/architecture/module-map-v1.json` 或对应 profile，再移动源码。
2. 移动文件后运行 `python tools/verify_module_map.py --write` 和 `python conformance/review/check_repository_layout.py`。
3. 跨 crate 的线协议改动同时更新 `specs/` 向量、Rust 测试和 `conformance/` 独立检查。
4. 运行证据使用新的提交和新的输出目录。旧摘要的 source revision 与文件清单不能被覆盖。
5. 只有当信任边界、版本节奏或资源隔离确实不同，才拆分 crate、进程或仓库。模块名称本身不要求新增仓库。
