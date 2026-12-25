# WRP 工程审查与发布基线

审查时间为 2026-12-25。范围覆盖 WRP 主仓库、WRP-Platform 门户仓库、当前规格与架构文档、账户目录生命周期实现、受控预览文件、测试证据、发布工作流和 openwrp.space DNS 状态。

本记录以 WRP 源码提交 e81ac57 与 WRP-Platform 提交 5d38112 为验证基线。远端最后一次 fetch 时，WRP 分支指向 863495f，Platform 分支指向 e447489。两个远端在 fetch 时均没有领先本地的新提交。

## 结论摘要

项目已经形成可解释的双仓库结构。WRP 负责协议、规约、Rust 参考框架、节点、复制与存储适配器、验证工具及发布定义。WRP-Platform 是可替换的门户、创作界面与世界客户端。身份、权限、账户、资产与世界状态的最终权威属于用户选择并信任的 WRP 域。

当前有 27 个逻辑模块，由 12 个 Rust crate 和跨 crate 的 Framework/Rust Runtime 组合实现。逻辑模块、crate、节点服务、世界实例属于不同架构层次，不应按名称一对一拆成目录。

此次修正了账户关闭和控制代次可被低层目录 API 绕过的问题。高风险账户生命周期动作现在由复制应用中的提案、阈值审批、责任服务记录和等待期状态机裁决。WRP-Platform 的 /console 也改成明确的静态示例预览，连接意图不会显示为真实 QUIC 会话或节点验证。

本机 Windows 验证范围内，Rust、Python 和 Platform 的测试均通过。现有证据没有覆盖公网 IPv6、多运营者联邦、全球发现与中继、真实域名部署或生产签名发行。当前 alpha.13 受控预览包含 alpha.13 Web 与未重建的 alpha.11 原生载荷，不能代表本次源码。

## 仓库职责与规模

| 仓库 | 责任 | 验证基线 | Git 跟踪文件 |
| --- | --- | --- | ---: |
| WRP | 标准、候选规约、Rust Framework/Runtime、节点与域服务、复制适配、验证与发布 | wrp-v1-alpha，e81ac57 | 940 |
| WRP-Platform | 可替换 Web 门户、世界客户端、社交与资产界面、浏览器验证 | main，5d38112 | 228 |

WRP 文件边界和第一版分布式设计分别见[工作区边界](workspace-boundaries.md)与[第一版分布式设计](../first-distributed-design.md)。Platform 责任和静态工作台边界见[架构说明](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/architecture.md)与[工作台说明](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/platform-console.md)。

## 模块与实现分层

模块目录仍按协议语义和依赖层组织，不按每个名称强行新建 crate。

| 层 | 逻辑模块 | 主要承载 |
| --- | --- | --- |
| 协议基础 | Protocol、Security、IO、Connection、Evolution | wrp-protocol、wrp-transport-quic、specs |
| 主体与授权 | Identity、Domain、Authorization、Vault | wrp-core、wrp-node、账户/角色目录服务 |
| 状态与运维 | State、Event、Store、Replication、Runtime、Ops | wrp-store、wrp-replication、wrp-node |
| 计算与创作 | Content、Compute、Agent、SDK | wrp-core、wrp-protocol、wrp-node 与 tools |
| 资产与交互 | Asset、Things、Interaction | wrp-core、wrp-world、wrp-node |
| 社交与通信 | Social、IM、Arbitration | wrp-social、wrp-im、wrp-node |
| 世界与示例 | World、Examples | wrp-world、wrp-world-store、Platform 世界客户端 |

模块映射的机器可读事实源是 [module-map-v1.json](../../../specs/architecture/module-map-v1.json)。功能状态与 crate 映射分别由 [module-status.md](module-status.md)、[module-functions.md](module-functions.md) 维护。演进触发条件见 [workspace-boundaries.md](workspace-boundaries.md)。

目录结构已经能表达共享核心与可替换实现边界。未来当接口、依赖图、发布周期或独立安全审查出现真实分歧时，再依照拆分门槛拆 crate，避免空壳目录和重复规范。

## 本轮完成的审查修正

### 账户生命周期与复制目录

- 账户生命周期状态机纳入复制目录应用，包含恢复策略变更、阈值审批、关闭申请、等待期撤销、责任服务记录、最终墓碑和控制代次围栏。
- 低层 AccountDirectory API 和旧 transport-neutral 适配器拒绝直接关闭账户或单独提升控制代次。
- 账户与角色目录应用 profile 升到 /2，旧 /1 日志不会被静默解释成新状态。
- 注册仍为 Genesis 预登记。通用自助注册、账户与设备自助登记、跨运营者登记和全网发现还未实现。
- 关闭等待时间由处理请求的节点采样并复制。复制保证各副本对采样值有序一致，不能证明该时间等于真实时间，也不证明采样节点当时为领导者。生产部署仍需可信时间证据或更强的策略。

当前能力边界和失败条件见[账户授权设计](account-authorization.md)与[首版 readiness](first-release-readiness.md)。

### Platform 工作台

- /console 当前展示的账户、设备、节点、域、角色和回执均为合成静态样例。
- 页面按钮只记录页面内连接意图，不建立 QUIC/TLS 会话，不验证 EndpointDescriptor 或签名检查点，也不调用账户目录。
- 对应测试验证连接意图不会发出网络请求，也不会将节点计为已验证。
- Helios、Alpine、Pelagos、资产和社交路径仍有单独受控的本机 companion 验收。它们不等于完整账户管理门户、全球节点发现或多运营者联邦。
- Orionis 仍是可玩的程序化视觉体验，尚未接入节点权威 DomainInstance。

## 验证记录

| 范围 | 结果 | 能证明的边界 |
| --- | --- | --- |
| Python 一致性与模型测试 | 229 passed，399 subtests passed | 当前本机 Python 测试集 |
| Rust workspace 编译 | cargo check --workspace --all-targets --locked 通过 | 当前 Windows 工作区与锁定依赖 |
| Rust workspace 测试 | 83 个测试目标，634 passed，0 failed，4 ignored | 当前 Windows 工作区的全部目标。忽略项由仓库显式标记 |
| Rust 格式与严格 Clippy | 在 Python 解码的源码镜像上通过 | 322 个 crate 源文件与 137 个 specs 文件和该镜像逐项比对一致 |
| Platform 单元与组件测试 | 26 files，190 tests passed | 当前 Platform 工作区 |
| Platform 生产构建与清单 | Vite build 通过，53 个静态文件 | 当前本地构建 |
| Platform 静态站点校验 | 13 routes，29 个带哈希资源，148380 gzip 启动字节 | 本地构建产物与站点元数据 |
| Platform 生产浏览器验收 | 24 passed | 当前本机浏览器的生产预览路径 |
| alpha.13 工件清单 | verification.json 的 7 个文件项均通过 SHA-256 与长度核验 | 现存受控预览文件与其声明匹配 |
| 本地 Markdown 链接 | [链接复核记录](../../../specs/validation/runs/repository-audit-20261225.json) | WRP 与 Platform 当前仓库内的相对链接 |

Rust 测试日志来自主 Windows 工作区。另一次隔离镜像从零构建的全 workspace 测试在 wrp-node 大型测试目标编译期间被停止，没有把它计为通过。Rustfmt 在主工作区遇到文件系统编码视图错误时未能直接读取文件，因此格式和严格 Clippy 的结论来自已逐文件比对的 Python 解码镜像。这项环境差异不改变 Rust 测试日志，但应在后续提供标准干净构建机复核。

## 分布式验证层级

| 层级 | 当前证据 | 当前不能据此声称 |
| --- | --- | --- |
| 单机 | Python、Rust、Platform 与浏览器测试通过 | 生产安全或公网稳定性 |
| 单机多进程与复制服务 | 本机三副本目录/角色路径、QUIC 客户端、多数读取、撤权、丢失确认后的原操作恢复，以及单宿主复制世界浏览器场景通过 | 独立主机、独立运营者或真实公网路由 |
| 多机私网 | 本轮没有执行其他物理主机验收 | 不作通过声明 |
| 公网 IPv6 / QUIC | 当前 DNS 没有可用 A 或 AAAA 记录，域名仅返回权威 SOA 信息 | 全球节点可达性、零配置互联或中继故障切换 |
| 多运营者互信 | 尚无实际跨组织部署记录 | 全网身份、跨域结算或公网联邦已具备 |

本机三副本验证能证明受控流程的复制与故障路径，不替代用户设备之间的网络验收。本轮没有把局域网地址当成公网连通证据。

## 文档与工程整理

当前文档按事实来源分层。

1. specs 保存版本化规约、schema、向量与机器门槛。
2. docs/current 保存当前架构、域模型、运行手册和发布流程。
3. 根 README 指向核心仓库职责、边界与最短运行路径。
4. experiments 与验证记录说明受控实验范围，不能升级成稳定协议能力。

本轮审查保留了当前 alpha.13 供核验，清理了可重建缓存、失败预览目录、失效复盘文档与空目录。Rust 解码镜像保存在仓库外，Git 跟踪源码的逻辑内容没有因该镜像校验而改写。后续清理仍以可重建文件为限，不删除验证所需的受控预览。

WRP 与 Platform 的 GitHub Actions 文件目前只配置 workflow_dispatch 手动触发，没有 push、pull_request 或 schedule 自动任务。本地验证通过不能替代持续集成，合并前仍需按仓库说明手动运行对应检查。

## alpha.13 与网站发布状态

alpha.13 目录共有 9 个文件。verification.json 声明的 7 个载荷与说明文件，其 SHA-256 和长度均与实际文件匹配。该目录仍为 unsigned controlled preview。

- Web 载荷为 WRP-Platform alpha.13。
- 原生载荷为早前检查过的 alpha.11，没有为 alpha.13 重建。
- 两个载荷的源提交早于本轮源码基线。
- 发布物没有签名，也没有独立运营者公网验收。
- 所以 alpha.13 只能作为历史受控预览，不能作为当前源码的正式分发包。

openwrp.space 当前没有可解析的 A 或 AAAA 地址记录。生产 HTTPS 尚未通过真实域名访问验证，网站没有上线证据。

首次正式分发需要针对同一组 WRP 与 Platform 源提交重建完整工件，包含 Web 与原生载荷、SBOM、来源清单、SHA-256、签名、可复现构建证据和失败回滚说明。当前没有生成 alpha.14 工件。

## 后续未完成事项

### 发布前优先级

1. 将账户创建、设备登记、凭据更新和恢复成员登记定义成可互通、抗重放且带反滥用边界的协议流程。
2. 为账户关闭等待期、跨运营者挑战和检查点新鲜度设计可信时间与证据来源。
3. 将 DomainInstance 权威接入至少两个完整交互世界，并让物品、资源、AI-NPC 与跨区域操作使用可复制状态和明确冲突策略。
4. 为目录、控制迁移与复制组补足持久检查点自动注入、在线恢复、冷恢复与保留边界。
5. 完成 IM pending outbox 的崩溃恢复和独立加密审计。为 Agent 增加系统级沙箱、可撤销委托和资源预算。
6. 接入真实的 Platform 账户与节点连接适配器，同时保持第三方客户端可以完成完整流程。
7. 为 WRP 与 Platform 建立两套独立 wire conformance 实现，持续检查跨语言兼容。

### 公网与运营阶段

1. 配置 openwrp.space 的全球 DNS 与 HTTPS，并验证 IPv6 QUIC 直连。
2. 验证 NAT 或防火墙受限环境的端点发现、身份绑定、转发中继、地址迁移和失联恢复。
3. 使用独立运营者和不同网络进行多机测试，记录延迟、分区、重连、撤权与恢复证据。
4. 建立正式发布密钥、签名轮换、SBOM 签名、可复现构建、安全响应和升级回滚流程。
5. 完成独立安全、隐私、治理、内容审核与法律审查。

## 可复核入口

- [WRP README](../../README.md)
- [第一版分布式设计](../first-distributed-design.md)
- [模块状态](module-status.md)
- [模块功能](module-functions.md)
- [账户授权设计](account-authorization.md)
- [首版 readiness](first-release-readiness.md)
- [非公网 readiness](nonpublic-readiness.md)
- [发布工件流程](../release-design/artifact-procedure.md)
- [机器可读审查记录](../../../specs/validation/runs/repository-audit-20261225.json)
- [Platform 文档入口](https://github.com/Chaos-Observer/WRP-Platform/tree/main/docs)


## 2026-12-25 复核补充

本次复核以 WRP 提交 `e81ac57` 和 WRP-Platform 提交 `5d38112` 为准。账户首次登记规约新增了控制密钥与恢复密钥不得重合的硬性边界，Rust 实现、Python 参考验证和负向向量已同步。

- Python 规约套件通过 `153` 个本地检查。
- `wrp-core` 通过 `85` 个单元测试。
- `wrp-protocol` 通过 `50` 个单元测试，包含账户登记与设备登记向量。
- 当前 Rust 源码在明文检查副本中通过 `cargo +1.89.0 fmt --all -- --check`。
- WRP-Platform 通过 `26` 个 Vitest 文件中的 `190` 项测试、Vite 构建和 `24` 项生产浏览器测试。
- Windows 主机的完整 workspace 测试在 `wrp-replication` 测试目标链接阶段因 LLVM 内存不足退出。本次没有把该结果标记为完整 Rust workspace 通过，分 crate 结果和资源限制已保留。

该复核仍属于受控预览范围。公网 IPv6、跨运营者互联、公开注册、生产密钥托管、独立安全审计和生产级 E2EE 仍未被本机证据覆盖。
