# WRP 模块实现状态

本表区分模块目录、设计契约和实现证据，避免把三个概念混为一谈。当前有 27 个逻辑模块条目、12 个 Rust workspace crate。27 个模块都有候选角色和操作契约，其中 20 项被旧映射标成 `physical`，7 项标成 `local`。这些标记很粗，不是完成等级，也不表示模块有独立目录或独立 crate。

`physical` 表示该目录项引用了至少一条归档的三机试验场景，`local` 表示没有这样的三机场景引用。两者都不是完成等级，历史三机场景也不证明所有角色操作、当前代码版本或发布门槛都通过。模块源码看 `module-map-v1.json` 的 `code` 列表，逐操作证据看生成的 `module-index.md`。候选设计还不是已冻结标准，公网可达、跨运营者互操作、恶意故障抵抗和生产安全审计不能由这些映射单独推断。Rust workspace 和逻辑模块关系见 [workspace-boundaries.md](workspace-boundaries.md)，账户 CRUD 与权限边界见 [account-authorization.md](account-authorization.md)。

| 模块 | 角色提案 | 映射标记 | 引用路径数 | 首版说明 |
| --- | --- | --- | ---: | --- |
| `Protocol` | `WRP 内部模块` | `local` | 2 | 线格式、能力协商和调用观察契约，核心字节仍按剖面冻结 |
| `Security` | `WRP-Security` | `physical` | 5 | 传输认证、凭据隔离、撤销和设备控制已接入受控路径 |
| `IO` | `WRP-IO` | `local` | 9 | 输入边界、压缩、超时和原始操作恢复 |
| `Connection` | `WRP-Link/WRP-Connection` | `physical` | 12 | IPv6/QUIC、通告、路由撤销和中继适配 |
| `Identity` | `WRP-ID` | `physical` | 10 | 预登记稳定账户、受控会话、资料/签名读取、恢复审批和关闭墓碑 |
| `Domain` | `WRP-Domain` | `physical` | 11 | 决定域、配置 epoch、规则版本和域边界 |
| `State` | `WRP-State` | `physical` | 2 | 幂等、排序、提交和历史位置 |
| `Authorization` | `WRP 内部模块` | `physical` | 11 | 目录 Raft/QUIC、委托、可见性、撤权和新鲜度检查 |
| `Event` | `WRP-Event` | `physical` | 8 | 提交事件、订阅、游标和可见性 |
| `Store` | `WRP-Store` | `physical` | 13 | 恢复前缀、检查点、迁移和原子日志 |
| `Replication` | `WRP 内部模块` | `physical` | 18 | 投票者、学习者、成员变更和故障恢复 |
| `Runtime` | `WRP-Runtime` | `physical` | 25 | 装配、恢复、健康、排空、关闭和调用门控 |
| `Content` | `WRP 内部模块` | `local` | 4 | 内容清单、摘要、保管和发布读取器 |
| `Compute` | `WRP-Calc` | `physical` | 8 | AI 任务、预算、租约、改派和确定性重算 |
| `Asset` | `WRP-Asset` | `physical` | 15 | 账户资产、所有权、跨域转移和检查点证明 |
| `Things` | `WRP-Things` | `local` | 7 | 唯一物品实例、容器、组件和版本升级 |
| `Interaction` | `WRP-Interact` | `physical` | 6 | 并发交互、资源预留和单一有效结果 |
| `Social` | `WRP-Society` | `physical` | 8 | 社区成员、帖子、审核、屏蔽和分页授权 |
| `IM` | `WRP-IM` | `physical` | 12 | 设备密钥、会话、端到端加密和离线恢复 |
| `Agent` | `WRP-Agent` | `local` | 9 | AI 身份、委托、预算和外部效果边界 |
| `Arbitration` | `WRP-Arbitrament` | `local` | 3 | 证据、回避、复审和补救提案 |
| `World` | `WRP-World` | `physical` | 18 | 区域、时空、世界时钟、发布和跨域接缝 |
| `Vault` | `WRP 内部模块` | `physical` | 9 | 个人控制材料、加密备份和撤权边界 |
| `SDK` | `WRP 内部模块` | `physical` | 15 | 跨语言客户端、读取模型和调用观察 |
| `Ops` | `WRP 内部模块` | `physical` | 12 | 诊断、证据、发布、监控和安全响应 |
| `Evolution` | `WRP 内部模块` | `local` | 6 | 剖面、存储、成员和安全套件升级 |
| `Examples` | `WRP-Examples` | `physical` | 11 | Helios、Alpine、世界、社区和跨域验证实例 |

## 组合方式

模块的候选角色契约由 `wrp-framework` 进行离线校验和组合计划，由 `wrp-node/src/runtime` 承担节点本地运行、恢复、授权门控与关闭。Framework 目前不动态加载或启动模块，Node 的服务注册仍按 Rust 类型和程序明确配置。复制应用绑定到 DomainInstance，多个 DomainInstance 之间只能通过标准互操作协议传递状态。Platform、Web 和 SDK 只调用客户端接口，不取得决定权。

## 首版完成边界

- 已具备本地参考节点、统一 Runtime、账户和资产、物品、社区、IM、AI 创作、仲裁、跨域交接和 IPv4/IPv6 回环验证。
- 仍需补齐公网 IPv6 或中继的独立运营者证据、恶意复制组和双签处理、动态成员完全退役、在线存储迁移、真实外设、生产级 E2EE 审计和完整 3D 客户端。
- `physical` 模块可以进入小范围分发预览，但必须随发布说明携带验证范围，不能宣称全球生产稳定版。

对应机器契约见 [module-map-v1.json](../../../specs/architecture/module-map-v1.json)、[module-contracts-v2-candidate.json](../../../specs/architecture/module-contracts-v2-candidate.json) 和 [WRP 1.0 首版标准基线](../../../specs/standards/WRP-1.0-baseline.md)。

## 设计覆盖和未完成能力

模块契约当前包含 55 个角色、151 个候选逻辑操作、134 个依赖和 33 个逐操作门槛。生成追踪表将 167 组角色与操作分别映射到 151 个有具名测试关联的场景和 16 个未定位实现。具名测试只表示有相关测试位置，不表示完整行为或发布门槛已通过。候选逻辑操作也不是 151 个稳定网络 API。现有 12 个 Rust crate 按类型与依赖边界组织，因此多个逻辑模块会共用一个 crate，少数模块也会跨 core、replication 和 node 分层实现。

账户示例最能说明状态边界。候选契约列出完整账户 create/read/update/close、身份控制域迁移、角色目录版本管理和域内授权操作。目录 Genesis 可以预置账户策略。三副本节点服务已接入固定证书 QUIC、Raft 读写、账户签名读取、角色治理、恢复审批、可撤销关闭、生命周期查询和关闭墓碑。独立客户端测试覆盖并发、失去多数派、重启后原操作查询和角色/账户代次围栏。仍无开放注册和设备自助登记，关闭等待使用请求处理节点采样的墙钟且没有可信时间证明，控制域迁移未接入此目录。完整账户平台与业务域统一授权仍未实现。账户首次注册和设备登记的目标协议边界见[账户授权边界](account-authorization.md)与[首次登记设计](account-onboarding.md)，Rust proof verifier 与 Python oracle 已逐字节对照 candidate 向量通过，但没有自助开户接口或动态账户目录服务。

首次分发版应该标为可互操作预览。要称为完整体系能力，还需要完成候选剖面冻结、独立实现向量、账户完整生命周期、可复用授权契约、跨运营者公网测试、恶意复制行为和运维安全响应。
