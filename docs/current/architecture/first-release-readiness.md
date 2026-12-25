# WRP 首版发布梳理

这份文档是 WRP 当前首版的统一入口。非公网能力按 [验收矩阵](nonpublic-readiness.md) 单独登记，公网和独立运营者不能掩盖本地实现缺口。它把标准、Framework、Runtime、Node、Platform 和示例世界放在同一个发布判断中。仓库中的模块名描述协议责任，crate 和进程描述工程打包。二者不要求一一对应。

## 发布层次

| 层 | 当前实现 | 首版结论 |
| --- | --- | --- |
| WRP Standard | `specs/standards/WRP-1.0-baseline.md`、wire profile、扩展注册表、兼容性检查 | 可发布 preview 标准，仍需独立运营者和公网证据才能升为 public profile |
| WRP Framework | `crates/wrp-framework` 提供模块目录、角色契约、装配计划、生命周期和演进检查 | 可供 Rust 实现复用，保持无副作用，不能单独运行世界 |
| WRP Runtime | `crates/wrp-node/src/runtime` 负责本地装配、输入、效果、活动、迁移和故障恢复 | 已有可验证参考实现，仍需更多独立进程和资源隔离验收 |
| WRP Node | `crates/wrp-node` 组合连接、服务、Runtime、客户端和 CLI | 可以分发受控预览，`wrp-node` 仍是后续拆分的主要维护边界 |
| WRP Platform | `WRP-Platform` 提供可替换 Web 门户、工作台、创作和世界客户端 | 可发布静态技术预览，不应宣称全球生产平台 |
| WRP Examples | Helios、Alpine、Pelagos、Orionis 轨道城 | 具备可玩预览和确定性生成入口，真实跨节点状态仍由 DomainInstance 提供 |

## 模块完成度

模块按“规范、参考实现、验收证据”三项分别判断。`ready` 表示首版有可运行入口，`preview` 表示有实现但仍受实验边界限制，`planned` 表示只保留契约或尚无独立入口。

| 模块 | 首版状态 | 当前组合 | 主要缺口 |
| --- | --- | --- | --- |
| Protocol | ready | `wrp-protocol` | 扩展 profile 仍需更多第三方互操作向量 |
| Security | preview | `wrp-transport-quic`、账户/角色/生命周期复制会话 | 生产密钥托管、密钥轮换、可验证时间证明和独立安全审计 |
| IO | preview | Runtime input/effect、store journal | 真实硬件适配、长期压测和崩溃注入矩阵 |
| Link / Connection | preview | discovery、QUIC、IPv6、迁移、中继 | 公网 IPv6、跨运营者目录和零配置验收 |
| ID | preview | 预登记账户策略、三副本 QUIC/mTLS 目录、签名账户读取、恢复策略审批、可撤销关闭等待期和墓碑；[自助登记候选 profile](account-onboarding.md) 有 schema、签名向量和Rust canonical-CBOR/Ed25519 proof verifier 与 Python oracle | 目录仍按账户、恢复成员和 duty service 预登记；动态密钥绑定、应用层公开开户服务、设备目录接入、可信时间证明、多运营者 key rotation 和用户授权控制域迁移 |
| Domain | preview | domain binding、epoch、policy | 多运营者信任、跨域最小规则集和争议处理 |
| State | ready | operation、commit、checkpoint | 大规模状态分片与长期压缩策略 |
| Authorization | preview | scoped capability、角色目录 Raft/QUIC 提案与撤销、账户生命周期主体和 epoch 围栏 | 跨业务模块统一执行、治理签名验证、动态撤销传播、审计导出和管理 UI |
| Event | preview | event journal、receipt | 跨域事件订阅、保序消费和重放预算 |
| Store | preview | recovery prefix、effects、maintenance | 可替换持久化后端、迁移工具和长期保留策略 |
| Replication | preview | quorum、membership、failover、seam | 独立运营者共识、拜占庭证据和跨区域容量测试 |
| Runtime | ready | `wrp-framework` + `wrp-node/runtime` | 进程级沙箱、资源配额和第三方 Runtime 适配 |
| Content | preview | manifest、digest、bounded provenance、publication/withdrawal state | 签名发布证据、大型资产 CDN、跨语言证明和版权元数据治理 |
| Calc | preview | deterministic compute、AI budget | 可信执行、模型版本固定和外部 GPU 任务调度 |
| Asset | preview | holdings、transfer、reserve、proof | 真实跨世界转移、长期索引和高并发冲突测试 |
| Things | preview | thing identity、version、ownership | 复杂物品组合、批量操作和跨域锁定 |
| Interact | preview | intent、effect、idempotence | 高密度多人写入、预测回滚和动作语义 registry |
| Society | preview | community、membership、consent | 联邦关系图、跨节点治理和反滥用系统 |
| IM | preview | device sessions、message envelope | 生产级 MLS/E2EE 审计、密钥恢复和多设备同步 |
| Agent | preview | agent identity、delegation、budget | 可信 AI 工具调用、代理撤销和模型供应链证明 |
| Arbitrament | planned/preview | evidence、challenge、settlement hooks | 可执行争议流程、证据保全和跨运营者仲裁 |
| World | preview | spatial time、motion、seam、publication | 大型 3D 世界、区域热迁移和真实物理服务 |
| Vault | preview | personal control、encrypted backup hooks | 端到端恢复、硬件密钥和灾难恢复演练 |
| SDK | preview | protocol/client surfaces and examples | 稳定跨语言 SDK、版本兼容矩阵和示例应用 |
| Ops | preview | diagnostics、reports、verification tools | 运营者控制台、指标联邦、告警和安全响应流程 |
| Evolution | preview | version gates、migration candidates | 公开提案流程、兼容窗口和长期弃用策略 |
| Examples | ready for preview | Helios、Alpine、Pelagos、Orionis | 真实多运营者数据、内容规模和长时间可玩性 |

## 多写入者的首版约束

1. 客户端先生成 `OperationRef`，携带 `domain_id`、`policy_version`、幂等键和来源 checkpoint。
2. Runtime 检查能力、epoch、资源预算和本地重复执行记录。
3. 已接入的账户/角色目录由各自 Raft 组决定提交顺序。目标域还没有复制适配器时，候选契约本身不等于可写服务。
4. 复制组提交事件并生成带 checkpoint 的回执。冲突只能进入拒绝、重试或仲裁路径。
5. 外部效果使用 effect journal 去重。丢失回执时查询原操作，不能重新执行副作用。
6. 视觉客户端可以预测移动和动画，但只有确认回执才能改变稀缺资源、资产和 AI-NPC 记忆。

## 首版验收门槛

首版可以向小范围开发者分发的条件如下。

- WRP 和 WRP-Platform 的单元、契约、浏览器和静态站点检查全部通过。
- 受控包包含 Windows x64、Linux x64、Linux ARM64、Web、SHA-256 清单、版本说明和限制声明。
- 包明确标注 unsigned、single-operator 或 loopback 证据，不能标为 production ready。
- 至少一个世界可以离线运行、导出检查点并由独立进程重放。
- 至少一个账户资产操作能在丢失回执后查询原结果，并证明副作用只发生一次。
- 预登记账户与角色目录已通过独立原生客户端、三副本 QUIC 故障和原操作恢复测试。当前证据不覆盖公网地址可达、跨运营者可信时间，也不覆盖自助注册与设备 onboarding 的 Rust 运行时。
- 当前账户目录验证的是 Genesis 预登记用户和本域治理。候选自助注册文件不等于开户 API 已实现。完整面向真实用户的首版分发必须完成动态注册、恢复密钥绑定与设备撤销联动，或明确将包限定为运营者预配置的邀请制测试组。
- 任何公网 IPv6、跨运营者、E2EE 或生产密钥结论都必须附带独立网络和独立身份的证据。

## 继续演进的拆分触发器

当前不把 27 个逻辑模块机械拆成 27 个 crate。只有在以下任一条件出现时才拆 crate 或进程。

- wire profile 已稳定，模块需要独立版本节奏
- 模块需要独立安全边界或资源配额
- 出现第三方实现，需要只依赖公开 facade
- 模块故障必须与 Runtime 或 Node 隔离
- 独立存储、复制或部署周期能显著降低维护风险

当前最值得优先拆分的是 `wrp-node` 内的 Runtime、连接适配器、客户端和运营工具。拆分前先保持公开 facade 和跨模块契约测试稳定。

## 当前受控包

当前门户源码版本为 `0.1.0-alpha.13`。`E:/other/WRP/WRP-Pilot-Release/0.1.0-alpha.13` 是本机生成的受控小范围目录，包含精确的 Web 静态归档、独立校验值和明确的原生载荷边界。原生载荷仍为已验收的 alpha.11，未被伪装成 alpha.13 的重新编译结果。

发布包可供受邀开发者使用合成身份和私有测试网络验证。它不能宣称生产就绪，直到签名来源、公网 IPv6/QUIC、独立运营者、跨域信任、生产密钥托管和 E2EE 审计均有独立证据。
