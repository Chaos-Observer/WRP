# WRP 模块、代码与验收索引

从 [模块设计](modules.md) 进入。此页由 `python tools/verify_module_map.py --write` 生成。
调整职责时先修改[模块清单](../../../specs/architecture/module-map-v1.json)，再重建本页。

目录同时索引功能模块、节点运行子系统、客户端库、运维工具与参考实例。它们具有不同架构类型，功能组也不等于部署拓扑。完整功能与组合流程见[功能契约](module-functions.md)。

“仅设计”缺独立实现。“分散实现”有相关代码，尚无统一能力。“局部验证”限于已有局部测试。“部分两机”与“部分三机”限于下方列出的当前检查，不能当作整个模块、所有源码或独立运营者通过验收。工坊两机试验有三个进程，其中两个在同一台 Linux 主机。

[六组基线对照](../../../specs/validation/runs/replica-comparison-20261222.json)记录本机回环和三机私网的席位、程序摘要、主节点变化和逐项检查。[账户与资产联合试验](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)另行记录三台物理机上的客户端。最新复验和完成边界集中在[验收说明](../acceptance.md)。各轮结论限于各自的源码、程序、成员、网络和故障模型。当前职责以[机器架构清单](../../../specs/architecture/v1.2.json)、[模块映射](../../../specs/architecture/module-map-v1.json)及[发布计划](../../../specs/release/v1-design-plan.json)为准。横向模块可以参与其他模块的验收。

## 现有 Rust 工作区

从各 Cargo.toml 读取无条件的本地运行依赖。Link 在独立工作区。

| 包 | 直接依赖 |
|---|---|
| [wrp-core](../../../crates/wrp-core/Cargo.toml) | 无 |
| [wrp-store](../../../crates/wrp-store/Cargo.toml) | wrp-core |
| [wrp-social](../../../crates/wrp-social/Cargo.toml) | wrp-core |
| [wrp-im](../../../crates/wrp-im/Cargo.toml) | wrp-core |
| [wrp-social-store](../../../crates/wrp-social-store/Cargo.toml) | wrp-core, wrp-social |
| [wrp-protocol](../../../crates/wrp-protocol/Cargo.toml) | wrp-core |
| [wrp-world](../../../crates/wrp-world/Cargo.toml) | wrp-core |
| [wrp-world-store](../../../crates/wrp-world-store/Cargo.toml) | wrp-core, wrp-world |
| [wrp-transport-quic](../../../crates/wrp-transport-quic/Cargo.toml) | wrp-protocol |
| [wrp-node](../../../crates/wrp-node/Cargo.toml) | wrp-core, wrp-framework, wrp-protocol, wrp-replication, wrp-social, wrp-social-store, wrp-store, wrp-transport-quic, wrp-world, wrp-world-store |
| [wrp-replication](../../../crates/wrp-replication/Cargo.toml) | wrp-core, wrp-im, wrp-protocol, wrp-social, wrp-transport-quic, wrp-world |
| [wrp-framework](../../../crates/wrp-framework/Cargo.toml) | 无 |
| [wrp-link](../../../experiments/wrp-link/Cargo.toml) | wrp-core, wrp-world |

## 建议的责任分工

依赖列表示需要理解的逻辑契约，不规定进程、数据库或网络调用。

| 提议 | 推荐名称 | 架构类型 | 证据范围 | 所需契约 | 关联组件及接口 | 牵头事项 |
|---|---|---|---|---|---|---|
| 补充 | [WRP-Protocol](#wrp-protocol) | 协议契约 | 局部验证 | 无 | C01 C16 I01 I04 | R01 R02 WIRE-001 |
| WRP-Security | [WRP-Security](#wrp-security) | 横向策略与验证机制 | 部分三机 | Protocol | C01 C03 C15 I01 I03 I15 | SEC-001 |
| WRP-IO | [WRP-IO](#wrp-io) | 基础设施服务 | 局部验证 | Protocol | C01 C06 C10 I04 I05 I12 | TWIN-001 |
| WRP-Link/WRP-Connection | [WRP-Connection](#wrp-connection) | 基础设施服务 | 部分三机 | Protocol, IO, Security | C06 C15 I01 I04 I15 | R04 R05 NET-001 NET-002 NET-003 |
| WRP-ID | [WRP-Identity](#wrp-identity) | 领域服务 | 部分三机 | Protocol, Security | C02 I02 I14 | R06 R07 AUTH-001 |
| WRP-Domain | [WRP-Domain](#wrp-domain) | 领域服务 | 部分三机 | Protocol, Security | C01 C04 C16 I01 I16 | R03 SYS-001 |
| WRP-State | [WRP-State](#wrp-state) | 基础设施服务 | 部分三机 | Protocol, Domain | C04 C05 I04 I06 | R10 WRITE-001 |
| 补充 | [WRP-Authorization](#wrp-authorization) | 领域服务 | 部分三机 | Identity, State | C02 C03 C04 I02 I03 I04 | R08 R09 AUTH-002 |
| WRP-Event | [WRP-Event](#wrp-event) | 基础设施服务 | 部分三机 | Protocol, State, Store | C04 C05 C13 I04 I05 I06 | R11 |
| WRP-Store | [WRP-Store](#wrp-store) | 基础设施服务 | 部分三机 | Protocol, IO | C05 C15 I05 I06 I15 | R14 R15 STORE-001 |
| 补充 | [WRP-Replication](#wrp-replication) | 基础设施服务 | 部分三机 | Connection, Domain, State, Store | C01 C04 C05 C06 I04 I06 I16 | R12 R13 WRITE-002 |
| WRP-Runtime | [WRP-Runtime](#wrp-runtime) | 节点运行子系统 | 部分三机 | 无 | C03 C04 C05 C15 I03 I04 I05 I06 I15 | 协作验收 |
| 补充 | [WRP-Content](#wrp-content) | 领域服务 | 局部验证 | Protocol, Store, Authorization, Connection | C07 C10 I07 I11 | R16 R24 CONTENT-001 |
| WRP-Calc | [WRP-Compute](#wrp-compute) | 领域服务 | 部分三机 | Authorization, Content, Event | C03 C07 C10 I03 I07 I12 | R27 |
| WRP-Asset | [WRP-Asset](#wrp-asset) | 领域服务 | 部分三机 | State, Authorization | C08 C04 I08 I09 | R19 R20 ASSET-001 TRANSFER-001 |
| WRP-Things | [WRP-Things](#wrp-things) | 领域服务 | 局部验证 | State | C08 C11 I08 I13 | R18 |
| WRP-Interact | [WRP-Interaction](#wrp-interaction) | 领域服务 | 部分三机 | Authorization, State, Event, Things | C03 C08 C11 I03 I04 I08 I13 | R29 |
| WRP-Society | [WRP-Social](#wrp-social) | 领域服务 | 部分三机 | Identity, Authorization, Event | C09 I03 I10 I14 | R21 SOCIAL-001 |
| WRP-IM | [WRP-IM](#wrp-im) | 领域服务 | 部分三机 | Social, Security, Event, Identity | C09 C02 I02 I05 I10 I14 | R22 R23 IM-001 |
| WRP-Agent | [WRP-Agent](#wrp-agent) | 领域服务 | 局部验证 | Authorization, Event | C03 C10 I03 I12 | R25 R26 AI-001 |
| WRP-Arbitrament | [WRP-Arbitration](#wrp-arbitration) | 领域服务 | 局部验证 | Domain, Authorization, Event | C03 C04 C16 I03 I04 I09 | 协作验收 |
| WRP-World | [WRP-World](#wrp-world) | 领域服务 | 部分三机 | State, Interaction, Content | C11 I11 I13 I15 | R28 R30 R31 WORLD-001 WORLD-002 |
| 补充 | [WRP-Vault](#wrp-vault) | 客户端库与本地视图 | 部分三机 | Identity, Authorization, Asset, Content, Event | C02 C08 C12 I07 I08 I14 | R17 ASSET-002 |
| 补充 | [WRP-SDK](#wrp-sdk) | 客户端库与本地视图 | 部分三机 | Protocol, Connection, Identity, Store, Event | C13 C14 I01 I04 I05 I10 I13 I14 | R33 R34 R40 WORLD-003 |
| 补充 | [WRP-Ops](#wrp-ops) | 运维工具 | 部分三机 | IO, Event | C05 C15 C16 I14 I15 I16 | R37 R38 OPS-001 REL-001 |
| 补充 | [WRP-Evolution](#wrp-evolution) | 演进契约 | 局部验证 | Protocol, Domain, Store | C01 C16 I01 I06 I16 | R35 R36 R39 EVOL-001 |
| WRP-Examples | [WRP-Examples](#wrp-examples) | 参考实例与验证材料 | 部分三机 | Runtime, SDK | C09 C10 C11 C13 C14 I08 I10 I12 I13 I14 | R32 |

## 按角色核对操作实现

共有 167 组角色与操作。同一接口在两个角色下分别核对。每项下方的折叠表列出源码、相关测试及其限制。

| 依据 | 组合数 | 可以据此确认什么 |
|---|---|---|
| 相关场景测试 | 151 | 有具名的 Rust 测试可核对具体行为。测试可能只覆盖候选操作的一部分 |
| 相关基础代码 | 0 | 找到了可复用的实现，但尚未关联到该角色下的操作场景 |
| 未定位实现 | 16 | 尚无可引用的实现入口。先补充设计或实现，再补测试 |

索引校验只确认引用存在且每组恰好登记一次。测试须另行运行，历史三机证据单列。这些数字不能当作完成比例或发布结论。

### 尚缺角色场景的操作

用 `wrp-trial plan --gaps` 可读取同一清单。已有局部场景的限制仍见各模块的下一项验收。

| 目录项与角色 | 候选操作 | 当前边界 |
|---|---|---|
| [Identity](#wrp-identity) · `authority_service` | `createAccount`、`readAccount`、`updateAccountProfile`、`updateRecoveryPolicy`、`requestAccountClosure`、`cancelAccountClosure`、`finalizeAccountClosure`、`proposeControlMigration`、`acceptControlMigration`、`finalizeControlMigration`、`activateControlMigration`、`cancelControlMigration` | 候选接口和状态边界已定义，当前参考节点没有这些操作的实现入口或运行验收。 |
| [Authorization](#wrp-authorization) · `domain_instance` | `listRoleCatalog`、`proposeRoleCatalog`、`activateRoleCatalog`、`listRoleAssignments` | 候选接口和状态边界已定义，当前参考节点没有这些操作的实现入口或运行验收。 |

## 发布依赖与验证范围

按[发布清单](../../../specs/release/v1-design-plan.json)第 10 版的依赖去重计算。统一账户影响 14 项后续工作，严格写入影响 14 项。两者共有 10 项，合计影响 18 个不同事项。数量不含自身，也不代表必须串行开发或已通过验收。

每行列出直接前置项与所有直接、间接下游。试验状态沿用原清单。verified_scoped 表示已在限定范围内验证，candidate 表示仍待验证，blocked_external 表示缺少外部条件。REL-001 只跟踪发行工件，不包含所有产品验收。

| 工作 | 牵头模块 | 试验状态 | 直接前置 | 下游数 | 下游工作 |
|---|---|---|---|---:|---|
| SYS-001 | [Domain](#wrp-domain) | verified_scoped | 无 | 24 | AI-001, ASSET-001, ASSET-002, AUTH-001, AUTH-002, CONTENT-001, EVOL-001, IM-001, NET-001, NET-002, NET-003, OPS-001, REL-001, SEC-001, SOCIAL-001, STORE-001, TRANSFER-001, TWIN-001, WIRE-001, WORLD-001, WORLD-002, WORLD-003, WRITE-001, WRITE-002 |
| WIRE-001 | [Protocol](#wrp-protocol) | verified_scoped | SYS-001 | 23 | AI-001, ASSET-001, ASSET-002, AUTH-001, AUTH-002, CONTENT-001, EVOL-001, IM-001, NET-001, NET-002, NET-003, OPS-001, REL-001, SEC-001, SOCIAL-001, STORE-001, TRANSFER-001, TWIN-001, WORLD-001, WORLD-002, WORLD-003, WRITE-001, WRITE-002 |
| AUTH-001 | [Identity](#wrp-identity) | verified_scoped | WIRE-001 | 14 | AI-001, ASSET-001, ASSET-002, AUTH-002, IM-001, NET-002, REL-001, SEC-001, SOCIAL-001, TRANSFER-001, TWIN-001, WORLD-001, WORLD-002, WORLD-003 |
| AUTH-002 | [Authorization](#wrp-authorization) | verified_scoped | AUTH-001, WIRE-001 | 2 | AI-001, TWIN-001 |
| WRITE-001 | [State](#wrp-state) | verified_scoped | WIRE-001 | 14 | AI-001, ASSET-001, ASSET-002, EVOL-001, OPS-001, REL-001, SEC-001, STORE-001, TRANSFER-001, TWIN-001, WORLD-001, WORLD-002, WORLD-003, WRITE-002 |
| WRITE-002 | [Replication](#wrp-replication) | candidate | WRITE-001 | 0 | 无 |
| STORE-001 | [Store](#wrp-store) | verified_scoped | WRITE-001 | 3 | EVOL-001, OPS-001, REL-001 |
| NET-001 | [Connection](#wrp-connection) | blocked_external | WIRE-001 | 4 | NET-002, NET-003, REL-001, SEC-001 |
| NET-002 | [Connection](#wrp-connection) | verified_scoped | NET-001, AUTH-001 | 0 | 无 |
| NET-003 | [Connection](#wrp-connection) | implemented_unverified | NET-001 | 0 | 无 |
| ASSET-001 | [Asset](#wrp-asset) | verified_scoped | AUTH-001, WRITE-001 | 6 | AI-001, ASSET-002, TRANSFER-001, WORLD-001, WORLD-002, WORLD-003 |
| ASSET-002 | [Vault](#wrp-vault) | candidate | ASSET-001, AUTH-001 | 0 | 无 |
| TRANSFER-001 | [Asset](#wrp-asset) | verified_scoped | ASSET-001, WRITE-001 | 0 | 无 |
| SOCIAL-001 | [Social](#wrp-social) | verified_scoped | AUTH-001, WIRE-001 | 1 | IM-001 |
| IM-001 | [IM](#wrp-im) | verified_scoped | AUTH-001, SOCIAL-001 | 0 | 无 |
| AI-001 | [Agent](#wrp-agent) | verified_scoped | AUTH-002, WRITE-001, ASSET-001 | 0 | 无 |
| CONTENT-001 | [Content](#wrp-content) | verified_scoped | WIRE-001 | 3 | WORLD-001, WORLD-002, WORLD-003 |
| WORLD-001 | [World](#wrp-world) | verified_scoped | ASSET-001, WRITE-001, CONTENT-001 | 2 | WORLD-002, WORLD-003 |
| WORLD-002 | [World](#wrp-world) | verified_scoped | CONTENT-001, WORLD-001 | 0 | 无 |
| WORLD-003 | [SDK](#wrp-sdk) | verified_scoped | WORLD-001 | 0 | 无 |
| TWIN-001 | [IO](#wrp-io) | candidate | AUTH-002, WRITE-001 | 0 | 无 |
| OPS-001 | [Ops](#wrp-ops) | candidate | WRITE-001, STORE-001 | 1 | REL-001 |
| EVOL-001 | [Evolution](#wrp-evolution) | candidate | WIRE-001, STORE-001 | 1 | REL-001 |
| SEC-001 | [Security](#wrp-security) | candidate | AUTH-001, WRITE-001, NET-001 | 1 | REL-001 |
| REL-001 | [Ops](#wrp-ops) | verified_scoped | WIRE-001, OPS-001, EVOL-001, SEC-001 | 0 | 无 |

## 协议与接入

### WRP-Protocol

定义版本、消息、必需能力、规范字节与错误。未知必需能力在写入前拒绝。

**当前边界**　帧、签名发现记录与内容清单各有实现，覆盖范围随记录族变化。

**下一项验收**　独立 Rust 与非 Rust 编解码器互验所有首发记录族，拒绝未知必要扩展和超限输入。

[`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-protocol/src/content.rs`](../../../crates/wrp-protocol/src/content.rs)

<details><summary>查看 3 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `transport_profile` | `negotiate` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/lib.rs) · [测试](../../../crates/wrp-protocol/src/lib.rs "capability_negotiation_is_symmetric_and_rejects_duplicates") | 双方能力协商会拒绝重复项。不同记录族仍须各自验证。 |
| `codec` | `decodeAndValidate` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/lib.rs) · [测试](../../../crates/wrp-protocol/src/lib.rs "decoding_rejects_unknown_fields_and_oversized_input") | 帧解码拒绝未知字段和超限输入。暂未覆盖所有扩展记录。 |
| `codec` | `verifyTypedProof` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/transfer_proof.rs) · [测试](../../../crates/wrp-protocol/src/transfer_proof.rs "signed_receipt_binds_domain_checkpoint_and_canonical_bytes") | 跨域转移回执绑定检查点和域。其他证明族需要各自的验证器。 |

</details>

### WRP-Security

执行密钥用途隔离、对端校验和资源限制。传输认证不授予业务权限。

**当前边界**　三机互信组用双向 TLS 与固定证书绑定。路由发布和撤销签名在本机独立验证，不授予账户权限。个人客户端的共享凭据引用已支持当次进程内隔离。

**下一项验收**　轮换和撤销成员凭据，旧会话不能继续写入。模拟信任根更换，其他域不越权。

[`crates/wrp-transport-quic/src/lib.rs`](../../../crates/wrp-transport-quic/src/lib.rs) · [`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-protocol/src/connectivity/withdrawal.rs`](../../../crates/wrp-protocol/src/connectivity/withdrawal.rs) · [`crates/wrp-node/src/clients/personal/control.rs`](../../../crates/wrp-node/src/clients/personal/control.rs) · [`crates/wrp-node/tests/personal.rs`](../../../crates/wrp-node/tests/personal.rs)

<details><summary>查看 3 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `policy_provider` | `authenticatePeer` | 相关场景测试 | [源码](../../../crates/wrp-transport-quic/src/lib.rs) · [测试](../../../crates/wrp-transport-quic/tests/transport.rs "real_ipv6_quic_roundtrip_authenticates_both_peers") | IPv6 回环双向 TLS。对端资格仍由运营者登记决定。 |
| `policy_provider` | `validateCredential` | 相关场景测试 | [源码](../../../crates/wrp-transport-quic/src/lib.rs) · [测试](../../../crates/wrp-transport-quic/tests/transport.rs "trusted_certificate_still_requires_an_explicit_pin") | 固定证书核验会拒绝仅有受信链的其他对端。通用凭据轮换待验。 |
| `policy_provider` | `isolateLocalCredential` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/control.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "isolating_one_credential_blocks_all_its_local_consumers_without_revoking_remote_seats") | 设备引用可由获准本机运营者隔离，所有共享句柄停止使用。仅限本地存活期，未撤销域凭据或远端数据访问。 |

</details>

对应三机记录　[`world/authenticated-description-1`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/checked-social-description-1`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-IO

流、数据报、文件和设备适配器处理限额、背压、超时和取消。确定性规则不访问外部设备。

**当前边界**　本机资源句柄和模拟设备受宿主运行期、主体、时限、预算和撤权约束。单执行器在调用前持久记录未知结果。SQLite 并发认领、模拟设备丢回复、进程退出、重启对账和撤权已在本机验证。未接入真实外设，未保证物理动作恰好执行一次。

**下一项验收**　验证真实适配器的身份、互锁、取消和背压，以及跨机器接管时旧执行器的隔离。未知结果只允许查询原执行器。

[`crates/wrp-transport-quic/src/lib.rs`](../../../crates/wrp-transport-quic/src/lib.rs) · [`crates/wrp-node/src/runtime/companion.rs`](../../../crates/wrp-node/src/runtime/companion.rs) · [`crates/wrp-core/src/operation.rs`](../../../crates/wrp-core/src/operation.rs) · [`crates/wrp-store/src/effects.rs`](../../../crates/wrp-store/src/effects.rs) · [`crates/wrp-store/src/effects/tests.rs`](../../../crates/wrp-store/src/effects/tests.rs) · [`crates/wrp-node/src/runtime/effects.rs`](../../../crates/wrp-node/src/runtime/effects.rs) · [`crates/wrp-node/tests/host_lifecycle/effects.rs`](../../../crates/wrp-node/tests/host_lifecycle/effects.rs) · [`crates/wrp-node/src/runtime/input.rs`](../../../crates/wrp-node/src/runtime/input.rs) · [`crates/wrp-node/tests/host_lifecycle/input.rs`](../../../crates/wrp-node/tests/host_lifecycle/input.rs)

<details><summary>查看 5 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `resource_provider` | `openCapability` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/input.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/input.rs "capability_is_bound_to_runtime_interval_reader_and_shared_attempt_budget") | 受控本地资源，仅当授权、来源和宿主运行期吻合时允许读取。重复开句柄共用尝试预算。 |
| `effect_executor` | `executeEffect` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/effects.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/effects.rs "abrupt_exit_after_synthetic_device_acceptance_does_not_repeat_the_action") | SQLite 持久认领后进程退出。重启只查询模拟设备。 |
| `effect_executor` | `lookupEffect` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/effects.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/effects.rs "lost_reply_restart_revoke_and_settle_once_without_second_action") | 已撤权任务可以按独立读取权限对账。执行器须能提供原回执。 |
| `resource_provider` | `readInput` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/input.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/input.rs "capability_is_bound_to_runtime_interval_reader_and_shared_attempt_budget") | 受控本地资源，仅当授权、来源和宿主运行期吻合时允许读取。重复开句柄共用尝试预算。 |
| `device_adapter` | `readInput` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/input.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/input.rs "simulator_rejects_wrong_stream_clock_size_duplicate_and_revocation_during_read") | 本机模拟样本检查来源、时钟、长度、序号、期限和读取前后许可。无真实硬件或硬实时保证。 |

</details>

### WRP-Connection

发现候选端点，认证、选路、迁移与重连。Link 是使用接口的客户端。

**当前边界**　Link 有三机自动和强制公共中继记录。两台 Linux 原生客户端对固定成员的直连探测超时，经私网 WRP 中继取得多数读。目录撤销补发和短租约恢复限本机试验。另有单会话同地址族 UDP 换端口试验，仅本机回环。

**下一项验收**　跨运营商及 UDP 受限网络中切换直连和独立中继，主体、权限和原操作键保持一致。

[`crates/wrp-node/src/connection/discovery.rs`](../../../crates/wrp-node/src/connection/discovery.rs) · [`crates/wrp-node/src/connection/turn_relay.rs`](../../../crates/wrp-node/src/connection/turn_relay.rs) · [`crates/wrp-node/src/connection/tunnel/host.rs`](../../../crates/wrp-node/src/connection/tunnel/host.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/directory/mod.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/directory/mod.rs) · [`experiments/wrp-link/src/transport.rs`](../../../experiments/wrp-link/src/transport.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/node/publisher.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/node/publisher.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/directory/tunnels.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/directory/tunnels.rs) · [`crates/wrp-node/src/clients/account_assets/diagnostics.rs`](../../../crates/wrp-node/src/clients/account_assets/diagnostics.rs) · [`tools/multihost/relay.py`](../../../tools/multihost/relay.py) · [`crates/wrp-transport-quic/src/migration.rs`](../../../crates/wrp-transport-quic/src/migration.rs) · [`crates/wrp-transport-quic/tests/transport.rs`](../../../crates/wrp-transport-quic/tests/transport.rs) · [`crates/wrp-protocol/src/connectivity/path.rs`](../../../crates/wrp-protocol/src/connectivity/path.rs)

<details><summary>查看 10 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `origin_client` | `resolvePeer` | 相关场景测试 | [源码](../../../crates/wrp-node/src/connection/discovery.rs) · [测试](../../../crates/wrp-node/src/connection/discovery.rs "discovery_enforces_fresh_signed_projections_without_downgrade") | 目录记录核验新鲜度，拒绝降级。实际可达性需按网络实测。 |
| `node_service` | `resolvePeer` | 相关场景测试 | [源码](../../../crates/wrp-node/src/connection/discovery.rs) · [测试](../../../crates/wrp-node/src/connection/discovery.rs "discovery_enforces_fresh_signed_projections_without_downgrade") | 目录记录核验新鲜度，拒绝降级。实际可达性需按网络实测。 |
| `origin_client` | `connectAuthenticated` | 相关场景测试 | [源码](../../../crates/wrp-transport-quic/src/lib.rs) · [测试](../../../crates/wrp-transport-quic/tests/transport.rs "real_ipv6_quic_roundtrip_authenticates_both_peers") | 固定登记的 QUIC 两端互认。跨运营者信任协商未验收。 |
| `node_service` | `connectAuthenticated` | 相关场景测试 | [源码](../../../crates/wrp-transport-quic/src/lib.rs) · [测试](../../../crates/wrp-transport-quic/tests/transport.rs "real_ipv6_quic_roundtrip_authenticates_both_peers") | 固定登记的 QUIC 两端互认。跨运营者信任协商未验收。 |
| `origin_client` | `migratePath` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/world_client.rs) · [测试](../../../crates/wrp-node/src/clients/world_client.rs "mixed_family_routes_fallback_to_ipv4_without_repeating_lost_ack_write") | 混合地址族重选，丢回复后不重发原写入。未保证在线流无缝迁移。 |
| `node_service` | `migratePath` | 相关场景测试 | [源码](../../../crates/wrp-transport-quic/src/migration.rs) · [测试](../../../crates/wrp-transport-quic/tests/transport.rs "ipv6_rebinding_preserves_one_authenticated_connection_without_replaying_an_intent") | 独占 QUIC 客户端端点同地址族换本地端口，要求路径质询、响应和只读回声。仅回环 IPv4 与 IPv6，未接入共享端点、跨网或公网中继切换。 |
| `origin_client` | `observeConnectivity` | 相关场景测试 | [源码](../../../crates/wrp-node/src/connection/stun.rs) · [测试](../../../crates/wrp-node/src/connection/stun.rs "xor_mapped_address_round_trips_ipv4_and_ipv6") | STUN 映射地址格式覆盖 IPv4 与 IPv6。映射不证明公网直达。 |
| `node_service` | `observeConnectivity` | 相关场景测试 | [源码](../../../crates/wrp-node/src/connection/stun.rs) · [测试](../../../crates/wrp-node/src/connection/stun.rs "xor_mapped_address_round_trips_ipv4_and_ipv6") | STUN 映射地址格式覆盖 IPv4 与 IPv6。映射不证明公网直达。 |
| `directory_provider` | `publishCandidate` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-zeroconf/directory/mod.rs) · [测试](../../../crates/wrp-node/tests/zero_config_e2e.rs "signed_node_publishes_trusted_record_and_refreshes_sequence") | 固定信任的目录接收签名发布与续期。独立目录联邦待验。 |
| `relay_provider` | `openRelay` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-zeroconf/turn_service.rs) · [测试](../../../crates/wrp-node/tests/zero_config_e2e.rs "world_client_reaches_host_through_turn_server_cli") | 经独立 TURN 进程到达世界宿主。未评估公开运营中继的承载量。 |

</details>

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`link/relay-only`](../../../experiments/wrp-link/three-host-alpha2.json) · [`world/ipv6-unavailable-falls-back-to-pinned-physical-ipv4-route`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/device-7-pinned-relay-quorum-read`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/device-8-pinned-relay-quorum-read`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

## 身份与治理

### WRP-Identity

稳定账户、设备、控制代次、恢复与可选别名。公钥与业务账户分开。

**当前边界**　Pelagos 和账户资产组分别验证了守护者恢复。后者在三个设备上核对同一账户的不同证书、两人门限与新设备延续余额。两组不共享创世、代次或撤权决定。工坊与 Link 仍独立。个人读取器按出处保留可信前缀，撤销时也抬高最低位置。账户目录服务现在有 transport-neutral 的签名公开读取、已认证会话绑定和严格 durable checkpoint 发布模式，能把会话固定到一个 AccountId、控制代次和登记操作，并要求宿主在当前 revision 安装复制组已确认的 checkpoint。真实 QUIC 会话、复制组自动注入和密钥轮换仍未接入。起点和时间须由调用者妥善留存。

**下一项验收**　同一账户换设备、换世界后保留授权范围。撤销、恢复和同键重登均隔离旧请求。

[`crates/wrp-core/src/account.rs`](../../../crates/wrp-core/src/account.rs) · [`crates/wrp-core/src/account_directory.rs`](../../../crates/wrp-core/src/account_directory.rs) · [`crates/wrp-protocol/src/identity_document.rs`](../../../crates/wrp-protocol/src/identity_document.rs) · [`crates/wrp-protocol/src/control_migration_proof.rs`](../../../crates/wrp-protocol/src/control_migration_proof.rs) · [`crates/wrp-replication/src/control_migration.rs`](../../../crates/wrp-replication/src/control_migration.rs) · [`crates/wrp-node/src/services/account_region.rs`](../../../crates/wrp-node/src/services/account_region.rs) · [`crates/wrp-node/src/services/account_directory.rs`](../../../crates/wrp-node/src/services/account_directory.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs) · [`crates/wrp-node/src/clients/account_client.rs`](../../../crates/wrp-node/src/clients/account_client.rs) · [`tools/multihost/account.py`](../../../tools/multihost/account.py) · [`crates/wrp-replication/src/account_assets/admission.rs`](../../../crates/wrp-replication/src/account_assets/admission.rs) · [`crates/wrp-replication/src/registry.rs`](../../../crates/wrp-replication/src/registry.rs) · [`crates/wrp-node/src/clients/personal/control.rs`](../../../crates/wrp-node/src/clients/personal/control.rs) · [`crates/wrp-node/tests/personal.rs`](../../../crates/wrp-node/tests/personal.rs) · [`crates/wrp-replication/src/account_assets/views.rs`](../../../crates/wrp-replication/src/account_assets/views.rs)

<details><summary>查看 18 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `authority_service` | `enrollDevice`、`revokeDevice` | 相关场景测试 | [源码](../../../crates/wrp-core/src/account.rs) · [测试](../../../crates/wrp-core/src/account.rs "device_enrollment_is_idempotent_and_revoke_is_explicit") | 账户设备登记与显式撤销可重放。跨权威域同步待验。 |
| `authority_service` | `recoverControl` | 相关场景测试 | [源码](../../../crates/wrp-core/src/account.rs) · [测试](../../../crates/wrp-core/src/account.rs "recovery_requires_distinct_threshold_approvals_and_increments_epoch") | 独立守护者门限确认后提升控制代次。 |
| `authority_service` | `resolveControl` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/account_assets/admission.rs) · [测试](../../../crates/wrp-replication/src/account_assets/tests/authorization.rs "access_cannot_be_inherited_from_mapping_or_an_old_enrollment") | 账户资产组拒绝过期设备映射。通用权威查询接口待接入。 |
| `client_verifier` | `verifyControl` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/control.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "a_verified_floor_survives_denial_forks_recovery_and_same_key_reenrollment") | 从所选账户资产域核验已接受历史前缀、账户、设备和登记操作。读屏障和恢复起点由可信本机适配器提供，未发布跨域控制证明。 |
| `client_verifier` | `fetchControl` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/control.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "a_verified_floor_survives_denial_forks_recovery_and_same_key_reenrollment") | 从所选账户资产域核验已接受历史前缀、账户、设备和登记操作。读屏障和恢复起点由可信本机适配器提供，未发布跨域控制证明。 |
| `authority_service` | `createAccount`、`readAccount`、`updateAccountProfile`、`updateRecoveryPolicy`、`requestAccountClosure`、`cancelAccountClosure`、`finalizeAccountClosure`、`proposeControlMigration`、`acceptControlMigration`、`finalizeControlMigration`、`activateControlMigration`、`cancelControlMigration` | 未定位实现 | 待接入 | 候选接口和状态边界已定义，当前参考节点没有这些操作的实现入口或运行验收。 |

</details>

对应三机记录　[`workshop/controller-enrolled-device`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/device-revoked`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/same-device-new-enrollment`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/old-grant-stays-revoked`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/guardian-CommitRecovery`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/replacement-device-continues`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/old-device-still-denied-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/old-controller-still-denied-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/account-identity-is-shared-between-distinct-keys`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/one-of-two-guardians-insufficient`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/guardian-recovery-committed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/new-device-retains-account`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/old-device-still-fenced-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`controller-enrolled-device`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`device-revoked`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`same-device-new-enrollment`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`old-grant-stays-revoked`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Domain

声明规则、成员、配置代次与故障模型。每个严格约束确定一个决定域。

**当前边界**　既有三机试验验证固定成员和授权策略。新增受控换席使用治理签名、状态前提和联合配置，仅单机回环验证。双域契约有跨语言合成向量，尚未承载真实库存。

**下一项验收**　移除门户并切换域配置，拒绝过时成员和不同故障模型的证明混用。

[`crates/wrp-node/src/runtime/config.rs`](../../../crates/wrp-node/src/runtime/config.rs) · [`crates/wrp-replication/src/quic.rs`](../../../crates/wrp-replication/src/quic.rs) · [`crates/wrp-protocol/src/membership.rs`](../../../crates/wrp-protocol/src/membership.rs) · [`specs/architecture/managed-seats-v1-candidate-vectors.json`](../../../specs/architecture/managed-seats-v1-candidate-vectors.json) · [`conformance/node/check_managed_seats_v1.mjs`](../../../conformance/node/check_managed_seats_v1.mjs) · [`crates/wrp-replication/src/quic/membership.rs`](../../../crates/wrp-replication/src/quic/membership.rs) · [`crates/wrp-replication/tests/membership.rs`](../../../crates/wrp-replication/tests/membership.rs) · [`specs/architecture/bilateral-transfer-v1-candidate-vectors.json`](../../../specs/architecture/bilateral-transfer-v1-candidate-vectors.json) · [`conformance/node/check_bilateral_transfer_v1.mjs`](../../../conformance/node/check_bilateral_transfer_v1.mjs) · [`crates/wrp-protocol/src/interop.rs`](../../../crates/wrp-protocol/src/interop.rs) · [`crates/wrp-protocol/src/interop/tests.rs`](../../../crates/wrp-protocol/src/interop/tests.rs)

<details><summary>查看 5 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `replica` | `describeDomain` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/config.rs) · [测试](../../../crates/wrp-node/tests/zero_config_e2e.rs "world_client_discovers_direct_candidate_and_describes_host") | 客户端可发现并描述已配置的世界宿主。范围限于现有服务剖面。 |
| `governance_authority` | `describeDomain` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic/membership.rs) · [测试](../../../crates/wrp-replication/tests/membership.rs "learner_must_catch_up_and_only_the_new_quorum_survives_restart") | 受控组多数读返回本域当前配置、投票集和应用位置。限已认证宿主，非公开治理历史服务。 |
| `governance_authority` | `proposeConfiguration`、`activateConfiguration` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic/membership.rs) · [测试](../../../crates/wrp-replication/tests/membership.rs "conflicting_signed_edits_at_the_same_boundary_can_install_only_one_voter_set") | 治理签名绑定提案与配置、日志边界和激活窗口。同一位置的冲突提案至多生效一个。限预登记节点池。 |
| `governance_authority` | `negotiateInterop` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/interop.rs) · [测试](../../../crates/wrp-protocol/src/interop/tests.rs "independent_bilateral_vectors_bind_both_current_governances_and_all_terms") | 双方按各自门限批准相同的配置、规则、对象映射、许可和补救条款。合成向量，回执认证与检查点终局另行核验。 |

</details>

对应三机记录　[`world/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Authorization

有序核验用途、域、设备代次、共享预算与撤销。预检查不消费额度。

**当前边界**　Rust core 已新增按 DomainId 隔离的确定性授权状态模型，支持固定角色目录、能力集合、资源范围、用途、数据分类、可信时间、预算、授权授予/撤销和操作幂等。role-directory wire service 已有 bounded 读取、治理操作和已认证会话适配器，会话绑定域与 policy epoch 并拒绝旧 epoch 写入。仍未接入通用复制服务、真实 QUIC 会话安装、治理签名验证、客户端管理 API 与所有业务域。

**下一项验收**　为授权 profile 提供规范编码和跨语言向量，集成复制决定边界，验证域隔离、管理员防提权、撤权及时性、缓存失效和分区恢复。

[`crates/wrp-core/src/authorization.rs`](../../../crates/wrp-core/src/authorization.rs) · [`crates/wrp-core/src/account.rs`](../../../crates/wrp-core/src/account.rs) · [`crates/wrp-core/src/agent.rs`](../../../crates/wrp-core/src/agent.rs) · [`crates/wrp-replication/src/account_region.rs`](../../../crates/wrp-replication/src/account_region.rs) · [`crates/wrp-node/src/services/role_directory.rs`](../../../crates/wrp-node/src/services/role_directory.rs) · [`crates/wrp-world/src/workshop.rs`](../../../crates/wrp-world/src/workshop.rs) · [`crates/wrp-node/tests/workshop_cli.rs`](../../../crates/wrp-node/tests/workshop_cli.rs) · [`crates/wrp-core/src/agent/shared.rs`](../../../crates/wrp-core/src/agent/shared.rs) · [`crates/wrp-replication/src/account_assets/admission.rs`](../../../crates/wrp-replication/src/account_assets/admission.rs) · [`crates/wrp-node/src/services/account_assets/mod.rs`](../../../crates/wrp-node/src/services/account_assets/mod.rs) · [`crates/wrp-node/src/clients/personal/control.rs`](../../../crates/wrp-node/src/clients/personal/control.rs) · [`crates/wrp-node/tests/personal.rs`](../../../crates/wrp-node/tests/personal.rs)

<details><summary>查看 10 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_instance` | `grant`、`revoke` | 相关场景测试 | [源码](../../../crates/wrp-world/src/workshop.rs) · [测试](../../../crates/wrp-world/src/workshop/tests.rs "grant_revocation_and_craft_have_one_order") | 工坊授权、撤销与制作由同一日志排序，限固定动作。 |
| `domain_instance` | `consumeOrReserve` | 相关场景测试 | [源码](../../../crates/wrp-core/src/agent/shared.rs) · [测试](../../../crates/wrp-replication/src/agent/shared/tests.rs "quorum_orders_two_authorized_calls_for_one_remaining_budget") | 同一根委托的两条授权竞争剩余额度。跨服务额度结算待验。 |
| `domain_instance` | `checkScope` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/account_assets/admission.rs) · [测试](../../../crates/wrp-replication/src/account_assets/tests/authorization.rs "spend_without_read_does_not_authorize_balance_history_or_mint") | 支出权不会自动授予读取、历史查询或发行权。 |
| `policy_engine` | `evaluatePolicy` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/control.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "current_policy_pins_recipient_purpose_history_enrollment_and_deadline") | 个人读取策略精确匹配主体、接收人、用途、版本、最低位置和期限。限本机盘点及选定引用披露，无远端授信。 |
| `client_enforcer` | `allowDisclosure` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/control.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "current_policy_pins_recipient_purpose_history_enrollment_and_deadline") | 个人读取策略精确匹配主体、接收人、用途、版本、最低位置和期限。限本机盘点及选定引用披露，无远端授信。 |
| `domain_instance` | `listRoleCatalog`、`proposeRoleCatalog`、`activateRoleCatalog`、`listRoleAssignments` | 未定位实现 | 待接入 | 候选接口和状态边界已定义，当前参考节点没有这些操作的实现入口或运行验收。 |

</details>

对应三机记录　[`workshop/concurrent-agents-one-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/revoked-agent-cannot-replay`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/retained-shared-grant-exhaustion`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/issuer-list-and-grant-are-both-required`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/reader-cannot-spend`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/same-epoch-stale-grant-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/old-journal-no-authority`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`one-shared-grant`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`concurrent-agents-one-winner`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`revoked-agent-cannot-replay`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`retained-shared-grant-exhaustion`](../../../specs/validation/runs/workshop-pair-20261222.json)

## 状态与复制

### WRP-State

同序输入产生确定性结果，按版本和共享约束复核。预测值不可结算。

**当前边界**　世界和资产在争用时仅有一名获胜者，已确认操作可按原键恢复。

**下一项验收**　重复、乱序、过期和同键异参经过快照、切主后仍有唯一可解释的结果。

[`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs) · [`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs)

<details><summary>查看 7 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `transition_engine` | `validateCommand` | 相关场景测试 | [源码](../../../crates/wrp-world/src/lib.rs) · [测试](../../../crates/wrp-world/src/lib.rs "distance_and_invalid_commands_leave_state_unchanged") | 距离、命令和前置条件无效时保留原状态。当前以单世界为例。 |
| `domain_instance` | `validateCommand` | 相关场景测试 | [源码](../../../crates/wrp-world/src/lib.rs) · [测试](../../../crates/wrp-world/src/lib.rs "distance_and_invalid_commands_leave_state_unchanged") | 距离、命令和前置条件无效时保留原状态。当前以单世界为例。 |
| `transition_engine` | `applyDecision` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/application.rs) · [测试](../../../crates/wrp-replication/src/application.rs "world_and_social_requests_have_distinct_typed_deterministic_adapters") | 世界与社交应用分别应用确定性决定，按各自日志重放。 |
| `domain_instance` | `applyDecision` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/application.rs) · [测试](../../../crates/wrp-replication/src/application.rs "world_and_social_requests_have_distinct_typed_deterministic_adapters") | 世界与社交应用分别应用确定性决定，按各自日志重放。 |
| `domain_instance` | `readAtVersion` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/account_assets/views.rs) · [测试](../../../crates/wrp-replication/src/account_assets/tests/ledger.rs "inventory_pages_are_ordered_filtered_and_fenced_by_revision") | 账户资产分页固定版本并过滤未授权对象。 |
| `transition_engine` | `replayCheckpoint` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/application.rs) · [测试](../../../crates/wrp-replication/src/tests.rs "complete_state_survives_snapshot_transfer_and_restart") | 世界快照经传输、重启恢复原状态。其他应用需要独立向量。 |
| `domain_instance` | `replayCheckpoint` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/application.rs) · [测试](../../../crates/wrp-replication/src/tests.rs "complete_state_survives_snapshot_transfer_and_restart") | 世界快照经传输、重启恢复原状态。其他应用需要独立向量。 |

</details>

对应三机记录　[`world/concurrent-actors-have-one-replicated-scarce-resource-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/concurrent-transfer-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Event

区分意图、观测、决定和履约。已提交事件可按游标重读，消费者按事件键去重。

**当前边界**　工坊与物品候选应用可按授权账户拉取有界事件。通用宿主下按出处核验并恢复收件。尚缺跨运营者推送和无限期归档。

**下一项验收**　原子提交后通知前退出，重启后补投。重复通知只产生一次消费，撤权后不继续泄露内容。

[`crates/wrp-social/src/checkpoint.rs`](../../../crates/wrp-social/src/checkpoint.rs) · [`crates/wrp-replication/src/account_region.rs`](../../../crates/wrp-replication/src/account_region.rs) · [`crates/wrp-world/src/workshop.rs`](../../../crates/wrp-world/src/workshop.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs) · [`crates/wrp-store/src/client.rs`](../../../crates/wrp-store/src/client.rs) · [`crates/wrp-node/src/services/activity.rs`](../../../crates/wrp-node/src/services/activity.rs) · [`crates/wrp-node/tests/host_lifecycle/activity.rs`](../../../crates/wrp-node/tests/host_lifecycle/activity.rs) · [`crates/wrp-node/src/runtime/activity.rs`](../../../crates/wrp-node/src/runtime/activity.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_instance` | `subscribe` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/activity.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/activity.rs "authorized_windows_resume_per_source_skip_other_actors_and_refuse_lost_history") | 工坊与物品两个域模型按账户限制可见事件和每次拉取数量。读取屏障、身份与授权由受信任入口核实。 |
| `subscriber` | `acknowledge` | 相关场景测试 | [源码](../../../crates/wrp-store/src/client.rs) · [测试](../../../crates/wrp-store/src/client/tests.rs "duplicate_overlapping_and_failing_pages_never_skip_an_event") | 本地收件与进度在重叠、失败页面下不漏事件。没有跨域确认协议。 |
| `domain_instance` | `resume` | 相关场景测试 | [源码](../../../crates/wrp-world/src/workshop.rs) · [测试](../../../crates/wrp-world/src/workshop/tests.rs "event_pages_require_controller_and_own_cursor") | 工坊按控制权和账户专用游标续读事件。 |
| `subscriber` | `followStream` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/workshop_client/journal.rs) · [测试](../../../crates/wrp-node/tests/workshop_cli.rs "separate_processes_fence_agents_and_reconcile_effects_after_election_and_restart") | 工坊客户端在选主和重启后对账。未提供所有域的统一订阅器。 |

</details>

对应三机记录　[`workshop/event-page-private`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-cursor-and-items-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-repeated-sync-does-not-duplicate`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`event-page-private`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`event-cursor-recovery`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Store

持久化日志、投票、快照、去重与待发记录，保证恢复前缀连续。

**当前边界**　复制组保留数据库重启，工坊收件游标和资产原操作均可恢复。账户资产组跨设备只读复核并保留原回执。物理断电与长期归档未验收。本地客户端、履约和资产决定库支持停写后整理 SQLite 页，精确核对内容，不删历史。客户端支持严格重开、按进度原子追加及停写后本地备份。

**下一项验收**　磁盘满、旧快照回灌、损坏、冷恢复和断电分开测试，未决事务与去重键不丢失。

[`crates/wrp-replication/src/store.rs`](../../../crates/wrp-replication/src/store.rs) · [`crates/wrp-store/src/lib.rs`](../../../crates/wrp-store/src/lib.rs) · [`crates/wrp-world-store/src/lib.rs`](../../../crates/wrp-world-store/src/lib.rs) · [`crates/wrp-social-store/src/lib.rs`](../../../crates/wrp-social-store/src/lib.rs) · [`crates/wrp-store/src/client.rs`](../../../crates/wrp-store/src/client.rs) · [`crates/wrp-store/src/client/tests.rs`](../../../crates/wrp-store/src/client/tests.rs) · [`crates/wrp-store/src/publisher.rs`](../../../crates/wrp-store/src/publisher.rs) · [`crates/wrp-node/src/clients/account_assets/journal.rs`](../../../crates/wrp-node/src/clients/account_assets/journal.rs) · [`crates/wrp-store/src/effects.rs`](../../../crates/wrp-store/src/effects.rs) · [`crates/wrp-store/src/effects/tests.rs`](../../../crates/wrp-store/src/effects/tests.rs) · [`crates/wrp-store/src/maintenance.rs`](../../../crates/wrp-store/src/maintenance.rs) · [`crates/wrp-node/src/runtime/activity/adapter.rs`](../../../crates/wrp-node/src/runtime/activity/adapter.rs) · [`crates/wrp-node/tests/host_lifecycle/activity.rs`](../../../crates/wrp-node/tests/host_lifecycle/activity.rs)

<details><summary>查看 10 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_instance` | `installCommittedBatch` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/store.rs) · [测试](../../../crates/wrp-replication/src/tests.rs "apply_failure_never_publishes_an_advanced_index") | 复制应用失败时不能提前推进安装位置。 |
| `domain_instance` | `checkpoint` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/store.rs) · [测试](../../../crates/wrp-replication/src/tests.rs "snapshot_mismatch_truncation_rollback_and_publication_failure_are_atomic") | 拒绝损坏、回退和不匹配的快照，发布失败保持原状态。 |
| `client_journal` | `restore` | 相关场景测试 | [源码](../../../crates/wrp-store/src/client.rs) · [测试](../../../crates/wrp-store/src/client/tests.rs "abrupt_exit_preserves_requests_but_not_partial_receipts_or_cursors") | 应用突退保留原请求，拒绝半条回执或游标。 |
| `node_store` | `restore` | 相关场景测试 | [源码](../../../crates/wrp-store/src/effects.rs) · [测试](../../../crates/wrp-store/src/effects/tests.rs "a_missing_wrong_or_older_store_never_becomes_a_fresh_executor") | 执行器禁止用新空库替代缺失、错属或过旧的日志。 |
| `domain_instance` | `restore` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/store.rs) · [测试](../../../crates/wrp-replication/src/tests.rs "semantically_valid_snapshot_must_preserve_every_accepted_operation") | 恢复后的历史前缀必须包含每条已受理操作。 |
| `client_journal` | `compact` | 相关场景测试 | [源码](../../../crates/wrp-store/src/client.rs) · [测试](../../../crates/wrp-store/src/client/tests.rs "compact_preserves_unconfirmed_requests_revoke_events_and_per_account_cursors") | 本机数据库整理前后核对全部原请求、确认结果和授权事件，保留分账户收件游标。 |
| `node_store` | `compact` | 相关场景测试 | [源码](../../../crates/wrp-store/src/effects.rs) · [测试](../../../crates/wrp-store/src/effects/tests.rs "compact_reopens_unknown_and_resolved_effects_without_new_dispatch") | 本机履约日志整理保留未知和已决结果。记录上限不变，长期归档待验。 |
| `domain_instance` | `compact` | 相关场景测试 | [源码](../../../crates/wrp-store/src/lib.rs) · [测试](../../../crates/wrp-store/src/lib.rs "maintenance_preserves_domain_replay_and_original_revision") | 单机资产域 SQLite 日志物理整理保留完整重放与原决定。未改动复制组日志裁剪策略。 |
| `client_journal` | `prepareOriginal` | 相关场景测试 | [源码](../../../crates/wrp-store/src/client.rs) · [测试](../../../crates/wrp-store/src/client/tests.rs "competing_local_process_connections_only_prepare_once") | 两个进程连接争同一原操作时只准备一次。 |
| `node_store` | `persistAttempt` | 相关场景测试 | [源码](../../../crates/wrp-store/src/effects.rs) · [测试](../../../crates/wrp-store/src/effects/tests.rs "concurrent_connections_have_one_dispatch_winner_and_one_final_receipt") | 并发认领同一履约键只有一个赢家，终局回执不能相互覆盖。 |

</details>

对应三机记录　[`world/all-physical-hosts-restart-retained-databases`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/all-balances-retained-after-full-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-prepared-while-quorum-unavailable`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-key-only-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-import-retained-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/replacement-retained-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/cross-device-receipt-confirmed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/retained-receipt-reverified`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-intent-not-committed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Replication

按故障模型选举、排序、复制、读屏障和成员切换。每个成员最多一票。

**当前边界**　既有三机记录验证固定成员组接管与恢复。新增仲裁、计算、世界发布、物品组件、社区审核、区域交接、学习者追赶和受控换席仅有单机回环证据。独立运营者、完全退役与容量上限待验。

**下一项验收**　新旧配置联合确认、退役成员回归和快照追赶。未经独立验收不可承诺拜占庭容错。

[`crates/wrp-replication/src/quic.rs`](../../../crates/wrp-replication/src/quic.rs) · [`crates/wrp-replication/src/store.rs`](../../../crates/wrp-replication/src/store.rs) · [`crates/wrp-replication/src/account_assets/mod.rs`](../../../crates/wrp-replication/src/account_assets/mod.rs) · [`crates/wrp-replication/tests/world_failover.rs`](../../../crates/wrp-replication/tests/world_failover.rs) · [`crates/wrp-replication/tests/alpine_replication.rs`](../../../crates/wrp-replication/tests/alpine_replication.rs) · [`crates/wrp-replication/tests/region_transfer.rs`](../../../crates/wrp-replication/tests/region_transfer.rs) · [`crates/wrp-replication/tests/participant_replication.rs`](../../../crates/wrp-replication/tests/participant_replication.rs) · [`crates/wrp-replication/src/arbitration.rs`](../../../crates/wrp-replication/src/arbitration.rs) · [`crates/wrp-replication/tests/arbitration.rs`](../../../crates/wrp-replication/tests/arbitration.rs) · [`crates/wrp-protocol/src/membership.rs`](../../../crates/wrp-protocol/src/membership.rs) · [`crates/wrp-replication/src/quic/membership.rs`](../../../crates/wrp-replication/src/quic/membership.rs) · [`crates/wrp-replication/tests/membership.rs`](../../../crates/wrp-replication/tests/membership.rs) · [`crates/wrp-replication/src/compute.rs`](../../../crates/wrp-replication/src/compute.rs) · [`crates/wrp-replication/src/publication.rs`](../../../crates/wrp-replication/src/publication.rs) · [`crates/wrp-replication/src/journal.rs`](../../../crates/wrp-replication/src/journal.rs) · [`crates/wrp-replication/tests/publication.rs`](../../../crates/wrp-replication/tests/publication.rs) · [`crates/wrp-replication/tests/compute.rs`](../../../crates/wrp-replication/tests/compute.rs) · [`crates/wrp-replication/src/seam.rs`](../../../crates/wrp-replication/src/seam.rs)

<details><summary>查看 5 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `voter` | `propose` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic.rs) · [测试](../../../crates/wrp-replication/tests/world_failover.rs "majority_failover_minority_fencing_and_full_restart_preserve_world") | 世界组多数派接管、少数派隔离与全组重启。限固定成员。 |
| `voter` | `readBarrier` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/replicated_world.rs) · [测试](../../../crates/wrp-node/tests/replica_cli.rs "three_processes_fence_minority_recover_keys_and_restart_without_portal") | 多进程试验隔离少数派并复核原操作。独立运营者待验。 |
| `voter` | `catchUp` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic.rs) · [测试](../../../crates/wrp-replication/src/quic.rs "real_ipv6_mutual_tls_replication_snapshot_catchup_and_leader_loss") | IPv6 回环 QUIC 投票者快照追赶与失主恢复。 |
| `learner` | `catchUp` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic/membership.rs) · [测试](../../../crates/wrp-replication/tests/membership.rs "learner_must_catch_up_and_only_the_new_quorum_survives_restart") | 离线学习者不能提升，完成快照追赶并通过复查后可参与换席。 |
| `voter` | `changeMembership` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/quic/membership.rs) · [测试](../../../crates/wrp-replication/tests/membership.rs "learner_must_catch_up_and_only_the_new_quorum_survives_restart") | 单机四端点经联合配置换席，旧多数失效，新多数重启后恢复。退席者仍是获准复制的学习者。 |

</details>

对应三机记录　[`world/majority-continues-with-second-actor`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`world/minority-read-refused`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/minority-read-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/minority-replay-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/replacement-quorum`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-balance-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-recovery-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/controller-and-device-retained-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

## 节点运行时

### WRP-Runtime

按配置管理节点本地角色的启动、恢复、就绪、预算、隔离与停止。领域决定由相应域负责。

**当前边界**　七组固定成员服务使用同一登记表。通用宿主另经本机测试，覆盖角色与域装配、逐次调用预检、故障隔离和排空。外部履约、受限输入和客户端日志均接入宿主。七组服务沿用各自的运行路径，历史三机结果不覆盖通用宿主。

**下一项验收**　恢复未完成前拒绝写入，关闭前停止新任务，受控重启后原键可查，停掉门户仍可运行。

[`crates/wrp-node/src/lib.rs`](../../../crates/wrp-node/src/lib.rs) · [`crates/wrp-node/src/services/replicated_world.rs`](../../../crates/wrp-node/src/services/replicated_world.rs) · [`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs) · [`crates/wrp-node/src/runtime/replica_runtime.rs`](../../../crates/wrp-node/src/runtime/replica_runtime.rs) · [`crates/wrp-node/src/runtime/group/mod.rs`](../../../crates/wrp-node/src/runtime/group/mod.rs) · [`crates/wrp-node/src/runtime/group/governance.rs`](../../../crates/wrp-node/src/runtime/group/governance.rs) · [`crates/wrp-framework/src/lib.rs`](../../../crates/wrp-framework/src/lib.rs) · [`crates/wrp-framework/src/catalog.rs`](../../../crates/wrp-framework/src/catalog.rs) · [`crates/wrp-framework/src/profile.rs`](../../../crates/wrp-framework/src/profile.rs) · [`crates/wrp-framework/src/plan.rs`](../../../crates/wrp-framework/src/plan.rs) · [`crates/wrp-node/src/runtime/assembly.rs`](../../../crates/wrp-node/src/runtime/assembly.rs) · [`crates/wrp-node/src/bin/wrp-trial/plan.rs`](../../../crates/wrp-node/src/bin/wrp-trial/plan.rs) · [`crates/wrp-framework/src/operation.rs`](../../../crates/wrp-framework/src/operation.rs) · [`crates/wrp-framework/src/lifecycle.rs`](../../../crates/wrp-framework/src/lifecycle.rs) · [`crates/wrp-framework/tests/composition.rs`](../../../crates/wrp-framework/tests/composition.rs) · [`crates/wrp-node/src/runtime/host.rs`](../../../crates/wrp-node/src/runtime/host.rs) · [`crates/wrp-node/tests/assembly_cli.rs`](../../../crates/wrp-node/tests/assembly_cli.rs) · [`crates/wrp-node/tests/host_lifecycle.rs`](../../../crates/wrp-node/tests/host_lifecycle.rs) · [`crates/wrp-node/src/runtime/host/calls.rs`](../../../crates/wrp-node/src/runtime/host/calls.rs) · [`crates/wrp-node/src/runtime/group/services.rs`](../../../crates/wrp-node/src/runtime/group/services.rs) · [`crates/wrp-node/src/runtime/effects.rs`](../../../crates/wrp-node/src/runtime/effects.rs) · [`crates/wrp-node/tests/host_lifecycle/effects.rs`](../../../crates/wrp-node/tests/host_lifecycle/effects.rs) · [`crates/wrp-node/src/runtime/activity.rs`](../../../crates/wrp-node/src/runtime/activity.rs) · [`crates/wrp-node/src/runtime/activity/adapter.rs`](../../../crates/wrp-node/src/runtime/activity/adapter.rs) · [`crates/wrp-node/tests/host_lifecycle/activity.rs`](../../../crates/wrp-node/tests/host_lifecycle/activity.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `node_host` | `validateAssembly` | 相关场景测试 | [源码](../../../crates/wrp-framework/src/plan.rs) · [测试](../../../crates/wrp-framework/tests/composition.rs "every_bundled_profile_has_a_complete_and_reversible_plan") | 解析全部内置模板，校验启动顺序和逆序关闭。不会启动服务。 |
| `node_host` | `startAndRecover` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/host.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle.rs "inconsistent_history_is_quarantined_per_domain") | 合作式适配器恢复失败时只隔离相应域。 |
| `node_host` | `readiness` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/host/calls.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle.rs "admission_compares_scope_and_fences_decisions_separately_from_reads") | 按角色、操作和域身份分开检查读取与写入条件。 |
| `node_host` | `drainAndStop` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/host.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle.rs "interrupted_drain_keeps_handles_and_rejects_new_work_until_retry") | 排空失败时关闭入口并保留句柄，允许重新排空。 |

</details>

对应三机记录　[`world/physical-quorum-write`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/issuer-quorum-confirmed`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/direct-accepted`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/replacement-has-quorum`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/minority-read-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/same-version-read-after-leader-loss`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/controller-and-device-retained-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`replacement-has-quorum`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`minority-read-fenced`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`minority-write-fenced`](../../../specs/validation/runs/workshop-pair-20261222.json)

## 资源与计算

### WRP-Content

内容寻址、版本、依赖、许可和发布。持有字节不代表持有权利。

**当前边界**　清单有跨语言向量。新增双保管目录和授权回退仅在本机以 16 KiB 内的单块场景验证。缺跨机持续保管证明和自动修复。

**下一项验收**　检查发布者来源、同意和许可。节点离线后从获准副本恢复，缺失与篡改有不同结果。

[`crates/wrp-protocol/src/content.rs`](../../../crates/wrp-protocol/src/content.rs) · [`specs/content/manifest-v1-vectors.json`](../../../specs/content/manifest-v1-vectors.json) · [`crates/wrp-node/src/services/creation/custody.rs`](../../../crates/wrp-node/src/services/creation/custody.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `storage_provider` | `put`、`get` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/custody.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "retained_blocks_survive_reopen_and_never_relax_scope_budget_or_expiry") | 本机文件保管者保存单块场景，按权限校验整块后允许分段读取。限 16 KiB。 |
| `domain_service` | `publishManifest` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/content.rs) · [测试](../../../crates/wrp-protocol/src/content.rs "published_content_vectors_freeze_cbor_digest_and_resource_bytes") | 公开向量固定清单编码与资源字节。发布者授权、签名与在线发布尚未接入。 |
| `domain_service` | `retain` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/custody.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "retained_blocks_survive_reopen_and_never_relax_scope_budget_or_expiry") | 独立目录、保管者与条款绑定，重复认领核对原数据。仅验证本地租约和重新打开，缺跨运营者持续保管审计。 |
| `consumer` | `verifyBlock` | 相关场景测试 | [源码](../../../crates/wrp-protocol/src/content.rs) · [测试](../../../crates/wrp-protocol/src/content.rs "verify_bytes_rejects_tamper_missing_and_extra_resources") | 可识别资源篡改、缺失与额外内容。试验限清单列明的完整资源。 |
| `consumer` | `fetchBlock` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/custody.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "authorized_fallback_skips_a_damaged_or_revoked_holder_and_fails_closed") | 本机双副本授权重选，过期拒读，损坏不得覆盖。限有界场景，不含公网传输。 |

</details>

### WRP-Compute

对有预算的任务做选择、调度、验证、取消和计量。计算结果先作为候选。

**当前边界**　既有两台 Worker 实测固定调查。新增 Pelagos 任务租约、改派、取消、切主与确定性复算在本机三投票者验证。通用异构调度和结算待验。

**下一项验收**　分片任务可重派，验证错误结果，重复完成只结算一次。区分冗余校验、持久副本与并行加速。

[`experiments/wrp-link/src/survey.rs`](../../../experiments/wrp-link/src/survey.rs) · [`crates/wrp-world/src/pelagos.rs`](../../../crates/wrp-world/src/pelagos.rs) · [`crates/wrp-core/src/compute.rs`](../../../crates/wrp-core/src/compute.rs) · [`crates/wrp-replication/src/compute.rs`](../../../crates/wrp-replication/src/compute.rs) · [`crates/wrp-replication/tests/compute.rs`](../../../crates/wrp-replication/tests/compute.rs) · [`crates/wrp-node/src/services/creation/plan.rs`](../../../crates/wrp-node/src/services/creation/plan.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs) · [`crates/wrp-node/src/bin/wrp-trial/quorum.rs`](../../../crates/wrp-node/src/bin/wrp-trial/quorum.rs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `coordinator` | `submitJob`、`acceptResult`、`lookupJob` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/compute.rs) · [测试](../../../crates/wrp-replication/tests/compute.rs "jobs_bind_one_decision_two_enrolled_workers_and_the_profile_result") | 每组一个 Pelagos 作业。投票者按固定生成器复算，原键可重查。需要宿主认证授权与时钟，不接受任意程序。 |
| `coordinator` | `claimAttempt`、`cancelJob` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/compute.rs) · [测试](../../../crates/wrp-replication/tests/compute.rs "quorum_orders_racing_attempts_reassignment_and_one_recoverable_result") | 单机三投票者验证争抢、到期改派、旧结果隔离和恢复。同组另测取消。每次认领保留预算支出，无真实结算。 |
| `worker` | `runAttempt` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/plan.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "dispatch_checks_fresh_authorization_attempt_identity_and_expiry") | 本地受限工作者复查任务授权和实时租约，只生成 Pelagos 场景。远程执行池与资源隔离待验。 |

</details>

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`link/relay-only`](../../../experiments/wrp-link/three-host-alpha2.json)

### WRP-Asset

余额、所有权、预留、释放和跨域交接。跨域以源域唯一终局为准。

**当前边界**　原资产组验证并发转账、预留和完整原件查询。可选账户资产组在一个日志中排序设备控制和资产决定，两台主机竞争同一版本时只有一笔成功。跨域协调器尚未原子接入库存。本机跨域盘点分列各域资产，不合计同名余额。

**下一项验收**　目标已准备而源失联时不重复花费、不单方面退款，恢复后能查唯一终局。

[`crates/wrp-core/src/lib.rs`](../../../crates/wrp-core/src/lib.rs) · [`crates/wrp-core/src/transfer.rs`](../../../crates/wrp-core/src/transfer.rs) · [`crates/wrp-replication/src/assets.rs`](../../../crates/wrp-replication/src/assets.rs) · [`crates/wrp-protocol/src/transfer_proof.rs`](../../../crates/wrp-protocol/src/transfer_proof.rs) · [`crates/wrp-node/src/services/asset_service.rs`](../../../crates/wrp-node/src/services/asset_service.rs) · [`crates/wrp-node/src/clients/asset_client.rs`](../../../crates/wrp-node/src/clients/asset_client.rs) · [`crates/wrp-node/src/clients/asset_client/journal.rs`](../../../crates/wrp-node/src/clients/asset_client/journal.rs) · [`specs/assets/recovery.schema.json`](../../../specs/assets/recovery.schema.json) · [`crates/wrp-replication/src/account_assets/mod.rs`](../../../crates/wrp-replication/src/account_assets/mod.rs) · [`crates/wrp-node/src/services/account_assets/wire.rs`](../../../crates/wrp-node/src/services/account_assets/wire.rs) · [`tools/multihost/account_assets.py`](../../../tools/multihost/account_assets.py) · [`crates/wrp-protocol/src/interop.rs`](../../../crates/wrp-protocol/src/interop.rs) · [`crates/wrp-protocol/src/interop/tests.rs`](../../../crates/wrp-protocol/src/interop/tests.rs) · [`crates/wrp-node/src/clients/personal/inventory.rs`](../../../crates/wrp-node/src/clients/personal/inventory.rs) · [`crates/wrp-node/tests/personal.rs`](../../../crates/wrp-node/tests/personal.rs)

<details><summary>查看 8 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_service` | `issueOrTransfer`、`reserveOrRelease` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/account_assets/mod.rs) · [测试](../../../crates/wrp-replication/src/account_assets/tests/ledger.rs "competing_spends_reservation_and_replay_preserve_supply_at_each_version") | 同一账户资产组的竞争支出、预留和重放保持供应量。 |
| `domain_service` | `prepareTransfer` | 相关场景测试 | [源码](../../../crates/wrp-core/src/transfer.rs) · [测试](../../../crates/wrp-replication/tests/region_transfer.rs "target_transfer_prepare_and_activation_restore_on_all_replicas") | 目标转移应用复制并恢复准备和激活记录。未接入真实库存。 |
| `domain_service` | `finalizeTransfer` | 相关场景测试 | [源码](../../../crates/wrp-core/src/transfer.rs) · [测试](../../../crates/wrp-replication/tests/region_transfer.rs "source_transfer_finality_is_replicated_and_restored_with_original_receipts") | 源应用保留原回执与唯一终局。跨域库存扣增仍待接线。 |
| `domain_service` | `resolveTransfer` | 相关场景测试 | [源码](../../../crates/wrp-core/src/transfer.rs) · [测试](../../../crates/wrp-core/src/transfer.rs "all_delivery_sequences_preserve_single_terminal_and_single_usable_side") | 交付顺序枚举保持单一终局和单边可用。只覆盖转移状态机。 |
| `domain_service` | `inventory` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/account_assets/views.rs) · [测试](../../../crates/wrp-replication/src/account_assets/tests/ledger.rs "inventory_pages_are_ordered_filtered_and_fenced_by_revision") | 账户资产组固定版本的授权分页盘点。 |
| `client_view` | `presentInventory`、`refreshInventory` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/inventory.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "two_independent_inventory_sources_never_merge_balances_or_accept_a_foreign_cursor") | 同一账户按两个独立出处读取和显示，逐页重查授权与历史，拒绝混用游标。认证读取由本地测试提供。 |

</details>

对应三机记录　[`asset/concurrent-transfer-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/supply-conserved-after-contention`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/reservation-key-retained`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/exact-lookup-mismatch-rejected`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/exact-lookup-mismatch-hidden-from-other-actor`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-read-only-import-after-leader-loss`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-confirmed-resend-only-reads`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/two-devices-compete-one-accepted-one-stale`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/conserved-after-contention`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/changed-original-grant-conflict`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/no-double-release`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/supply-conserved-after-full-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Things

物件实例、位置、容器、耐久、装备和材料。物体可以没有可交易权利。

**当前边界**　已有唯一实例、容器容量、装备槽和墓碑。个人展示按授权裁剪，复核来源、代次和父容器控制链。带类型的名称和灯光使用独立格式，验证无损升级、容器转手及同版本编辑竞争。通用组件扩展与借用权分离待验。

**下一项验收**　借出、存入容器及世界放置不改变所有权。争同一空槽、同一原料或父容器容量时守恒。

[`crates/wrp-core/src/asset_instance.rs`](../../../crates/wrp-core/src/asset_instance.rs) · [`crates/wrp-replication/src/instances.rs`](../../../crates/wrp-replication/src/instances.rs) · [`crates/wrp-core/src/asset_instance/view.rs`](../../../crates/wrp-core/src/asset_instance/view.rs) · [`crates/wrp-core/src/asset_instance/view/tests.rs`](../../../crates/wrp-core/src/asset_instance/view/tests.rs) · [`crates/wrp-core/src/asset_instance/components.rs`](../../../crates/wrp-core/src/asset_instance/components.rs) · [`crates/wrp-replication/tests/things.rs`](../../../crates/wrp-replication/tests/things.rs) · [`crates/wrp-replication/src/things.rs`](../../../crates/wrp-replication/src/things.rs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_service` | `instantiate` | 相关场景测试 | [源码](../../../crates/wrp-core/src/asset_instance.rs) · [测试](../../../crates/wrp-replication/src/instances.rs "unique_instance_transition_is_replicable_and_restorable") | 唯一实例状态可复制并从快照恢复。 |
| `domain_service` | `updateComponents` | 相关场景测试 | [源码](../../../crates/wrp-core/src/asset_instance/components.rs) · [测试](../../../crates/wrp-replication/tests/things.rs "concurrent_edits_have_one_winner_and_an_exact_retry_after_replication") | 独立候选格式支持名称、灯光及无损版本升级，物品控制与组件编辑共用决定顺序。回环三副本验证竞争与重试。 |
| `domain_service` | `attachOrDetach` | 相关场景测试 | [源码](../../../crates/wrp-core/src/asset_instance.rs) · [测试](../../../crates/wrp-core/src/asset_instance.rs "container_capacity_and_equipment_slots_are_enforced_atomically") | 容器容量与装备槽原子检查。借用和控制权分离待验。 |
| `domain_service` | `inspect` | 相关场景测试 | [源码](../../../crates/wrp-core/src/asset_instance/view.rs) · [测试](../../../crates/wrp-core/src/asset_instance/view/tests.rs "parent_transfer_or_vault_revocation_hides_a_previously_visible_child") | 本机读取检查受益人和完整容器控制链，父容器转移或资产库撤权后隐藏子物品。来源证明和读屏障由受信宿主核实。 |
| `client_view` | `presentObject`、`fetchObject` | 相关场景测试 | [源码](../../../crates/wrp-core/src/asset_instance/view.rs) · [测试](../../../crates/wrp-core/src/asset_instance/view/tests.rs "presentation_is_redacted_and_rechecks_source_vault_scope_and_type") | 个人视图比对已核实的来源证据、物品代次、类型和有效字段，显示不产生控制权。仅本机读取。 |

</details>

### WRP-Vault

个人资产库按许可聚合域签发的权利与来源，可导出与重建。索引不能直接批准消费。

**当前边界**　原生客户端有单域三机证据。浏览器仅在单机验证设备授权、分页盘点与跨设备只读复核。版本变化后重新读取。本机个人索引绑定受益人，跨设备加密传递所选引用。跨域在线权利证明和跨域消费仍待验证。

**下一项验收**　同一人换世界仍能重建索引，失效证明标过期，重复引用不叠加可花余额。

[`crates/wrp-node/src/services/asset_service.rs`](../../../crates/wrp-node/src/services/asset_service.rs) · [`crates/wrp-node/src/clients/workshop_client/journal.rs`](../../../crates/wrp-node/src/clients/workshop_client/journal.rs) · [`crates/wrp-replication/src/account_assets/views.rs`](../../../crates/wrp-replication/src/account_assets/views.rs) · [`crates/wrp-node/src/clients/account_assets/verify.rs`](../../../crates/wrp-node/src/clients/account_assets/verify.rs) · [`crates/wrp-node/src/runtime/companion/account_assets.rs`](../../../crates/wrp-node/src/runtime/companion/account_assets.rs) · [`crates/wrp-core/src/vault.rs`](../../../crates/wrp-core/src/vault.rs) · [`crates/wrp-node/src/clients/personal/portable.rs`](../../../crates/wrp-node/src/clients/personal/portable.rs) · [`crates/wrp-node/tests/personal.rs`](../../../crates/wrp-node/tests/personal.rs) · [`crates/wrp-core/src/vault/tests.rs`](../../../crates/wrp-core/src/vault/tests.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `personal_index` | `indexReference` | 相关场景测试 | [源码](../../../crates/wrp-core/src/vault.rs) · [测试](../../../crates/wrp-core/src/vault/tests.rs "index_is_idempotent_and_never_spend_authority") | 相同引用不会重复计入个人索引，索引不产生支配权。 |
| `personal_index` | `syncAuthorizedViews` | 相关场景测试 | [源码](../../../crates/wrp-core/src/vault.rs) · [测试](../../../crates/wrp-core/src/vault/tests.rs "newer_generation_replaces_old_and_old_cannot_return") | 新代次替换旧记录并防止回退。跨权威域自动同步仍待实现。 |
| `personal_index` | `exportOrImportVault` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/personal/portable.rs) · [测试](../../../crates/wrp-node/tests/personal.rs "protected_export_moves_only_approved_unresolved_references_between_devices") | 在用户选择的两台模拟设备间移交加密引用，校验接收人、选择范围及当前授权。导入只恢复待核实的引用。 |
| `personal_index` | `resolveAsset` | 相关场景测试 | [源码](../../../crates/wrp-core/src/vault.rs) · [测试](../../../crates/wrp-core/src/vault/tests.rs "revoke_is_terminal_for_same_generation") | 撤销后同一代次不能恢复可用。权威域在线复核仍需独立接口。 |

</details>

对应三机记录　[`account-assets/ordered-inventory-first-page`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/ordered-inventory-last-page`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/only-local-holdings-visible`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/stale-page-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-inventory-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

## 应用体验

### WRP-Interaction

把输入编译为有前提的动作，在决定位置复核距离、容量、资源和权限。

**当前边界**　采集、协作校准、单域制作与恢复已有三机试验。真实库存仍未接跨域事务。本地操作准备与查询已覆盖物品和工坊。

**下一项验收**　用户、代理和两个区域并发使用同一工具，只有一个有效持有者，跨域等待期间不重复交付。

[`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs) · [`crates/wrp-replication/src/alpine.rs`](../../../crates/wrp-replication/src/alpine.rs) · [`crates/wrp-replication/src/workshop.rs`](../../../crates/wrp-replication/src/workshop.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs) · [`crates/wrp-node/src/runtime/activity.rs`](../../../crates/wrp-node/src/runtime/activity.rs) · [`crates/wrp-node/tests/host_lifecycle/activity.rs`](../../../crates/wrp-node/tests/host_lifecycle/activity.rs)

<details><summary>查看 5 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_service` | `submitIntent` | 相关场景测试 | [源码](../../../crates/wrp-world/src/lib.rs) · [测试](../../../crates/wrp-world/src/lib.rs "scarce_resource_has_one_winner_and_retry_is_idempotent") | 稀缺资源争用时只有一人成功。跨域库存交互另行决定。 |
| `domain_service` | `checkAffordance` | 相关场景测试 | [源码](../../../crates/wrp-world/src/lib.rs) · [测试](../../../crates/wrp-world/src/lib.rs "distance_and_invalid_commands_leave_state_unchanged") | 执行时检查距离和命令。还没有供客户端通用预览的可执行动作列表。 |
| `domain_service` | `lookupAction` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/world.rs) · [测试](../../../crates/wrp-node/tests/world_service.rs "multiple_authenticated_clients_share_one_durable_world_and_original_keys") | 认证客户端按原键查询单一持久世界。 |
| `client_input` | `prepareIntent` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/activity.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/activity.rs "prepared_intents_survive_restart_and_only_the_original_service_can_confirm_them") | 物品和工坊的输入在发送前绑定原操作、本机预测与出处。重启后相同操作只能查询，实际提交仍需所属域独立授权。 |
| `client_input` | `sendIntent` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/world_client.rs) · [测试](../../../crates/wrp-node/src/clients/world_client.rs "lost_ack_and_unavailable_never_resubmit_business_to_another_target") | 丢失确认或路径不可用时不向新目标重发业务。 |

</details>

对应三机记录　[`world/conserved-resource`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/one-material-one-event`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/replay-never-reissues-item`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`one-material-one-event`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`used-blank-not-reissued`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`replay-never-reissues-item`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Social

关系、同意、社区、成员、角色和屏蔽。成员资格决定投递许可。

**当前边界**　邀请、成员撤销和屏蔽已验证切主与重启。本机分页导出需要逐方同意。独立的邀请制社区应用在回环复制组验证审核和作者撤回。跨域社群管理待实现。

**下一项验收**　迁移托管者时不扩大可见性，退出成员不得接收随后发布的受限内容。

[`crates/wrp-social/src/lib.rs`](../../../crates/wrp-social/src/lib.rs) · [`crates/wrp-node/src/services/replicated_social.rs`](../../../crates/wrp-node/src/services/replicated_social.rs) · [`crates/wrp-social/src/export.rs`](../../../crates/wrp-social/src/export.rs) · [`crates/wrp-social/src/export/tests.rs`](../../../crates/wrp-social/src/export/tests.rs) · [`crates/wrp-social/src/community.rs`](../../../crates/wrp-social/src/community.rs) · [`crates/wrp-replication/tests/community.rs`](../../../crates/wrp-replication/tests/community.rs) · [`crates/wrp-social/src/community/view.rs`](../../../crates/wrp-social/src/community/view.rs) · [`crates/wrp-replication/src/community.rs`](../../../crates/wrp-replication/src/community.rs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_service` | `requestOrAcceptContact` | 相关场景测试 | [源码](../../../crates/wrp-social/src/lib.rs) · [测试](../../../crates/wrp-social/src/lib.rs "direct_message_requires_recipient_consent_and_blocks_apply_immediately") | 私信取决于接收人同意，屏蔽即时生效。 |
| `domain_service` | `changeMembership` | 相关场景测试 | [源码](../../../crates/wrp-social/src/lib.rs) · [测试](../../../crates/wrp-social/src/lib.rs "invitations_require_acceptance_and_removed_members_cannot_read_or_post") | 邀请需接受，移除后不能继续读写。 |
| `domain_service` | `publishOrModerate` | 相关场景测试 | [源码](../../../crates/wrp-social/src/community.rs) · [测试](../../../crates/wrp-replication/tests/community.rs "concurrent_moderation_cannot_restore_an_author_withdrawal_in_the_replicated_board") | 邀请制社区支持引用发布、审核、作者撤回。回环三副本验证并发撤回不被恢复。未做公开推荐、跨社区审核或内容实际删除。 |
| `domain_service` | `exportAuthorizedGraph` | 相关场景测试 | [源码](../../../crates/wrp-social/src/export.rs) · [测试](../../../crates/wrp-social/src/export/tests.rs "export_is_bilateral_bounded_and_excludes_invitations_rosters_and_private_mail") | 本机授权快照仅导出双方同意的共同联系与获准的本人群关系，状态或许可变化使游标失效。跨域同意签发和导入待验。 |
| `client_view` | `presentCommunity`、`fetchCommunity` | 相关场景测试 | [源码](../../../crates/wrp-social/src/community/view.rs) · [测试](../../../crates/wrp-replication/tests/community.rs "visible_pages_recheck_block_membership_device_grant_and_content_permission") | 过滤后分页呈现本人角色和获准引用，重新检查成员代次、屏蔽、读取凭据和内容资格。无完整花名册或私信。 |

</details>

对应三机记录　[`social/retained-room-revocation`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/retained-blocked-mailbox`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-IM

私信、群组密钥、离线投递和设备游标。投递、到达与已读分开。

**当前边界**　三机社交服务使用合成信封。独立实验版经 MLS 双向互通、三副本密文投递、设备撤权和本机签名密钥备份向量验证。签名备份按授权登记绑定，不含 MLS 群组状态或旧消息。

**下一项验收**　实现持久且崩溃一致的 MLS 状态、离线补投和跨设备恢复。完成撤销恢复演练、独立运营者互操作和外部安全评审。现有备份仅是实验性设备签名密钥格式，不启用生产通信。

[`crates/wrp-social/src/lib.rs`](../../../crates/wrp-social/src/lib.rs) · [`crates/wrp-node/src/services/social_service.rs`](../../../crates/wrp-node/src/services/social_service.rs) · [`crates/wrp-social-store/src/lib.rs`](../../../crates/wrp-social-store/src/lib.rs) · [`crates/wrp-im/src/lib.rs`](../../../crates/wrp-im/src/lib.rs) · [`crates/wrp-replication/src/im/mod.rs`](../../../crates/wrp-replication/src/im/mod.rs) · [`specs/im/README.md`](../../../specs/im/README.md) · [`conformance/rust/im-interop/tests/openmls.rs`](../../../conformance/rust/im-interop/tests/openmls.rs) · [`crates/wrp-im/src/backup.rs`](../../../crates/wrp-im/src/backup.rs) · [`crates/wrp-im/src/backup/tests.rs`](../../../crates/wrp-im/src/backup/tests.rs) · [`specs/im/device-key-backup.md`](../../../specs/im/device-key-backup.md) · [`specs/im/device-key-backup-v1-vectors.json`](../../../specs/im/device-key-backup-v1-vectors.json) · [`conformance/node/check_im_device_backup_v1.mjs`](../../../conformance/node/check_im_device_backup_v1.mjs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `mailbox_service` | `bindMessagingDevice` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/im/mod.rs) · [测试](../../../crates/wrp-replication/tests/encrypted_mailbox.rs "admission_binds_transport_and_account_roles_and_rejects_time_regression") | 实验邮箱应用检查传输身份与账户角色。未替换现有社交服务的合成信封。 |
| `client_session` | `advanceEncryptedGroup` | 相关场景测试 | [源码](../../../crates/wrp-im/src/lib.rs) · [测试](../../../crates/wrp-im/src/tests.rs "add_device_then_remove_it_and_keep_only_the_remaining_members_in_the_new_epoch") | 试验性 MLS 会话覆盖多设备加入、移除与新代次。持久会话恢复待完成。 |
| `mailbox_service` | `deliverEnvelope` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/im/mod.rs) · [测试](../../../crates/wrp-replication/tests/encrypted_mailbox.rs "three_quic_stores_apply_the_same_ciphertext_and_restore_snapshot") | 三副本通过 QUIC 安装相同密文并恢复快照。非生产私信入口。 |
| `mailbox_service` | `resumeMailbox` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/im/mod.rs) · [测试](../../../crates/wrp-replication/tests/encrypted_mailbox.rs "ciphertext_only_exact_recovery_and_cursors_survive_canonical_restore") | 实验密文邮箱按原操作和游标恢复。设备恢复与历史消息另行授权。 |
| `client_session` | `sendEnvelope` | 相关场景测试 | [源码](../../../crates/wrp-im/src/lib.rs) · [测试](../../../crates/wrp-im/src/tests.rs "conserve_one_original_then_authenticate_out_of_order_without_plaintext_routing") | 客户端实验可保留原信封并处理乱序。与线上邮箱的完整接线待验。 |
| `client_session` | `fetchMailbox` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/social_client.rs) · [测试](../../../crates/wrp-node/tests/social_cli.rs "portal_independent_social_processes_recover_keys_and_mailbox_after_forced_exit") | 独立客户端在进程退出后恢复合成邮箱，未证明 MLS 会话可恢复。 |

</details>

对应三机记录　[`social/one-direct-message`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/minority-mailbox-unavailable`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Agent

受托主体对目标域提出意图，记录调用序号、预算、结果和撤销。模型不直接写权威状态。

**当前边界**　受限场景计划及共享根委托已通过本机任务授权、预算、撤销、工具执行和原回执对账。受控试验使用模拟设备和受信任策略。既有三机记录仅覆盖工坊固定动作。通用沙箱与独立执行方未验收。

**下一项验收**　在真实账户与受限执行器之间绑定目标域、费率和原调用回执。未知结果仅按原键补查，高风险动作由人确认。

[`crates/wrp-core/src/agent.rs`](../../../crates/wrp-core/src/agent.rs) · [`crates/wrp-replication/src/agent.rs`](../../../crates/wrp-replication/src/agent.rs) · [`crates/wrp-replication/src/workshop/tests.rs`](../../../crates/wrp-replication/src/workshop/tests.rs) · [`crates/wrp-core/src/agent/shared.rs`](../../../crates/wrp-core/src/agent/shared.rs) · [`crates/wrp-replication/src/agent/shared.rs`](../../../crates/wrp-replication/src/agent/shared.rs) · [`crates/wrp-node/src/runtime/effects/tool.rs`](../../../crates/wrp-node/src/runtime/effects/tool.rs) · [`crates/wrp-node/tests/host_lifecycle/effects.rs`](../../../crates/wrp-node/tests/host_lifecycle/effects.rs) · [`crates/wrp-node/src/services/creation/plan.rs`](../../../crates/wrp-node/src/services/creation/plan.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs)

<details><summary>查看 6 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `domain_service` | `delegateGoal` | 相关场景测试 | [源码](../../../crates/wrp-core/src/agent/shared.rs) · [测试](../../../crates/wrp-core/src/agent/shared/tests.rs "approval_cannot_be_substituted_or_created_by_an_agent") | 单根授权和逐次批准边界可验证。通用目标描述与委托人的签名入口待接入。 |
| `domain_service` | `proposeAction` | 相关场景测试 | [源码](../../../crates/wrp-core/src/agent/shared.rs) · [测试](../../../crates/wrp-replication/src/agent/shared/tests.rs "quorum_orders_two_authorized_calls_for_one_remaining_budget") | 同一剩余额度下两条动作竞争，经本机三投票者排序。 |
| `executor` | `executeAuthorizedTool` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/effects/tool.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/effects.rs "lost_reply_restart_revoke_and_settle_once_without_second_action") | 共享任务根绑定一次性履约与回执，模拟设备丢回复和任务撤权后对账。 |
| `domain_service` | `pauseOrRevokeTask` | 相关场景测试 | [源码](../../../crates/wrp-core/src/agent/shared.rs) · [测试](../../../crates/wrp-core/src/agent/shared/tests.rs "revocation_orders_authorization_and_late_receipts_do_not_resume_stopped_tasks") | 撤权后不能重新执行，允许登记迟到回执。支持取消，未提供任意暂停和续作。 |
| `planner` | `draftPlan`、`submitPlan` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/plan.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "offline_proposal_cannot_replace_user_inputs_budget_grant_or_approval") | 固定计划仅接收候选种子和尝试次数。受信控制者批准，任务域另行授权。无外部模型调用。 |

</details>

对应工坊两机记录　[`concurrent-agents-one-winner`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`revoked-agent-receipt-hidden`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Arbitration

仅处理规则无法自动决定的争议。按域授权受理证据、回避、申诉与补偿。

**当前边界**　已有受信任输入的单案件状态机。三个 IPv6 回环 QUIC 投票者验证回避、申诉、重复提案与快照恢复。只生成有上限的修复提案。认证入口、跨域受理和赔付未上线。

**下一项验收**　核验参与域批准、外部披露与回避流程。目标域按原决定去重并原子记录合法补偿，跨域错误和重复提交不得增加权利。

[`crates/wrp-core/src/arbitration.rs`](../../../crates/wrp-core/src/arbitration.rs) · [`crates/wrp-replication/src/arbitration.rs`](../../../crates/wrp-replication/src/arbitration.rs) · [`crates/wrp-replication/tests/arbitration.rs`](../../../crates/wrp-replication/tests/arbitration.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `case_service` | `openCase`、`submitEvidence` | 相关场景测试 | [源码](../../../crates/wrp-core/src/arbitration.rs) · [测试](../../../crates/wrp-replication/tests/arbitration.rs "rejects_conflicting_jurisdiction_missing_consent_and_unauthorized_disclosure") | 单案件双方同意、管辖和证据引用按角色披露。入口认证由上层提供。 |
| `case_service` | `decideOrAppeal` | 相关场景测试 | [源码](../../../crates/wrp-core/src/arbitration.rs) · [测试](../../../crates/wrp-replication/tests/arbitration.rs "recusal_never_lowers_threshold_and_appeal_is_independent") | 回避不降低门限，复审必须使用独立评审组。 |
| `case_service` | `proposeRepair` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/arbitration.rs) · [测试](../../../crates/wrp-replication/tests/arbitration.rs "real_quic_voters_recover_the_same_appeal_and_one_repair_proposal") | 本机三投票者重放同一修复提案。未授予目标域支付权。 |

</details>

### WRP-World

时空、逻辑帧、区域归属、兴趣管理和程序化生成。呈现层可替换。

**当前边界**　Helios、Alpine 和 Pelagos 调查有三机验证。新版 Pelagos 发布与玩家操作竞争仅经单机回环验收。Helios 运动订阅、丢帧恢复和预测为本机测试。双区通行使用单向有界映射，六个回环副本验证预留、取消、切主和完成。连续行星、动态分区与容量上限待验。

**下一项验收**　在两个独立运营者的节点间验证交接历史、跨网失联与规则升级。测量热点容量与尾延迟，验证双向迁移及动态分区。

[`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs) · [`crates/wrp-world/src/alpine.rs`](../../../crates/wrp-world/src/alpine.rs) · [`crates/wrp-world/src/pelagos.rs`](../../../crates/wrp-world/src/pelagos.rs) · [`crates/wrp-world/src/publication.rs`](../../../crates/wrp-world/src/publication.rs) · [`crates/wrp-replication/src/publication.rs`](../../../crates/wrp-replication/src/publication.rs) · [`crates/wrp-replication/tests/publication.rs`](../../../crates/wrp-replication/tests/publication.rs) · [`crates/wrp-node/src/services/creation/release.rs`](../../../crates/wrp-node/src/services/creation/release.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs) · [`crates/wrp-node/src/services/creation/custody.rs`](../../../crates/wrp-node/src/services/creation/custody.rs) · [`crates/wrp-world/src/motion.rs`](../../../crates/wrp-world/src/motion.rs) · [`crates/wrp-world/src/motion/tests.rs`](../../../crates/wrp-world/src/motion/tests.rs) · [`crates/wrp-replication/src/seam.rs`](../../../crates/wrp-replication/src/seam.rs) · [`crates/wrp-node/tests/crossing.rs`](../../../crates/wrp-node/tests/crossing.rs) · [`crates/wrp-world/src/seam/view.rs`](../../../crates/wrp-world/src/seam/view.rs) · [`crates/wrp-replication/tests/seam.rs`](../../../crates/wrp-replication/tests/seam.rs) · [`crates/wrp-node/src/bin/wrp-trial/cross.rs`](../../../crates/wrp-node/src/bin/wrp-trial/cross.rs) · [`crates/wrp-node/src/bin/wrp-trial/cross/authority.rs`](../../../crates/wrp-node/src/bin/wrp-trial/cross/authority.rs) · [`crates/wrp-world/src/seam.rs`](../../../crates/wrp-world/src/seam.rs)

<details><summary>查看 9 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `region_service` | `enterOrLeave` | 相关场景测试 | [源码](../../../crates/wrp-world/src/motion.rs) · [测试](../../../crates/wrp-world/src/motion/tests.rs "admission_and_departure_invalidate_scope_and_expiry_even_without_packets") | Helios 已加入玩家进入、撤销、离开有界观察会话。不会删除玩家持久状态，缺跨区控制交接。 |
| `region_service` | `input` | 相关场景测试 | [源码](../../../crates/wrp-world/src/lib.rs) · [测试](../../../crates/wrp-world/src/lib.rs "complete_gather_return_and_build_loop") | 单域采集、返回和建造可连续执行。 |
| `region_service` | `observe` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/replicated_world.rs) · [测试](../../../crates/wrp-node/tests/replica_cli.rs "three_processes_fence_minority_recover_keys_and_restart_without_portal") | 多进程原生客户端验证多数读取与少数派隔离。 |
| `region_service` | `migrateRegion` | 相关场景测试 | [源码](../../../crates/wrp-replication/src/seam.rs) · [测试](../../../crates/wrp-node/tests/crossing.rs "two_authorities_transfer_one_avatar_only_after_fresh_source_confirmation") | 两个独立三副本区域按双域审批、读取屏障和签名回执执行单向交接，覆盖取消、源区切主和延迟激活。仅单机相邻同规则区域，不含库存。 |
| `region_service` | `publishWorldVersion` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/release.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "publish_needs_fresh_task_content_and_separate_current_world_approval") | 发布绑定规则、原任务、两份可读内容、保管条款与激活位置。单机另测三投票者和玩家竞争，不提供任意规则热更新。 |
| `viewer` | `predictFrame` | 相关场景测试 | [源码](../../../crates/wrp-world/src/motion.rs) · [测试](../../../crates/wrp-world/src/motion/tests.rs "prediction_is_bounded_correctable_and_never_changes_authoritative_state") | Helios 本机预测最多三步本人的移动，按确认帧校正。无交互决定权。 |
| `region_service` | `observeMotion` | 相关场景测试 | [源码](../../../crates/wrp-world/src/motion.rs) · [测试](../../../crates/wrp-world/src/motion/tests.rs "loss_requires_a_filtered_snapshot_and_late_deltas_never_roll_back") | 本机兴趣范围和会话内别名过滤。帧缺口通过完整快照修复，不含公网时延保证。 |
| `viewer` | `fetchRegion` | 相关场景测试 | [源码](../../../crates/wrp-world/src/seam/view.rs) · [测试](../../../crates/wrp-replication/tests/seam.rs "region_prefetch_rechecks_permit_scene_and_verified_prefix_before_presentation") | 按域与场景许可核验有界区域前缀，按会话别名显示已授权位置。锁定后旧视图失效。未做任意规则或地形的自动拼接。 |
| `viewer` | `fetchWorldContent` | 相关场景测试 | [源码](../../../crates/wrp-node/src/services/creation/custody.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "create_trial_matches_every_independent_pelagos_vector_without_a_portal") | 通过五组 Pelagos 向量，丢失第一份内容后从授权副本恢复。单流程合成示例。 |

</details>

对应三机记录　[`world/physical-quorum-write`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/survey-retained-after-full-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/same-revision-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/other-account-shared-history-retained`](../../../specs/validation/runs/replica-comparison-20261222.json)

## 开发运维与演进

### WRP-SDK

封装协商、原键持久化、查询、订阅和离线恢复。门户只依赖公开接口。

**当前边界**　工坊、资产与账户资产客户端复用本机操作日志。原资产支持从门户导出。账户资产另有独立的原件格式，换设备复核不会带入重发权。多服务迁移和多语言 SDK 尚未完成。本机统一订阅已覆盖两个来源的有界恢复。

**下一项验收**　门户停机后独立客户端继续查询、写入和导出，低带宽及无图形模式得到相同业务结果。

[`crates/wrp-node/src/clients/world_client.rs`](../../../crates/wrp-node/src/clients/world_client.rs) · [`crates/wrp-node/src/clients/account_client.rs`](../../../crates/wrp-node/src/clients/account_client.rs) · [`crates/wrp-node/src/clients/social_client.rs`](../../../crates/wrp-node/src/clients/social_client.rs) · [`crates/wrp-node/src/clients/pinned_group.rs`](../../../crates/wrp-node/src/clients/pinned_group.rs) · [`crates/wrp-node/src/clients/workshop_client.rs`](../../../crates/wrp-node/src/clients/workshop_client.rs) · [`crates/wrp-node/src/clients/workshop_client/journal.rs`](../../../crates/wrp-node/src/clients/workshop_client/journal.rs) · [`crates/wrp-node/src/clients/recorded.rs`](../../../crates/wrp-node/src/clients/recorded.rs) · [`crates/wrp-node/src/clients/asset_client/journal.rs`](../../../crates/wrp-node/src/clients/asset_client/journal.rs) · [`specs/assets/recovery-vectors.json`](../../../specs/assets/recovery-vectors.json) · [`crates/wrp-node/src/clients/account_assets/mod.rs`](../../../crates/wrp-node/src/clients/account_assets/mod.rs) · [`crates/wrp-node/src/clients/account_assets/journal.rs`](../../../crates/wrp-node/src/clients/account_assets/journal.rs) · [`crates/wrp-node/src/bin/wrp-account-assets-client.rs`](../../../crates/wrp-node/src/bin/wrp-account-assets-client.rs) · [`crates/wrp-node/src/runtime/activity.rs`](../../../crates/wrp-node/src/runtime/activity.rs) · [`crates/wrp-node/tests/host_lifecycle/activity.rs`](../../../crates/wrp-node/tests/host_lifecycle/activity.rs) · [`crates/wrp-node/src/runtime/activity/adapter.rs`](../../../crates/wrp-node/src/runtime/activity/adapter.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `client_library` | `submit`、`lookupOrResume` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/recorded.rs) · [测试](../../../crates/wrp-node/tests/workshop_cli.rs "separate_processes_fence_agents_and_reconcile_effects_after_election_and_restart") | 工坊原生客户端跨选主和重启对账。缺通用多语言 SDK。 |
| `client_library` | `subscribe` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/activity.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/activity.rs "authorized_windows_resume_per_source_skip_other_actors_and_refuse_lost_history") | 受监督的 SQLite 收件按域和账户分隔，重启比对可见前缀并继续拉取。仅限两个有界源，本机准入。 |
| `client_library` | `exportClientState` | 相关场景测试 | [源码](../../../crates/wrp-node/src/clients/asset_client/journal.rs) · [测试](../../../crates/wrp-node/src/clients/asset_client/journal.rs "shared_recovery_files_preserve_only_the_original_submission_and_exact_query") | 资产原件仅保留原提交与精确查询，不包含其他服务的恢复凭据。 |

</details>

对应三机记录　[`workshop/journal-key-only-after-leader-loss`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-cached-result-cannot-bypass-revocation`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-repeat-submission-queries-only`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-explicit-resend-of-unconfirmed-original`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-imported-operation-never-resubmitted`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-minority-prepares-without-effect`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/export-contains-only-policy-and-original`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/unconfirmed-import-is-read-only`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/no-retry-from-unconfirmed-file`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/cross-device-receipt-confirmed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`no-misattributed-receipt`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`discarded-receipt-recovered-after-restart`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Ops

健康、资源、隐私诊断、演练与供应链记录。观测不授予节点管理权。

**当前边界**　alpha.13 的六个精确原生包已在对应 Windows x64、Linux x64 和 Linux ARM64 机器验证。匹配的三机七服务同时运行七组固定成员副本，共 21 个投票者与 258 项有序检查。摘要绑定已审核资产和源码。结论仍是单控制者、授权私网试验，不能推断公网可达、独立运营者安全、吞吐、电源故障恢复或 24 小时稳定性。创作报告仅供离线复验，不认证拓扑或来源。

**下一项验收**　区分监听就绪、能取得多数派、能安全写入。低磁盘时停写并恢复，发行物可复核。

[`experiments/wrp-link/src/diagnostics.rs`](../../../experiments/wrp-link/src/diagnostics.rs) · [`tools/verify_rust_replica_multihost.py`](../../../tools/verify_rust_replica_multihost.py) · [`tools/evidence/replica.py`](../../../tools/evidence/replica.py) · [`tools/multihost/cluster.py`](../../../tools/multihost/cluster.py) · [`crates/wrp-node/src/clients/account_assets/diagnostics.rs`](../../../crates/wrp-node/src/clients/account_assets/diagnostics.rs) · [`tools/multihost/clients.py`](../../../tools/multihost/clients.py) · [`tools/release/hosted_evidence.py`](../../../tools/release/hosted_evidence.py) · [`tools/release/test_hosted_evidence.py`](../../../tools/release/test_hosted_evidence.py) · [`crates/wrp-node/src/bin/wrp-trial/create/report.rs`](../../../crates/wrp-node/src/bin/wrp-trial/create/report.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs) · [`crates/wrp-store/src/client.rs`](../../../crates/wrp-store/src/client.rs) · [`crates/wrp-store/src/client/tests.rs`](../../../crates/wrp-store/src/client/tests.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `operator_tools` | `preflight` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/assembly.rs) · [测试](../../../crates/wrp-node/tests/assembly_cli.rs "native_profile_inventory_is_separate_from_candidate_templates") | 离线核对已编译服务登记。部署时仍要核验实际成员、凭据与资源。 |
| `operator_tools` | `healthAndMetrics` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/host.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle.rs "health_is_per_operation_and_does_not_promote_queueing_to_decision") | 宿主区分历史读、实时读、持久排队与决定条件。未接入全量指标采集。 |
| `operator_tools` | `collectEvidence` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-trial/create/report.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "report_is_opt_in_bounded_never_overwritten_and_replay_rejects_extra_fields") | 本地明确导出单个限 8 KiB 的合成场景报告，拒绝覆盖和未知字段。不采集地址与私有配置，无自动上传。 |
| `operator_tools` | `backupOrRetire` | 相关场景测试 | [源码](../../../crates/wrp-store/src/client.rs) · [测试](../../../crates/wrp-store/src/client/tests.rs "private_backup_preserves_pending_requests_and_cursor_and_restart_never_initializes") | 停写后备份私有客户端库，核对数据库身份、未决原件、已确认回复和收件。未克隆执行器或复制组，完整退役和远端撤权另验。 |

</details>

对应三机记录　[`account-assets/device-7-pinned-quorum-route`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/device-8-pinned-quorum-route`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Evolution

管理协议、规则、存储与体验版本，分阶段升级、停用和迁移。

**当前边界**　本机验证宿主、模块、线协议、规则、存储、能力与治理窗口的分项检查。共享委托、计算任务和世界发布状态已实际导出到独立检查点并对照重放。未切换在线数据库，治理凭据和外部状态仍依赖受信任读者。

**下一项验收**　在真实成员滚动切换中复核授权、外部履约、服务降级、旧写入者隔离、原子激活记录与故障重启。

[`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs) · [`crates/wrp-framework/src/evolution.rs`](../../../crates/wrp-framework/src/evolution.rs) · [`crates/wrp-framework/tests/evolution.rs`](../../../crates/wrp-framework/tests/evolution.rs) · [`crates/wrp-node/src/runtime/migration.rs`](../../../crates/wrp-node/src/runtime/migration.rs) · [`crates/wrp-node/tests/host_lifecycle/migration.rs`](../../../crates/wrp-node/tests/host_lifecycle/migration.rs)

<details><summary>查看 4 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `migration_tool` | `assessCompatibility` | 相关场景测试 | [源码](../../../crates/wrp-framework/src/evolution.rs) · [测试](../../../crates/wrp-framework/tests/evolution.rs "independently_versioned_host_module_wire_storage_rules_and_features") | 逐维检查宿主、模块、线协议、规则、存储和必需能力。 |
| `domain_service` | `stageUpgrade` | 相关场景测试 | [源码](../../../crates/wrp-framework/src/evolution.rs) · [测试](../../../crates/wrp-framework/tests/evolution.rs "governance_window_and_peer_requirements_are_rechecked_immediately_before_switch") | 本机预演复核治理窗口和工件。治理输入由受信任验证器提供。 |
| `domain_service` | `activateAtBoundary` | 相关场景测试 | [源码](../../../crates/wrp-framework/src/evolution.rs) · [测试](../../../crates/wrp-framework/tests/evolution.rs "exact_saved_activation_is_lookup_only_and_reusing_old_artifact_needs_a_new_generation") | 生成待提交的切换记录并识别重复记录。尚未对在线域执行原子切换。 |
| `migration_tool` | `migrateOrRetire` | 相关场景测试 | [源码](../../../crates/wrp-node/src/runtime/migration.rs) · [测试](../../../crates/wrp-node/tests/host_lifecycle/migration.rs "format_conversion_replays_revocation_retries_budget_and_pending_calls_without_io") | 共享任务原始状态导出独立检查点并复验。未替换在线库或执行退役。 |

</details>

### WRP-Examples

用独立客户端验证接口组合，暴露差异和失败。示例不定义全局协议。

**当前边界**　三类代表世界各有局部验证。新创作试验在单进程内运行三个三投票者组，计算组换主并重新核对九个库。相邻区域交接另有两个三投票者组，切主后确认唯一接管。没有使用外部模型、独立运营者或真实设备。

**下一项验收**　验证跨客户端共同创作、协作工坊及虚拟设备孪生。门户断开、丢回执、撤权和重启后可逐项对账。

[`experiments/wrp-link/src/main.rs`](../../../experiments/wrp-link/src/main.rs) · [`crates/wrp-node/src/bin/wrp-pelagos.rs`](../../../crates/wrp-node/src/bin/wrp-pelagos.rs) · [`crates/wrp-replication/examples/workshop.rs`](../../../crates/wrp-replication/examples/workshop.rs) · [`crates/wrp-node/src/bin/wrp-workshop-client.rs`](../../../crates/wrp-node/src/bin/wrp-workshop-client.rs) · [`crates/wrp-node/src/bin/wrp-trial/create.rs`](../../../crates/wrp-node/src/bin/wrp-trial/create.rs) · [`crates/wrp-node/tests/creation.rs`](../../../crates/wrp-node/tests/creation.rs) · [`crates/wrp-node/src/bin/wrp-trial/create/report.rs`](../../../crates/wrp-node/src/bin/wrp-trial/create/report.rs) · [`crates/wrp-node/src/bin/wrp-trial/quorum.rs`](../../../crates/wrp-node/src/bin/wrp-trial/quorum.rs) · [`crates/wrp-node/src/bin/wrp-trial/cross.rs`](../../../crates/wrp-node/src/bin/wrp-trial/cross.rs) · [`crates/wrp-node/src/bin/wrp-trial/cross/authority.rs`](../../../crates/wrp-node/src/bin/wrp-trial/cross/authority.rs) · [`crates/wrp-node/tests/crossing.rs`](../../../crates/wrp-node/tests/crossing.rs)

<details><summary>查看 5 组角色与操作的实现依据</summary>

| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |
|---|---|---|---|---|
| `test_suite` | `composeScenario` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-trial/service.rs) · [测试](../../../crates/wrp-node/tests/trial_cli.rs "suite_supervises_five_domains_and_cleans_up_after_launcher_exit") | 参考启动器组织五个本地场景。无公网结论。 |
| `reference_app` | `composeScenario` | 相关场景测试 | [源码](../../../crates/wrp-framework/src/plan.rs) · [测试](../../../crates/wrp-framework/tests/composition.rs "every_bundled_profile_has_a_complete_and_reversible_plan") | 组合试验检查所有内置模板，不自动启动任何域。 |
| `test_suite` | `runScenario` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-trial/main.rs) · [测试](../../../crates/wrp-node/tests/trial_cli.rs "check_runs_without_a_portal_and_reports_only_the_declared_fields") | 门户关闭后原生自检仍可运行。限回环环境。 |
| `reference_app` | `runScenario` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-trial/cluster.rs) · [测试](../../../crates/wrp-node/tests/trial_cli.rs "suite_supervises_five_domains_and_cleans_up_after_launcher_exit") | 五组本地进程的生命周期和清理试验。跨运营者场景待验。 |
| `test_suite` | `exportTrialBundle` | 相关场景测试 | [源码](../../../crates/wrp-node/src/bin/wrp-trial/create/report.rs) · [测试](../../../crates/wrp-node/tests/creation.rs "three_quic_groups_finish_creation_after_the_compute_leader_stops") | 仅按显式选项导出合成场景复验文件。独立客户端可离线重算，不能认证记录来源。无生产分发包。 |

</details>

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`world/retained-original-key-replay`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/discarded-receipt-recovered-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/event-cursor-recovery`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`controller-can-reconcile`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`retained-controller-receipt`](../../../specs/validation/runs/workshop-pair-20261222.json)
