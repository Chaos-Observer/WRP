# WRP 模块、代码与验收索引

从 [模块设计](modules.md) 进入。此页由 `python tools/verify_module_map.py --write` 生成。
调整职责时先修改[模块清单](../../../specs/architecture/module-map-v1.json)，再重建本页。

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
| [wrp-node](../../../crates/wrp-node/Cargo.toml) | wrp-core, wrp-protocol, wrp-replication, wrp-social, wrp-social-store, wrp-store, wrp-transport-quic, wrp-world, wrp-world-store |
| [wrp-replication](../../../crates/wrp-replication/Cargo.toml) | wrp-core, wrp-im, wrp-protocol, wrp-social, wrp-transport-quic, wrp-world |
| [wrp-link](../../../experiments/wrp-link/Cargo.toml) | wrp-core, wrp-world |

## 建议的责任分工

依赖列表示需要理解的逻辑契约，不规定进程、数据库或网络调用。

| 提议 | 推荐名称 | 证据范围 | 所需契约 | 关联组件及接口 | 牵头事项 |
|---|---|---|---|---|---|
| 补充 | [WRP-Protocol](#wrp-protocol) | 局部验证 | 无 | C01 C16 I01 I04 | R01 R02 WIRE-001 |
| WRP-Security | [WRP-Security](#wrp-security) | 部分三机 | Protocol | C01 C03 C15 I01 I03 I15 | SEC-001 |
| WRP-IO | [WRP-IO](#wrp-io) | 分散实现 | Protocol | C01 C06 C10 I04 I05 I12 | TWIN-001 |
| WRP-Link/WRP-Connection | [WRP-Connection](#wrp-connection) | 部分三机 | Protocol, IO, Security | C06 C15 I01 I04 I15 | R04 R05 NET-001 NET-002 NET-003 |
| WRP-ID | [WRP-Identity](#wrp-identity) | 部分三机 | Protocol, Security | C02 I02 I14 | R06 R07 AUTH-001 |
| WRP-Domain | [WRP-Domain](#wrp-domain) | 部分三机 | Protocol, Security | C01 C04 C16 I01 I16 | R03 SYS-001 |
| WRP-State | [WRP-State](#wrp-state) | 部分三机 | Protocol, Domain | C04 C05 I04 I06 | R10 WRITE-001 |
| 补充 | [WRP-Authorization](#wrp-authorization) | 部分三机 | Identity, State | C02 C03 C04 I02 I03 I04 | R08 R09 AUTH-002 |
| WRP-Event | [WRP-Event](#wrp-event) | 部分三机 | Protocol, State, Store | C04 C05 C13 I04 I05 I06 | R11 |
| WRP-Store | [WRP-Store](#wrp-store) | 部分三机 | Protocol, IO | C05 C15 I05 I06 I15 | R14 R15 STORE-001 |
| 补充 | [WRP-Replication](#wrp-replication) | 部分三机 | Connection, Domain, State, Store | C01 C04 C05 C06 I04 I06 I16 | R12 R13 WRITE-002 |
| WRP-Runtime | [WRP-Runtime](#wrp-runtime) | 部分三机 | Authorization, Event, Replication | C03 C04 C05 C15 I03 I04 I05 I06 I15 | 协作验收 |
| 补充 | [WRP-Content](#wrp-content) | 局部验证 | Protocol, Store, Authorization, Connection | C07 C10 I07 I11 | R16 R24 CONTENT-001 |
| WRP-Calc | [WRP-Compute](#wrp-compute) | 部分三机 | Authorization, Content, Event | C03 C07 C10 I03 I07 I12 | R27 |
| WRP-Asset | [WRP-Asset](#wrp-asset) | 部分三机 | State, Authorization | C08 C04 I08 I09 | R19 R20 ASSET-001 TRANSFER-001 |
| WRP-Things | [WRP-Things](#wrp-things) | 局部验证 | State | C08 C11 I08 I13 | R18 |
| WRP-Interact | [WRP-Interaction](#wrp-interaction) | 部分三机 | Authorization, State, Event, Things | C03 C08 C11 I03 I04 I08 I13 | R29 |
| WRP-Society | [WRP-Social](#wrp-social) | 部分三机 | Identity, Authorization, Event | C09 I03 I10 I14 | R21 SOCIAL-001 |
| WRP-IM | [WRP-IM](#wrp-im) | 部分三机 | Social, Security, Event, Identity | C09 C02 I02 I05 I10 I14 | R22 R23 IM-001 |
| WRP-Agent | [WRP-Agent](#wrp-agent) | 局部验证 | Authorization, Event | C03 C10 I03 I12 | R25 R26 AI-001 |
| WRP-Arbitrament | [WRP-Arbitration](#wrp-arbitration) | 仅设计 | Domain, Authorization, Event | C03 C04 C16 I03 I04 I09 | 协作验收 |
| WRP-World | [WRP-World](#wrp-world) | 部分三机 | State, Interaction, Content | C11 I11 I13 I15 | R28 R30 R31 WORLD-001 WORLD-002 |
| 补充 | [WRP-Vault](#wrp-vault) | 部分三机 | Identity, Authorization, Asset, Content, Event | C02 C08 C12 I07 I08 I14 | R17 ASSET-002 |
| 补充 | [WRP-SDK](#wrp-sdk) | 部分三机 | Protocol, Connection, Identity, Store, Event | C13 C14 I01 I04 I05 I10 I13 I14 | R33 R34 R40 WORLD-003 |
| 补充 | [WRP-Ops](#wrp-ops) | 部分三机 | IO, Event | C05 C15 C16 I14 I15 I16 | R37 R38 OPS-001 REL-001 |
| 补充 | [WRP-Evolution](#wrp-evolution) | 分散实现 | Protocol, Domain, Store | C01 C16 I01 I06 I16 | R35 R36 R39 EVOL-001 |
| WRP-Examples | [WRP-Examples](#wrp-examples) | 部分三机 | Runtime, SDK | C09 C10 C11 C13 C14 I08 I10 I12 I13 I14 | R32 |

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

## 基础

### WRP-Protocol

定义版本、消息、必需能力、规范字节与错误。未知必需能力在写入前拒绝。

**当前边界**　帧、签名发现记录与内容清单各有实现，覆盖范围随记录族变化。

**下一项验收**　独立 Rust 与非 Rust 编解码器互验所有首发记录族，拒绝未知必要扩展和超限输入。

[`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-protocol/src/content.rs`](../../../crates/wrp-protocol/src/content.rs)

### WRP-Security

执行密钥用途隔离、对端校验和资源限制。传输认证不授予业务权限。

**当前边界**　三机互信组用双向 TLS 与固定证书绑定。路由发布和撤销签名在本机独立验证，不授予账户权限。

**下一项验收**　轮换和撤销成员凭据，旧会话不能继续写入。模拟信任根更换，其他域不越权。

[`crates/wrp-transport-quic/src/lib.rs`](../../../crates/wrp-transport-quic/src/lib.rs) · [`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-protocol/src/connectivity/withdrawal.rs`](../../../crates/wrp-protocol/src/connectivity/withdrawal.rs)

对应三机记录　[`world/authenticated-description-1`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/checked-social-description-1`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-IO

流、数据报、文件和设备适配器处理限额、背压、超时和取消。确定性规则不访问外部设备。

**当前边界**　传输与伴随客户端各有限制，尚无统一外部执行回执适配器。

**下一项验收**　虚拟设备收件后断连，保持履约未知，原键查询恢复。慢传输不能阻塞撤权。

[`crates/wrp-transport-quic/src/lib.rs`](../../../crates/wrp-transport-quic/src/lib.rs) · [`crates/wrp-node/src/runtime/companion.rs`](../../../crates/wrp-node/src/runtime/companion.rs)

### WRP-Connection

发现候选端点，认证、选路、迁移与重连。Link 是使用接口的客户端。

**当前边界**　Link 有三机自动和强制公共中继记录。两台 Linux 原生客户端对固定成员的直连探测超时，经私网 WRP 中继取得多数读。目录撤销补发和短租约恢复限本机试验。

**下一项验收**　跨运营商及 UDP 受限网络中切换直连和独立中继，主体、权限和原操作键保持一致。

[`crates/wrp-node/src/connection/discovery.rs`](../../../crates/wrp-node/src/connection/discovery.rs) · [`crates/wrp-node/src/connection/turn_relay.rs`](../../../crates/wrp-node/src/connection/turn_relay.rs) · [`crates/wrp-node/src/connection/tunnel/host.rs`](../../../crates/wrp-node/src/connection/tunnel/host.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/directory/mod.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/directory/mod.rs) · [`experiments/wrp-link/src/transport.rs`](../../../experiments/wrp-link/src/transport.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/node/publisher.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/node/publisher.rs) · [`crates/wrp-node/src/bin/wrp-zeroconf/directory/tunnels.rs`](../../../crates/wrp-node/src/bin/wrp-zeroconf/directory/tunnels.rs) · [`crates/wrp-node/src/clients/account_assets/diagnostics.rs`](../../../crates/wrp-node/src/clients/account_assets/diagnostics.rs) · [`tools/multihost/relay.py`](../../../tools/multihost/relay.py)

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`link/relay-only`](../../../experiments/wrp-link/three-host-alpha2.json) · [`world/ipv6-unavailable-falls-back-to-pinned-physical-ipv4-route`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/device-7-pinned-relay-quorum-read`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/device-8-pinned-relay-quorum-read`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Identity

稳定账户、设备、控制代次、恢复与可选别名。公钥与业务账户分开。

**当前边界**　Pelagos 和账户资产组分别验证了守护者恢复。后者在三个设备上核对同一账户的不同证书、两人门限与新设备延续余额。两组不共享创世、代次或撤权决定。工坊与 Link 仍独立。

**下一项验收**　同一账户换设备、换世界后保留授权范围。撤销、恢复和同键重登均隔离旧请求。

[`crates/wrp-core/src/account.rs`](../../../crates/wrp-core/src/account.rs) · [`crates/wrp-node/src/services/account_region.rs`](../../../crates/wrp-node/src/services/account_region.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs) · [`crates/wrp-node/src/clients/account_client.rs`](../../../crates/wrp-node/src/clients/account_client.rs) · [`tools/multihost/account.py`](../../../tools/multihost/account.py) · [`crates/wrp-replication/src/account_assets/admission.rs`](../../../crates/wrp-replication/src/account_assets/admission.rs) · [`crates/wrp-replication/src/registry.rs`](../../../crates/wrp-replication/src/registry.rs)

对应三机记录　[`workshop/controller-enrolled-device`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/device-revoked`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/same-device-new-enrollment`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/old-grant-stays-revoked`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/guardian-CommitRecovery`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/replacement-device-continues`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/old-device-still-denied-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/old-controller-still-denied-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/account-identity-is-shared-between-distinct-keys`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/one-of-two-guardians-insufficient`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/guardian-recovery-committed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/new-device-retains-account`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/old-device-still-fenced-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`controller-enrolled-device`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`device-revoked`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`same-device-new-enrollment`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`old-grant-stays-revoked`](../../../specs/validation/runs/workshop-pair-20261222.json)

## 决定与恢复

### WRP-Domain

声明规则、成员、配置代次与故障模型。每个严格约束确定一个决定域。

**当前边界**　四类服务实测各自固定成员和一致的授权策略。

**下一项验收**　移除门户并切换域配置，拒绝过时成员和不同故障模型的证明混用。

[`crates/wrp-node/src/runtime/config.rs`](../../../crates/wrp-node/src/runtime/config.rs) · [`crates/wrp-replication/src/quic.rs`](../../../crates/wrp-replication/src/quic.rs)

对应三机记录　[`world/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/physical-voters-share-static-authorization-policy`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-State

同序输入产生确定性结果，按版本和共享约束复核。预测值不可结算。

**当前边界**　世界和资产在争用时仅有一名获胜者，已确认操作可按原键恢复。

**下一项验收**　重复、乱序、过期和同键异参经过快照、切主后仍有唯一可解释的结果。

[`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs) · [`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs)

对应三机记录　[`world/concurrent-actors-have-one-replicated-scarce-resource-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/concurrent-transfer-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Authorization

有序核验用途、域、设备代次、共享预算与撤销。预检查不消费额度。

**当前边界**　工坊验证同一委托的并发消费、撤销及重启。账户资产组按代次、登记键与权限复核，发行还要求域授权。通用代理尚未接入跨服务授权。

**下一项验收**　跨应用关联委托根、批准用途和可用额度。取消、超时和恢复不能产生第二次工具执行。

[`crates/wrp-core/src/account.rs`](../../../crates/wrp-core/src/account.rs) · [`crates/wrp-core/src/agent.rs`](../../../crates/wrp-core/src/agent.rs) · [`crates/wrp-replication/src/account_region.rs`](../../../crates/wrp-replication/src/account_region.rs) · [`crates/wrp-world/src/workshop.rs`](../../../crates/wrp-world/src/workshop.rs) · [`crates/wrp-node/tests/workshop_cli.rs`](../../../crates/wrp-node/tests/workshop_cli.rs) · [`crates/wrp-core/src/agent/shared.rs`](../../../crates/wrp-core/src/agent/shared.rs) · [`crates/wrp-replication/src/account_assets/admission.rs`](../../../crates/wrp-replication/src/account_assets/admission.rs) · [`crates/wrp-node/src/services/account_assets/mod.rs`](../../../crates/wrp-node/src/services/account_assets/mod.rs)

对应三机记录　[`workshop/concurrent-agents-one-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/revoked-agent-cannot-replay`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/retained-shared-grant-exhaustion`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/issuer-list-and-grant-are-both-required`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/reader-cannot-spend`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/same-epoch-stale-grant-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/old-journal-no-authority`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`one-shared-grant`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`concurrent-agents-one-winner`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`revoked-agent-cannot-replay`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`retained-shared-grant-exhaustion`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Event

区分意图、观测、决定和履约。已提交事件可按游标重读，消费者按事件键去重。

**当前边界**　工坊事件按账户授权，客户端持久保存收件和进度。跨服务待发箱、重新授权与通用投递尚未统一。

**下一项验收**　原子提交后通知前退出，重启后补投。重复通知只产生一次消费，撤权后不继续泄露内容。

[`crates/wrp-social/src/checkpoint.rs`](../../../crates/wrp-social/src/checkpoint.rs) · [`crates/wrp-replication/src/account_region.rs`](../../../crates/wrp-replication/src/account_region.rs) · [`crates/wrp-world/src/workshop.rs`](../../../crates/wrp-world/src/workshop.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs) · [`crates/wrp-store/src/client.rs`](../../../crates/wrp-store/src/client.rs)

对应三机记录　[`workshop/event-page-private`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-cursor-and-items-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-repeated-sync-does-not-duplicate`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`event-page-private`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`event-cursor-recovery`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Store

持久化日志、投票、快照、去重与待发记录，保证恢复前缀连续。

**当前边界**　复制组保留数据库重启，工坊收件游标和资产原操作均可恢复。账户资产组跨设备只读复核并保留原回执。物理断电与长期归档未验收。

**下一项验收**　磁盘满、旧快照回灌、损坏、冷恢复和断电分开测试，未决事务与去重键不丢失。

[`crates/wrp-replication/src/store.rs`](../../../crates/wrp-replication/src/store.rs) · [`crates/wrp-store/src/lib.rs`](../../../crates/wrp-store/src/lib.rs) · [`crates/wrp-world-store/src/lib.rs`](../../../crates/wrp-world-store/src/lib.rs) · [`crates/wrp-social-store/src/lib.rs`](../../../crates/wrp-social-store/src/lib.rs) · [`crates/wrp-store/src/client.rs`](../../../crates/wrp-store/src/client.rs) · [`crates/wrp-store/src/client/tests.rs`](../../../crates/wrp-store/src/client/tests.rs) · [`crates/wrp-store/src/publisher.rs`](../../../crates/wrp-store/src/publisher.rs) · [`crates/wrp-node/src/clients/account_assets/journal.rs`](../../../crates/wrp-node/src/clients/account_assets/journal.rs)

对应三机记录　[`world/all-physical-hosts-restart-retained-databases`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/all-balances-retained-after-full-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-prepared-while-quorum-unavailable`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-key-only-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-import-retained-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/replacement-retained-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/cross-device-receipt-confirmed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/retained-receipt-reverified`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-intent-not-committed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Replication

按故障模型选举、排序、复制、读屏障和成员切换。每个成员最多一票。

**当前边界**　六个静态互信的三副本组逐组验证接管和恢复。账户资产组另测少数派拒绝余额、库存及原件确认。未验证独立运营者、动态成员或所有组同时承压。

**下一项验收**　新旧配置联合确认、退役成员回归和快照追赶。未经独立验收不可承诺拜占庭容错。

[`crates/wrp-replication/src/quic.rs`](../../../crates/wrp-replication/src/quic.rs) · [`crates/wrp-replication/src/store.rs`](../../../crates/wrp-replication/src/store.rs) · [`crates/wrp-replication/src/account_assets/mod.rs`](../../../crates/wrp-replication/src/account_assets/mod.rs)

对应三机记录　[`world/majority-continues-with-second-actor`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`world/minority-read-refused`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/minority-read-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/minority-replay-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/replacement-quorum`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-balance-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-recovery-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/controller-and-device-retained-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Runtime

组合服务，管理启动、资源、隔离、提交与停止。插件仅获得已授权的接口。

**当前边界**　七个固定成员服务各有范围明确的三机记录。世界、社交等共用组启动、存储和策略装配。独立程序各管自身生命周期，统一监督器未完成。

**下一项验收**　恢复未完成前拒绝写入，关闭前停止新任务，受控重启后原键可查，停掉门户仍可运行。

[`crates/wrp-node/src/lib.rs`](../../../crates/wrp-node/src/lib.rs) · [`crates/wrp-node/src/services/replicated_world.rs`](../../../crates/wrp-node/src/services/replicated_world.rs) · [`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs) · [`crates/wrp-node/src/runtime/replica_runtime.rs`](../../../crates/wrp-node/src/runtime/replica_runtime.rs) · [`crates/wrp-node/src/runtime/group/mod.rs`](../../../crates/wrp-node/src/runtime/group/mod.rs) · [`crates/wrp-node/src/runtime/group/governance.rs`](../../../crates/wrp-node/src/runtime/group/governance.rs)

对应三机记录　[`world/physical-quorum-write`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/issuer-quorum-confirmed`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/direct-accepted`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/replacement-has-quorum`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/minority-read-fenced`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/same-version-read-after-leader-loss`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/controller-and-device-retained-after-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`replacement-has-quorum`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`minority-read-fenced`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`minority-write-fenced`](../../../specs/validation/runs/workshop-pair-20261222.json)

## 资源与计算

### WRP-Content

内容寻址、版本、依赖、许可和发布。持有字节不代表持有权利。

**当前边界**　清单、文件摘要和路径预算有跨语言向量，尚无完整的发布者与持久保管链。

**下一项验收**　检查发布者来源、同意和许可。节点离线后从获准副本恢复，缺失与篡改有不同结果。

[`crates/wrp-protocol/src/content.rs`](../../../crates/wrp-protocol/src/content.rs) · [`specs/content/manifest-v1-vectors.json`](../../../specs/content/manifest-v1-vectors.json)

### WRP-Compute

对有预算的任务做选择、调度、验证、取消和计量。计算结果先作为候选。

**当前边界**　两台 Worker 重复计算同一个固定任务，发起端验证并从第二台恢复，单份上限 16 KiB。

**下一项验收**　分片任务可重派，验证错误结果，重复完成只结算一次。区分冗余校验、持久副本与并行加速。

[`experiments/wrp-link/src/survey.rs`](../../../experiments/wrp-link/src/survey.rs) · [`crates/wrp-world/src/pelagos.rs`](../../../crates/wrp-world/src/pelagos.rs)

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`link/relay-only`](../../../experiments/wrp-link/three-host-alpha2.json)

### WRP-Asset

余额、所有权、预留、释放和跨域交接。跨域以源域唯一终局为准。

**当前边界**　原资产组验证并发转账、预留和完整原件查询。可选账户资产组在一个日志中排序设备控制和资产决定，两台主机竞争同一版本时只有一笔成功。跨域协调器尚未原子接入库存。

**下一项验收**　目标已准备而源失联时不重复花费、不单方面退款，恢复后能查唯一终局。

[`crates/wrp-core/src/lib.rs`](../../../crates/wrp-core/src/lib.rs) · [`crates/wrp-core/src/transfer.rs`](../../../crates/wrp-core/src/transfer.rs) · [`crates/wrp-replication/src/assets.rs`](../../../crates/wrp-replication/src/assets.rs) · [`crates/wrp-protocol/src/transfer_proof.rs`](../../../crates/wrp-protocol/src/transfer_proof.rs) · [`crates/wrp-node/src/services/asset_service.rs`](../../../crates/wrp-node/src/services/asset_service.rs) · [`crates/wrp-node/src/clients/asset_client.rs`](../../../crates/wrp-node/src/clients/asset_client.rs) · [`crates/wrp-node/src/clients/asset_client/journal.rs`](../../../crates/wrp-node/src/clients/asset_client/journal.rs) · [`specs/assets/recovery.schema.json`](../../../specs/assets/recovery.schema.json) · [`crates/wrp-replication/src/account_assets/mod.rs`](../../../crates/wrp-replication/src/account_assets/mod.rs) · [`crates/wrp-node/src/services/account_assets/wire.rs`](../../../crates/wrp-node/src/services/account_assets/wire.rs) · [`tools/multihost/account_assets.py`](../../../tools/multihost/account_assets.py)

对应三机记录　[`asset/concurrent-transfer-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/supply-conserved-after-contention`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/reservation-key-retained`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/exact-lookup-mismatch-rejected`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/exact-lookup-mismatch-hidden-from-other-actor`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-read-only-import-after-leader-loss`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-confirmed-resend-only-reads`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/two-devices-compete-one-accepted-one-stale`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/conserved-after-contention`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/changed-original-grant-conflict`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/no-double-release`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/supply-conserved-after-full-restart`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Things

物件实例、位置、容器、耐久、装备和材料。物体可以没有可交易权利。

**当前边界**　唯一实例、嵌套容量、装备槽与墓碑已有实现，位置和控制权仍有耦合。

**下一项验收**　借出、存入容器及世界放置不改变所有权。争同一空槽、同一原料或父容器容量时守恒。

[`crates/wrp-core/src/asset_instance.rs`](../../../crates/wrp-core/src/asset_instance.rs) · [`crates/wrp-replication/src/instances.rs`](../../../crates/wrp-replication/src/instances.rs)

## 应用

### WRP-Interaction

把输入编译为有前提的动作，在决定位置复核距离、容量、资源和权限。

**当前边界**　采集、协作校准、单域制作与恢复已有三机试验。真实库存仍未接跨域事务。

**下一项验收**　用户、代理和两个区域并发使用同一工具，只有一个有效持有者，跨域等待期间不重复交付。

[`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs) · [`crates/wrp-replication/src/alpine.rs`](../../../crates/wrp-replication/src/alpine.rs) · [`crates/wrp-replication/src/workshop.rs`](../../../crates/wrp-replication/src/workshop.rs) · [`crates/wrp-node/src/services/workshop.rs`](../../../crates/wrp-node/src/services/workshop.rs)

对应三机记录　[`world/conserved-resource`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/one-material-one-event`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/replay-never-reissues-item`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`one-material-one-event`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`used-blank-not-reissued`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`replay-never-reissues-item`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Social

关系、同意、社区、成员、角色和屏蔽。成员资格决定投递许可。

**当前边界**　邀请、成员撤销和屏蔽已验证切主与重启。跨域社群管理待实现。

**下一项验收**　迁移托管者时不扩大可见性，退出成员不得接收随后发布的受限内容。

[`crates/wrp-social/src/lib.rs`](../../../crates/wrp-social/src/lib.rs) · [`crates/wrp-node/src/services/replicated_social.rs`](../../../crates/wrp-node/src/services/replicated_social.rs)

对应三机记录　[`social/retained-room-revocation`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/retained-blocked-mailbox`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-IM

私信、群组密钥、离线投递和设备游标。投递、到达与已读分开。

**当前边界**　三机社交服务使用合成信封。独立实验版经 MLS 双向互通、三副本密文投递、设备撤权和本机签名密钥备份向量验证。签名备份按授权登记绑定，不含 MLS 群组状态或旧消息。

**下一项验收**　实现持久且崩溃一致的 MLS 状态、离线补投和跨设备恢复。完成撤销恢复演练、独立运营者互操作和外部安全评审。现有备份仅是实验性设备签名密钥格式，不启用生产通信。

[`crates/wrp-social/src/lib.rs`](../../../crates/wrp-social/src/lib.rs) · [`crates/wrp-node/src/services/social_service.rs`](../../../crates/wrp-node/src/services/social_service.rs) · [`crates/wrp-social-store/src/lib.rs`](../../../crates/wrp-social-store/src/lib.rs) · [`crates/wrp-im/src/lib.rs`](../../../crates/wrp-im/src/lib.rs) · [`crates/wrp-replication/src/im/mod.rs`](../../../crates/wrp-replication/src/im/mod.rs) · [`specs/im/README.md`](../../../specs/im/README.md) · [`conformance/rust/im-interop/tests/openmls.rs`](../../../conformance/rust/im-interop/tests/openmls.rs) · [`crates/wrp-im/src/backup.rs`](../../../crates/wrp-im/src/backup.rs) · [`crates/wrp-im/src/backup/tests.rs`](../../../crates/wrp-im/src/backup/tests.rs) · [`specs/im/device-key-backup.md`](../../../specs/im/device-key-backup.md) · [`specs/im/device-key-backup-v1-vectors.json`](../../../specs/im/device-key-backup-v1-vectors.json) · [`conformance/node/check_im_device_backup_v1.mjs`](../../../conformance/node/check_im_device_backup_v1.mjs)

对应三机记录　[`social/one-direct-message`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`social/minority-mailbox-unavailable`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Agent

受托主体对目标域提出意图，记录调用序号、预算、结果和撤销。模型不直接写权威状态。

**当前边界**　按根委托共享的任务状态已做本机并发、逐笔批准、撤权和快照恢复。三机只验证工坊固定动作。尚无通用沙箱。

**下一项验收**　在真实账户与受限执行器之间绑定目标域、费率和原调用回执。未知结果仅按原键补查，高风险动作由人确认。

[`crates/wrp-core/src/agent.rs`](../../../crates/wrp-core/src/agent.rs) · [`crates/wrp-replication/src/agent.rs`](../../../crates/wrp-replication/src/agent.rs) · [`crates/wrp-replication/src/workshop/tests.rs`](../../../crates/wrp-replication/src/workshop/tests.rs) · [`crates/wrp-core/src/agent/shared.rs`](../../../crates/wrp-core/src/agent/shared.rs) · [`crates/wrp-replication/src/agent/shared.rs`](../../../crates/wrp-replication/src/agent/shared.rs)

对应工坊两机记录　[`concurrent-agents-one-winner`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`revoked-agent-receipt-hidden`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Arbitration

仅处理规则无法自动决定的争议。按域授权受理证据、回避、申诉与补偿。

**当前边界**　尚无独立案件服务。现有规则拒绝、Raft 排序及跨域终局不是争议裁决。

**下一项验收**　允许争议的域显式声明裁决范围。重复裁决不重复赔付，越域裁决无效，保留原决定。

### WRP-World

时空、逻辑帧、区域归属、兴趣管理和程序化生成。呈现层可替换。

**当前边界**　Helios、Alpine 和 Pelagos 账户调查有三机验证，支持原键恢复和并发条件写。连续行星、跨区迁移和容量上限未验收。

**下一项验收**　两区边界同一实体仅一方能决定，跨区失联可恢复。热点人数按设备与确认延迟实测。

[`crates/wrp-world/src/lib.rs`](../../../crates/wrp-world/src/lib.rs) · [`crates/wrp-world/src/alpine.rs`](../../../crates/wrp-world/src/alpine.rs) · [`crates/wrp-world/src/pelagos.rs`](../../../crates/wrp-world/src/pelagos.rs)

对应三机记录　[`world/physical-quorum-write`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`alpine/survey-retained-after-full-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/same-revision-single-winner`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account/other-account-shared-history-retained`](../../../specs/validation/runs/replica-comparison-20261222.json)

### WRP-Vault

个人资产库按许可聚合域签发的权利与来源，可导出与重建。索引不能直接批准消费。

**当前边界**　原生客户端有单域三机证据。浏览器仅在单机验证设备授权、分页盘点与跨设备只读复核。版本变化后重新读取。未验证跨域索引、权利证明或跨域消费。

**下一项验收**　同一人换世界仍能重建索引，失效证明标过期，重复引用不叠加可花余额。

[`crates/wrp-node/src/services/asset_service.rs`](../../../crates/wrp-node/src/services/asset_service.rs) · [`crates/wrp-node/src/clients/workshop_client/journal.rs`](../../../crates/wrp-node/src/clients/workshop_client/journal.rs) · [`crates/wrp-replication/src/account_assets/views.rs`](../../../crates/wrp-replication/src/account_assets/views.rs) · [`crates/wrp-node/src/clients/account_assets/verify.rs`](../../../crates/wrp-node/src/clients/account_assets/verify.rs) · [`crates/wrp-node/src/runtime/companion/account_assets.rs`](../../../crates/wrp-node/src/runtime/companion/account_assets.rs) · [`crates/wrp-core/src/vault.rs`](../../../crates/wrp-core/src/vault.rs)

对应三机记录　[`account-assets/ordered-inventory-first-page`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/ordered-inventory-last-page`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/only-local-holdings-visible`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/stale-page-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/minority-inventory-fenced`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

## 接入与演进

### WRP-SDK

封装协商、原键持久化、查询、订阅和离线恢复。门户只依赖公开接口。

**当前边界**　工坊、资产与账户资产客户端复用本机操作日志。原资产支持从门户导出。账户资产另有独立的原件格式，换设备复核不会带入重发权。多服务迁移和多语言 SDK 尚未完成。

**下一项验收**　门户停机后独立客户端继续查询、写入和导出，低带宽及无图形模式得到相同业务结果。

[`crates/wrp-node/src/clients/world_client.rs`](../../../crates/wrp-node/src/clients/world_client.rs) · [`crates/wrp-node/src/clients/account_client.rs`](../../../crates/wrp-node/src/clients/account_client.rs) · [`crates/wrp-node/src/clients/social_client.rs`](../../../crates/wrp-node/src/clients/social_client.rs) · [`crates/wrp-node/src/clients/pinned_group.rs`](../../../crates/wrp-node/src/clients/pinned_group.rs) · [`crates/wrp-node/src/clients/workshop_client.rs`](../../../crates/wrp-node/src/clients/workshop_client.rs) · [`crates/wrp-node/src/clients/workshop_client/journal.rs`](../../../crates/wrp-node/src/clients/workshop_client/journal.rs) · [`crates/wrp-node/src/clients/recorded.rs`](../../../crates/wrp-node/src/clients/recorded.rs) · [`crates/wrp-node/src/clients/asset_client/journal.rs`](../../../crates/wrp-node/src/clients/asset_client/journal.rs) · [`specs/assets/recovery-vectors.json`](../../../specs/assets/recovery-vectors.json) · [`crates/wrp-node/src/clients/account_assets/mod.rs`](../../../crates/wrp-node/src/clients/account_assets/mod.rs) · [`crates/wrp-node/src/clients/account_assets/journal.rs`](../../../crates/wrp-node/src/clients/account_assets/journal.rs) · [`crates/wrp-node/src/bin/wrp-account-assets-client.rs`](../../../crates/wrp-node/src/bin/wrp-account-assets-client.rs)

对应三机记录　[`workshop/journal-key-only-after-leader-loss`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-cached-result-cannot-bypass-revocation`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-repeat-submission-queries-only`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/journal-explicit-resend-of-unconfirmed-original`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-imported-operation-never-resubmitted`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`asset/journal-minority-prepares-without-effect`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`account-assets/export-contains-only-policy-and-original`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/unconfirmed-import-is-read-only`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/no-retry-from-unconfirmed-file`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/cross-device-receipt-confirmed`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

对应工坊两机记录　[`no-misattributed-receipt`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`discarded-receipt-recovered-after-restart`](../../../specs/validation/runs/workshop-pair-20261222.json)

### WRP-Ops

健康、资源、隐私诊断、演练与供应链记录。观测不授予节点管理权。

**当前边界**　alpha.13 的六个精确原生包已在对应 Windows x64、Linux x64 和 Linux ARM64 机器验证。匹配的三机七服务同时运行七组固定成员副本，共 21 个投票者与 258 项有序检查。摘要绑定已审核资产和源码。结论仍是单控制者、授权私网试验，不能推断公网可达、独立运营者安全、吞吐、电源故障恢复或 24 小时稳定性。

**下一项验收**　区分监听就绪、能取得多数派、能安全写入。低磁盘时停写并恢复，发行物可复核。

[`experiments/wrp-link/src/diagnostics.rs`](../../../experiments/wrp-link/src/diagnostics.rs) · [`tools/verify_rust_replica_multihost.py`](../../../tools/verify_rust_replica_multihost.py) · [`tools/evidence/replica.py`](../../../tools/evidence/replica.py) · [`tools/multihost/cluster.py`](../../../tools/multihost/cluster.py) · [`crates/wrp-node/src/clients/account_assets/diagnostics.rs`](../../../crates/wrp-node/src/clients/account_assets/diagnostics.rs) · [`tools/multihost/clients.py`](../../../tools/multihost/clients.py) · [`tools/release/hosted_evidence.py`](../../../tools/release/hosted_evidence.py) · [`tools/release/test_hosted_evidence.py`](../../../tools/release/test_hosted_evidence.py)

对应三机记录　[`account-assets/device-7-pinned-quorum-route`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json) · [`account-assets/device-8-pinned-quorum-route`](../../../specs/validation/runs/account-assets-comparison-20261222-v4.json)

### WRP-Evolution

管理协议、规则、存储与体验版本，分阶段升级、停用和迁移。

**当前边界**　有版本及应用检查点标识，缺完整的影子重放和滚动迁移机制。

**下一项验收**　新旧版本对照重放，遇到未知必需能力停写，升级中断不能丢失撤权和已确认操作。

[`crates/wrp-protocol/src/lib.rs`](../../../crates/wrp-protocol/src/lib.rs) · [`crates/wrp-replication/src/application.rs`](../../../crates/wrp-replication/src/application.rs)

### WRP-Examples

用独立客户端验证接口组合，暴露差异和失败。示例不定义全局协议。

**当前边界**　三类代表世界各有局部验证。工坊有独立 Rust 客户端和三机记录，尚缺虚拟设备端到端验收。

**下一项验收**　验证跨客户端共同创作、协作工坊及虚拟设备孪生。门户断开、丢回执、撤权和重启后可逐项对账。

[`experiments/wrp-link/src/main.rs`](../../../experiments/wrp-link/src/main.rs) · [`crates/wrp-node/src/bin/wrp-pelagos.rs`](../../../crates/wrp-node/src/bin/wrp-pelagos.rs) · [`crates/wrp-replication/examples/workshop.rs`](../../../crates/wrp-replication/examples/workshop.rs) · [`crates/wrp-node/src/bin/wrp-workshop-client.rs`](../../../crates/wrp-node/src/bin/wrp-workshop-client.rs)

对应三机记录　[`link/auto`](../../../experiments/wrp-link/three-host-alpha2.json) · [`alpine/cooperative-upload`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`world/retained-original-key-replay`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/discarded-receipt-recovered-after-restart`](../../../specs/validation/runs/replica-comparison-20261222.json) · [`workshop/event-cursor-recovery`](../../../specs/validation/runs/replica-comparison-20261222.json)

对应工坊两机记录　[`controller-can-reconcile`](../../../specs/validation/runs/workshop-pair-20261222.json) · [`retained-controller-receipt`](../../../specs/validation/runs/workshop-pair-20261222.json)
