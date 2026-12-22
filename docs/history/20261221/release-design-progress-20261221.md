# WRP 全项目设计整理进度

## 2026-12-21 全面复核整理

新增 [项目全面复核](project-review-20261221.md)，统一当前实现、证据范围、发布阻断项和下一阶段执行顺序。账户区域进程验证已经通过，统一 Rust runner 已加入 `account-process-acceptance`，下一轮证据 profile 为 `/2`。所有当前证据仍属于单台 Windows 主机和 IPv6 loopback 范围，公网 IPv6、多物理主机、多运营者和正式发行仍为独立门槛。

统一 Rust runner 的当前结果已保存到 `artifacts/runtime-foundations-20261221-audit-final/verification.json`，10 项检查全部通过且源码清单未变化。门户重跑保存到 `WRP-Platform/artifacts/nonpublic-web-1797852086930-yYwLSi/verification.json`，其中 TypeScript、构建、开发浏览器和生产浏览器通过，但 Vitest 退出码为 1，因此不能把这一轮标记为完整 Web 通过。上一份完整 Web 通过证据仍是 `WRP-Platform/artifacts/nonpublic-web-1797847131636-1vK3yi/verification.json`。当前工作区的门户依赖和日志存在不可按普通 UTF-8/脚本读取的受保护内容，需在可信源码副本上恢复后重跑。

新增 [真机验证与可审查观测规约](../../project/operations/real-machine-validation-and-observability-v1.md)、[`real-machine-run/1` manifest](../../../specs/validation/real-machine-run-v1.json) 和只读预检工具 [`collect_real_machine_preflight.ps1`](../../../tools/collect_real_machine_preflight.ps1)。它们规定节点事件、控制器事件、独立客户端复核、离线证据包、脱敏、checksums、签名和 L0 至 L5 分类。预检工具自测证据位于 `artifacts/real-machine-preflight-local-20261221-v2/`，仅代表当前机器的 private/loopback 条件。

新增可复现 Windows x64 alpha pilot 打包器 [`build_pilot_release.ps1`](../../../tools/build_pilot_release.ps1) 和离线包验证器 [`verify_pilot_release.ps1`](../../../tools/verify_pilot_release.ps1)。`WRP-Pilot-Release/WRP-Pilot-0.1.0-alpha.10-win-x64.zip` 含 17 个 Rust binary、独立操作说明、Apache 2.0 项目许可证、168 条 Cargo 依赖 license inventory、运行时证据、preflight 和验证工具。压缩包解压后 checksum 和 17 个 binary smoke 全部通过。[包摘要与 SHA-256](../../project/evidence/pilot-alpha10-20261221.json)对应本机原始记录 `artifacts/pilot-release-20261221-alpha.10/package-evidence.json`。包没有发布者签名，属于小范围受控技术试用，不是公开生产发行。

## 本轮设计交付

## 本轮 Rust 跨域交接增量

在设计交接之后，新增 `wrp-core::transfer` 和 `wrp-replication::transfers::TransferApplication` 的内部 source-final 协调器。实现了源域 Lock → Export 或 Abort、目标域 Prepare → Activate 或 Release、严格阶段前提、迟到消息处理、旧回执幂等重放、代际墓碑、历史重放校验和有界容量。

新增容量饱和测试，分别覆盖源域和目标域预算，确认拒绝新交接不改变状态，已接受交接仍能完成唯一终局。新增三个复制 voter 的 IPv6 loopback QUIC 测试，覆盖源终局、目标准备/激活、真实快照安装、回滚快照和截断快照拒绝，以及 SQLite 重开。

[交接验证摘要](../../project/evidence/transfer-coordinator-20261221.json)对应本机目录 `artifacts/release-design-20261221-transfer-verified/`。`verification.json` 记录 Rust fmt、workspace Clippy、locked workspace tests、Node 独立向量、release-design 校验，以及两种 PowerShell 的 IPv6 分类测试全部通过，源码前后清单一致。该证据属于单台 Windows 主机和 IPv6 loopback 范围，不能替代公网、多物理机或多运营者证明。

新增 [首版工程设计与验证交接包](../../project/release-design/README.md)，将主线边界和冲突处理分解到以下独立文件。

- [服务、账户、写入和跨域资产契约](../../project/release-design/core-contracts.md)
- [IPv6、QUIC、公网发现、数十节点及独立部署](../../project/release-design/global-deployment.md)
- [统一账户资产库、社交/IM、AI 共创、创作、3D 星球/星城及设备孪生](../../project/release-design/applications.md)
- [安全威胁、持续运行、恢复、演进治理和首版门槛](../../project/release-design/operations-evolution.md)
- [设计完成定义、故障矩阵和未来机器实操步骤](../../project/release-design/validation.md)
- [Windows 公网 IPv6 只读预检](../../project/release-design/ipv6-preflight.md)，由 `tools/check_public_ipv6.ps1` 收集地址范围、默认路由、AAAA 和 IPv6-only HTTPS 结果。它明确区分出站与入站验证。
- [25 项依赖式机器需求表与 73 个验收场景](../../../specs/release/v1-design-plan.json)，可由 `python tools/verify_release_design.py` 检查

同时在 WRP-Platform Web 产品文档中明确，门户不能成为业务权威或单一发现出口，聚合 API 不得伪造账户、法定人数或所有权证据。持续运作、个人数据和世界服务依赖用户选择的分布式节点。

## 本轮明确的设计方向

新增服务接口共享操作键/结果词汇、多写入者冲突与少数派语义、个人资产库是证明驱动投影视图而非中心库存、transfer-source-final 唯一源终局、即时撤权需要顺序共识或显式有限新鲜度、AI 工具外部作用需持久幂等回执、现实设备副作用单独履约，以及 global IPv6 公网验收前提。

为避免概念文档互相拼接，确定新跨域资产候选 profile 使用目标准备与源域唯一导出/取消终局。旧资产草案的目标接收后源端再销毁流程不得被混用。已有完整总体设计仍是父基线，新增文件作为依赖更细的执行补充。

## 内容清单完整性增量

新增候选 profile `wrp-content-manifest/1`，为世界场景和静态资源建立有界、数据专用的清单摘要。Rust 实现位于 `crates/wrp-protocol/src/content.rs`，只接受小写相对路径、固定资源类型、规范十进制字节数和小写 SHA-256。清单使用固定字段顺序的确定性 CBOR 计算摘要，入口必须是 scene JSON，单项、总包、文件数和清单大小都有上限。验证器只比较已提供的字节，不访问 URL、不解压归档、不执行脚本。

新增 Rust 生成向量 `crates/wrp-protocol/examples/content_manifest_vector.rs`、跨语言向量 `specs/content/manifest-v1-vectors.json` 和独立 Node.js 验证器 `tools/verify_content_manifest_v1.mjs`。Node 侧重新实现 CBOR、路径、预算、资源字节和摘要校验，并通过 1 个正向向量和 9 个负向修改检查。该增量证明内容完整性可互操作，仍不代表发布者身份、许可真实性、解析器沙箱或生产分发已经完成。

## 已检查的结构证据

- `tools/verify_release_design.py` 校验机器清单状态词、依赖 ID、场景引用、基线/证据文件和循环依赖，输出 25 条需求与 73 个场景通过。
- Windows IPv6 预检工具可在无公网 IPv6 的开发机安全运行并输出机器可读 JSON，能非零返回而不改系统配置。
- 使用 Rust 1.89.0、`CARGO_BUILD_JOBS=1` 和临时 target 执行当前 workspace `cargo test --workspace --locked`，完整测试退出码 0；`cargo clippy --workspace --all-targets --locked -- -D warnings` 退出码 0；`cargo fmt --all -- --check` 退出码 0。Rust 日志及 IPv6 preflight 结果在 独立证据目录（本地 `artifacts/release-design-20261221/verification-summary.json`）。
- 12 个文档内 226 个本地相对链接未发现断链。
- 新设计被明确标记为候选规范。结构验证不代表运行协议、网络、公平性、密码实现或安全审查已通过。

## 仍未完成

本轮完成的是一次集中设计整理和范围回顾。机器清单依现有运行状态保守标记，未将新设计误算为已实现。公网 IPv6、所有服务的生产身份授权集成、正式 MLS、可验证跨域资产交接、动态成员、全功能真实风 3D、各自动化 fault drills、跨实现统一 CBOR 与可复现签名发行均仍待工程实现或多机验证。

首次未约束并行度的本机全量 Rust 测试因 Windows 虚拟内存不足失败，出现 crate metadata 无法映射等级联诊断。隔离到单任务、无调试符号的临时 target 后全量测试成功。首次失败输出保留在本次工具执行记录中，未另存为独立日志。证据目录收录后续成功运行的原始日志。

WRP 与 WRP-Platform 均尚不能据此认定公开首版发布条件全部具备。没有改防火墙、修改网络路由、启动远端节点或制作发布包。接入验证机器后可按[全球部署手册](../../project/release-design/global-deployment.md)和[验收矩阵](../../project/release-design/validation.md)直接开始部署测试。

## 认证回执边界增量

新增 `wrp_protocol::transfer_proof::SignedTransferReceipt`，冻结候选 `wrp-transfer-receipt/1` 签名域。信封使用确定性 CBOR 绑定 transfer contract、阶段、回执域、签名域、检查点摘要和 Ed25519 公钥。验证必须同时使用本地 `ReceiptTrustAnchor`，因此远端回执不能自行替换公钥或配置摘要。JSON 层用十进制字符串传输 `u64`，并拒绝非规范数字、未知字段、尾随数据和超预算输入。Rust 与独立 Node.js 测试覆盖 7 个向量和 63 个负向修改。该模块尚未接入域 enrollment 的持久撤销目录或真实库存事务。

## 内容校验器与门户增量

新增 `WRP-Platform/src/content/manifest.ts`，在浏览器端独立重建 `wrp-content-manifest/1` 的确定性 CBOR 和 SHA-256 摘要。它拒绝重复 JSON 字段、尾随数据、危险路径、文件目录冲突、未知字段、非规范数字、类型扩展名不匹配、入口缺失和资源预算超限。`verifyLocalContentPackage` 只接受用户显式选择的本地文件，逐个核对字节长度与 SHA-256，不打开 URL、不解压、不执行、不上传、不写入共享节点。

新增 `WRP-Platform/src/content/ContentStudio.tsx` 并将 `/studio` 接入该校验流程。门户现在能在不依赖官方服务的情况下检查本地世界内容包，并显示清单摘要、入口、许可声明和资源清单，同时明确提示摘要不能证明作者、许可或内容安全。新增 10 个 TypeScript 测试覆盖跨语言向量、边界和失败关闭行为。

本轮 Web 证据见 `WRP-Platform/artifacts/web-nonpublic-20261221-152006-content-browser/verification.json`，开发与生产浏览器套件均退出码 0。生产构建仍保留第三方 zod 的可移除 `@__PURE__` 注释位置警告。

## 账户区域可运行增量

新增 `wrp-account-replica`、`wrp-account-client` 和 `wrp-account-companion`。账户区域配置包含受严格验证的 `account_genesis`，世界种子和账户登记在同一 Raft 日志中初始化。客户端读取探测并行尝试显式固定的副本，写入保持原操作键且只向选定副本发送一次，失败时以未知结果返回。`--export` 取得已授权的调查快照后生成可被独立 `wrp-pelagos replay` 离线重放的记录。

`tools/verify_account_region.py` 已完成可重复的本机进程验收。它启动三个 Rust 副本和两个账户，竞争写入、主节点退出、恢复提案、设备撤销、失去多数派、篡改 genesis、进程重启与离线重放均已检查。最近结果为 `passed: true`，范围是单机 IPv6 loopback，不能替代独立物理主机和公网 IPv6 证据。

[账户进程验证摘要](../../project/evidence/account-region-20261221.json)对应本机原始记录 `artifacts/account-region-process-20261221-v1/verification.json`。账户区域的最新门户证据位于 `../WRP-Platform/artifacts/nonpublic-web-1797847131636-1vK3yi/verification.json`。

## 零配置全球互联设计与回环原型增量

新增 [零配置全球互联设计 v1](../../project/zero-config-connectivity-v1.md)（候选），覆盖零配置用户旅程、自动选路状态机、路由记录、打洞/中继规则、ZC-01 至 ZC-10 验收矩阵与实施阶段，并接入 `global-p2p-network-v1.md` 与 `release-design/global-deployment.md`。

同时落地初始实现切片：

- `wrp-protocol::connectivity`（`wrp-zero-config/1` 记录结构校验、确定性 CBOR 摘要、选择顺序）与跨语言向量 `specs/connectivity/zero-config-v1-vectors.json`、`crates/wrp-protocol/examples/zero_config_vector.rs`、`tools/verify_zero_config_v1.mjs`（2 向量、27 项负向检查）。
- 回环实验室 `tools/zero_config_lab.py` 7 项场景通过（直连、自动中继回退、地址投毒拒绝、中继故障后原键恢复、配额隔离、引导离线缓存、伪造回执拒绝）。
- 两机连接原型 `tools/wrp_zeroconf.py`：按 §6.1 控制消息实现单端口引导+中继+节点，含 observed 映射候选、多引导/中继列表、离线邀请、撤销、IPv6/双栈监听；`tools/verify_zero_config_net.py` 7 项子进程场景通过（IPv4 直连、IPv6 回环、双栈、离线邀请、中继回退、撤销、多引导回退）。设计新增 §15 记录 12 类连接方式的完成矩阵与缺口。
- 公告签名与撤销：`wrp-protocol::connectivity` 增加 Ed25519 `sign`/`verify_signature`（签名输入 = 域分隔符 + signature 置零的规范 CBOR），向量包含固定 RFC 8032 测试密钥签名，Node 独立验签（2 向量、31 项负向：27 结构 + 4 签名）；原型支持 `revoke` 消息与单调撤销阈值。
- 审查后续加固：服务端（Rust/Python）校验简化注册候选与 7 天时间窗、`lookup` 清理过期记录、每 IP 100 次/秒令牌桶限流；发现层签名记录默认 fail-closed（必须 `trusted_keys` 命中，`allow_self_signed: true` 才允许自签）；bin 单测 8 项、discovery 3 项通过。
- 安全审查加固：Rust `wrp-zeroconf` 修复签名注册绕过撤销阈值；`attach` 拒绝不同源地址覆盖已登记节点；`allocate` 拒绝覆盖已有会话并执行会话 TTL；服务端 records/attached/sessions 增加 1024 容量上限；Python 原型同步加固 `attach`/`allocate`/TTL/容量。`wrp-node::discovery` 增加应答源地址校验、签名广告 `node_id` 与记录绑定、邀请过期校验。新增/更新 Rust 单测 9 项（含 7 项 bin 单测）并通过。
- 签名记录接入服务与发现：Rust `wrp-zeroconf serve` 支持 `register/revoke` 携带已签名 `advertisement` 并校验 Ed25519 与可选 `--trust-key` 信任锚；`wrp-node::discovery` 支持 `trusted_keys` 并在记录含 `advertisement` 时校验签名/信任锚（3 项 discovery 单测，含篡改/错锚/未授信拒绝）。Python 原型仍为简化未签名格式。
- 初版客户端接入：新增 `wrp-node::discovery`（读 `DISCOVERY.json` 的 rendezvous 列表或 `invite_file`，校验/排序 `wrp-zero-config/1` 候选，过滤 relay 与非直连项），`wrp-world-client` / `wrp-social-client` 接受可选第二参数 `DISCOVERY.json`，按序以现有 QUIC+TLS pin 尝试 `connect`，首个成功连接发送唯一一次业务请求；`wrp_zeroconf.py --advertise HOST:PORT` 可把真实 `wrp-world-host`/`wrp-social-host` 端口登记进记录。库测试 24 项（含 discovery 2 项）、Clippy `-D warnings` 通过；QUIC 中继、其余客户端与真实跨机 e2e 未做。
- Rust 引导/中继服务与节点 CLI `wrp-zeroconf`（`crates/wrp-node/src/bin/wrp-zeroconf/main.rs`）：`serve` 实现 §6.1 `register/lookup/revoke/attach/allocate/data/error` 与预算、源校验、撤销阈值、会话配额；`node` 实现注册/observed/查询/直连/中继/离线邀请/撤销。5 项单测 + 2 项进程级集成测试（`tests/zeroconf_cli.rs`：直连/中继/邀请/撤销）通过；与 Python 节点双向交叉验证（Rust↔Python 服务、Python↔Rust 服务、Rust↔Rust）direct/relay/invite 均 `ok`。`wrp_zeroconf.py` 会话标识上限修正为 96 字符。

设计状态更新为 `specified`（2026-12-21 冻结）：§6.1 冻结控制消息、§12 五项已定决策（默认入口可替换、TURN 优先 MASQUE 适配、STUN 同源、浏览器走 companion、最小遥测与降级明示）。

证据范围：Rust 单元测试与 Node 独立校验只证明记录结构与互操作向量；Python 实验室是 `127.0.0.1` UDP 回环原型，不提供 TLS/QUIC、真实 NAT 打洞或公网 IPv4/IPv6 证据，不改变 N2/N4 未完成结论。

## 预发布多机互联增量（2026-12-21）

- `wrp-node::tunnel`：新增基于 `wrp-zero-config/1` 的 UDP 隧道转发模块（客户端 `start_client`，主机侧 `start_host_forwarder` 支持指定会话重试加入与监听模式自动接受 `tunnel_offer`）；QUIC 证书 pin 与业务语义不变。
- `wrp-zeroconf serve`：新增 `tunnel_open` / `tunnel_join` / `tunnel_listen` / `tunnel_offer` 与双向临时端口、TTL/配额、`attach` 30 秒租约；`node` 支持 `--signing-key` 签名发布（node_id=公钥、确定性 advertisement_id）、`--refresh-seconds` 定时重签刷新、签名撤销；新增 `tunnel-host` 子命令。
- `wrp-node::discovery`：新增 `tunnel` 配置（直连候选之后追加本地隧道监听地址）、`allow_loopback`（仅本地测试显式允许）；`wrp-world-client`/`wrp-social-client` 按新结果保持隧道监听生命周期。
- 测试：`crates/wrp-node/tests/zero_config_e2e.rs` 4 项端到端（直连发现、显式会话 relay 隧道、监听模式 auto 会话、签名发布+刷新+错信任锚拒绝）全部通过；`wrp-node` 全量（lib 25、bin 8、集成 zeroconf_cli 2 + zero_config_e2e 4 + 既有 27 项）、`wrp-protocol` 27 项与 Clippy `-D warnings` 通过。
- `tools/verify_zero_config_multihost.py`：`serve`/`host`/`client`/`local`/`preflight` 多机验证脚本；本机 `local` 实测 `passed: true`（LAN 地址 rendezvous 直连 + relay 隧道），证据 `artifacts/zero-config-multihost-local-20261221/verification.json`。
- 边界：本机无公网 IPv6、无第二台真实物理主机；隧道为明文 UDP 转发原型，无 TURN/MASQUE 适配；“真实两台机器验收”仍待按 §17.2 执行。

## 预发布补齐增量（2026-12-22）

- 撤销持久化与传播：`wrp-zeroconf serve` 新增 `--revocation-store FILE`（启动加载/更新写回，损坏拒绝启动）与 `--propagate-to HOST[,..]`（签名撤销经 `revoke_sync` 转发，对端验签+信任锚后应用并继续转发、单调阈值止环）；签名撤销不再要求同源端点（由 Ed25519 密钥认证），简化撤销保持同源+seq 校验。单测 1 项 + 双服务端进程测试（传播、重启持久化、重放拒绝）。
- 副本组发现接入：`ClientConfig` 与 `ReplicaTargetConfig` 增加可选 `discovery_file`；`open_service_client` 为主目标与各 `alternates` 解析 `DISCOVERY.json`（支持隧道回退），按该目标固定证书 pin 展开多个 `ClientTarget`，按 `bind`/`alternate_bind` 过滤地址族，无 `replica_group` 时拒绝；world/social/asset/Alpine/account 共用。新增 config 单测 1 项。
- Python 原型隧道对齐：`tools/wrp_zeroconf.py` 新增 `tunnel_listen/open/join`、双向临时端口与转发线程；`verify_zero_config_net.py` 新增第 8 场景（监听 offer、join、双端数据转发、错误节点拒绝）8/8 通过。
- 边界：真实双机/公网 N2、TURN/MASQUE、真实 NAT、enrollment 链与密钥轮换仍待做；Python 原型仍无签名发布/撤销传播。

## Rust 标准 TURN 适配增量（2026-12-22）

- 新增 `wrp-node::turn_relay`：基于 `turn 0.17.4`（MIT/Apache-2.0，带动 `stun 0.17.4`、`webrtc-util 0.17.4` 等传递依赖并更新 `Cargo.lock`）实现 RFC 8656 长期凭证的 TURN 客户端分配与本地 UDP 转发器：绑定应用侧本地 UDP，`Client::allocate()` 取得 relayed address，按 peer 自动创建 permission 并转发不透明数据报（TLS/QUIC pin 与业务语义不变）；失败/超时向上返回，Drop 停止任务并关闭分配。
- `wrp-zeroconf turn-server`：使用 `turn` crate 的内置标准 TURN 服务（`--listen`、`--public-ip`、`--realm`、`--user NAME=PASSWORD`、`--relay-bind`），输出 `turn-listening` JSON。
- `wrp-node::discovery` 新增 `turn` 回退配置（server/username/password/realm/peer_address/local_bind/software）；顺序为直连候选 → TURN → 隧道；`peer_address` 缺省取首个直连候选；`Resolved` 持有 `TurnForwarder` 生命周期。
- 端到端：`zero_config_e2e.rs` 新增 2 项（进程内 `turn::server` 与 `wrp-zeroconf turn-server` CLI，各用真实 `wrp-world-client` → TURN → `wrp-world-host` `Describe` 通过）；`verify_zero_config_multihost.py` 新增 `turn-serve` 角色、`turn` 模式与本地 TURN 子进程，`local` 实测 rendezvous/tunnel/turn 三项全过。
- 边界：单边 TURN 分配（对端须被 TURN 服务访问）；双端 TURN-to-TURN、MASQUE/CONNECT-UDP、生产凭证审计/配额治理未实现；依赖审计（cargo-audit）未在本机运行。
- 双端 TURN 分配补齐（2026-12-22 08:xx）：新增 `wrp-node::turn_relay::start_host_forwarder`（`TurnHost`）与 `wrp-zeroconf turn-host`：主机侧分配 relayed 地址，按peer（客户端 relayed 地址）为每个对端建立独立本地 UDP 套接字转发到世界宿主；对自身 relayed IP 向 TURN 监听端口发送 1 字节探测预授权限（避免 Windows ICMP 端口不可达杀分配），跨 TURN 服务用 `--allow-peer IP`。`DISCOVERY.json` 的 `turn` 回退支持 `peer_address=主机 relayed 地址`。新增 `zero_config_e2e` 双端 TURN 端到端（turn-server + turn-host + 真实 world host/client，0.97s）；多机脚本 HostStack 自动启动 `turn-host` 并把 relayed 地址写入 info，`local` 三模式通过。
