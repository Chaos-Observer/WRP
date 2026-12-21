# WRP 项目全面复核

更新时间为 2026-12-21。本文件是当前工作区的工程审查快照，用来统一设计、实现、证据和发布边界。它不替代协议规范，也不把候选设计升级为已发布标准。

## 结论摘要

WRP 已经形成可运行的 Rust 分布式运行内核和一组可复用的服务剖面。当前可以在单台 Windows 主机上启动多个独立 Rust 进程、SQLite 数据库和 IPv6 loopback QUIC 端点，验证固定可信副本组中的确定性写入、故障转移、恢复、少数派停写和重启恢复。账户区域已经拥有账户 genesis、控制 epoch、设备登记与撤销、阈值恢复、Pelagos 调查导出、离线重放和受限 companion 客户端。

当前状态应标记为**受控 alpha，非公网发布候选**。已经存在的证据不能证明全球 IPv6 可达、多物理主机运行、多运营者互信、恶意多数派防护、动态成员、正式 MLS 私信、完整跨服务账户授权、完整星球或宇宙城、AI-NPC 生产链，或者可签名分发的生产发行包。

## 已实现并有当前证据的部分

### Rust 运行时

- `wrp-core` 提供余额、预留、唯一物品实例、容器位置、代理任务和跨域交接的确定性状态机。
- `wrp-replication` 提供固定成员的 OpenRaft/QUIC/SQLite 复制应用和快照重放校验。
- `wrp-node` 提供世界、资产、社交、Alpine 和账户区域的宿主、客户端、replica 及 companion 进程。
- 账户区域把账户初始化、设备控制、恢复和 Pelagos 写入放在同一复制日志中排序。旧设备在撤销、重新登记或恢复提交后被 fencing。
- `wrp-account-companion` 只接受启动时绑定的 Snapshot 和调查 Submit 授权。设备、epoch、enrollment、seed、恢复策略和账户控制命令都在边界被拒绝。
- 内容清单、peer advertisement 和 transfer receipt 已有 Rust 与独立 Node.js 候选向量。

### Web 门户

`WRP-Platform` 是可替换的官方门户。它能够进行本地内容清单校验、显示账户/资产/世界/社交 alpha 状态，并且不能伪造根权威、法定人数、所有权或账户控制证据。门户退出后，Rust 客户端仍是独立运行入口。

最新 Web 证据属于单台主机、本地 Rust 进程和 Chromium。它覆盖 TypeScript、Vitest、Vite build、开发浏览器套件和生产构建浏览器套件。浏览器证据不能替代公网传输或独立运营者证据。

## 证据目录和范围

| 证据 | 结论 | 范围 | 不能推出的结论 |
| --- | --- | --- | --- |
| `artifacts/account-region-process-20261221-v1/verification.json` | 通过 | 三个 Rust 副本、三个独立 SQLite 库、IPv6 loopback、两个账户、恢复/撤销/重启/companion fencing | 公网 IPv6、多物理主机、独立运营者 |
| `artifacts/runtime-foundations-20261221-audit-final/verification.json` | 由统一 runner 生成后作为当前 Rust 证据 | fmt、Clippy、locked workspace tests、账户进程、Node 向量、设计检查、IPv6 分类预检 | 远程网络可达、Byzantine 安全、正式发行 |
| `WRP-Platform/artifacts/nonpublic-web-1797847131636-1vK3yi/verification.json` | 通过的上一份本地 Web 证据 | 本地 Web 类型检查、单元测试、构建和浏览器套件 | 公网部署、真实多账户共享世界授权 |
| `WRP-Platform/artifacts/nonpublic-web-1797852086930-yYwLSi/verification.json` | 当前重跑未通过 Vitest，其他 TypeScript/build/开发浏览器/生产浏览器检查通过 | 当前工作区 Web 重跑，`source_unchanged: true` | 不能把这一轮标为完整 Web 通过。Vitest 日志和依赖文件在当前工作区显示为不可按普通 UTF-8/脚本读取的受保护内容，需要在可信源码副本上恢复后重跑 |
| `artifacts/release-design-20261221-transfer-verified/` | 通过 | transfer 状态模型、三副本 loopback、快照和回滚拒绝 | 跨运营者交接、真实库存原子事务 |
| `artifacts/real-machine-preflight-local-20261221-v2/` | 预检工具自测通过 | 只读采集操作系统、资源、时间、地址分类、IPv6 路由和端口状态 | 这是本机 private/loopback 预检，不能证明远程可达 |
| `artifacts/pilot-release-20261221-alpha.10/package-evidence.json` | 包完整性和 17 个二进制启动 smoke 通过 | Windows x64 受控 alpha 压缩包，解压后 checksums 全通过 | 未签名、未做独立主机验收，不是公开生产发行 |
| 历史 `artifacts/*` | 仅作历史记录 | 旧源码快照或失败/局部验证 | 当前源码状态、发布就绪 |

历史失败证据必须保留。引用时要同时说明它是失败记录、旧源码快照还是局部范围，不能用目录名 `latest` 代替实际核对。

## 设计与实现缺口

### P0 发布阻断项

1. 在至少三台独立物理主机上验证双向 IPv6 QUIC，记录全球路由、入站返回路径、UDP 可达性、MTU、重连和路径切换。
2. 将账户控制 epoch 和设备能力接入世界、资产、社交和节点 admission。服务不能接受请求体自行声称的账户身份。
3. 完成动态成员的 learner catch-up、joint consensus、撤销和中断恢复。当前固定 voter 只适合互信 crash-fault profile。
4. 为发现记录、撤销传播、relay、配额和 Sybil 抵抗冻结 wire profile，并进行直接路径/relay 差分验证。
5. 为资产实例、库存、容量和跨域交接建立真实的原子边界。transfer coordinator 的 loopback 结果还不能当作跨域资产结算。
6. 选择并审查 MLS 兼容实现，完成多设备持久群组状态、离线投递、恢复和跨实现向量。
7. 生成可复现签名发行包、SBOM、第三方许可证清单、升级/回滚说明和冷恢复演练。

### P1 产品能力

- 账户资产库需要从证明驱动投影视图扩展为可验证索引、过期状态、发行者撤销和跨世界导入提示。
- IM、社区和关系图需要把账户设备凭证绑定到复制命令，并独立于门户存活。
- AI 只能通过受限 delegation、预算、期限、撤销和持久工具回执产生状态变更。当前 agent 状态机不等于工具沙箱或生产执行器。
- 真实 3D 世界需要区域权威、空间分片、确定性碰撞/物品交互、区域交接、内容导入沙箱和低带宽客户端。Helios 与 Alpine 是受控场景，不能称为完整星球或宇宙城。
- 内容分发需要发布者身份、许可真实性、资源解析器沙箱、撤销元数据和可复现构建。

## 运行和安全边界

- WRP 的业务权威属于参与者运行的域节点。官方门户是入口和工具集合，关闭门户不应停止域运行。
- 固定可信副本组提供 crash-fault CFT 语义。它没有提供恶意多数派防护、自动 CA、全球身份注册表或无条件最终一致。
- 写入超时返回 unknown。客户端必须保留原操作键并查询结果，不能把超时当作失败，也不能换键重试业务效果。
- 少数派应停止需要严格排序的写入。读操作必须声明 freshness 和是否允许 stale projection。
- 发现信息只提供候选路由，不授予业务权限。传输绑定、账户 admission、撤销和授权必须由域协议单独验证。
- 本机测试产生的 loopback、私网或模拟节点结果都不能写成全球公网能力。

## 下一阶段执行顺序

1. 重新运行统一 Rust runner，并把 `verification.json`、日志和 source manifest 固定到一个新证据目录。
2. 运行依赖审计，确认当前 `Cargo.lock`、`pnpm-lock.yaml` 和 advisory database 的真实结果。历史通过报告不能覆盖当前依赖状态。
3. 在可信、可读取的门户源码副本上恢复并重跑 Vitest，然后增加账户 companion 的浏览器场景，覆盖合法调查、错误 Origin/Host/token、设备撤销和门户退出后的 Rust 导出。
4. 更新设计计划 revision、runtime status、账户文档、核心 README 和门户 README，使实现状态与证据范围一致。
5. 在获得外部机器网络条件后执行 IPv6 preflight，再执行三机互联和故障矩阵。没有公网返回路由时只记录 blocked_external，不修改网络配置。
6. 只有 P0 阻断项具备当前证据后，才进入签名发行包和公开分发审查。

当前已生成一个小范围 Windows x64 pilot 包，可供可信测试者在 staging 环境运行。包名、SHA-256、二进制 smoke 和证据边界见 [package-evidence.json](../../artifacts/pilot-release-20261221-alpha.10/package-evidence.json)。包包含 17 个 Rust 可执行文件、操作说明、规约、真实机器只读预检工具、运行时证据和 168 条 Cargo 依赖 license inventory。该包只有 SHA-256 校验，没有发布者签名，适用于受控技术试用，不适合作为不可信镜像来源下的安全安装器或生产发布包。

## 审查决定

本次复核不删除历史证据，不把失败的浏览器 fixture 或旧源码快照重标为成功，也不修改防火墙、路由或远程设备。设计文档继续使用 candidate/specified/implemented_unverified/verified_scoped/blocked_external/deferred 词汇。下一轮统一证据必须包含账户进程检查，并且必须写出单机 loopback 边界。
