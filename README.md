# WRP

**WRP（World Runtime Protocol）是面向个人、AI 和独立节点的分布式世界运行协议与 Rust 运行框架。**它定义节点如何表达、授权、排序、复制、验证和恢复持续演进的世界状态，并通过代表性实现检验协议设计。

WRP 的目标是让世界、资产、创作、社交、消息和 AI 服务由参与者选择的节点运行。`WRP-Platform` 是可替换的官方门户，不是业务权威或全网必需的中心服务。关闭门户后，节点和原生客户端应继续工作。

> 当前阶段为受控 alpha。已验证三台物理设备通过私网 QUIC 复制，另有 IPv6 loopback 和 WRP Link 公共中继证据。全球公网 IPv6、多运营者运行和生产首版验收仍未完成。

## 工程导航

| 打算做什么 | 从这里开始 |
| --- | --- |
| 评审协议与首版范围 | [文档入口](docs/README.md) · [工程目录布局](docs/project/architecture/repository-layout-v1.md) · [机器规约与向量](specs/README.md) · [发布依赖表](docs/project/architecture/module-index.md#发布依赖与验证范围) |
| 修改 Rust 实现 | [Cargo 工作区](Cargo.toml) · [运行节点分层](crates/wrp-node/README.md) · [复制状态机](crates/wrp-replication/src/) |
| 运行实例 | [账户与资产](docs/project/architecture/account-assets.md) · [Rust 工坊](docs/project/architecture/workshop.md) · [独立 Link 试验](experiments/wrp-link/README.md) · [门户源码](https://github.com/Chaos-Observer/WRP-Platform) |
| 复验与贡献 | [贡献指南](CONTRIBUTING.md) · [合规验证](conformance/README.md) · [工程工具](tools/README.md) · [历史资料](docs/history/README.md) |

## 框架怎样组合

从[模块边界与整合计划](docs/project/architecture/modules.md)了解状态域、运行入口和交付顺序。[模块索引](docs/project/architecture/module-index.md)对照 19 项模块提议和 8 项基础责任，逐项给出实际 Cargo 依赖、源码、验证范围与下一项验收。模块名描述职责，部署按信任边界与原子约束组合。[发布依赖表](docs/project/architecture/module-index.md#发布依赖与验证范围)列出每项工作的前置条件与受影响的后续功能。

[代理共享预算](docs/project/architecture/shared-agent.md)将同一根委托下的任务、代理、执行额度和回执放在同一决定位置校验。该候选应用保留旧版任务剖面，适合开发者复验，不直接运行模型或外部工具。

[协作工坊](docs/project/architecture/workshop.md)是开发分支上的 Rust 集成示例。两个合成代理争用同一份用户委托，制作同时检查材料、共享额度、唯一物品、回执和事件。可运行 `cargo run --locked -p wrp-replication --example workshop` 离线复验。[原生工坊服务](docs/project/architecture/workshop-service.md)[工坊专项试验](docs/project/architecture/workshop-journal-physical-20261222.json)通过 44 项检查，包含原有 34 项和 10 项操作恢复与同步检查。另保留[两机三进程记录](docs/project/architecture/workshop-pair-20261222.json)。[原生客户端的可选日志](docs/project/architecture/client-journal.md)允许按原键恢复操作并同步制作事件。需要固定登记，仅供受控试验，未收入 Link alpha.2 下载包。

## 免网络配置的双人和三机试用

[下载 WRP Link alpha.2](https://github.com/Chaos-Observer/WRP/releases/tag/wrp-link-v0.1.0-alpha.2) · [三机验证数据](experiments/wrp-link/three-host-alpha2.json) · [跨网试用步骤与反馈格式](docs/project/link-field-trial.md)

alpha.2 允许两台设备分别计算和存储同一份 Pelagos 调查结果，第三台设备比较回执并从其中一台恢复。Windows 与两台 Linux 设备已通过自动选路和强制公共中继复测。当前试验范围是固定任务与有界检查点。可在 [WRP-Platform](https://github.com/Chaos-Observer/WRP-Platform/blob/main/README.md) 的沧海环礁页面离线核验并继续调查。

[WRP Link](experiments/wrp-link/README.md) 支持通过一次性邀请加入临时 Helios 世界。房主按回车建房，访客粘贴邀请即可尝试加入。用户无需配置地址、端口或中继。Windows x64 与 Linux ARM64、Linux x64 均完成双人试验。这条实验路径依赖 n0 公共中继提供跨网回退，尚未接入正式账户或多副本运行时。详见[零配置互联设计](docs/project/zero-config-connectivity-v1.md)。

开发分支增加发行方中继配置和本机诊断，详见[开发版说明](experiments/wrp-link/README.md)。alpha.2 预发布包未签名，仅供使用合成数据的受控试验。下载包不包含开发版新增功能或下述固定成员复制组。

开发分支上的 Rust 试验目录另有[签名撤销与重启恢复规约](docs/project/architecture/directory-recovery.md)。发布和撤销使用独立签名。需要同步升级签名发布者与目录，早期只携带通告的撤销消息已停用。发布端可按签名公钥持久分配序号，重试离线撤销。中继重启后的重新监听和首次丢失隧道通知经本机进程验证。

## 三台物理设备上的多数派复制

[账户与资产联合服务](docs/project/architecture/account-assets.md)另有[独立的 74 项对照](docs/project/architecture/account-assets-comparison-20261222-v4.json)，对应[源码 d238ea1](https://github.com/Chaos-Observer/WRP/commit/d238ea1507c112425ac69e90241a24603049d8a3)。本机回环和三机私网各通过一轮。三台机器同时各运行一个副本，原生客户端也分布在三台机器上。两台设备竞争同一余额版本，只有一个操作成功。两名守护者恢复账户后，旧设备被拒绝，新设备能查询原有余额并复核旧操作。全部副本重启后再次核对了供应量。

两台 Linux 客户端对 Windows 初始主节点的只读直连探测均在握手时超时。通过同一主节点证书绑定的 WRP 私网中继路径，两者都取得多数读。这组诊断只记录探测结果，无法还原每次写入的实际路径。试验使用预先登记的合成身份和一台控制机。

[六组实测与本机对照](docs/project/architecture/replica-comparison-20261222.json)对应[核心源码 24198d8](https://github.com/Chaos-Observer/WRP/commit/24198d883f538a9d9de5b1304e75a699f80261b1)。Windows x64、Linux ARM64、Linux x64 各一席，Windows 运行独立原生客户端。六个服务依次建立三副本组。相同的 178 项检查在单机回环和三台物理设备上分别通过，门户全程无需运行。

| 服务 | 每轮通过 | 实际检查 |
| --- | ---: | --- |
| Helios | 33 | 主进程退出后多数派继续写入，两名玩家争夺同一资源仅一人获得 |
| 社交与消息 | 29 | 消息原键确认、退群后的读取限制、屏蔽和邮箱可见性跨重启保持 |
| Alpine | 13 | 两名参与者完成三个站点校准和协作上传，重启后恢复调查 |
| 资产 | 32 | 并发转账只成功一笔，余额合计保持 10。切主后只读导入原操作，重启后只释放一次预留 |
| 账户与 Pelagos | 27 | 守护者恢复、旧设备和旧控制者失权、新设备延续历史，重启后旧凭据仍无权 |
| 协作工坊 | 44 | 同一委托只有一次制作，持久请求和事件进度跨进程恢复，重放不重复发放物品 |

各组的账户与状态独立，试验未测六组同时承压或跨域事务。固定成员使用证书绑定和私网 IPv4 QUIC。一个刻意不可用的回环 IPv6 端口用于触发回退。停止的是副本进程，数据库保留。没有模拟物理断电、恶意投票者或多个独立运营者。

[复验说明](tools/multihost/README.md)涵盖单机与物理机模式。本轮使用双架构预编译副本，上传后逐个核对 SHA-256，未在 Linux 上重跑工作区单测。另保留[较早的四组 94 项检查与远端构建](docs/project/replica-physical-20261222.json)和[工坊 44 项记录](docs/project/architecture/workshop-journal-physical-20261222.json)。这些历史检查已包含在对照范围内。

[资产恢复说明](docs/project/architecture/client-journal.md)提供独立客户端流程。浏览器丢失确认后可导出原件，关闭门户和伴随程序，再用 `wrp-asset-client` 查询完整原操作。浏览器交接另在本机测试，文件本身不授权转账，也不能证明资产所有权。

## 项目状态

| 领域 | 当前实现 | 当前证据范围 | 主要边界 |
| --- | --- | --- | --- |
| Rust 运行时 | `wrp-core`、`wrp-protocol`、`wrp-replication`、`wrp-node` | workspace 测试、Clippy、格式检查 | 固定成员、互信 CFT 副本 profile |
| 网络与复制 | QUIC、TLS 1.3、证书 pinning、OpenRaft、SQLite、快照恢复 | 三机私网与 IPv6 loopback | 尚无全球公网验收、动态成员和多运营者互信 |
| 账户区域 | 账户控制 epoch、设备登记/撤销、恢复、Pelagos 调查客户端和受限 companion | 三机切主、少数派停写、守护者恢复和旧设备隔离 | 尚未将账户 admission 统一接入所有服务 |
| 资产 | 可替代余额、预留、唯一物品实例和容器状态机 | 三机并发争用、个人持仓分页、换设备复核。原资产组另有本机浏览器交接 | 完整世界库存原子事务和跨域结算仍未完成 |
| 社交与消息 | 同意、屏蔽、房间成员、私有 mailbox、复制服务 | 三机 QUIC 和浏览器本地场景 | 生产 MLS 端到端加密 profile 仍未完成 |
| AI | 有界 delegation 和任务状态机 | 状态机与恢复测试 | 生产工具沙箱、跨服务授权和 AI-NPC 执行链仍未完成 |
| 内容与世界 | 有界内容 manifest、Helios/Alpine/Pelagos 代表场景 | Rust 与 Node.js 向量、本机浏览器场景 | 不是完整星球或宇宙城，不含生产内容分发和发布者认证 |
| 门户 | `WRP-Platform` Web 应用和 companion 接入 | [e0c8f9a](https://github.com/Chaos-Observer/WRP-Platform/commit/e0c8f9a68649138d8a3ddd828b89fd46c8926c8e) 本机构建、136 项 Vitest、18 项生产构建与 17 项开发服务器浏览器测试通过 | 尚未验收生产部署和跨运营者接入 |

前一阶段的复核见[项目全面复核](docs/history/20261221/project-review-20261221.md)。设计基线见[完整工程设计](docs/project/WRP-v1-complete-design.md)和[发布设计包](docs/project/release-design/README.md)。

## 当前 Windows x64 pilot

历史试验记录中的 Windows x64 pilot 使用以下工作区路径。源码仓库不包含该压缩包。

```text
../WRP-Pilot-Release/WRP-Pilot-0.1.0-alpha.10-win-x64.zip
```

它包含 17 个 Rust 程序、运行说明、操作规约、只读 Windows 预检工具、运行时验证证据和 168 条 Cargo 依赖许可清单。包内 SHA-256 校验和及程序启动 smoke 均通过。

这份包目前是工作区里的小范围技术试用物，尚未作为 GitHub Release 上传，也没有发布者签名。下载或转发前请核对[包证据摘要与 SHA-256](docs/project/evidence/pilot-alpha10-20261221.json)。pilot 使用者需要自行准备配置、证书和 enrollment，应使用合成数据和专用 staging 目录。

它不是公开生产发行版，不能证明全球 IPv6、多物理主机、多运营者、NAT traversal、relay 生产可用性、动态成员、Byzantine 容错、正式 MLS、完整跨域资产结算或完整 3D 星球运行。

## 架构边界

- **业务权威属于运行对应域的 WRP 节点。**门户、目录和中继均不能代替域内授权或共识。
- **Rust 是运行框架主线。**Python、Node.js 和 TypeScript 用于验证工具、跨语言向量和门户，不构成另一套生产运行内核。
- **地址不是身份。**全局 IPv6 单播是跨网首选路径，IPv4、授权近端路径和认证中继是显式选择的兼容路径。组播和广播只用于局部发现或加速，不能替代全球路由或共识。
- **写入超时表示结果未知。**客户端保留原 operation key 并查询结果，不换 key 重试业务效果。
- **严格写入依赖多数派。**少数派停止严格排序的写入。固定成员 CFT 只能在声明的互信 crash-fault profile 内解释。
- **证据按层级标注。**单机多进程、私网、全球 IPv6 和多运营者结果不能相互替代。

## 主要文档

- [真机验证与可审查观测规约](docs/project/operations/real-machine-validation-and-observability-v1.md)
- [机器可读的真机运行 profile](specs/validation/real-machine-run-v1.json)
- [分布式写入语义](docs/project/runtime/distributed-write-semantics-v1.md)
- [账户区域和 companion](docs/project/domains/account-region-v1.md)
- [物品、资源和世界交互规约](docs/project/domains/asset-object-world-interactions-v1.md)
- [个人资产库索引规约](docs/project/domains/personal-vault-v1.md)
- [AI 代理委托规约草案](docs/project/domains/ai-agent-delegation-v1.md)
- [全球 P2P 网络设计](docs/project/global-p2p-network-v1.md)
- [Release 需求和验收矩阵](specs/release/v1-design-plan.json)
- [发布和许可说明](docs/project/publication.md)

## 构建与验证

需要 Rust 1.89.0、Python、Node.js 和 PowerShell。Windows 上可以执行：

```powershell
$env:CARGO_BUILD_JOBS = '1'
$env:RUSTFLAGS = '-C debuginfo=0'
$env:CARGO_TARGET_DIR = 'target-verify-current'

cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --locked
python tools/verify_release_design.py
```

统一 Rust 证据由以下命令生成：

```powershell
powershell -NoProfile -File tools/verify_runtime_foundations.ps1 `
  -OutputDirectory artifacts/runtime-foundations-<new-run-id> `
  -TargetDirectory target-verify-current
```

运行时证据记录工具链、源码清单、检查结果和范围。不要复用已有的输出目录，否则会覆盖或混淆历史证据。

### 真机只读预检

在每台测试机器上先运行只读预检：

```powershell
powershell -NoProfile -File tools/collect_real_machine_preflight.ps1 `
  -OutputDirectory artifacts/preflight-<machine>-<run-id> `
  -RunId <random-run-id> `
  -NodeId <node-id>
```

它采集系统、网络地址类别、IPv6 路由、端口和资源信息，不改网络或防火墙，也不读取凭据。预检包要经脱敏检查后再回传。细节见[真机验证规约](docs/project/operations/real-machine-validation-and-observability-v1.md)。

### 本机 pilot 打包和验证

```powershell
powershell -NoProfile -File tools/build_pilot_release.ps1 `
  -TargetDirectory target-verify-current/debug `
  -OutputRoot ../WRP-Pilot-Release `
  -Version 0.1.0-alpha.N

powershell -NoProfile -File tools/verify_pilot_release.ps1 `
  -ReleaseDirectory ../WRP-Pilot-Release/WRP-Pilot-0.1.0-alpha.N-win-x64
```

打包器不会发布到 GitHub，也不会签名或修改防火墙。正式发布前仍要补齐发布者签名、可复现发行审查、SBOM、升级/回滚演练和公网验收。

## 发布阶段

当前适合受控技术试用和收集工程反馈。公开首版还需要：

1. 至少三台独立物理主机的真实 IPv6/QUIC 测试。
2. 多网络路径、UDP 阻断和授权 relay 测试。
3. 动态成员和撤销恢复协议实现。
4. 账户 proof 与世界、资产、社交服务 admission 集成。
5. 正式 MLS 互操作和跨域资产事务验收。
6. 依赖审计、SBOM、签名包和安全响应流程。
7. 生产发行版升级、回滚、备份和冷恢复演练。

因此，包内或仓库中的 `passed` 只对对应测试范围有效，不代表以上发布门槛全部完成。

## 许可证

WRP 自有代码使用 [Apache License 2.0](LICENSE)。第三方依赖保留各自许可证。pilot 包附有 Cargo 锁定依赖的 SPDX 声明清单。
