# 用同一套场景验证三副本

这套工具是 WRP 的受控验收夹具。它用于验证协议和 Rust 实现的故障路径，不能把私网测试描述成全球公网能力。

入口为 [verify_rust_replica_multihost.py](../verify_rust_replica_multihost.py)。每个服务使用独立的三进程组和临时数据库，每组停止后再启动下一组。七组不共用账户、状态或日志，结果不能说明七个服务同时承压，也不能说明已完成跨域事务。

## 先在单机回环复现

需要 Python 3.11 以上、`cryptography` 和 Rust 工作区。命令在 WRP 根目录执行。在 Windows 上给二进制文件名加上 `.exe`，自定义构建目录时相应调整路径。

```sh
cargo build --locked -p wrp-node --bins
python -B tools/verify_rust_replica_multihost.py --local-processes --output artifacts/local-seven-01 --primary-service world --replica-binary target/debug/wrp-world-replica --client-binary target/debug/wrp-world-client --include-social --include-alpine --include-assets --include-account --include-workshop --include-account-assets
```

只测一项时使用 `--primary-service account` 等选项，并传入对应的一对原生程序。追加项从副本程序的同一目录解析。要求输出目录此前不存在。该模式只用回环套接字，客户端会遇到一个没有 QUIC 服务的本机 IPv6 端口。每个投票者有独立密钥、数据库和端口。运行不依赖 SSH 或 Paramiko。

| 范围 | 路径和关键断言 |
| --- | --- |
| 世界 | [world.py](world.py) · 两人争夺稀缺资源，获胜者唯一，原键可重查 |
| 社区与消息 | [social.py](social.py) · 邮箱权限、消息重放、退群和屏蔽跨重启 |
| Alpine | [alpine.py](alpine.py) · 两人协作完成站点调查并保留进度 |
| 资产 | [assets.py](assets.py) · 并发转账、供应守恒、原件校验、只读导入和预留释放 |
| 账户与 Pelagos | [account.py](account.py) · 同版本竞争、守护者恢复、旧设备及控制者撤权、新设备延续历史 |
| 工坊 | [workshop.py](workshop.py) · 代理预算、制作、撤权、收件游标和已确认操作 |

## 账户与资产联合组

[新的独立场景](account_assets.py)需要 `wrp-account-assets-replica` 与 `wrp-account-assets-client`。仅添加 `--include-account-assets` 时，所有原生客户端都在控制机上。要对照分布式客户端和私网中继，单独选择这个服务，并准备同一目录下的 `wrp-zeroconf`。

```sh
python -B tools/verify_rust_replica_multihost.py --local-processes --primary-service account-assets --account-relay --output artifacts/local-account-01 --replica-binary target/debug/wrp-account-assets-replica --client-binary target/debug/wrp-account-assets-client
```

物理模式按下节准备已登记的 Linux 环境与预编译程序。两种架构额外准备 `wrp-account-assets-client`，x86_64 额外准备 `wrp-zeroconf`。去掉 `--local-processes`，改用新的输出目录，并加上 `--prebuilt-root DIR --prior-evidence PRIVATE.json --distributed-account-clients`，保留 `--account-relay`。该组合仅支持此服务单独运行。缺少任一设备、所需程序、已核实的 SSH 记录或私网路径时不能据此签发三机结果。

| 临时主机 | 合成证书编号 | 主要角色 |
| --- | --- | --- |
| Windows x64 | 1、3、5 | 首个消费设备、原控制者、第一名守护者。协调试验和初始主节点的隧道监听 |
| Linux ARM64 | 2、4、6、8 | 另一账户及其控制角色、同一余额的第二个竞写者 |
| Linux x64 | 7、9 | 替换设备、第二名守护者。额外运行私网 WRP 中继 |

[原生客户端调度](clients.py)在指定主机上执行。控制程序创建所有合成密钥，按分工写入私钥和本机日志。[中继](relay.py)为投票者 1 的客户端端口增加一条候选路径，投票人数保持三人。诊断只并发发送只读探测，并且要求两个 Linux 客户端都经中继取得带有同一身份与策略的多数读。正常业务会重新选择路径，写请求只送一次。关闭中继后仍可使用固定成员试验模式，但结果不具备该路径证据。

## 物理机试验

仅在拥有授权的环境运行。使用已核对的主机记录和独立 SSH 凭据来源。去掉 `--local-processes`，改用 `--prior-evidence` 指向本地私有登记记录，其中 `remote_hosts` 需含地址和 SSH 指纹不同的两台 Linux 主机，架构为 aarch64 与 x86_64。由试验控制进程私下提供 `WRP_VERIFY_SSH_CREDENTIALS`，其 JSON 对象按登记地址查找用户名及口令。禁止把凭据放入命令参数、脚本、报告或版本库。验证进程在启动子进程前移除此环境变量。首次记录的主机指纹仍需独立核实。

- 默认物理模式传输源码，在两个临时目录各自运行 Rust 工作区测试。远程需有 Rust、依赖和足够磁盘空间。
- `--prebuilt-root DIR` 仅上传指定的 Linux 副本和临时运行数据。将核验过的发布包解压到 `DIR/<arch>-unknown-linux-musl/`，使用其中的 `bin/wrp-<service>-replica`。也可以提供同位置的独立 `debug/`，不能同时提供两个目录。控制机也应使用独立解压的程序。整个试验期间禁止重建、替换或升级参测程序。工具检查 ELF 架构并对比上传后的 SHA-256，匹配后才标成可执行。该路径没有在远端重跑工作区测试。
- `--cohost-workshop-on` 仅适用单独的预编译工坊试验。两席共享一台 Linux 主机，失去该主机会失去多数派。

固定证书和私网 IPv4 QUIC 测试不提供公网、独立运营者或恶意投票者验收。试验只终止指定副本进程，保留数据库重启。电源故障和介质损坏另测。除显式分布式账户客户端试验外，所有原生请求来自控制机。

## 怎样核验结果

核对退出码和输出目录中的 `verification.json`。逐项检查 `schema`、`physical_hosts`、`voter_hosts`、`services`、`checks`、`changed_inputs` 与 `cleanup`。单机为 `[1,1,1]`，两机为 `[1,2,2]`，三机为 `[1,2,3]`。程序在开始与结束时分别计算输入摘要。出现故障时查看 `failure_locations`、`client_failure`（若存在）和最后通过的场景。发布摘要前去除部署身份、临时参数和原始请求。

[inputs.py](inputs.py) 管理合成证书和源码清单，[hosts.py](hosts.py) 管理进程和上传，[cluster.py](cluster.py) 建立复制组、登记策略和路由。[Trial](__init__.py) 向场景提供受控的操作。使用 `python -B tools/test_prebuilt_replicas.py` 单独复核拓扑隔离、输入变更、上传和清理路径。

## 核验同一组发布程序的切换结果

七组顺序执行时每个账户客户端都在控制机上，共 254 项。七组并行时账户资产的两个客户端增加了私网路径检查，共 258 项。不能合并这两个计数。手动切换使用 `--account-relay --relay-cutover`，自动切换再加 `--automatic-cutover`。物理切换两种模式都需要 `--distributed-account-clients`。

用[发布验证工具](../evidence/preview.py)同时比对单机和三机原始记录。程序逐个核验本地和远程二进制、Git 源文件、254 项有序场景、44 项自动切换场景、换主后能读取多数派的路径和清理结果。每条参数都指向对应轮次的 `verification.json`。另用 [distributed.py](../evidence/distributed.py) 验证并行运行、手动切换和私网发现。

```sh
python tools/evidence/preview.py --root DIR --revision FULL_COMMIT --local LOCAL_SEVEN --physical THREE_SEVEN --local-auto LOCAL_AUTO --physical-auto THREE_AUTO --output artifacts/preview-recovery.json
```

自动切换测试保持预配置的两条中继和两个候选副本地址，直到选举完成。测试逐次发起新请求，模拟首笔转账已写入客户端日志而调用方丢失结果。两条中继都退出且旧主不可达时，客户端不得确认。副本完整重启会重新登记临时端口。测试没有覆盖任意网络的自动发现或公网穿透。

## 复核两类对照摘要

在两种拓扑使用同一组输入、Windows 原生程序和场景。运行结束后，下面的工具按 Git 提交核对每份输入的字节和换行方式，比较两轮场景名称、顺序与完整性。新摘要先写入本地 `artifacts`，人工复核公开字段后才归档。

```sh
python tools/evidence/replica.py compare --revision FULL_COMMIT --local artifacts/local-seven-01/verification.json --physical artifacts/three-host-seven-services-current-20261223T0944Z/verification.json --output artifacts/comparison-01.json
python tools/evidence/replica.py verify specs/validation/runs/replica-comparison-20261222.json --git
python tools/evidence/replica.py verify specs/validation/runs/account-assets-comparison-20261222-v4.json --git
```

有完整历史的仓库可用 `--git` 校对记录的源码。无 Git 的导出目录省略此选项，只核对摘要内一致性。[归档对照](../../specs/validation/runs/replica-comparison-20261222.json)的每组 `leaders` 依次是初始主节点、切主后主节点和全组恢复后的主节点。两种拓扑无需选到同一主节点。本机检查名中的 `local-process` 在比较时映射成对应三机检查名中的 `physical`，表内只列一份共同清单。原始报告和各自的摘要值分别保留。

[账户与资产对照](../../specs/validation/runs/account-assets-comparison-20261222-v4.json)使用相同的 `compare` 命令和独立输入路径。该版本要求相同顺序的 74 项检查，并额外核对客户端放置、只读路径、主节点和各架构程序清单。禁止把更换场景的试验直接套用在这份记录上。

当前三机资产复验的公开摘要位于 `specs/validation/runs/replication-physical-asset-20261223.json`。原始报告仍在受控 `artifacts` 目录。摘要记录 32 项检查、两个远端架构构建和清理结果。它只标识已观测的私网条件，不能证明可重复编译之外的生产供应链、主机身份带外来源、全球互联或独立第三方背书。

当前三机七服务复验的公开摘要位于 `specs/validation/runs/replication-physical-seven-20261223.json`。该轮在 Windows、Linux ARM64 和 Linux x86_64 上顺序运行七组独立服务，共 254 项检查通过，并记录远端清理和输入未变化。它仍然是单一控制者、私有 IPv4、固定成员 crash-fault 试验，不能替代公网 IPv6、多个独立运营者、恶意节点或电源/介质故障证据。

本机七服务的公开摘要位于 `specs/validation/runs/replication-local-seven-20261223.json`。两次七服务三机失败也各有脱敏摘要，不能从部分检查通过推导整体通过。
