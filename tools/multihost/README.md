# 用同一套场景验证三副本

入口为 [verify_rust_replica_multihost.py](../verify_rust_replica_multihost.py)。每个服务使用独立的三进程组和临时数据库，每组停止后再启动下一组。六组不共用账户、状态或日志，结果不能说明六个服务同时承压，也不能说明已完成跨域事务。

## 先在单机回环复现

需要 Python 3.11 以上、`cryptography` 和 Rust 工作区。命令在 WRP 根目录执行。在 Windows 上给二进制文件名加上 `.exe`，自定义构建目录时相应调整路径。

```sh
cargo build --locked -p wrp-node --bins
python -B tools/verify_rust_replica_multihost.py --local-processes --output artifacts/local-six-01 --primary-service world --replica-binary target/debug/wrp-world-replica --client-binary target/debug/wrp-world-client --include-social --include-alpine --include-assets --include-account --include-workshop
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

## 物理机试验

仅在拥有授权的环境运行。使用已核对的主机记录和独立 SSH 凭据来源。去掉 `--local-processes`，改用 `--prior-evidence` 指向本地私有登记记录，其中 `remote_hosts` 需含地址和 SSH 指纹不同的两台 Linux 主机，架构为 aarch64 与 x86_64。由试验控制进程私下提供 `WRP_VERIFY_SSH_CREDENTIALS`，其 JSON 对象按登记地址查找用户名及口令。禁止把凭据放入命令参数、脚本、报告或版本库。验证进程在启动子进程前移除此环境变量。首次记录的主机指纹仍需独立核实。

- 默认物理模式传输源码，在两个临时目录各自运行 Rust 工作区测试。远程需有 Rust、依赖和足够磁盘空间。
- `--prebuilt-root DIR` 仅上传指定的 Linux 副本和临时运行数据。准备 `DIR/<arch>-unknown-linux-musl/debug/wrp-<service>-replica`。工具检查 ELF 架构并对比上传后的 SHA-256，匹配后才标成可执行。该路径没有在远端重跑工作区测试。
- `--cohost-workshop-on` 仅适用单独的预编译工坊试验。两席共享一台 Linux 主机，失去该主机会失去多数派。

固定证书和私网 IPv4 QUIC 测试不提供公网、独立运营者或恶意投票者验收。试验只终止指定副本进程，保留数据库重启。电源故障和介质损坏另测。所有原生请求来自控制机。

## 怎样核验结果

核对退出码和输出目录中的 `verification.json`。逐项检查 `schema`、`physical_hosts`、`voter_hosts`、`services`、`checks`、`changed_inputs` 与 `cleanup`。单机为 `[1,1,1]`，两机为 `[1,2,2]`，三机为 `[1,2,3]`。程序在开始与结束时分别计算输入摘要。出现故障时查看 `failure_locations` 和最后通过的场景。发布摘要前去除部署身份、临时参数和原始请求。

[inputs.py](inputs.py) 管理合成证书和源码清单，[hosts.py](hosts.py) 管理进程和上传，[cluster.py](cluster.py) 建立复制组、登记策略和路由。[Trial](__init__.py) 向场景提供受控的操作。使用 `python -B tools/test_prebuilt_replicas.py` 单独复核拓扑隔离、输入变更、上传和清理路径。

## 六组对照摘要

在两种拓扑使用同一组输入、Windows 原生程序和场景。运行结束后，下面的工具按 Git 提交核对每份输入的字节和换行方式，比较两轮场景名称、顺序与完整性。新摘要先写入本地 `artifacts`，人工复核公开字段后才归档。

```sh
python tools/evidence/replica.py compare --revision FULL_COMMIT --local artifacts/local-six-01/verification.json --physical artifacts/physical-six-01/verification.json --output artifacts/comparison-01.json
python tools/evidence/replica.py verify docs/project/architecture/replica-comparison-20261222.json --git
```

有完整历史的仓库可用 `--git` 校对记录的源码。无 Git 的导出目录省略此选项，只核对摘要内一致性。[归档对照](../../docs/project/architecture/replica-comparison-20261222.json)的每组 `leaders` 依次是初始主节点、切主后主节点和全组恢复后的主节点。两种拓扑无需选到同一主节点。本机检查名中的 `local-process` 在比较时映射成对应三机检查名中的 `physical`，表内只列一份共同清单。原始报告和各自的摘要值分别保留。

`source` 中记录的 214 份文件有 54 份在试验时按 Windows CRLF 签出，其余为 LF。验证器从 Git blob 还原这些换行后逐项核对。后续新签出的源码和固定样例使用仓库指定的 LF。源码和程序摘要均用于标识观测输入，不能证明可重复编译、主机身份来源或独立第三方背书。
