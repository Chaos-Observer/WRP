# 编译、运行与故障恢复

以下步骤从 WRP 根目录执行。完整验证需要 Rust 1.89.0、Python 3.11+、Node.js 24。构建本机 Rust 节点不依赖门户。使用新的合成账户与独立目录，不要在不同剖面之间复用数据库。

## 验证本地程序

```sh
cargo +1.89.0 build --release --workspace --bins --locked
python -m pip install ".[test]"
```

Windows 在 `target/release/` 下生成带 `.exe` 的程序。先运行 `wrp-pelagos generate 42` 生成确定性地形，或用 `wrp-world-local` 在新的临时数据库内检查状态。仅本地运行不会加入其他人的节点。

## 运行三个副本

[测试编排说明](../../../tools/multihost/README.md)提供完整服务矩阵。下面是 Windows 上独立账户与资产组的一次回环试验。每次使用新的输出目录。

```powershell
$run = "artifacts/account-assets-" + [guid]::NewGuid().ToString("N")
python -B tools/verify_rust_replica_multihost.py --local-processes --primary-service account-assets --account-relay --output $run --replica-binary target/release/wrp-account-assets-replica.exe --client-binary target/release/wrp-account-assets-client.exe
```

每个副本使用独立的临时证书、端口和持久库。试验包括设备授权、转账竞争、主节点中断、恢复与只读复核。回环中继证明本机协议路径。跨物理机运行要另行记录网络、主机和操作者。

## 选择服务

| 需求 | 主机或投票者 | 独立客户端 | 浏览器伴随程序 |
| --- | --- | --- | --- |
| 共同海岸 | `wrp-world-host` 或 `wrp-world-replica` | `wrp-world-client` | `wrp-browser-companion` |
| 气象站 | `wrp-alpine-replica` | `wrp-alpine-client` | `wrp-alpine-companion` |
| 社区与消息 | `wrp-social-host` 或 `wrp-social-replica` | `wrp-social-client` | `wrp-social-companion` |
| 资产账本 | `wrp-asset-replica` | `wrp-asset-client` | `wrp-asset-companion` |
| 账户与环礁 | `wrp-account-replica` | `wrp-account-client` | `wrp-account-companion` |
| 账户与资产联合组 | `wrp-account-assets-replica` | `wrp-account-assets-client` | `wrp-asset-companion --account-assets` |
| 代理工坊 | `wrp-workshop-replica` | `wrp-workshop-client` | 原生操作 |

单宿主配置固定域、监听地址、登记身份和数据目录。复制配置还固定成员、选举通信和初始化策略。先启动各投票者，仅在新建组时由指定发起者使用 `--initialize`。重启继续使用同一配置和数据库，禁止用重新初始化替代丢失多数派的恢复。节点就绪仅表示监听成功，业务读写仍需核对当前授权和多数状态。

## 客户端与浏览器

原生客户端读取 `CONFIG.json` 和标准输入中的单个请求。按 `--help` 提示使用对应的请求格式。域、设备凭据与服务端证书必须来自独立可信配置。伴随程序另需精确来源，例如 `http://127.0.0.1:4181`。短期会话仅在本机交互中使用，禁止进入公开日志、URL、截图或问题报告。

账户资产设备需要有效的 `assets.read`。运行 `wrp-asset-companion --account-assets DEVICE.json http://127.0.0.1:4181`，在该来源的资产页连接。静态身份服务使用不带选项的命令。两种服务使用不同的原件格式与授权策略，详见[账户资产](../domains/assets.md)。

浏览器测试通过 [Python 测试配置](../../../tools/fixtures/) 创建合成凭据。测试运行器只接受可正常读取的 UTF-8 源文件，异常时停止。每次在独立临时目录启动客户端和副本，成功、异常与超时后均须停止子进程并清理临时凭据。生成物与程序摘要绑定后，再按[联合验证](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/verification.md)复核。

## 故障处理

| 观察 | 可以做 | 禁止做 |
| --- | --- | --- |
| 网络超时、主节点离开 | 保存原键和原请求，重连已登记成员进行只读查询 | 修改收款人、数量或操作键来探测结果 |
| 无多数派 | 暂停强一致确认，保留原库存档，恢复成员后再核对 | 把本地旧余额当作最新余额 |
| 设备撤销或控制恢复 | 通过当前有效设备检查原结果和授权代次 | 用新设备签署旧操作并假定权限延续 |
| 日志不连续或快照校验失败 | 隔离故障副本，保护原件，重新验证受信任的连续前缀 | 删除决定日志或回退已确认的历史 |
| 磁盘容量不足 | 拒绝新负载，保留撤权和恢复空间 | 丢弃去重记录或待结交易 |

见[原操作恢复](../runtime/client-recovery.md)和[真机验收](real-machine-validation-and-observability-v1.md)。
