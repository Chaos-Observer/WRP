# 验收边界与当前证据

本页只记录可复核的当前证据和明确边界。`verified_scoped` 表示列明的场景在指定条件下通过。它不表示全球网络、生产密钥托管或多运营者安全已经完成。

## 当前证据

| 证据 | 已验证内容 | 仍未验证 |
| --- | --- | --- |
| [本机七服务复验](../../specs/validation/runs/replication-local-seven-20261223.json) | 七组独立副本在一台 Windows 主机运行，覆盖世界、社交、Alpine、资产、账户、工坊与账户资产。254 项检查通过，摘要包含输入指纹与场景契约哈希 | 多个独立故障域、广域网和独立运营者 |
| [三机资产复验](../../specs/validation/runs/replication-physical-asset-20261223.json) | Windows、Linux ARM64、Linux x86_64 三个投票者通过私有 IPv4 QUIC 和双向 TLS 运行资产组。32 项检查通过，包含并发转账、供应守恒、主节点切换、少数派隔离、完整重启和未确认操作的只读恢复 | 公网 IPv6、全球零配置互联、恶意节点、断电与介质损坏恢复 |
| [三机七服务复验](../../specs/validation/runs/replication-physical-seven-20261223.json) | 同一轮受控试验在三台主机上依次运行世界、社交、Alpine、资产、账户、工坊和账户资产七组独立固定成员副本。254 项检查通过，包含并发写入、原键恢复、权限撤销、少数派拒绝、全组重启、账户资产客户端放置和清理 | 公网 IPv6、全球零配置互联、多个独立运营者、恶意节点、断电与介质损坏恢复 |
| [alpha.13 精确发布包联测](../../specs/validation/runs/hosted-preview-alpha13-20261224.json) | GitHub 审计绑定的六个原生压缩包在对应 Windows x64、Linux x64 与 Linux ARM64 机器运行。六包通过库存与启动检查，各自通过 IPv4、IPv6 回环。三种合并包验证浏览器与五服务套件。21 个固定投票者在同一观察窗口提供七组多数派读。单机与私有三机联合对照各 258 项检查通过 | 公网 IPv6、独立运营者、真实账户或用户、多区域广域网、恶意节点、断电恢复、吞吐及长稳。平台代码仍未签名 |
| [三机七服务失败摘要](../../specs/validation/runs/replication-failed-seven-20261223.json) | 记录七服务三机运行在资产场景第 94 项检查处失败，保留最后通过的顺序和脱敏故障分类 | 不能把部分成功提升为七服务整体通过 |
| [早先七服务失败摘要](../../specs/validation/runs/replication-failed-asset-recovery-20261223.json) | 记录资产恢复路径第 109 项检查后的失败，保留失败边界供回归比较 | 该失败尚未作为运行时根因的证明 |
| [WRP-Platform 联合验证](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/verification.md) | 浏览器、静态门户和 Rust 独立客户端的受控协作，门户关闭后可继续使用独立客户端 | 公网 DNS、正式发布签名、生产端到端加密消息 |

所有三机报告都记录了构建退出码、输入摘要、清理结果和私有凭据不进入报告的约束。三机报告的 SSH 指纹来自既有登记记录，首次登记仍需运营者在带外核实。

## 运行前检查

使用 Rust 1.89.0、Python 3.11+、Node.js 24 和 pnpm 11。Windows 低内存机器应设置 `CARGO_BUILD_JOBS=1`、关闭增量构建并使用单独的 `CARGO_TARGET_DIR`。建议在干净检出和独立 Python 环境中执行。

```sh
python -m pip install ".[test]"
cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --locked
python tools/verify_architecture.py
python tools/verify_module_map.py
python tools/verify_release_design.py
python tools/verify.py --jobs 2
python -B tools/evidence/replication_run.py artifacts/<run>/verification.json --output specs/validation/runs/<summary>.json
```

## 三机复验入口

三机试验要求两个已登记的 Linux 主机，一个 aarch64，一个 x86_64。凭据通过交互式隐藏输入提供，不能放进命令行、仓库或报告。下面的命令只会运行资产服务，并在结束时清理临时目录。

```powershell
$env:Path = "$HOME\.cargo\bin;$env:Path"
.\.venv\Scripts\python.exe -u tools\verify_rust_replica_multihost.py `
  --output artifacts\three-host-asset-<timestamp> `
  --prior-evidence <private-evidence.json> `
  --arm-user ubuntu --x64-user cxzk `
  --primary-service asset `
  --replica-binary target\debug\wrp-asset-replica.exe `
  --client-binary target\debug\wrp-asset-client.exe
```

核对 `verification.json` 中的 `passed`、`checks`、`remote_builds`、`changed_inputs` 和 `cleanup`。失败时还要查看 `error_context`、`failure_locations` 和 `client_failure`。报告只保留固定分类，不保存请求、密钥、地址或完整异常文本。公开摘要使用 `tools/evidence/replication_run.py`，它会拒绝不完整检查、变更输入、错误的拓扑和自动重试写入。

## 失败判定

- 同一键产生两次效果、余额不守恒、被撤销设备仍能写入，或者少数派显示强一致确认，都属于失败。
- 写入超时后改变操作键自动重试属于失败。已持久化的未确认写入只能做精确只读查询，恢复后必须由用户显式选择重新发送。
- 失败组不能用同名重跑覆盖。每次运行使用新的输出目录，并保留输入摘要、退出码、故障条件和清理结果。
- 公开摘要只包含脱敏字段。原始凭据、地址、账户和消息留在受控环境。

复杂部署按[真机验证与可观测性](operations/real-machine-validation-and-observability-v1.md)记录。正式分发前执行[工件检查](release-design/artifact-procedure.md)。
