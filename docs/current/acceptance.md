# 验收边界与复验入口

[发布清单](../../specs/release/v1-design-plan.json)分别记录设计、实现与测试。`verified_scoped` 只表示列明的场景在指定条件下通过。`candidate` 仍需验证。`blocked_external` 需要外部网络或运行条件。项目不以测试总数估算生产完成率。

| 证据 | 能回答的问题 | 不能推出的结论 |
| --- | --- | --- |
| 规则、向量与反例 | 字节是否一致，拒绝条件和有限模型是否满足约束 | 进程重启和真实链路行为 |
| [回环多进程](../../tools/multihost/README.md) | 多写入者、角色权限、少数派、换主、丢确认和重启 | 多个独立故障域 |
| [三机私网对照](../../specs/validation/runs/replica-comparison-20261222.json) | 在所记录的源码和各自顺序运行的六组服务上核对本机与物理机 | 多组同时承压、最新提交已跨机复验或公开互联 |
| [账户资产联合组](../../specs/validation/runs/account-assets-comparison-20261222-v4.json) | 覆盖分布式客户端、设备恢复、额度竞争和中继路径 | 独立运营者、全网身份撤销和生产支付 |
| [门户验收](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/verification.md) | 浏览器与 Rust 进程协作，关闭门户后独立核对原交易 | 公网 DNS、生产加密通信和全球持续运行 |

## 本机复验

使用 Rust 1.89.0、Python 3.11+ 和 Node.js 24。建议在干净检出和独立 Python 环境中执行。

```sh
python -m pip install ".[test]"
cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --locked
python tools/verify_architecture.py
python tools/verify_module_map.py
python tools/verify_release_design.py
python tools/verify.py --jobs 2
```

## 如何判断试验失败

- 同一键产生两次效果、余额不守恒、已撤销的设备仍能写入，或缺少多数仍显示强一致确认，均为失败。
- 写入超时后改变操作键自动重试，或恢复覆盖更高位置的历史，均为失败。
- 失败组不能靠同名重跑记录覆盖。保留各次输入摘要、原始退出码、连接方式、成员配置、故障条件与清理结果。
- 公开结果只包含必要的脱敏摘要。原始凭据、地址、账户和消息留在受控环境。

复杂部署按[真机验证](operations/real-machine-validation-and-observability-v1.md)记录。发布前执行[工件检查](release-design/artifact-procedure.md)。
