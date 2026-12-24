# WRP · 世界运行协议

[English](README.md) · [开发者手册](docs/README.md) · [机器规约](specs/README.md) · [节点运行](docs/current/operations/node-guide.md) · [发布验收](docs/current/release-design/artifact-procedure.md)

WRP 是面向持续运行世界的开放协议与 Rust 参考运行时。一个“世界”可以是游戏、社交空间、AI 协作场所、数字孪生、仿真系统，也可以是这些实例的组合。协议定义独立节点如何识别参与者、授权操作、协调冲突写入、复制状态、交换内容并在故障后恢复。

官方门户是独立仓库 [`WRP-Platform`](https://github.com/Chaos-Observer/WRP-Platform)。门户是可替换的客户端和目录，不是身份、资产、权限或世界状态的权威。关闭门户后，用户仍应能通过独立客户端连接所选 WRP 节点继续操作。

> **当前为小范围技术预览版。** 使用合成数据。单机多进程与三台物理机上的固定成员复制分别验收。公网可达、开放联邦及多运营者安全仍待验证。

## 体验三副本世界

alpha.13 的 Windows x64、Linux x64 与 Linux ARM64 合并包和原生包均已在对应机器通过双栈回环验证。七服务、21 个投票者的私有 IPv4 联测通过 258 项有序场景。详见[精确发布包验证记录](specs/validation/runs/hosted-preview-alpha13-20261224.json)。

拿到未签名试用包时，先通过可信渠道核对 ZIP 摘要，再解压到新目录。Windows 用户可双击 `Check.cmd` 运行故障恢复试验。组合包中，`Play.cmd` 只启动海岸世界，`Suite.cmd` 同时启动海岸、雪山、环礁账户、账户资产和社交五个服务。用两个标签打开终端显示的本机地址，每人选择不同的探索者。按回车关闭本轮试验。Linux 的对应命令和注意事项见[试用指南](tools/release/preview-readme.md)。

从源码运行只需要 Rust 1.89.0 及平台构建工具。以下命令创建三个独立副本，并通过原生客户端检验并发竞争、主节点切换、少数派隔离、全组重启和原操作恢复。

```sh
cargo +1.89.0 build --workspace --bins --locked
./target/debug/wrp-trial check --report ../wrp-trial-01.json
```

可省略 `--report`。报告保存在本地，只允许写入新文件。此命令只使用本机回环。另见[三机验证步骤](tools/multihost/README.md)与[打包验收](docs/current/release-design/artifact-procedure.md)。

从源码启动组合试玩时，在同级 `WRP-Platform` 中依次执行 `pnpm install --frozen-lockfile`、`pnpm build`、`pnpm release:manifest`，回到 WRP 执行 `./target/debug/wrp-trial suite ../WRP-Platform/dist`。启动器核验网站文件及 `wrp-local-suite/2` 版本。两名探索者各有获准设备，只有第一人可以发行测试合金。

## 仓库内容

- [`crates/`](crates/) 是 Rust 协议、存储、复制、节点服务和代表性世界实现。
- [`specs/`](specs/) 是规约、schema、互操作向量和发布清单。
- [`conformance/`](conformance/) 是跨语言一致性检查和确定性测试夹具。
- [`tools/`](tools/) 是验证、打包、多机编排和证据工具。
- [`docs/current/`](docs/current/) 是当前架构、领域契约、运行手册和发布条件。
- [`conformance/python/`](conformance/python/) 保存仅供验证使用的 Python 模型与测试辅助模块。运行时实现由 Rust 工作区提供。
- [`experiments/`](experiments/) 是隔离的 Link 与 replay 实验，不是生产运行时。

从 [`docs/README.md`](docs/README.md) 开始。首读[分布式设计基线](docs/current/first-distributed-design.md)、[协议边界](docs/current/architecture/protocol.md)、[分布式写入语义](docs/current/runtime/distributed-write-semantics-v1.md)和[发布条件](docs/current/release-design/README.md)。

[实验性加密消息](specs/im/README.md)单独验证与 OpenMLS 的互通。Alpha 预览包内的社交服务仍使用合成信封，请勿输入真实私信。

## 快速验证

完整检查需要 Rust 1.89.0、Python 3.10 以上和 Node.js 24。Python 工具建议在虚拟环境中运行。门户构建额外需要 pnpm 11。

```powershell
cargo +1.89.0 test --workspace --locked
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
python -m pip install ".[test]"
python -m pytest -q
python tools/verify_architecture.py
python tools/verify.py --jobs 1
```

门户验证请进入 [`WRP-Platform`](https://github.com/Chaos-Observer/WRP-Platform) 执行 `pnpm install --frozen-lockfile`、`pnpm check`、`pnpm verify:trial` 和 `pnpm verify:suite`。

## 关键边界

身份是稳定账户与设备密钥，地址只是传输提示。操作使用原键保证幂等，超时不能换键重发。状态由领域权威维护，复制只在声明的信任剖面内提供排序、快照和恢复。网络首选认证 IPv6 QUIC，授权中继和局部路径是兼容回退。门户不持有节点私钥，也不替代域准入、共识或资产托管。

当前证据只覆盖明确声明的单机、私网和固定成员 crash-fault 条件。它不等同于公网可达、多运营者互信、拜占庭容错或生产安全。

## 贡献与许可证

请先读 [`CONTRIBUTING.md`](CONTRIBUTING.md) 和 [`AGENTS.md`](AGENTS.md)。改变线协议时必须同时更新规约、向量、一致性检查和兼容性说明。WRP 自有代码与文档使用 [Apache License 2.0](LICENSE)，依赖保留各自许可证。
