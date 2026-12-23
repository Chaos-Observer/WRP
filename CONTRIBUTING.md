# 参与 WRP

从[能力与验证范围](docs/current/acceptance.md)选择待验证的问题。新增实例功能时指出它揭示的规约缺口、需要复用的框架接口或新增的反例。区分同一实现的回归、跨实例复用和独立实现互操作。

先读[发布范围](docs/current/release-design/artifact-procedure.md)，选择要修改的能力。涉及协议的变更说明适用剖面、允许和拒绝的输入、旧客户端行为与迁移方法。同步提交规范、至少一个正例和一个反例。修改签名字节时保留旧向量并增加新剖面标识。文档修正只需说明纠正的行为和依据。

## 在哪里改

[Rust 工作区](Cargo.toml)提供运行时实现。[节点模块](crates/wrp-node/README.md)区分运行时、连接、服务、客户端和命令行。业务决定保留在有序状态机中，同一原子约束内的判断和写入一起提交。代表性实例通过公开接口调用，不给官方门户额外权限。Link 是单独的 Rust 试验工作区，Python 保留参考实现与实验工具，Node.js 提供独立互操作验证。

设计说明放在[文档分区](docs/README.md)，机器可读契约放在[规约分区](specs/README.md)。调整文件路径时要检查相对链接、工具入口、打包清单与独立门户仓库引用。改动模块清单后执行 `python tools/verify_module_map.py --write` 并审查生成差异。历史实测保留原始路径、输入摘要和验证时间。

## 如何复验

```sh
cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 test --locked --workspace
cargo +1.89.0 clippy --locked --workspace --all-targets -- -D warnings
python tools/verify_module_map.py
python tools/verify_architecture.py
python tools/verify_release_design.py
```

[合规验证](conformance/README.md)使用 Python 3.14 与 Node.js 24。在独立虚拟环境执行 `python -m pip install ".[test]"` 后运行 `python tools/verify.py --jobs 1`。离线包和真机验收见[工程工具](tools/README.md)。

新增代表实例说明启动、停止、预期状态和未实现部分。多机测试单独执行，提交记录应去除密码、私钥、个人数据和内部设备地址。区分本机进程、独立物理主机和多个运营者的结果。记录门户停机时仍能完成的业务。

## 贡献与许可

报告互操作差异时写明系统、语言版本、向量路径、预期与实际结果。涉及敏感安全问题时避免在公开议题披露可利用细节。向本项目有意提交的代码贡献按 Apache-2.0 接收，除非双方另有书面约定。提交时注明来源并保留适用的版权、许可与变更说明。文档、数据与第三方素材见[授权范围](docs/current/release-design/artifact-procedure.md)。
