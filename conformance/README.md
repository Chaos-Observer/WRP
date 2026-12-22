# 本地合规验证

本目录保存独立互操作实现、历史实验的参考模型和回归测试。当前发布主线由 [Rust 工作区](../Cargo.toml)独立构建，不能从 Python 套件通过推断真实网络或生产运行能力。

在仓库根目录内以 Python 3.14 和 Node.js 24 执行。完整套件使用独立虚拟环境安装依赖。

```sh
python tools/verify.py --quick
python -m pip install ".[test]"
python tools/verify.py --jobs 4
cargo +1.89.0 test --locked --workspace
```

[公开规约样例](../specs/README.md)包含当前路由、转移、资产与内容的检查入口。[离线包](../tools/pack_recovery.py)只覆盖其清单中的旧版复核场景。带远程目标的多机测试不属于本地默认套件。
