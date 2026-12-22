# 本地合规验证

本目录保存独立互操作实现、历史实验的参考模型和回归测试。当前发布主线由 [Rust 工作区](../Cargo.toml)独立构建，不能从 Python 套件通过推断真实网络或生产运行能力。

在仓库根目录内以 Python 3.14 和 Node.js 24 执行。完整套件使用独立虚拟环境安装依赖。

```sh
python tools/verify.py --quick
python -m pip install ".[test]"
python tools/verify.py --jobs 4
cargo +1.89.0 test --locked --workspace
```

[公开规约样例](../specs/README.md)包含当前路由、转移、资产与内容的检查入口。发布工件按 [受控预览包流程](../docs/current/release-design/artifact-procedure.md) 生成并核验。完整套件也运行资产契约、容量模型以及多机工具的离线单测。[三副本进程与真机验证](../tools/multihost/README.md)需要独立运行。

## 分区与执行方式

| 目录 | 范围 |
| --- | --- |
| [review](review/) | 仓库布局、需求追踪、验证记录、构建与发布输入 |
| [models](models/) | 独立的治理、读取许可、转移和其他状态机模型 |
| [scenarios](scenarios/) | 身份与交互、跨语言会话和传输场景 |
| [mesh](mesh/) | 网格节点的客户端、授权、恢复、持久化和多写者试验 |
| [orbit](orbit/) | 轨道城参考实例的存储、投票、重启和交接 |
| [recovery](recovery/) | 归档、收据、历史追赶和中断恢复 |
| [node](node/) | Node.js 互操作验证、重放适配器与审查脚本 |

顶层保留供多个检查、旧集群驱动和离线包共同导入的 Python 模块。新增独立场景放入对应分区。脚本既能从根目录直接执行，也由 `python tools/verify.py` 递归发现。用 `python tools/verify.py --list` 复核执行计划。

每个 `check_*.py` 进入完整套件。Node.js 的 `check_*.mjs` 通常独立执行，需动态 TLS 对端的 `check_craft_session.mjs` 由同名 Python 场景启动。两种模式都有逐项名称和退出码。路径按仓库根目录记录，避免重名。完整性检查见[任务清单](review/check_suite_inventory.py)和[文档路径](review/check_repository_layout.py)。
