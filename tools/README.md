# WRP 工程工具

从仓库根目录执行下列命令。Python 入口用于组织试验、核对清单和收集证据。运行节点的发布主线位于 [Rust 工作区](../Cargo.toml)。

| 工作 | 入口 | 范围 |
| --- | --- | --- |
| 本地规约回归 | [verify.py](verify.py) · [验证目录](../conformance/README.md) | 支持快速向量与本地并行复验，单独运行 Rust 测试 |
| 架构与发布需求 | [verify_architecture.py](verify_architecture.py) · [verify_module_map.py](verify_module_map.py) · [verify_release_design.py](verify_release_design.py) | 结构与引用检查，变更映射后用 `--write` 重新生成模块索引 |
| 模型与容量 | [模型目录](models/) · [区域容量模拟](models/simulate_region_capacity.py) · [跨域转移](models/model_federated_transfer.py) | 固定种子或状态空间模型，不能直接作为单区实测人数上限 |
| 实验工具 | [历史实验目录](lab/) · [轨道节点](lab/orbit_node.py) · [网格负载](lab/mesh_load.py) | 从根目录运行 `python -m tools.lab.orbit_node --help` 等命令 |
| 三副本场景 | [本机和物理机共用的验证工具](multihost/README.md) | 世界、社区、Alpine、资产、账户和工坊六组，另有账户资产联合组的分布式客户端及中继试验 |
| 跨语言互操作 | [样例与命令](../specs/README.md) | Node.js 从公开输入独立构造签名字节和比较结果 |
| 离线复核 | [pack_recovery.py](pack_recovery.py) | 重建 v0.6 复核包，只包含静态样例、源码及其校验清单 |
| 运行时与真机证据 | [Rust 基础检查](verify_runtime_foundations.ps1) · [私网复制试验](verify_rust_replica_multihost.py) · [真机预检](collect_real_machine_preflight.ps1) | 按[真机规约](../docs/project/operations/real-machine-validation-and-observability-v1.md)区分运行范围，原始数据留在本地 |
| 候选发现与互联 | [原生试验](verify_zero_config_multihost.py) · [部署复验](verify_zero_config_deploy.py) · [试验设计](../docs/project/zero-config-connectivity-v1.md) | 本机回环、私网、独立运营者要分别验证 |
| 构建与许可 | [依赖清单](create_sbom.py) · [pilot 构建](build_pilot_release.ps1) · [pilot 验证](verify_pilot_release.ps1) | 本地构建不代表已签名或获准公开发行 |

使用 `--help` 查看每个命令的路径参数。生成新记录时使用新的输出目录，确保没有把旧的结果当作本次验证。上传归档前移除凭据、地址和个人数据，保留复验所需的版本与运行条件。
