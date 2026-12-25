# WRP 工程工具

从仓库根目录执行下列命令。Python 入口用于组织试验、核对清单和收集证据。运行节点的发布主线位于 [Rust 工作区](../Cargo.toml)。

| 工作 | 入口 | 范围 |
| --- | --- | --- |
| 首版综合检查 | [验收入口](verify_first_release.py) · [使用说明](../docs/current/architecture/first-release-verification.md) | 核对源码结构、门户声明、受控目录与 ZIP 内容。分发前加 `--require-current` 核对两个干净检出的提交 |
| 标准冻结基线 | [verify_standard_baseline.py](verify_standard_baseline.py) · [test_standard_baseline.py](test_standard_baseline.py) · [账户与设备首次登记验证](test_account_onboarding.py) | 注册剖面、能力、错误、证据、迁移、传输、模块层级和发布门槛 |
| 本地规约回归 | [verify.py](verify.py) · [验证目录](../conformance/README.md) | 支持快速向量、本地并行复验、模块映射与功能契约测试。单独运行 Rust 测试 |
| 架构与发布需求 | [verify_architecture.py](verify_architecture.py) · [verify_module_map.py](verify_module_map.py) · [verify_module_contracts.py](verify_module_contracts.py) · [verify_release_design.py](verify_release_design.py) | 模块类型、系统交叉表、角色依赖、剖面绑定与生成视图检查。变更映射后生成索引，变更功能契约后生成模块功能文档 |
| 模型与容量 | [模型目录](models/) · [区域容量模拟](models/simulate_region_capacity.py) · [跨域转移](models/model_federated_transfer.py) | 固定种子或状态空间模型，不能直接作为单区实测人数上限 |
| 实验工具 | [隔离实验](lab/) · [轨道节点](lab/orbit_node.py) · [网格负载](lab/mesh_load.py) | 从根目录运行 `python -m tools.lab.orbit_node --help` 等命令 |
| 三副本场景 | [本机和物理机共用的验证工具](multihost/README.md) | 世界、社区、Alpine、资产、账户和工坊六组，另有账户资产联合组的分布式客户端及中继试验 |
| 跨语言互操作 | [样例与命令](../specs/README.md) | Node.js 从公开输入独立构造签名字节和比较结果 |
| 运行时与真机证据 | [Rust 基础检查](verify_runtime_foundations.ps1) · [私网复制试验](verify_rust_replica_multihost.py) · [真机预检](evidence/collect_real_machine_preflight.ps1) | 按[真机规约](../docs/current/operations/real-machine-validation-and-observability-v1.md)区分运行范围，原始数据留在本地 |
| 候选发现与互联 | [原生试验](network/verify_zero_config_multihost.py) · [部署复验](network/verify_zero_config_deploy.py) · [试验设计](../docs/current/architecture/network.md) | 本机回环、私网、独立运营者要分别验证 |
| 构建与许可 | [原生构建](release/preview.py) · [依赖清单](release/native_inventory.py) · [核验](release/check_preview.py) · [Windows 入口](release/build_pilot_release.ps1) | 本地构建不代表已签名或获准公开发行 |

变更模块映射或契约后，运行 `python tools/verify_module_map.py --write` 与 `python tools/verify_module_contracts.py --write` 更新两份索引。从源码执行 `cargo +1.89.0 run -q --locked -p wrp-node --bin wrp-trial -- plan --all | python tools/verify_module_contracts.py --compare-plan -` 核对所有内置模板与展开的绑定。该检查只比较静态装配，不连接远端。详见[节点组合](../docs/current/architecture/implementation-composition.md)。

[试用报告汇总](evidence/trial.py)只接收[单机报告](../specs/validation/trial-report-v1.json)。运行 `python tools/evidence/trial.py ../feedback --output ../summary.json`，重复内容只计一次。它不识别或统计设备身份。

使用 `--help` 查看每个命令的路径参数。生成新记录时使用新的输出目录，确保没有把旧的结果当作本次验证。上传归档前移除凭据、地址和个人数据，保留复验所需的版本与运行条件。
