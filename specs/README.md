# WRP 机器规约与互操作数据

[Helios 双人材料交接向量](helios/transfer-v1.json)固定海岸世界第二版的参与者、数量、条件写入、拒绝条件和守恒语义。完整测试由 Rust 状态机、门户客户端和多机组共同执行。

本目录保存可被程序读取的契约、验收清单、结构定义和互操作向量。Rust 主实现位于 [crates](../crates/)。[架构文档](../docs/README.md)给出选择理由和运行边界。

| 用途 | 入口 | 复核命令 |
| --- | --- | --- |
| 模块边界与 crate 组合 | [模块边界策略](../docs/current/architecture/module-boundary-policy.md) · [机器边界清单](architecture/module-boundaries-v1.json) | `python tools/verify_module_boundaries.py` |
| 系统责任、模块契约与组合 | [C01–C16 架构清单](architecture/v1.2.json) · [模块映射](architecture/module-map-v1.json) · [模块功能契约](architecture/module-contracts-v2-candidate.json) · [契约 Schema](architecture/module-contracts-v2-candidate.schema.json) | `python tools/verify_architecture.py`、`python tools/verify_module_map.py` 和 `python tools/verify_module_contracts.py` |
| 双域互操作 | [转移契约与双方批准向量](architecture/bilateral-transfer-v1-candidate-vectors.json) | `node conformance/node/check_bilateral_transfer_v1.mjs` 和 `cargo +1.89.0 test --locked -p wrp-protocol interop::` |
| 预登记投票者换席 | [受控换席签名向量](architecture/managed-seats-v1-candidate-vectors.json) | `node conformance/node/check_managed_seats_v1.mjs` 与 `cargo +1.89.0 test --locked -p wrp-replication --test membership` |
| 发布依赖、验收项及阻塞原因 | [v1 发布计划](release/v1-design-plan.json) | `python tools/verify_release_design.py` |
| 发现、路由与撤销 | [P2P](p2p/README.md) · [通告](connectivity/zero-config-v1-vectors.json) · [撤销](connectivity/route-withdrawal-v1-vectors.json) | `node conformance/node/check_peer_advertisement_v1.mjs`、`node conformance/node/check_zero_config_v1.mjs`、`node conformance/node/check_route_withdrawal_v1.mjs` |
| 设备与加密消息 | [实验版本](im/README.md) · [设备和消息绑定向量](im/binding-v1-vectors.json) · [设备密钥备份规约](im/device-key-backup.md) · [合成备份向量](im/device-key-backup-v1-vectors.json) | `node conformance/node/check_im_binding_v1.mjs`、`node conformance/node/check_im_device_backup_v1.mjs`、`cargo +1.89.0 test --locked -p wrp-im` 与 `cargo +stable test --locked --manifest-path conformance/rust/im-interop/Cargo.toml` |
| 资产与转移 | [资产样例](assets/public-vectors.json) · [只读复核文件](assets/recovery.schema.json) · [恢复样例](assets/recovery-vectors.json) · [转移回执](transfers/receipt-v1-vectors.json) · [账户资产消息与伴随接口](assets/account/messages.schema.json) · [浏览器授权用例](assets/account/vectors/browser.json) · [个人资产证明](assets/account/vault.schema.json) | `python tools/verify_asset_contract.py --output artifacts/asset-review-01` 与 `node conformance/node/check_transfer_receipt_v1.mjs` |
| 内容和代表世界 | [内容](content/) · [北岭站](alpine-station/README.md) · [Helios](examples/helios-movement-1.json) | `node conformance/node/check_content_manifest_v1.mjs` 与 `cargo test --locked --workspace` |
| 真机运行记录 | [运行字段](validation/real-machine-run-v1.json) | [采集与脱敏步骤](../docs/current/operations/real-machine-validation-and-observability-v1.md) |

资产工具的输出位置应使用新的本地目录。结构检查通过只说明引用和依赖可解析。向量验证说明指定样例能被对应实现一致解释。部署能力需另行给出版本、环境、网络范围与实测结果。

每次不兼容变更应分配新的 profile，保留旧向量，记录升级与拒绝条件。禁止把用户私钥、设备凭据或未脱敏的真实请求作为测试向量。

| 账户、身份与分级授权 | [候选账户授权契约](identity/account-authorization-v1-candidate.json) · [账户正向向量](identity/account-authorization-v1-vectors.json) · [账户负向向量](identity/account-authorization-v1-negative-vectors.json) | `python tools/verify_standard_baseline.py` 与 `python tools/test_standard_baseline.py` |

| 账户首次登记与设备加入 | [候选规约](identity/account-onboarding-v1-candidate.json) · [schema](identity/account-onboarding-v1-candidate.schema.json) · [账户注册向量](identity/account-onboarding-v1-vectors.json) · [设备加入向量](identity/device-enrollment-v1-vectors.json) | `python -m pytest tools/test_account_onboarding.py` |
## 标准冻结基线

[WRP 1.0 首版标准基线](standards/WRP-1.0-baseline.md)统一定义标准、Framework、Runtime、Node、Domain、ReplicaGroup 和 Platform 的层级边界。
[扩展注册表](standards/WRP-1.0-extension-registry.json)与[注册表 Schema](standards/WRP-1.0-extension-registry.schema.json)登记剖面、能力、错误码、证据类型、传输适配和存储迁移。

运行 `python tools/verify_standard_baseline.py` 检查版本、命名空间、向量覆盖、迁移策略、模块目录和发布门槛。运行 `python tools/test_standard_baseline.py` 执行正向和负向回归。

首版预览目标是 `C3-distributed`。公网 IPv6、跨运营者真实网络、恶意节点模型、真实外设和生产级 3D 客户端仍要通过 `C4-public-network` 门槛验证，不能由本机回环证据替代。
