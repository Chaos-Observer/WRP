# 旧 WRP 迁移审查

基线为 [2fcc4ad](https://github.com/Chaos-Observer/WRP/tree/2fcc4ad060b4a4d8ca2b7d904a27db1be89bfec3)。审查覆盖 18 个 crate 和 settlement 示例的清单、依赖与关键源码接口。以 [v1.1 架构](../proposals/WRP-整体架构设计-v1.1.md)和 [v0.6 剖面](../../v0.6/core-profile.md)为准。仅指标库做了独立编译和测试。此轮不复述旧版性能承诺，也不构成全面安全审计。

**决定**　保留 Git 历史。新版从默认构建中移除早期工作区、锁文件、专用工具链与验收脚本。旧 OASIS 文档、工作日志、Phase 0 首页与旧文档可从固定提交回查。历史示例与旧验证命令不随新版本发布。只在隔离实验中保留一个可独立编译的库。

| 原模块 | 决定和依据 | 进入新版的条件 |
| --- | --- | --- |
| wrp-spec | 替换。旧 Canon 小端定长、BLAKE3 域摘要与 v0.6 确定性 CBOR 和 SHA-256 有差异 | 实现严格解码及拒绝向量 |
| wrp-crypto | 替换。旧输入绑定创世、区域和 tick，签名消息与新版受众、有效期和消息号不同 | 双向验证命令、回执、撤销与重签 |
| wrp-kernel | 参考确定性执行和 WASM 资源限制。旧实体依赖旧 spec | 按新规则摘要和同输入重放验收 |
| wrp-log | 参考检查点和连续重放。引用旧事件与签名 | 加入配置历史、代次和防短历史恢复 |
| wrp-seq | 移出。单机排队不能处理多数接管 | 只提取已测的公平调度算法 |
| wrp-root | 替换。tick 租约不足以隔离旧写者 | 验证全域任期、恢复屏障和外部栅栏 |
| wrp-threshold | 移出。当前三成员实验逐票验签，不需要 BLS 与 DKG | 单独安全评审、协商剖面与互通证据 |
| wrp-region | 参考 AOI、网格和拆分算法 | 脱离旧实体并验证边界与交接唯一性 |
| wrp-world | 参考迁移场景，移出旧运行时 | 以新权威状态、去重、撤权和恢复约束重做 |
| wrp-net | 参考主题带宽模型 | 真实链路实测后再作容量依据 |
| wrp-p2p | 参考流量控制与发现。旧广播仅覆盖检查点和挑战 | 验证可靠命令、受众、重放和限流 |
| wrp-da | 参考多副本损坏恢复 | 加入可信最低位置和配置变更证明 |
| wrp-verify | 参考审计。自动回滚可能使已花费物品复活 | 已提交效果采用隔离与显式补偿 |
| wrp-observer | 移出旧审计联动 | 新版先只读报告，变更必须经权威决定 |
| wrp-settle | 移出惩罚裁决与身份归责 | 由具体世界显式选择治理规则 |
| wrp-obs | 保留为[独立实验](../../../experiments/rust-metrics/Cargo.toml)，无外部依赖 | 并发快照与指标开销通过评估后再接入 |
| wrp-sdk | 参考 WorldDefinition 接入方式 | 新消费者工程通过 v0.6 互通验证 |
| wrp-cli | 移出旧验收命令 | 以后按新能力清单新增诊断命令 |
| examples/settlement | 移出，仅在历史中保留 SDK 使用示例 | 以新接口重建外部示例 |

关键对照见 [旧 Canon](https://github.com/Chaos-Observer/WRP/blob/2fcc4ad060b4a4d8ca2b7d904a27db1be89bfec3/crates/wrp-spec/src/lib.rs#L214)、[旧 signing_payload](https://github.com/Chaos-Observer/WRP/blob/2fcc4ad060b4a4d8ca2b7d904a27db1be89bfec3/crates/wrp-crypto/src/lib.rs#L56) 和[接管契约](../../v0.6/authority-recovery.md)。参考项仅保留复用思路与审查结论，源码仍在历史提交中。

## 指标实验

从旧 crates/wrp-obs 原样提取 src/lib.rs 和 src/hist.rs。新建独立清单，按旧双许可的 Apache-2.0 选项分发，禁止发布到包注册表。执行 cargo test --offline --locked --manifest-path experiments/rust-metrics/Cargo.toml。该库 20 项单元测试通过。

采样时各桶与总数分别读取原子计数器，并发更新可能使一次快照中的计数暂不一致。分位数按桶估计。只用于诊断，不能驱动计费、授权或资产决定。
