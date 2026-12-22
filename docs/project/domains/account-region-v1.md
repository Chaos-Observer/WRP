# 账户与环礁写入的统一排序

`account-pelagos-raft-host/1` 是可嵌入 Rust 节点的候选服务。它用同一组互信的固定成员维护局部账户和环礁，目标是验证权限变化与业务操作的先后顺序。旧的海岸、气象站、社交与资产服务继续使用各自原有的静态登记。各域间尚无全局撤销保证。

## 运行责任与接口

宿主调用 [open_account_region](../../../crates/wrp-node/src/services/replicated_world.rs) 打开独立库和监听器，用相同成员及授权配置启动复制。只有可信的操作端可初始化世界与种子、登记账户和初始控制者。成员证书与客户端证书互斥。clients 中每个证书对应的 actor 是它可访问的账户编号。控制者和恢复成员使用各自客户端叶证书 DER 的 SHA-256 指纹，设备记录 key 在本服务中同样表示该指纹。更换证书需要预先安排登记。本实验没有外部 CA 自动加入机制。

[服务入口](../../../crates/wrp-node/src/services/account_region.rs) 接受双向 TLS QUIC 的 Intent 帧，限 8192 字节载荷。Rust JSON 信封给出 profile、enrollment_policy、command。帧世界、发送者、操作键与当前授权策略必须匹配。外部可提交受控的 Probe、Snapshot、Control 或 Submit 请求，伴随客户端进一步收窄为 Snapshot 和已固定授权的调查 Submit。设备不能指定经认证的 peer 或宿主时间。整数遵循 Rust 类型，通用 JavaScript 接入前仍需冻结大整数交换规则与独立向量。

[复制应用](../../../crates/wrp-replication/src/account_region.rs) 在同一条 Raft 日志中处理控制命令与区域变化。每个 Submit 提供账户、设备、控制代次、最近一次 AddDevice 的操作键、区域种子、地点、动作、操作键和前置版本。应用使用经过认证的设备证书指纹检查状态、能力 pelagos.submit 与有效期。对区域写入统一使用账户编号作为 actor。重新登记会切断旧登记下的延迟请求，即使指纹与控制代次没有改变。

## 故障与容量

- 在日志中排在撤销之后的旧请求会被拒绝，已建立的连接也要重新检查。撤销之前已确认的操作保留贡献。以新授权重放相同业务操作时继续使用原业务键，已接受的效果只发生一次。
- 同一账户内不得把已取消的恢复提案编号用于另一提案。阈值恢复提交后旧设备全部失效。新控制者可以登记新设备并继续同一账户的贡献。
- 时限以受信宿主接收请求时采集的 Unix 秒为准。成功提交的区域操作时间不允许回退。此模型依赖可信时钟，不能保证跨宿主时钟同步或提交瞬间的绝对过期。
- 最多 16 个账户，接受历史共 128 项，每项 postcard 编码不超过 2048 字节，每个活动设备必须留一个可撤销槽位。该预留不覆盖完整恢复流程。饱和后仍需显式迁移或扩容。
- 请求超时或丢失回复时返回结果未知，调用方保留原请求。不能据此推断执行失败。应用快照通过严格重放恢复，拒绝分叉、回滚、重复、非法操作和尾随数据。

## 验证边界

[传输测试](../../../crates/wrp-node/tests/account_region.rs) 使用三套独立 SQLite 库、三个投票端点与三条受固定证书保护的客户端连接，检查未授权控制、主体注入、错误策略、操作键冲突、设备冒用与在连撤销。[复制测试](../../../crates/wrp-replication/src/account_region/tests.rs) 另行验证恢复、重新登记、容量保留和快照重开。均在单台主机上运行。已增加 `wrp-account-replica`、`wrp-account-client` 和 `wrp-account-companion`。客户端只对显式固定的副本组做读取探测，Control 和 Submit 只向选定副本发送一次，超时保留原操作键。`--export` 可导出经过账户设备授权的 Pelagos 调查记录，随后由无网络 `wrp-pelagos replay` 检查。伴随客户端只允许 Snapshot 和已固定设备授权的调查 Submit，不能登记设备、恢复账户或改变恢复策略。浏览器的本地调查记录不能用于取得共享世界授权。门户仍需接入账户伴随客户端后才能操作共享环礁。

见[账户区进程验证摘要](../evidence/account-region-20261221.json)。原始本机记录为 `artifacts/account-region-process-20261221-v1/verification.json`。
