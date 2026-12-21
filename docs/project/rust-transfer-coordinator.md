# Rust 跨域交接协调状态机

## 当前交付与边界

`wrp-core::transfer` 实现候选 `transfer-source-final-1` 的内部确定性协调逻辑。`wrp-replication::transfers::TransferApplication` 接入现有静态可信 CFT、SQLite、快照和 QUIC 复制。它维护交接记录，尚未开放用户网络入口，也未与真实物品库存及容量形成原子事务。

`Receipt` 只是状态机内部的证据摘要数据。`wrp_protocol::transfer_proof::SignedTransferReceipt` 现在提供了 `wrp-transfer-receipt/1` 的确定性 CBOR 签名信封，可绑定签名域、检查点摘要和回执内容。适配器必须额外提供本地 `ReceiptTrustAnchor`，其中的 enrollment 公钥和配置摘要不能由远端回执替换。JSON 交互层将 generation 和 revision 编码为十进制字符串，避免浏览器数值精度破坏签名输入。它仍然不是 Raft 提交证明，也不是可从客户端直接采信的外部所有权票据。服务接入必须验证配置链、域身份、检查点、历史连续性和对象证明，再原子安装协调状态与实际库存/容量。当前代码仍不能被宣传为已完成跨世界资产转移。

## 对象与状态

Contract 固定 transfer id、源域、目标域、asset、generation、beneficiary、terms 摘要和双方配置摘要。源与目标不能相同，最高 generation 保留给溢出拒绝。每个本地域维护有界记录和追加事件历史。

| 本地域 | 输入动作 | 允许前态 | 结果 |
| --- | --- | --- | --- |
| 源域 | Lock | 无当前同键记录及冲突资产准备 | Locked |
| 目标域 | Prepare | 经认证的源 Locked 证据、无当前同键记录 | Prepared |
| 源域 | Export | Locked 及匹配的 target Prepared | Exported |
| 源域 | Abort | Locked | Aborted |
| 目标域 | Activate | Prepared 及匹配的 source Exported | Active |
| 目标域 | Release | Prepared 及匹配的 source Aborted | Released |

Exported 和 Aborted 不互相转换。Prepared 没有本地超时解除动作，在源终局不可达期间保留准备。generation 不等于网络地址或账户 control epoch，且不能在缺少库存合法回程的情况下自行提升。当前宿主仍负责验证该 generation 的实际发行、归属和容量。

相同动作重放返回原阶段回执，不更改当前记录。迟到的 Lock/Prepare 回执可能仍然显示原阶段，调用者必须查询当前协调记录确认终局，不能把旧阶段回执当作重新锁定或重新预留的命令。变更契约、错误域、过早激活、非法阶段和冲突资产都拒绝且不修改状态。

## 存储与恢复

模块保存有界完整历史，最多 1024 条交接和 4096 个阶段事件，达到预算时停止接纳新事件。不存在自动清除墓碑并重新接受旧键的 TTL。重复阶段不会额外消耗事件额度。复制适配为每条 Locked/Prepared 记录预留 1024 字节终局空间。新交接达到预算后拒绝，已接受的交接仍有空间执行唯一终局。固定长度字段下，单次终局增加的 postcard 状态小于 600 字节。该保证限于当前编码及字段边界，扩展字段必须重新核算。

验证从相同本地域及空状态重放全部历史，与 records 和 revision 逐项比较。复制适配限制编码状态为 384 KiB，并先在候选副本执行和编码，再替换当前状态。快照采用独立 application/profile/database id，拒绝尾随字节、错误类型和非延伸历史。

## 验证覆盖

- 容量饱和测试分别填满源域及目标域的有效预算，确认拒绝新交接不改状态，全部已接受交接可完成混合导出/取消或激活/释放，旧阶段重放不回滚。
- Rust 单元测试验证源导出/取消竞争、重复重放、错误域、改动契约、冲突资产和阶段前提。
- 模型有界枚举 8 次交付深度内的合法重放、取消与交接排列，检查源和目标不会同时可用。该有界模型无法证明任意长度或未建模证据攻击安全。
- 迟到源锁在源已取消后到达目标时，可暂时准备，最后只能凭 source Aborted 释放，不能凭时间猜测。
- 三个独立数据库及 IPv6 loopback QUIC voter 验证源终局和目标准备/激活的复制、实际快照安装、回滚快照/截断快照拒绝及数据库重开。两个域的证据由测试宿主构造，这不是公网、两域运行中继或独立证明验证。
- `wrp-transfer-receipt/1` 的 Rust 测试覆盖所有阶段、固定字节、JSON 大整数、未知字段、重复字段、错误 enrollment、错误配置和篡改。`tools/verify_transfer_receipt_v1.mjs` 使用 Node.js 独立重建 CBOR，并验证 7 个向量和 63 个负向修改。

## 后续集成

1. 为 `wrp-transfer-receipt/1` 增加独立实现向量，并把公钥 enrollment 和域撤销策略接入宿主。
2. 以受信认证宿主接口封装签名回执，禁止用户请求自行创建“已经认证”标记。
3. 将库存锁、目标容量预留和协调状态更新放在同一个域事务中。
4. 保持未结交接和 outbox 原子落盘，针对每步崩溃测试源域与目标域同时恢复。
5. 接入稳定账户、设备与授权消费，验证恢复/撤权和交接终局排序。
6. 实际跨网两个复制组进行断连、回程丢失和配置更替验证，再评估公开能力声明。
