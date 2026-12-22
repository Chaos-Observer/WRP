# O1 有序资源流实验规约

O1 为固定资源池定义连续序号、签名交付确认和历史压缩。每个流只有一名代理、一名交付方和一名所有者。三方密钥不同。部署方必须为每个世界、区域、资产种类和流世代分配唯一的计划标识，禁止将一个计划重复初始化到不同副本组。测试使用固定公开密钥，禁止用于真实资产。

本剖面沿用 [W1 见证](witness.md) 的签名和任期、[W3](chunks.md) 的清单和分块、[R1](retention.md) 的回收、[C1](control-capacity.md) 的普通预算及 [G1](active-guard.md) 的投票保护。它使用独立配置域和业务编码。没有将自由操作号自动转为连续序号，也不改写已有 E1 资产、跨域转移和撤权表。

## 一　配置与消息

以下公式中 H 表示 SHA-256，字面量为 ASCII，\0 为单个零字节，|| 为拼接。序号、金额和计数使用 0 到 2⁶³−1 范围内的整数，禁止布尔值。序号、金额和初始余额必须大于零。签名输入采用确定性 CBOR。

~~~text
plan = [nonce32, agentKey32, receiverKey32, ownerKey32, initial]
scope = H("WRP-O1-PLAN\0" || CBOR(plan))
fields = [scope, region, members, writers]
group = H("WRP-W1-GROUP\0" || CBOR(fields))
genesis = H("WRP-O1-GENESIS\0" || group)
next = H("WRP-O1-NEXT\0" || config || uint64be(position) || sealed_log_root)
body = [scope, verb, index, value]
signature = Ed25519.Sign(roleKey, "WRP-O1-ACTION\0" || CBOR(body))
entry = CBOR([verb, CBOR([body, signature])])
~~~

O1-01　内部封套最多 1,024 字节。接收方核对内外动作、作用域、已配置角色公钥、签名和参数。三类角色固定，调用方不得自报身份。普通签名动作及控制动作均占用活动日志。封存位置计数针对动作，不按批内资源请求累加。封存使用 W3 的 seal 记录、清单根和多数证明。

| 动作 | 角色 | index | value |
| --- | --- | --- | --- |
| consume | 代理 | 首序号 | 1 至 16 对 [意图摘要 32 字节, 金额] |
| delivered | 交付方 | 已确认前缀的末序号 | 此前缀的累计历史根 |
| close | 所有者 | 允许清理的末序号 | 此前缀的累计历史根 |

## 二　决定与交付

O1-02　状态包含初始额度、余额、已关闭序号 floor、最后决定序号 last、确认到的位置 delivered、关闭前缀的成功用量 spent、前缀承诺 prefix，以及 (floor,last] 的连续明细。始终满足 floor ≤ delivered ≤ last，保留明细最多 1,024 条。每条明细带完整序号、意图摘要、金额和 0 或 1 的结果。0 表示终态业务拒绝，1 表示已扣减。已拒绝的业务也占用序号。

O1-03　按下列顺序处理一个已经认证的消费批次。提前返回时不追加任何业务明细。所有结果仅在多数确认后向已授权的调用方释放。

1. 首序号不高于 floor 时返回 HISTORY_REQUIRED，调用者应向外部可信历史查询。即便批次包含新序号也不部分执行。
2. 起点仍在保留区间且末尾超过 last 时返回 OVERLAP。完全位于保留区间时逐项核对摘要和金额。相同返回 REPLAY 与原决定数组，不同返回 ID_CONFLICT。
3. 起点超过 last + 1 返回 GAP。新批次使明细超过窗口时返回 BUSY。两者不占新序号。
4. 新批次从 last + 1 连续应用，按序扣减。余额不足产生终态拒绝，不扣款。返回 DECIDED 和结果数组。批次作为一个复制动作提交，允许内部同时有成功与业务拒绝。

O1-04　交付方确认某前缀内所有成功操作均完成交付。控制请求必须核对相应前缀根。范围早于 floor 返回 HISTORY_REQUIRED，超过 last 或根不匹配时拒绝。delivered 只升不降。close 超过 delivered 返回 PENDING。该签名声明可以在获得确认后重试，不能把 PENDING 当作清理成功。与当前 floor 相同且根匹配的 close 允许幂等重试。此实验信任交付方的声明，未实现外部物理交付验证。

O1-05　成功关闭前缀时，在同一不可分割的状态转换中累计被清理的成功金额，推进 floor 和 prefix，移除已关闭行并保留余额和后缀。活跃段通过 G1 投票日志保留整个动作，随下一次封存形成新快照。清理签名回复遗失时，接管者依 W1 多数选择历史后重新执行。清理动作不触发重新交付。

## 三　快照和复算

固定头为 116 字节，每条明细 49 字节。整数均为大端。头部顺序如下。

~~~text
"WRO1" || scope32 || initial:u64 || balance:u64 || floor:u64 ||
last:u64 || delivered:u64 || spent:u64 || prefix32

row = sequence:u64 || intent32 || amount:u64 || accepted:u8
root[0] = H("WRP-O1-ROOT\0" || scope)
root[i] = H("WRP-O1-STEP\0" || root[i-1] || row[i])
prefix = root[floor]
~~~

O1-06　恢复时按已验证的 W3 清单核对完整正文，再核对版本、作用域、初始金额、计数、序号连续性、金额、结果、前缀边界和资源守恒。以 initial − spent 为起点逐行复算后缀余额和决定，必须恰好等于 balance。关闭前缀非空时，孤立快照不能自行证明过去每笔金额。可信基线来自已验证的多数证明和投票者的重放。通用 Stream.restore 仅校验正文结构和本地业务一致性，不能替代链验证。

O1-07　写者预演提议。见证在投票前从上一份封存状态重新执行活动历史，核对业务签名和最终封存。落后成员可验证多数证明后通过 C1 恢复入口安装。发生密钥变更、主体迁移或流重建时仍需独立迁移协议。本实验使用全部操作的普通准入额度，没有定义 O1 密钥撤销指令。

## 四　复核范围

- [框架](../../wrp/ordered.py)与[签名适配器](../../conformance/ordered_wire.py)提供状态转换及副本绑定。
- 运行 `python conformance/check_ordered.py` 使用三个受保护的本地副本复核[签名向量](../../specs/v0.6/ordered-1.json)，含两份丢失的清理回复、接管、旧快照回收与冷启动。
- 运行 `node conformance/node/check_ordered.mjs` 使用不清理明细的参考账本复算所有签名动作、封存和快照。公开向量保留全部历史供复核，它本身不用于衡量运行时存储。

本版只测单个资源流和固定诚实见证。关闭范围不能恢复原始明细。审计留存、跨设备序号协调、丢号处理、拒绝服务、身份恢复、多世界资产归属、跨库原子提交和真实磁盘占用需要单独处理。单流窗口不能限制全网流的数量或封存头链增长。
