# Rust 世界动作接纳候选

## 问题

当前 Submit 带完整 Intent 和世界全局 expected_revision。两个不同玩家基于同一快照移动时，一个成功会让另一个遇到 Stale。这一强前置条件对于明确依赖该快照的操作有用，但移动、加入和资源尝试也需要一个独立选择的“在提交时状态上尝试”接口。不能在现有 Submit 背后修改 expected_revision 或用新操作键重试。

## 新接口

新增 WorldRequest 的 Admit 变体，字段为 operation 和 command。主体只由已认证设备 enrollment 推导。内外 operation 必须相等。客户端明确选择执行时语义，不携带全局 revision。原 Submit、Lookup 和 Snapshot 语义保持不变。

World::admit 在已有 actor/operation 下找回原 Intent 的 expected_revision，保持原 command 完整相等后返回原决定。新操作在 SQLite immediate 事务读到的当前 revision 上构造 Intent 并执行。存储快照继续保存实际 Intent 和决定，恢复仍完整重放。两种写接口共享同一个 actor/operation 名字空间，不能绕过已存在的键或改变其命令。

动作检查依然在执行点发生。两个玩家同 tick 的移动可先后被接受，每名玩家每 tick 最多移动一次。争夺同一份资源时只会有一个成功，另一个收到 ResourceGone。Admit 不承诺按提交前看到的位置或资产量执行，不适用于用户要求固定价格或固定对象版本的交易。此类交易继续用带明确前置条件的接口，未来再增加对象版本。

## 终局与未知结果

Applied 表示当前本地 journal 已持久化。断开、超时或 Unavailable 后保持原 operation 和 command。Lookup 只能查询认证主体自己的 operation。Found(None) 不证明在途操作不会被提交。重试相同 Admit 保持原键，成功重试返回原 revision/tick，已记录后改变 command 必须 Conflict。业务拒绝未被持久记录，仍沿用 alpha 行为，不能宣称已提供可证明的终局拒绝证书。

## 兼容与验收

该变体是未冻结 alpha 的可选扩展，旧 host 会拒绝，客户端不得静默切换到另一种写语义。原生 CLI 可显式发送 Admit。门户暂继续使用 Submit，避免改变已保存 pending 的解释和旧节点兼容边界。

验收覆盖内存原键恢复、SQLite 不同连接同时接纳、两个真实 QUIC 客户端同 tick 各自移动、资源唯一胜者、错误 operation 与伪造 actor 字段拒绝、重开后同键与不同命令的结果。还需要三机场景验证同一契约，并保留旧 Submit 的 stale 检查。

本增量不解决公平排序、复制共识、region handoff、永久去重或 4096 条操作上限，不改变全球去中心化目标。
