# Rust 世界时钟持久化调整

## 目标和边界

世界当前每 100 ms 推进逻辑时钟。schema 2 将 tick 同时编码到完整 postcard 世界快照和 SQLite tick 列，任何空闲 tick 都重写包含全部操作键的 BLOB。操作总数的 4096 上限和全量重放仍是持续运行阻塞。本调整仅消除空闲 tick 在应用层的完整快照重新编码与更新，不扩大写入预算，不声称已实现归档、共识或持续运行。

## schema 3

保持现有 world_state 列结构和 postcard 世界值布局，改变已明确版本的存储语义。SQLite tick 是最新已提交逻辑时钟，BLOB 内 tick 是最近一次业务状态保存时的时钟。前者必须大于或等于后者。BLOB 从创世完整重放和语义核验后，才能把内存时钟前推到 SQLite tick。回退时钟、负数、非整数、溢出和损坏历史均拒绝。

纯 tick 更新只修改 SQLite tick 列。业务提交仍保存完整世界和最新时钟，并在同一事务内重读完整状态，确认与候选状态一致后才提交。纯 tick 同样验证事务中的最终状态。这不会处理运营者将完整一致的旧数据库替换为新数据库的回滚风险。

## 升级与回退

普通 open 只接受 schema 3，不自动修改旧版本。独立 operator 动作 migrate-schema-2 在 SQLite immediate 事务中验证原 schema 2 的 application_id、表结构、唯一行、元数据、规范 postcard 字节、tick 完全一致与整个世界历史，然后仅更新该行 schema_version 和 user_version 为 3。原 postcard BLOB 字节和已有操作键保持不变。失败回滚，未知版本与 schema 1 保留原样并拒绝。升级前由运营者保存一致性备份。旧程序拒绝 schema 3，不支持原地降级。

## 验收

- 空闲 tick 前后 BLOB 完全相同，SQL clock 前进，重开后得到最新 tick。
- tick 后首次业务写入会保存新 tick，原键重试仍得到原决定。
- schema 2 显式升级保留字节、状态和原键，普通 open 保持旧库。
- 损坏源库升级失败且 user_version 与 BLOB 原样保留。
- SQL clock 倒退、非法类型、超过 i64 范围与更新失败拒绝。
- 同一事务的触发器改写必须阻止 Applied 或 tick 成功返回。
- 保留已有并发写入与进程异常退出测试，Rust/Web 整体回归继续通过。

## 后续依赖

长期运行仍需命令日志与快照分离、有界恢复成本、长期原键语义、磁盘和备份演练，以及复制权威。此调整不删除历史或迁移用户真实资产，不修改网络协议剖面。
