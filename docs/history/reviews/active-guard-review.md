# W3-G1 活动投票保护评审

[规约](../../v0.6/active-guard.md)补充同一封存位置内的承诺与接受历史保护。[框架](../../../wrp/active_guard.py)在一次 SQLite 多文件事务内更新活动日志与独立保护记录。[适配器](../../../conformance/active_guard_wire.py)将它接入 W3 的启动、投票、分段安装、候选保留及容量预留流程。归档和保护记录的跨段切换仍然分步提交。

## 可复核结果

| 实验 | 实际观察 |
| --- | --- |
| 单文件回退 | 只还原旧承诺、较短的已接受历史或同一段的旧保护记录都被拒绝。相同任期与相同条数的不同历史也无法通过 |
| 两份日志共用一份保护记录 | 两个线程同时写入不同内容，只有一个提交。失败副本不能再用旧历史承诺更高任期 |
| 离线重建 | 错误条数、不同内容、过期位置与已有路径均拒绝。匹配历史重建后保留原承诺，新任期能取回原内容 |
| 进程中断 | 承诺与追加各四次，在写日志后、写保护记录后、事务提交后和响应生成后强制退出。安装四次，在写封存链后、写保护记录后、提交后和操作返回后强制退出 |
| 连续运行 | 重跑 R1 的 32 次封存和 33 条业务决定，包含丢失两份回执的多数接管及少数候选替换。重跑 C1 三任期场景，签名轨迹与原向量逐项一致 |
| 跨语言核对 | Node.js 以只读方式打开 Python 生成的两份静止文件，复算 W1 历史根，识别旧副本、错误成员和不同内容。最大承诺任期 9,223,372,036,854,775,807 完整保留，读取前后文件哈希一致 |

运行 `python conformance/recovery/check_active_guard.py` 和 `python conformance/scenarios/check_guard_audit.py` 可独立复核。详见[故障检查](../../../conformance/recovery/check_active_guard.py)、[只读工具](../../../conformance/node/audit_active.mjs)和[跨语言检查](../../../conformance/scenarios/check_guard_audit.py)。运行 `python tools/verify.py` 执行全量回归。

## 交付与范围

离线包（本地 `artifacts/w3-guard/wrp-recovery-v0.6-lab.zip`）包含 69 个文件和 16 项复核。两次构建哈希一致，临时目录解压后运行 verify.py 通过。Python wheel（本地 `artifacts/w3-guard/wrp_workshop-0.1.0a1-py3-none-any.whl`）经隔离安装。签名适配器、只读核对工具及测试向量在离线源码包中。参见验证摘要（本地 `artifacts/w3-guard/evidence.json`）、最终全量日志（本地 `artifacts/w3-guard/final-suite.log`）、专项日志（本地 `artifacts/w3-guard/focused.log`）、离线日志（本地 `artifacts/w3-guard/offline.log`）、安装日志（本地 `artifacts/w3-guard/wheel.log`）及文件摘要（本地 `artifacts/w3-guard/SHA256SUMS`）。

单机本地文件验证覆盖故障恢复和固定诚实成员模型。日志和保护库需要共同支持 SQLite 多文件原子提交。部署方必须另行保证保护记录的新鲜度。共同回退、密钥克隆、真实断电、硬件单调源、多机保护存储及公网 QUIC 不在证据范围内。没有启用旧存储自动迁移。

[有序请求历史压缩](../../../experiments/ordered-replay/README.md)是另一项独立研究，提供独立复核包（本地 `artifacts/ordered-replay/ordered-replay-lab.zip`）、枚举结果（本地 `artifacts/ordered-replay/model.json`）和数据库日志（本地 `artifacts/ordered-replay/sqlite.log`）。它不属于 G1 离线包，也未改变现有 W3 数据表。
