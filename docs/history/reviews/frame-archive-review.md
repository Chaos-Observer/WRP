# FS1-R1 完整归档与跨段追赶实测

后续的 [FS1-R2 规约](../../v0.6/frame-retention.md)增加安装和清理前的双归档复核。故障恢复实测与独立复核包（本地 `artifacts/frame-retention/review.md`）记录新增场景。本页复核包仍对应 FS1-R1。

[规约](../../v0.6/frame-archive.md) · [实现](../../../conformance/frame_archive.py) · [实验驱动](../../../conformance/recovery/check_frame_archive.py) · 证据（本地 `artifacts/frame-archive/evidence.json`） · 复核包（本地 `artifacts/frame-archive/wrp-recovery-v0.6-lab.zip`）

旧段的操作号上界只能阻止重复执行。此次实验把完整封存证书和起始快照保存在独立归档中，可依据原始签名指令重放并查证历史结果。即使投票见证清理了旧段业务记录，归档仍可供落后的订阅端逐段追赶。

| 场景 | 实验观察 |
| --- | --- |
| 封存提交前强制退出 | 三个封存点各注入一次归档进程退出，重新打开均保留原活动位置。重试成功后才允许实验中的见证清理 |
| 提交成功、调用者未收到结果 | 重开后重复发布同一证书无新增记录，旧段冲突内容拒绝 |
| 同一应答并发到达 | 五个读取线程仅一个推进，其余四个放弃旧基线 |
| 第二段缺失、快照损坏或投票签名损坏 | 读取端保留第一段结尾，恢复正确内容后可继续 |
| 历史裁决核对 | 源端和重新启动的订阅端各查证十二条操作，包含被拒、撤权、额度耗尽、双方命中和失活 |
| 平台分批读取 | 页数限制分别为 1、2、4，累计位置依次为 2、8、10。第一次之后重启并验证错误对端摘要不会改变位置 |

独立 Node.js 核验覆盖 11 次发布、11 组游标及对应后缀、3 个后继配置和最终活动段。11 组响应体合计 8027 字节，仅计固定轨迹的编码结果。端到端传输实验使用本机 IPv6 回环与双向 TLS 1.3。无跨机带宽或长期可用性结论。

~~~text
node conformance/node/audit_frame_stream.mjs artifacts/frame-archive/evidence.json cb0141294b68c06bc24f098e1dba254d805a87cf78865fa3f6070deae8e80bd1
node conformance/node/audit_frame_archive.mjs artifacts/frame-archive/evidence.json cb0141294b68c06bc24f098e1dba254d805a87cf78865fa3f6070deae8e80bd1
~~~

场景日志（本地 `artifacts/frame-archive/scenario.log`） · 本地回归（本地 `artifacts/frame-archive/regression.log`） · 离线复核（本地 `artifacts/frame-archive/offline.log`） · 平台联调（本地 `artifacts/frame-archive/platform.log`） · 构建摘要（本地 `artifacts/frame-archive/build.log`）

**当前边界**　清理前归档由实验驱动安排，通用 W2 安装入口仍可独立调用。归档库按完整历史增长，未建立多副本耐久性、自动修复或个人可见范围。下一步优先把归档确认接入生产者的清理流程，并验证第二个归档节点故障后仍能恢复历史。现有浏览器实时观察页继续使用 F2-R1。
