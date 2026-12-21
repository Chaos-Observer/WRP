# 三机静默接管实测

[规约](../v0.6/liveness.md) · [证书和事件](../../artifacts/resilience/certificates.json) · [回归日志](../../artifacts/resilience/regression.log) · [源包](../../artifacts/resilience/wrp-recovery-v0.6-lab.zip)

原写入进程保持 TLS 连接并暂停心跳。备用节点在检测到超时后尝试接管，另一台见证故意丢失首次回复。备用节点重新取得多数并确认新消费后，原进程通过同一条 TLS 连接重发旧任期请求，见证拒绝该请求。三方重新签名，重放状态完全一致。

| 距最后一次心跳 | 备用节点事件 |
| --- | --- |
| 1,600 ms | 心跳截止 |
| 1,621 ms | 首次未取得多数 |
| 1,692 ms | 接纳两项历史，余额 68 |
| 1,893 ms | 完成新消费，余额 62 |
| 1,909 ms | 原连接旧任期请求被拒绝 |
| 2,081 ms | 三方状态一致 |

Windows 和两台 Linux 设备使用私有 IPv4 双向 TLS。Windows 的管理程序保持连接。时间是本次观测，未按公网条件调优。半条消息停顿和主进程退出在本机 IPv6 回环复核。实验使用固定成员、指定故障时刻和一次接管。

独立审计从七条签名操作重建完整快照，核对三份报告并拒绝三份相同的错误快照。以下根来自当次运行，新实验每次生成新密钥。

~~~text
node conformance/audit_direct.mjs artifacts/resilience/certificates.json 0250c64832716891c4b0c297324e2bf38610d6fc93bb4ec089156f3bc27c98bd
~~~

本轮按 tools/verify.py 的任务列表并行运行 69 项检查。解压包单独核对清单和心跳故障场景。Python wheel 在隔离环境中检查安装、接口与文件内容。
