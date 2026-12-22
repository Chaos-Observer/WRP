# 心跳期限与旧任期隔离

适用于固定三见证的 W1 与 O1 直连实验。主节点发出有签名的心跳，备用节点使用本机单调时钟。应用先验证签名、组配置和当前证书，再交给 [HeartbeatWindow](../../wrp/liveness.py) 处理计数。每个任期独立维护窗口。窗口只决定何时允许尝试接管，所有写入仍须获得 W1 多数证书。

1. 窗口建立时设置绝对截止时间。仅同任期严格递增的正整数计数可以在截止前续期。过期心跳、重复计数、过期任期和非整数不得延长窗口。检测到时钟回退须报告错误。
2. 每次读取长度、正文片段和处理完整帧时都核对剩余时间。投票和普通字节不能重置期限。完整消息的长度上限为 65,536 字节。上一帧尚未完成时丢弃旧连接，重新握手才能恢复消息边界。
3. 失去心跳或遇到连接关闭后，等到窗口到期才尝试新任期。第一次准备时故意丢失另一见证的回复，验证单独的投票者无法继续。恢复通信后递增任期，验证并接纳历史。原节点恢复时旧任期请求必须被拒绝。
4. 实验中的 silent 保留原 TLS 连接并在已知帧边界上恢复已暂停的客户端。partial 注入长度 120 的正文，仅送出 1 字节，然后重连。exit 在多数接受第二笔消费后强制结束主进程。

~~~text
python conformance/scenarios/check_liveness.py
python conformance/check_direct.py
python conformance/ssh_direct.py kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB evidence.json silent
node conformance/node/audit_direct.mjs evidence.json expectedRoot
~~~

三机参数见 [C2](archive-sync.md)。实验使用 1.6 秒期限、三次初始心跳和固定业务。该期限未按公网延迟调优。故障注入发生在已确认的投票之后。任意时刻的断连、备用进程重启、管理机离线与成员变更仍需验证。状态重建针对该固定轨迹，核验者必须独立获得可信终态根。
