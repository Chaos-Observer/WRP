# 两台存活节点直接接管的三机实验

签名证书与节点事件（本地 `artifacts/direct/certificates.json`） · 可复核源包（本地 `artifacts/direct/wrp-recovery-v0.6-lab.zip`） · 独立审计（本地 `artifacts/direct/audit.log`）

Windows 上的写入进程和 Linux 甲确认第二笔消费后，写入进程在发布回复前强制退出。Linux 甲与 Linux 乙通过私有 IPv4 直接建立双向 TLS 1.3 连接。Windows 启动器保留 SSH 管理连接，等待两台设备报告进展，不转发投票，不决定任期，不提交接管后的业务。实验结束时启动器清理远端临时目录。

| 距甲观察到原连接断开的时间 | 事件 |
| ---: | --- |
| 1,406 ms | 达到相对末次心跳的 1.6 秒等待期限 |
| 1,438 ms | 乙持久化承诺后按测试安排断开连接，甲未取得多数回复 |
| 1,500 ms | 乙重连，双方在任期 4 接纳两条历史，余额 68 |
| 1,506 ms | 甲验证乙签发的后续操作批次 |
| 1,531 ms | 重试第二笔操作，余额仍为 68 |
| 1,605 ms | 冲突和超额请求均未扣款，新消费 6 单位后余额 62 |
| 2,123 ms | 旧写入者以见证身份重启，旧请求被拒绝 |
| 2,317 ms | 任期 6 的三方签名完成，三份持久化日志重放结果一致 |

甲使用自己的单调时钟记录以上事件。时长仅代表这次演练。脚本在两台设备继续处理新请求后启动原见证。测试覆盖连接断开，未覆盖连接保持打开但长期静默时的自动接管。Windows 管理进程和 SSH 会话未退出，整机断电、任意成员替换和公网连接仍需验证。

## 核验范围

[节点程序](../../../conformance/direct_node.py)按固定实验角色使用临时证书、对端证书指纹和应用协议 wrp-direct-test/1。帧为四字节大端长度加确定性 CBOR，正文上限 65,536 字节。每个见证在本机生成并保存投票密钥和 SQLite 日志，乙同时持有实验代理密钥。

新批次签名覆盖组配置、任期 4 的接管证书、32 字节随机挑战和后续三条操作。最后一笔扣款由乙在核验接管证书后生成。签名证明批次与证书的绑定，生成时序另由代码和实验记录支持。Node.js 重放操作并检查九份证书、二十个见证签名和批次签名。日志和证书不单独证明物理拓扑。

~~~text
node conformance/node/audit_direct.mjs artifacts/direct/certificates.json 9d35a749c6a2659ba71311fb60ab21e38874c579f39165dc1afd8c67b1de12f6
python conformance/check_direct.py
python conformance/ssh_direct.py artifacts/direct/wrp-recovery-v0.6-lab.zip user@hostA SHA256:pinA user@hostB SHA256:pinB new-result.json
~~~

三机使用两台授权 Linux 主机和已核对的主机指纹。甲须允许另外两端访问其短时监听的 TCP 端口。依赖和 SSH 环境见 [C2](../../v0.6/archive-sync.md)。本地复核使用 IPv6 回环。新实验每次生成不同密钥和历史根。本轮复核压缩包清单、源文件、直连场景和真实三机证据，未重跑全部仓库测试。
