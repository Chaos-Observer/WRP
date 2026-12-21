# C2/1 归档接续与账户凭证

适用范围是固定见证组的 [O1-RC1](receipts.md) 历史服务。宿主预置可信创世、封存链、账户根与当前设备状态，并为每个流明确绑定允许读取的账户与复制节点。测试使用公开样例和固定授权，禁止用于实际账户。

## 请求

应用协议标识为 wrp-continuity-test/1。每次请求使用新连接或新的 QUIC 双向流。QUIC 客户端先发送两个 ASCII 字节 C2。服务器签发 32 字节随机挑战，单次应答后关闭流。帧由四字节无符号大端长度和原始字节组成，长度须为 1 至 53,248。请求上限 2,048 字节。服务端限时处理。TLS 1.3 测试双向核验证书和指纹。QUIC 测试验证服务器证书和名称，客户端由应用签名认证。

~~~text
body = [1, challenge, genesis_config, actor, [op, index]]
request = CBOR([body, Ed25519.sign(key, "WRP-C2-READ" || 0x00 || CBOR(body))])
range_actor = replica_public_key
proof_actor = [account_anchor, device_public_key, epoch, current_head]
response = CBOR(["range", first, certificate_bytes, payload_bytes])
         / CBOR(["proof", seq, receipt_bytes])
         / CBOR(["unavailable"])
~~~

每次处理须从宿主获取最新可信权限。range 需要独立复制权限，只允许从已完整关闭范围的首项开始读取。proof 需要已绑定的 I1 账户根、当前设备和最新历史。签名覆盖操作与序号。服务器错误统一返回不可用，传输层异常可直接关闭。授权不能追溯收回用户已持有的副本。服务端必须串行处理授权变更与读操作，不能接受过期身份状态。

## 恢复与个人存储

恢复端在独立数据库中按顺序暂存证书和数据行。每条证书必须通过 RC1 核验。重启后检索首个缺口，完整且相同的范围可重复提交。若已有范围损坏则丢弃该暂存任务并从新库重建，禁止直接覆盖活动库。发布前用独立可信快照重新计算所有已关闭决定、余额变化与前缀，检查目标未变化。宿主负责串行切换到验证成功的库，当前参考实现仅切换内存引用。若范围跨越关闭线，须等待完整范围关闭后才能复制。

个人库按稳定 I1 创世根隔离，以流创世配置和序号定位单项。一次事务最多导入 128 条，逐项验证签名请求和凭证，任一失败整批回滚。仅完全相同的重复记录可幂等导入。读取时重新核验。凭证库包含原始批请求，需由宿主保护本地文件。参考实现未提供静态加密、全自动密钥同步或资产确权服务。

## 复核

运行 python conformance/check_archive_sync.py 复核 IPv6 回环、TLS、持久化和账户事件。在额外安装 aioquic 1.9.3 的环境运行 python conformance/quic_continuity.py 检查 TLS 到 QUIC 的续传。两个传输使用同一封存目标。三机复核另需本地 Paramiko、两台装有 Python 3.10+ 和 cryptography 的 Linux 主机、SSH 与 SFTP。

~~~text
python conformance/ssh_archive.py kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB
~~~

仅使用可信构建的复核包和已核对的 Ed25519 主机指纹。两台主机均持有公开测试向量，恢复端的暂存库由经本机中转的两段数据构建。三机逐条核对证明并比较有序摘要。SSH 实验使用独立进程和临时目录，不需要改动防火墙。
