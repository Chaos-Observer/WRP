# M1 单席见证替换实验

固定三见证的 O1 资源流可以在一次停写窗口中更换一名见证。新旧配置各自使用两票多数。宿主必须固定初始计划、成员、公钥、写入者、区域和配置来源。沿用 [W1](witness.md) 的可信持久化与诚实节点假设。对同一见证禁止克隆、重置或回滚日志，所有旧组投票必须经过 RetiringWitness。

1. 所有者检查新成员身份并签署替换请求。组内保持区域、业务作用域、写入者和其余两席不变。旧组多数证书绑定完整旧历史。每台见证在确认替换前重放历史，核对申请中的状态摘要。
2. 见证在与普通投票共用的 SQLite 写事务中比较承诺任期、接受任期和完整历史。三者与请求一致才能固定后继配置。提交后才签发停写回执。数据库重新打开后仅允许相同目标重取回执，所有准备与写入一律拒绝。
3. 新成员验证所有者签名和至少两份不同旧见证的停写回执，重建旧组最终状态。新组每次受理投票时重新核验交接凭证，对旧前缀与新日志拼接后重放。新组自行取得多数，旧组的一份孤立签名无法改变已交接状态。
4. 交接中断时重发原请求。若已停写的成员不可恢复、所有者签发冲突请求或其他见证已经推进，可能需要人工恢复，禁止无凭证强行启动新组。

~~~text
group0 = H("WRP-M1-ORIGIN" || 0x00 || W1_group_id)
body = [1,group0,term,history_length,history_root,H(snapshot),successor_fields]
packet = CBOR([old_certificate_bytes,body,owner_signature])
bridge = CBOR([packet_bytes,[[old_public_key,retirement_signature],...]])
group1 = H("WRP-M1-NEXT" || 0x00 || CBOR(body))
~~~

H 为 SHA-256。两类 Ed25519 签名分别对 ASCII 域 WRP-M1-OWNER 或 WRP-M1-RETIRED、零字节与规范 CBOR(body) 的拼接签名。新配置由目标成员和具体切换点共同决定。信任依据必须从独立渠道固定。

检查与复核使用以下命令。远端环境见 [C2](archive-sync.md)，另需本机 Paramiko 和已核验的 SSH 主机指纹。

~~~text
python conformance/check_membership.py
python conformance/ssh_membership.py kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB output.json
node conformance/node/audit_membership.mjs output.json expectedRoot
~~~

本实验每个配置沿用 W1 日志边界，演示一次交接。保留旧历史和新日志，尚未与分段回收、动态扩缩容或长期自动发现集成。授权来自实验所有者，未实现社区治理。
