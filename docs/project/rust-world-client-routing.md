# 世界客户端主体核对与已登记副本选择

## 范围与信任

用户显式固定 world、actor、授权配置摘要及有限副本端点。官方门户不提供权威目录。每条候选路径分别固定证书，不接受网络回复提供的新地址，不扩展信任根。不实现公网发现、NAT、中继、在线换证或跨信任域路由。

## 主体绑定

World Describe 增加认证连接推导的 actor。单宿主授权配置摘要为 null，复制宿主公布已持久固定的摘要。每次伴随转发在同一 TLS 连接先 Describe，核对 world、actor、剖面与摘要，再发业务请求。直接调用 POST 不得跳过核对。错误配置拒绝且不产生业务副作用。

## 有界副本选择

保留原单端点配置。新增可选 replica_group，其中包含预期 enrollment_policy 及至多七个额外端点，每个端点具有 address、server_name 和 certificate。primary 与 alternates 合并后拒绝重复地址，最多八条路径。同一 voter 可以登记 IPv6 与 IPv4 路径并固定同一证书，路径数量不改变 Raft 成员或 quorum。每条目标必须是非零端口的单播地址，并与一个显式本机 UDP bind 使用同一地址族。可选 alternate_bind 提供另一地址族，必须与主 bind 不同。主 server_address 与主 bind 保持同族。配置 replica_group 表示要求对应复制剖面。社交和北岭使用自己的显式 host_profile，禁止借用世界剖面。

有 IPv6 候选时，IPv6 只读探测立即开始，IPv4 候选延迟 250 毫秒开始。IPv4-only 配置没有额外延迟。每条路径探测预算四秒，包含回退延迟的整个调用仍受十二秒预算限制。显式本机套接字选择不依赖系统 IPv4-mapped IPv6 行为。TLS 后核对 Describe 的 actor、world、trusted CFT profile、已知 policy，再请求一次 quorum Snapshot。首条成功的路径可被选用，其他探测关闭连接。Snapshot 只作为接入资格提示，真正业务仍由服务端执行自己的多数派屏障或 client_write。领导变化时服务端可以返回 Unavailable。

业务请求只发送一次。提交后超时、连接中断或 Unavailable 一律保留未知结果，不透明地在其他节点重发写入。调用者随后显式以原键 Lookup，或使用完全相同的原命令重试。探测不写入业务。每次新的显式请求重新探测，因此领导退出后无需修改门户或配置即可选择剩余多数派。

## 故障与验收

真实三个独立进程覆盖初始主、停止主、替代主原键查询、显式重试、少数派无确认和 retained DB restart。错误 actor、policy、certificate、world、single-host profile 均不得转发业务。测试故意丢弃首个成功确认并观察原键重放，不能用自动新键掩盖。浏览器伴随进程与开启 replica_group 的独立 CLI 使用同一客户端实现，并保留旧单宿主及社交回归。未开启 replica_group 的原生 CLI 保持原始单端点收发行为，允许直接观察服务器拒绝结果。三机与公网验收独立记录。

## 版本约束

Describe 新字段为 alpha 必需字段。旧版严格解码器可能拒绝新描述，新客户端拒绝缺少主体的旧描述，不默认补充身份。复制 RPC 保持 /2，业务请求与持久世界格式保持原样。静态描述不单独证明 quorum 健康，不赋予 BFT 能力。

## 运行配置示例

以下地址属于文档保留范围，不能用作真实节点。摘要也只是结构示例，必须使用目标副本组实际公布并经操作者核对的 32 字节授权摘要。证书和私钥文件相对本配置解析，勿上传到门户。

```json
{
  "actor": [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],
  "bind": "[::]:0",
  "world": [9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9],
  "certificate": "device.cert.der",
  "private_key": "device.key.der",
  "server_address": "[2001:db8:100::1]:7443",
  "server_name": "voter-one.example",
  "server_certificate": "voter-one.cert.der",
  "replica_group": {
    "enrollment_policy": [7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7],
    "alternates": [
      {"server_address":"[2001:db8:100::2]:7443","server_name":"voter-two.example","server_certificate":"voter-two.cert.der"},
      {"server_address":"[2001:db8:100::3]:7443","server_name":"voter-three.example","server_certificate":"voter-three.cert.der"}
    ]
  }
}
```

独立原生客户端和世界浏览器伴随进程使用同一份私有配置。

```powershell
Get-Content -LiteralPath .\request.json -Raw | .\wrp-world-client.exe .\client.json
.\wrp-browser-companion.exe .\client.json https://portal.example
```

伴随进程的 HTTP 仍只监听本机数字 loopback，并把短期口令交给操作者。这个浏览器到本机的桥接地址不会替代配置里的全球 QUIC 地址。文档示例没有建立公网可达证据。社交和北岭各自使用独立剖面、策略和证书。

## 已知限制

每个调用都对已登记列表进行有界并行探测，带来额外 TLS、Describe 和 quorum Snapshot 成本。没有连接池、最近成功节点缓存或容量测量，不能把此正确性增量描述为高并发或低时延优化。四秒探测预算在拥塞和长距离路径上可能产生保守的 Unavailable，客户端不得为改善可用性跳过校验或读取少数派本地状态。

启动时使用自动分配端口的节点在完整进程重启后可能更换端口。操作者需重新核对路径并更新配置，或运行固定监听端口。运行中主节点退出的验收使用同一份配置和同一伴随进程。尚无签名端点发现、DNS 名称到地址解析、NAT、中继、多运营者、在线成员变更或移动切网验收。

本轮没有修改业务写入编码、SQLite 世界状态编码或复制 RPC /2。Describe 新增 actor 与 enrollment_policy 必需字段属于 alpha 合约变更，缺少字段的旧端点被检查客户端拒绝。旧严格描述解码器也可能拒绝新回复，不能以包版本号相同推断互通。

## 证据入口

[整栈本地组合](../../artifacts/alpha-world-routing-v1-20261221/verification.json)与[三物理副本](../../artifacts/three-physical-replicas-routing-v1-20261221/verification.json)分别记录实际结果及源码摘要。首次浏览器 fixture 交接失败保存在[独立记录](../../artifacts/world-routing-browser-first-attempt-20261221/failure.json)，没有作为通过结果覆盖。最终结论以报告实际字段为准。

## 运行额度与业务决定

节点请求槽耗尽返回 Unavailable，不能返回会使客户端清除原操作的业务拒绝。相同键的前一尝试可能已被接受，当前节点尚未查询其历史。世界单宿主、复制宿主与社交服务采用同一未知结果语义。状态机实际完成裁决后产生的容量拒绝仍使用各自业务契约。专项分别占满世界和社交请求槽，验证未接受操作不落库、已接受原键不会被拒绝、释放额度后可恢复原决定。

## 双地址族增量的兼容与证据范围

客户端 JSON 新增可选 alternate_bind。旧配置仍可使用单地址族。旧版严格配置解析器会拒绝该新字段，因此启用双地址族前需升级客户端。服务端 wire、复制 RPC 和持久应用编码没有因本次路由变更而改变。两个本机套接字使用同一设备凭据和显式信任根。原生 CLI 完成后关闭并等待两个 endpoint，长期伴随随进程释放套接字。

本地 QUIC 专项覆盖 IPv6 路径不可用后 IPv4 回退、每路径证书拒绝、未配置另一地址族时拒绝、丢确认只发送一次及完全相同原命令重试。配置专项分别核对世界、社交和北岭。三机 runner 给第一个测试主体配置无 QUIC 服务的本地 IPv6 候选，回退到已固定证书的物理 IPv4 节点，并继续完成三种服务的换主、隔离和保留数据库重启。是否通过须检查对应新报告。该场景验证跨机回退，未建立公网 IPv6 或 IPv6 复制网络证据。

当前没有 DNS、动态端点发现、NAT 穿透、中继、运行中更新路径或 IPv4/IPv6 复制 voter 混合地址族。250 毫秒是可调优前的固定 alpha 策略，尚无全球延迟实测。广播、组播与 LAN 发现也未实现。
