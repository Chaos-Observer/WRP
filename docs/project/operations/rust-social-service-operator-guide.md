# Rust 社交服务 alpha 运行说明

`wrp-social-host` 是独立运营者启动的 QUIC 服务，`wrp-social-client` 是无需官方门户的命令行客户端。二者属于实验原型。每个 host 只服务一个配置域和一份本机 SQLite journal。设备证书映射到配置指定的主体 ID，尚无生产级主体注册和恢复。群组、关注、屏蔽和消息在该服务自己的域内生效。

服务当前使用 `social-single-host/1` 与 journal schema 2。它没有节点间复制或联邦、账户恢复、动态设备撤销、多设备端到端加密、在线投递确认或公共发现。存储没有无限容量，达到当前模型预算后会拒绝写入。请仅用合成数据测试。

## TLS 身份与配置

将服务端证书和登记设备证书以 DER 保存，将服务端和设备私钥以 PKCS#8 DER 保存。服务端证书需允许 TLS server 与 client 身份，登记设备证书需通过同一 QUIC TLS 检查。每个设备证书的摘要作为 peer ID。私钥和数据库目录仅限该运营者及设备账户访问。实际证书发行和身份恢复还没有产品化工具。

Host 使用共享 Rust host 配置结构，`world` 字段在社交程序中是社交服务域。`actor` 是固定 32-byte 主体 ID。

```json
{
  "bind": "[::]:4434",
  "world": [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5],
  "database": "social.sqlite",
  "certificate": "host.cert.der",
  "private_key": "host.key.der",
  "peers": [
    { "certificate": "alice.cert.der", "actor": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1] },
    { "certificate": "bob.cert.der", "actor": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2] }
  ]
}
```

Client config uses the existing QUIC client schema. `world` must equal the service domain. Each device gets a separate client certificate and private key, and its certificate must appear in the host's static enrollment list.

```json
{
  "bind": "[::]:0",
  "server_address": "[2001:db8::10]:4434",
  "server_name": "social.example",
  "world": [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5],
  "certificate": "alice.cert.der",
  "private_key": "alice.key.der",
  "server_certificate": "host.cert.der"
}
```

`2001:db8::10` is reserved documentation space and must be replaced. Restrict UDP ingress to the intended service port and keep backups of the database and its SQLite WAL together. Use an explicit permitted private address for lab use. This is an operator-set destination, not automatic network fallback.

## Build and run

From the `WRP` Rust workspace, with Rust 1.89 or later

```powershell
cargo build -p wrp-node --bins --locked
cargo run -p wrp-node --bin wrp-social-host --locked -- C:\WRPData\social-host.json
```

The host prints a readiness JSON line. Stop it with Ctrl+C. Each host database binds permanently to its service domain at first successful service start. Existing history without that binding and schema 1 databases are rejected. The program will not create a replacement database after these checks fail. This version has no database migration command. Back up and preserve old files before changing versions.

Use the standalone client with one JSON object on stdin. The operation key is a 16-integer array and the command must carry the exact same operation key. For example, after Bob has submitted a Follow command targeting Alice, Alice can send a synthetic opaque envelope to Bob.

```json
{
  "operation": [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  "request": {
    "Submit": {
      "profile": "social-single-host/1",
      "operation": [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      "command": { "Direct": { "to": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2], "envelope_base64": "AQID" } }
    }
  }
}
```

```powershell
Get-Content -Raw C:\WRPData\alice-send.json | cargo run -p wrp-node --bin wrp-social-client --locked -- C:\WRPData\alice-client.json
```

Other request forms are `{"Lookup":{"profile":"social-single-host/1","operation":[...]}}` and `{"ReadMailbox":{"profile":"social-single-host/1","scope":"Direct","cursor":null}}`. Group scope is `{"Room":[16 integers]}`. A returned cursor must be retained exactly and passed with the same actor and scope. Positions are decimal strings to preserve all 64 bits in JavaScript clients.

On timeout, connection loss, or `Unavailable`, the result may be unknown. Preserve the exact original operation key and command. Call `Lookup` with that original key, or retry the exact same Submit. The host returns the old acceptance for an exact retry and Conflict if the key is reused with changed content. The CLI does not retry automatically. A successful acceptance indicates local journal commit, not delivery to a recipient.

## Evidence and compatibility

Local QUIC tests use IPv6 loopback and synthetic envelopes. The three-device evidence report（本地 `artifacts/three-host-world-social-20261220-rerun/verification.json`） passed on this source with Windows and ARM64 clients against an x86_64 host over private IPv4. Neither scope establishes public IPv6 reachability, independent-operator behavior, replication, global social federation or secure private messaging. No real user message or credential belongs in verification artifacts.


## 用户自有的社交浏览器伴随服务

新增 `wrp-social-companion`。配置沿用上述 Client 结构，并添加 `actor` 为宿主实际登记的 32-byte 主体。伴随进程会在每次转发前通过同一认证 QUIC 连接查询 Describe，校验主体、服务域、剖面及能力。配置不匹配时返回失败，不发送业务写入。它只监听本机数字回环地址，远端宿主地址来自本机配置，页面不能把它改成任意代理。

```powershell
wrp-social-companion.exe C:\WRPData\alice-client.json https://portal.example
```

将命令中的门户来源换成实际精确来源。开发时可用 `http://127.0.0.1:4173`，远端来源必须 HTTPS。启动输出中的 address 与 capability 仅供本人交互输入，禁止捕获到日志、URL、截图或问题反馈。能力 30 分钟失效。打开门户的社区或消息页，输入 address 对应的 `http://127.0.0.1:端口` 与 capability。浏览器使用本地 HTTP 的这一跳不改变 Rust 进程连接远端 IPv6 QUIC 的配置。

页面提供本人关系、群角色、同意、邀请、成员管理、分页邮箱和原键恢复。当前只发送固定合成测试信封，没有真实私信输入、端到端加密和送达回执。Base64 编码不保护消息，宿主可以读取字节。请勿通过此实验服务传输真实私密内容。达到有限操作或队列预算会拒绝新写入，尚无长期保留或裁剪能力。

HTTP `/session` 返回 `wrp-social-companion/1`、认证取得的 description 与剩余会话秒数。POST `/request` 使用与原生客户端相同的 operation/request 包装，返回 SocialReply，服务 profile 已由伴随进程检查。未知结果保留原键，查询 Found(false) 仍保留待定请求。浏览器待定命令保存在 sessionStorage，按域和主体绑定，里面没有会话能力。邮箱页与内容只保留在当前组件内存，切换范围或重新授权读取时清空旧页。

新增只读请求包括 `Describe`、`Relationship` 和 `RoomRole`，均携带 `profile`。主体从 TLS enrollment 推导，禁止调用者额外传 actor。Relationship 仅返回本人对 target 的 following 和 blocked。RoomRole 只返回本人 Owner、Member 或 Invited，无资格与不存在统一 Forbidden。接口不列出其他人的关系或成员。

社交浏览器专项只证明单宿主 alpha。独立原生客户端可以在门户页面退出后查询，既有复制世界能力不表示社交已复制。完整版本与退出码见社交接入组合验证（本地 `artifacts/alpha-social-browser-final-20261221/verification.json`）。

## Explicit world replica routing increment

See [checked world-client routing](../runtime/rust-world-client-routing.md) for the optional pinned replica list, actor and policy checks, read-only quorum probes, and original-key recovery. Social services reject this world-only option. It supplies no account recovery, social replication or public-network acceptance. A business request is sent once per call, including when its acknowledgement is lost.
