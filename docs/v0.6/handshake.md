# H1 双向签名握手（v0.6 实验草案）

H1 让两个已经有可信对端记录的实现，在执行命令前确定同一个世界配置、消息剖面、特性集合和帧上限。成功仅表示协商一致。读取库存、代表个人执行任务或提交变更还要逐次授权。

## 提议与选择

双方先按可信配置筛出本机允许的剖面和要求的特性。所有 map 都是闭集，缺字段和多字段均拒绝。ID 为 1 至 128 个 ASCII 可见字符（0x21 至 0x7e），区分大小写。集合用去重且按 ASCII 升序的数组表达。

| offer 字段 | 类型与限制 | 选择规则 |
| --- | --- | --- |
| world | ID | 与本地世界完全相同 |
| config | 32 字节串 | 本地固定的世界配置 SHA-256 摘要，必须相同 |
| profiles | 1 至 16 个互异完整剖面 ID，按偏好排序 | 遍历发起方列表，取响应方也接受的第一项 |
| features | 0 至 64 个特性 ID 的集合 | 取交集 |
| required | features 的子集 | 双方要求的并集必须包含在交集中 |
| max_frame | 1024 至 65536 的整数，单位为字节 | 取较小值，约束握手后的控制帧载荷 |

选择结果 choice 只含 profile、features、max_frame。所有特性必须对本端列出的每种剖面都有相同的含义。无法满足该条件时缩小列表。禁止把已弃用的算法或低于本地要求的配置列为备选。ID 不参与版本大小推断。相同输入的结果与节点地址、延迟和路径无关。

样例中两端偏好相反。发起方优先选择 wrp-core-v0.6-test，响应方接受该剖面。双方分别要求 inventory 和 history，交集保留两者，单方可选的 optional 被忽略。帧上限从 65536 与 8192 取 8192。test-alt 只用于验证选择顺序，没有对应的业务实现。

## 帧与状态转换

连接固定使用 [核心第 3 至 5 节](core-profile.md)的确定性 CBOR、Ed25519 和包络。主版本为 0，握手剖面固定为 wrp-hello-v0.6-test-1。三帧的签名都绑定各自的主体、签名密钥 ID、对端受众和有效期。时间为 Unix 毫秒，验证时要求 0 ≤ issued_at ≤ now < expires_at ≤ issued_at + 60000。双方验证此前保留的帧在本地完成时仍有效。

H 为对完整已签名帧的 CBOR 字节取 SHA-256，结果是 32 字节串，不含传输长度。hex 为无前缀小写十六进制。两个 nonce 都是每次连接独立生成的 32 字节安全随机数，不得相等。仅固定向量使用确定值。

| 顺序与方向 | message_type | message_id | body 的全部字段 |
| --- | --- | --- | --- |
| 1 发起方 → 响应方 | Hello | hex(nonce A) | offer、nonce A（键名 nonce） |
| 2 响应方 → 发起方 | Select | hex(nonce B) | offer、nonce B（键名 nonce）、choice、hello_hash = H(Hello)、correlation_id = Hello 的 message_id |
| 3 发起方 → 响应方 | Finish | hex(H(Select)) | select_hash = H(Select)、correlation_id = Select 的 message_id |

响应方验证 Hello 后计算选择并签署 Select。发起方使用这条连接自己发送的 Hello 核对关联、哈希与对端签名，重新计算 choice 并逐字节比较，成功才签署 Finish。响应方只用当前连接保留的 Hello 和 Select 核验 Finish，成功后才允许进入下一阶段。每个阶段只消费一次。Finish 送达前断线，发起方不能推断对方已接受。重连必须重新生成挑战并放弃旧状态。

本地判定依次检查帧长和编码、包络结构、已配置的角色与密钥、时间与签名、字段与关联、世界配置和能力。结构或限制错误为 MALFORMED，身份、签名、时间、挑战或关联失败为 UNAUTHENTICATED，世界或配置不一致为 STALE_VERSION，缺少共同剖面、必需特性或选择错误为 UNSUPPORTED。失败即关闭，不发送内部原因，不自动切换低版本。映射到标准错误供本地诊断。

## 复核与边界

- [公开向量](../../specs/v0.6/handshake-1.json)中 config、nonce 和带 hex 后缀的值用十六进制展示。向量含完整帧、签名输入、body、摘要、公钥和签名。使用公开测试种子 00 至 1f 和 20 至 3f，禁止用于实际服务。
- 运行 `python conformance/check_handshake.py --vectors`，核对 Python 与 Node.js 的字节和拒绝行为。只有有意修订样例时才用 `--generate` 重写向量。
- 运行 `python conformance/check_handshake.py`，另在 ::1 以 TLS 1.3 双向临时证书、固定证书指纹和 ALPN wrp-h1-test/1 建立连接。每帧前置 4 字节大端长度，握手帧限 1 至 65536 字节。Node.js 发起，Python 响应，验证结束后关闭。[工坊会话实验](craft-session.md)另验握手后的单次制作与回执。
- [框架接口](../../wrp/negotiation.py)只处理提议与选择。[签名适配器](../../conformance/handshake.py)使用固定实验身份，调用方负责保管本连接的原始帧并限制顺序。离线重验整套历史帧无法证明新连接的活性。

仍需验证实际身份的密钥轮换与撤销、传输通道绑定、多请求业务流与 Delta、跨运营者网络及 QUIC 适配。当前握手不提供配置发现、授权凭证或全局重放缓存。
