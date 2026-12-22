# WRP 零配置全球互联设计 v1

状态：`specified`（设计基线已冻结，2026-12-21 修订；预发布多机互联验证见 §17，常驻部署与第二台机器接入见 §18，记录持久化/STUN/TURN 治理增量见 §19）。冻结范围：不变量、自动选路、§6.1 控制消息与记录范围、§7 中继规则、§9 验收矩阵与 §12 已定决策。已落地结构记录、Rust/Python 引导与中继服务、签名发布与信任锚、真实 WRP QUIC 经中继隧道和单机多进程/局域网地址的多机验证脚本（见第 13、15、17 节）；标准 TURN 适配已接入（`turn` crate、RFC 8656 长期凭证、`wrp-zeroconf turn-server` CLI 与发现 `turn` 回退，真实 world host/client 端到端测试通过）；MASQUE/CONNECT-UDP、公网原生 IPv6（N2）、多运营者与独立物理机证据尚未完成。本文细化 [全球 P2P 网络 v1 草案](global-p2p-network-v1.md) 的 N3/N4 阶段以及 [全球网络与部署设计](release-design/global-deployment.md) §1、§6，回答一个产品问题：**普通用户不做任何网络配置（不碰路由器、不开端口、不配 IPv6、不买 VPS）时，WRP 节点和客户端如何接入全球网络。**

本文不修改 N1/N2/N5/N6 的定义，不替代公网 IPv6 直连验收证据，也不把候选设计升级为已发布标准。

## 1. 目标与非目标

目标：

1. 用户安装并打开客户端即可使用；唯一需要用户参与的动作是接受域邀请（链接/二维码）或选择公开入口。
2. 所有取址、打洞、中继、重连、超时恢复都由客户端和网络层自动完成，用户无需理解 IP、端口、NAT、IPv6、证书或中继。
3. 默认路径为 `auto`：可用时优先直连（IPv6 → IPv4 → 获准近端），直连不可行时自动经认证中继。
4. 路径变化不改变业务语义：`node_id`、enrollment、域成员资格、操作键和已接受业务状态不因路径改变而改变。

非目标：

- 不承诺所有 NAT 都能打洞；对称 NAT、移动网络策略和 UDP 全阻断必须保留中继或明示不可连。
- 不消除中继的带宽成本、延迟或元数据可见性。
- 零配置中继路径不构成 N2 公网直连证据；证据仍按 [global-deployment.md](release-design/global-deployment.md) §3 和 `validation.md` 分级记录。
- 不把引导服务、目录或中继变成账户、资产或世界状态的权威。

## 2. 必须保持的不变量

| 编号 | 不变量 |
| --- | --- |
| Z-1 | 端到端身份认证先于任何业务数据：中继和引导服务不终止应用层认证，业务信封端到端绑定。 |
| Z-2 | 业务命令只发一次并使用原操作键；超时为 `unknown`，路径切换后只做原键查询或按原字节重试。 |
| Z-3 | 地址与路径是可变记录，不是身份；换网、换地址、换中继不改变 `node_id`、成员资格、epoch 或操作键。 |
| Z-4 | 默认出站：节点无需公网入站监听即可接受业务；入站路径由已建立的出站连接或中继会话承载。 |
| Z-5 | 引导服务、发现源、中继均不授予业务权限；接入域仍需域 admission（证书、账户 epoch、成员策略）。 |
| Z-6 | 路径降级不得静默取消端点认证、修改应用 profile 或加密要求；无法连通时明示失败。 |
| Z-7 | 所有外部输入先验大小、条数、时长、CPU 和队列预算；拒绝私网、回环、链路本地、ULA、云元数据地址作为公网候选。 |
| Z-8 | 用户界面与日志能区分直连/中继、已提交/未知；视觉上的顺畅不得暗示操作已提交。 |

## 3. 角色与信任分离

| 角色 | 职责 | 不是 |
| --- | --- | --- |
| 节点 / 客户端（`wrp-node`、companion、浏览器） | 生成并保管节点身份；收集候选；只读探测；端到端认证；业务单次发送 | 不能信任中继转交的候选而未验证 |
| 引导与协调服务（rendezvous） | 返回签名节点记录；转发有界信令；可选 STUN 映射探测 | 不持业务状态；不授予域权限；不可信来源也只是候选 |
| 中继（relay） | 包转发与会话分配（TURN 或 CONNECT-UDP 候选） | 不是共识成员、不是账户权威；看不到应用明文 |
| 发现目录（可选） | 索引签名公告，提供候选入口 | 不是唯一入口；可被第三方目录或离线邀请替代 |
| 用户选择的域节点 | 域内授权、排序、复制与业务裁决 | 不依赖引导服务或中继存活 |

## 4. 用户旅程（零操作）

1. 安装并首次启动：客户端在本地生成节点身份与密钥，写入用户私有存储（不写日志、不进浏览器可读存储）。
2. 默认网络模式 `auto`：客户端**主动出站**连接预置引导服务（可替换为社区/自建，可关闭）；同时收集本机接口地址并做 STUN 映射探测（仅在用户未关闭时）。
3. 加入域：用户点击邀请链接/扫码，或在公开入口选择世界。域 admission 仍按原规则校验，零配置不绕过权限。
4. 连接：客户端向引导服务查询对端签名记录，按第 5 节状态机建立连接；业务正常进行。
5. 全程用户无需任何网络设置；高级选项（折叠）才暴露路径偏好、自建引导/中继地址、诊断视图。

## 5. 路径候选与自动选路

候选来源：本机接口地址、上次成功路径缓存（带过期）、引导服务返回的签名记录、STUN 映射结果、用户显式配置端点。候选记录必须带地址族、范围（global IPv6 / IPv4 / 获准近端 / 中继）、优先级、代次和过期点。

状态机（`auto`）：

1. `Collect`：收集并校验候选；丢弃过期、超限、范围不符或签名无效的记录。
2. `Probe`：只读探测竞速，参照 Happy Eyeballs（RFC 8305）思路：IPv6 优先，250ms 仅是 alpha 参数；每个候选和总探测都有上限；败选连接立即取消并释放。
3. `Authenticate`：QUIC v1 + TLS 1.3 双向认证与证书/密钥固定；核对 `node_id`、`service_profile`、域与 epoch。
4. `Bind`：完成应用层 `Describe` 与只读能力确认后才发送业务；业务只发一次、保留原键。
5. `Fallback`：直连候选全部失败时，向用户选择或默认的认证中继申请会话（多个候选按策略排序），经中继建立端到端认证通道，再走第 3–4 步。
6. `Recover`：运行期路径失效（地址变化、换网、UDP 阻断、中继下线）时，把未确认操作标为 `unknown`；只读重新选路后以**原操作键**查询或按原字节重发，不并行发送新业务。
7. `Backoff`：指数退避并设上限；引导服务不可达时使用未过期的缓存记录与离线邀请兜底，不阻塞已知 peer 的既有连接。

## 6. 记录与信令候选（wire 尚未冻结）

引导服务与发现目录交换的概念记录至少包含：

- `node_id`、`service_profile`、域/世界标识；
- `advertisement_id`、单调 `seq`、签发与过期时间；
- 候选列表：地址族、范围类别（global v6 / IPv4 / near / relay）、地址、端口、优先级、代次；
- 节点签名与密钥标识、enrollment/授权证明、撤销引用。

约束：固定字段上限、候选条数上限、TTL 与重放窗口；签名在解析前或解析预算内验证；公网公告不得包含私网、回环、链路本地、ULA 或云元数据地址；近端路径需显式授权范围。信令消息由引导服务转发或中继控制面承载，但其中每个候选仍需客户端探测验证，不能因来源可信就直接发送业务。

### 6.1 冻结的控制消息（`wrp-zero-config/1`）

引导与中继控制消息共享单一 JSON 信封，单条不超过 4096 字节；未知 `type` 拒绝，所有接收方按来源限速：

| 消息 | 方向 | 字段 | 回复 |
| --- | --- | --- | --- |
| `register` | 节点 → 引导 | `node_id`、`seq`、`issued_at`、`expires_at`、`candidates[]` | `registered { ttl_seconds, observed { address, port } }` |
| `lookup` | 客户端 → 引导 | `peer` | `record { node_id, seq, issued_at, expires_at, candidates[] }` 或 `not_found` |
| `revoke` | 节点 → 引导 | `node_id`、`seq`（匹配当前记录） | `revoked { node_id, seq }` 或 `error { reason }` |
| `attach` | 节点 → 中继 | `node_id` | `attached { node_id }` |
| `allocate` | 发起方 → 中继 | `session`、`initiator`、`peer`、`quota_bytes` | `allocated { session, expires_at }` 或 `error { session, reason }` |
| `data` | 节点 ↔ 中继 | `session`、`from`、`payload`（不透明、序列化后 ≤ 2048 字节） | 转发给对端，或 `error { session, reason }` |
| `tunnel_listen` | 主机侧转发器 → 中继 | `node_id` | `tunnel_listened { node_id }` |
| `tunnel_open` | 发起方 → 中继 | `session`（`auto` 由客户端生成唯一值）、`initiator`、`peer`、`quota_bytes` | `tunnel_opened { session, client_port, peer_port, ttl_seconds }` 或 `error { session, reason }` |
| `tunnel_join` | 主机侧转发器 → 中继 | `session`、`node_id`（必须等于该会话的 `peer`） | `tunnel_joined { session, client_port, peer_port, ttl_seconds }` 或 `error { session, reason }` |
| `tunnel_offer` | 中继 → 已 `tunnel_listen` 的主机侧转发器 | `session`、`client_port`、`peer_port`、`ttl_seconds` | 无回复；监听者为每个会话创建独立本地/中继套接字 |
| `turn_listen` | 主机侧 `turn-host` → 引导 | `node_id` | `turn_listened { node_id }`；登记 120 秒租约（30 秒重注册），上限 1024 |
| `turn_permit` | 客户端 → 引导 | `target`、`peer`（客户端 TURN relayed `IP:PORT`） | `turn_permit_forwarded { target }`，并转发 `turn_permit { node_id, peer }` 给已登记的 `target` |
| `error` | 中继 → 节点 | `session`、`reason` | `reason ∈ unattached / session / quota / expired / forbidden` |

- 默认上限：候选 16 条、公告 TTL ≤ 7 天、单会话时长 ≤ 600 秒、单会话配额 ≤ 1 MiB、单 `data` 负载 ≤ 2048 字节；配额按会话累计，超额只拒绝新数据，不影响已接受业务。
- 节点标识为 32 字节标识的小写十六进制文本；过渡原型可使用受限可打印标识（≤ 32 字符），但不得进入已签名公告的最终线格式。
- 中继只按会话转发 `data`，不解析 `payload` 的业务语义；业务层仍必须端到端认证。
- 信令交换（offer/answer/候选）作为不透明负载经 `data` 控制面承载；其字段冻结属于 ZC-P1，且信令来源不能作为可达性证明。
- `registered.observed` 是引导服务观察到的来源地址/端口（STUN 类映射候选）。节点若发现其与本地候选不同且属于允许类别，以 priority 240 追加上报并递增 `seq` 重注册。离线邀请记录即 `{ profile, node_id, issued_at, expires_at, candidates }`，可由 `--peer-invite` 直接导入而无需引导查询。
- `revoke` 规则：简化（未签名）`revoke` 只接受来自登记该 `node_id` 的同一端点且 `seq` 等于当前记录；携带 `advertisement` 的签名撤销由密钥签名认证（不要求同端点，重启/换网后仍可撤销），要求签名有效、命中信任锚（若配置）且 `advertisement_id/seq` 与已存记录一致。服务端写入按 `node_id` 单调递增的撤销阈值并移除记录；之后 `seq ≤ 阈值` 的 `register` 返回 `error { reason: revoked }`。
- 撤销持久化与传播：`serve --revocation-store FILE` 把阈值保存为 JSON 对象并在启动时加载（文件损坏则拒绝启动）；`serve --propagate-to HOST:PORT[,..]` 在接受签名撤销后向其发送 `revoke_sync { advertisement }`，对端验证签名/信任锚后应用同一单调阈值并继续向自己的其他 peer 转发（单调阈值自然止环）。

- 可选签名路径：`register` 可携带 `advertisement`（`wrp-protocol::connectivity::Advertisement` 的已签名 JSON）替代简化的 `node_id/seq/candidates`；Rust 服务端校验结构、Ed25519 签名与（若配置）`--trust-key HEX` 信任锚后存储 `record { node_id, seq, advertisement, candidates }`。`revoke` 亦可携带同一 `advertisement`（须与已存记录的 `advertisement_id/seq` 一致；签名本身即认证，不要求同源端点）。简化格式继续保留给未实现 Ed25519 的 Python 原型。
- 服务端校验与限流：简化 `register` 要求 `issued_at/expires_at` 合法（TTL ≤ 7 天、未过期、未来签发容差 300 秒）且候选通过地址类别校验；`lookup` 清理过期记录。`serve` 对每来源 IP 使用 100 次/秒、突发 200 的令牌桶；records/attached/sessions 各上限 1024，tunnel 会话计入 session 上限。
- QUIC 经中继隧道（Rust `wrp-zeroconf serve`）：`tunnel_open` 由中继绑定两个临时 UDP 端口（`client_port` 面向发起方、`peer_port` 面向主机侧转发器），每条隧道有 600 秒 TTL 与字节配额；中继只按学习到的源地址跨向转发不透明数据报（仅转发 >1 字节数据，1 字节保留为地址登记保活），不解析 QUIC 载荷，TLS/证书 pin 仍端到端。`tunnel_listen` 模式下主机侧可长期运行并接受任意 `auto` 会话，每个会话独立转发；显式 `--session` 模式支持先后到达的任一方重试 `tunnel_join`。`attach` 记录带 30 秒租约，活跃节点重连同 `node_id` 可在租约过期后接管；客户端隧道身份自动附加随机后缀，避免重复客户端冲突。隧道消息在 Rust 服务端与 Python 原型 `wrp_zeroconf.py` 均实现（Python 含 tunnel_listen/open/join 与转发线程；Python 仍无签名发布与撤销传播）。
- 节点签名发布：`wrp-zeroconf node --signing-key HEX64` 从种子派生公钥，强制 `node_id = 公钥 hex`，`advertisement_id = SHA-256("wrp-zero-config/1 advertisement-id|" + 公钥)`，签名 `Advertisement` 经 `register` 发布；`--refresh-seconds N`（默认 300，0 关闭）递增 `seq` 重签刷新；签名撤销使用 `revoke` + 同一 `advertisement`，`--revoke-seq` 须等于已存记录 `seq`。

## 7. 打洞与中继规则

- 打洞：以 STUN（RFC 8489）类映射探测取得候选；信令与打洞过程需认证与有界重试；打洞失败是正常结果，不是错误堆栈。
- 中继实现候选：TURN（RFC 8656）适配，或经评审的 MASQUE/CONNECT-UDP（RFC 9298）。选定后须冻结互操作 profile；两者不得同时形成两套互斥终局。
- 中继认证：节点证书或短期、audience-bound 的中继会话凭证；该凭证不能充当账户凭证。
- 配额与隔离：按主体/会话限制字节、时长、并发与速率；中继不能成为开放 UDP 反射器；容量隔离与滥用响应必须可配置。
- 元数据披露：可观察 IP/端口、时间、字节量与会话关联；向用户明示；不记录业务明文（端到端加密）。
- 失效切换：配置多个中继候选；切换只触发只读重连与原键查询，不改变账户、操作键与成员资格。
- 降级禁止：中继不可用、证书错误或 profile 不符时明示失败，不静默降低认证、加密或业务 profile。
- TURN 适配实现（2026-12-22）：Rust `wrp-node::turn_relay` 使用 `turn 0.17.4`（MIT/Apache-2.0，依赖 `stun 0.17.4`/`webrtc-util 0.17.4`）实现 RFC 8656 长期凭证分配（Allocate/CreatePermission/Data/ChannelData 由 crate 处理）与本地 UDP 转发器；`wrp-zeroconf turn-server` 提供内置标准 TURN 服务（`--public-ip`、`--realm`、`--user NAME=PASSWORD`）；`DISCOVERY.json` 的 `turn` 回退追加在直连候选之后、`tunnel` 之前。支持双端分配：`wrp-zeroconf turn-host --server ... --username ... --password ... --realm ... --target <host>:<port> [--allow-peer IP]...` 在主机侧分配 TURN relayed 地址并打印 `{"event":"turn-host-ready","relayed":"IP:PORT"}`；客户端把该地址填入 `turn.peer_address` 即可双方都只出站到 TURN 服务。主机侧对自身 relayed IP 预授权限（同 TURN 服务时客户端从同一 relay IP 到来）；跨不同 TURN 服务时，客户端发现层在 TURN allocation 后通过 `turn_permit`（见 §6.1）把自身 relayed `IP:PORT` 发给引导，主机 `turn-host --rendezvous HOST:PORT --id NODE_ID [--max-peers N]` 收到后动态为该 peer 建权限（不再需要手工 `--allow-peer`；静态 `--allow-peer` 保留）。`turn-host` 按 peer IP 去重并限制数量（默认 64），权限刷新由 turn crate 分配维护。`turn-server` 新增治理选项：`--audit-log FILE` 写 JSONL 审计事件（`turn-auth` 成功/失败及 `turn-allocation-closed`，仅记录用户名截断、来源、relay 地址，不写口令）、`--credential-ttl SECONDS` 限制凭证有效期（0 关闭）、`--auth-rate N` 按来源 IP 限制每秒认证请求（突发 2N）。当前限制：MASQUE/CONNECT-UDP 未实现；TURN 审计/凭证治理为单进程原型（未含持久化配额账本、外部凭证签发与跨进程审计聚合）；凭证仅保存在内存、不写日志；动态 `turn_permit` 控制面为有界原型（依赖引导来源限流与每部署大小限制，尚未加签名授权）。

## 8. 安全与资源控制

| 威胁 | 控制 |
| --- | --- |
| 公网公告注入私网/元数据地址 | 范围校验 + 只读探测 + 公网/近端/中继分类；拒绝回环与内网目标 |
| 引导服务作恶或被攻陷 | 记录自签并可交叉验证；多引导源；发现只给候选、不授予权限 |
| 中继流量分析与关联 | 元数据最小化并明示；支持用户自建或更换运营者；不承诺匿名 |
| 反射/放大、请求走私 | 有界请求与响应、无状态凭证、源地址校验、速率限制 |
| 降级/中间人 | 证书与密钥固定、`node_id` 绑定、epoch 与撤销校验；禁止静默降级 |
| Sybil 与滥用 | 域 admission 与运营者准入 + 中继配额；不以 IP 数量或随机 ID 作为独立主体 |
| 资源耗尽 | 握手前后分别限制连接、流、消息、队列、CPU 与解码深度；取消即回收 |

可观测性：导出路径类型计数（直连 v6/v4/打洞/中继）、选路与打洞耗时、中继会话与字节、`unknown` 操作数、重连次数；日志最小化脱敏，不在指标中记录消息内容或密钥。

## 9. 零配置验收矩阵

每个场景都必须记录源码/依赖清单、拓扑、网络管理域、路径类型（direct/relay/tunnel）与清理结果；没有原生 IPv6 的机器不标 N2 通过。

| 编号 | 场景 | 期望结果 | 证据归属 |
| --- | --- | --- | --- |
| ZC-01 | 家宽 CGNAT（无 IPv6，不改路由器）与手机热点两端自动连接 | 自动完成连接与业务；路径类型如实显示 | N4 / L2 |
| ZC-02 | 对称 NAT 或 UDP 阻断使打洞失败 | 自动改走认证中继；不报错崩溃；可查看路径 | N4 / `AC-UDP-BLOCK` |
| ZC-03 | 中继中途下线 | 未确认操作标 `unknown`；切备用中继后原键查询成功 | N4 / `AC-RELAY-FAILOVER` |
| ZC-04 | 引导服务不可达 | 缓存记录与离线邀请仍能连接已知 peer；已建连接不中断 | N3 / `AC-BOOTSTRAP-OFFLINE` |
| ZC-05 | 恶意公告含 loopback/RFC1918/云元数据地址 | 拒绝该候选并记录；不发起连接 | N3 / `AC-DISCOVERY-POISON` |
| ZC-06 | 中继拒绝新会话（配额/鉴权/滥用限制） | 拒绝不影响已接受业务；会话过期可重新申请 | N4 / `AC-RELAY-ABUSE` |
| ZC-07 | 路径切换期间业务原键恢复 | 同一操作键只产生一个业务结果 | N4 / `AC-RELAY-UNKNOWN-OP` |
| ZC-08 | 中继试图伪造业务回执或成功状态 | 端到端校验拒绝；客户端不把它当提交证据 | N4 |
| ZC-09 | 原生 IPv6 可用（对照环境） | 自动优先直连；用户无需任何设置 | N1 回归 |
| ZC-10 | 关闭引导服务与目录、使用显式邀请 | 独立客户端仍可操作；门户不是唯一入口 | N3 / N5 前置 |

## 10. 分阶段实施

| 阶段 | 工作 | 退出条件 |
| --- | --- | --- |
| ZC-P0 规格冻结 | 评审本文；冻结公告、信令与中继会话候选字段；产出 Rust 与独立 Node.js 跨语言向量 | 字段注册、预算限制和负向向量通过；不宣称已实现 |
| ZC-P1 服务原型 | 新增引导/协调服务与中继原型（Rust；优先复用现有 QUIC/TLS 依赖）；单机进程级验证转发、配额、会话期限和签名记录 | 单机多进程测试显示转发与限流；无业务明文；可被替换为第二实现 |
| ZC-P2 客户端接入 | `wrp-node` 增加 `auto` 路径模式：出站注册、候选探测竞速、自动降级中继、原键恢复；既有显式端点配置保持行为不变 | 既有测试零回归；新增单机自动路径与降级测试 |
| ZC-P3 零配置验收 | 执行第 9 节场景：家宽 CGNAT + 手机热点双端、UDP 阻断、中继/引导下线、伪造回执、恶意公告 | ZC-01 至 ZC-10 均有独立证据目录与分级标注 |
| ZC-P4 多运营者与运维 | 多引导源/多中继、指标导出、滥用响应、第三方自建手册；评估 N5 前置 | 多运营者场景与运维文档通过结构检查与实测 |

## 11. 与现有计划的关系

对应机器计划条目 [v1-design-plan.json](../../specs/release/v1-design-plan.json)：

- `NET-001`（跨网路径）：本文补足其自动降级与中继的客户端行为，不解除其 `blocked_external` 的公网 IPv6 证据要求。
- `NET-002`（签名发现）：本文第 6 节给出公告与撤销的最小记录范围，`next_action` 仍等待 wire 冻结与 Sybil 审查。
- `NET-003`（中继）：本文第 7 节定义认证、配额、元数据披露与降级规则，对应 `AC-RELAY-FAILOVER`、`AC-RELAY-ABUSE`、`AC-RELAY-UNKNOWN-OP`。

本文是候选规范；通过后续实现与独立审查前，所有能力仍标记为 `candidate` 或 `specified`。

## 12. 已定决策（2026-12-21 冻结）

| 编号 | 决策 | 实现要求与理由 |
| --- | --- | --- |
| D-1 默认入口 | 协议不绑定单一运营者；客户端内置 ≥2 个可替换默认引导入口（构建/配置可改，可关闭或改为自建），引导与中继可同一或不同主体 | 避免单点与锁定；界面明示当前入口、回退顺序，以及“关闭后仅显式端点/离线邀请可用” |
| D-2 中继协议 | 适配层语义冻结为 §6.1；适配器顺序 TURN（RFC 8656）兼容优先，MASQUE/CONNECT-UDP（RFC 9298）作为第二适配器 | 两者共用同一会话/配额/元数据验收向量；不得形成互斥终局 |
| D-3 映射探测 | 默认只使用引导服务同源或用户配置的 STUN 类探测点；不默认向第三方 STUN 发探测，第三方需显式开启 | 隐私默认最小化；探测结果仅作为候选 |
| D-4 浏览器路径 | 默认经用户自己的 companion 出站（本机受限通道），不以门户 origin 直连公网；WebTransport 直连仅作后续可选 profile | 保持门户非权威与密钥保管边界；浏览器可读存储不放长期凭据 |
| D-5 遥测与降级 | 默认仅本地计数与最近 N 条脱敏事件，不上传；关闭引导/中继后保留缓存记录与离线邀请，界面明示发现与打洞不可用 | 诊断可审查；禁止静默降级认证或伪造成功 |

## 13. 已落地的原型与验证（2026-12-21）

以下为本文对应的初始实现切片，仍全部属于候选/原型范围，不改变受控 alpha 结论。

| 产出 | 路径 | 验证命令 | 覆盖与边界 |
| --- | --- | --- | --- |
| 路由记录结构与摘要 | `crates/wrp-protocol/src/connectivity.rs` | `cargo test -p wrp-protocol --locked connectivity` | 校验 `wrp-zero-config/1` 广告字段、地址类别（公网 IPv4/IPv6、近端、中继）、预算、严格排序、选择顺序、确定性 CBOR/SHA-256 与 Ed25519 签名/验签；6 项单元测试。不做 enrollment 信任锚或可达性证明 |
| 跨语言向量 | `specs/connectivity/zero-config-v1-vectors.json`、`crates/wrp-protocol/examples/zero_config_vector.rs` | `cargo run -p wrp-protocol --example zero_config_vector` | 2 组正向量冻结 CBOR 字节、摘要、选择顺序与 Ed25519 签名 |
| 独立 Node 校验 | `tools/verify_zero_config_v1.mjs` | `node tools/verify_zero_config_v1.mjs` | 不依赖 Rust 重实现校验；2 向量 + 31 项负向变异拒绝（27 结构 + 4 签名）、独立 Ed25519 验签 |
| 回环零配置实验室 | `tools/zero_config_lab.py` | `python tools/zero_config_lab.py` | 真实 UDP 回环模拟引导、探测、自动中继回退、中继故障切换与原键恢复、配额拒绝、引导离线缓存、伪造回执拒绝、私网候选过滤；7/7 场景通过。仅回环原型：无 TLS/QUIC、无真实 NAT 打洞、无签名验证，不构成 N2/N4 证据 |
| 两机连接原型 | `tools/wrp_zeroconf.py` | `python tools/verify_zero_config_net.py` | 按 §6.1 在单 UDP 端口实现引导 + 中继 + 节点 + tunnel 控制/转发；8 项子进程场景通过（IPv4 直连、IPv6 回环直连、双栈节点、离线邀请、中继回退、撤销流程、Python 隧道转发、多引导回退） |
| Rust 引导/中继服务与节点 CLI | `crates/wrp-node/src/bin/wrp-zeroconf/main.rs` | `cargo test -p wrp-node --bin wrp-zeroconf`、`cargo test -p wrp-node --test zeroconf_cli` | `serve` 实现 §6.1 控制消息、签名/信任锚、过期清理、限流、attach 租约、tunnel 会话端口、`--revocation-store` 持久化与 `--propagate-to` 撤销传播；`node` 支持 register/observed/lookup/直连/中继/邀请/`--signing-key`/`--refresh-seconds`/`--revoke`；`tunnel-host` 支持监听/指定会话转发；9 项单测 + 3 项进程级集成测试（含双服务撤销传播与重启持久化） |
| 副本组发现接入 | `crates/wrp-node/src/runtime/config.rs` | `cargo test -p wrp-node --locked --lib config::tests` | `replica_group` 主目标与 `alternates[]` 支持 `discovery_file` 指向 `DISCOVERY.json`；解析后的候选地址按该目标证书 pin 展开为多个 `ClientTarget`（world/social/asset/Alpine/account 共用）；按 `bind`/`alternate_bind` 过滤地址族；未配置 `replica_group` 时拒绝 `discovery_file`；1 项单测 |
| 真实 QUIC 经中继隧道 | `crates/wrp-node/src/connection/tunnel.rs`、`wrp-node::discovery`、`wrp-world-client`/`wrp-social-client` | `cargo test -p wrp-node --locked --test zero_config_e2e` | 发现配置可附 `tunnel` 回退；`wrp-world-client` 对真实 `wrp-world-host` 完成 direct-discovery 与 relay-tunnel 两条路径的 `Describe`；6 项端到端进程测试（含 2 项 TURN）；隧道为明文 UDP 转发原型（QUIC 自身仍端到端加密） |
| 标准 TURN 适配（RFC 8656） | `crates/wrp-node/src/connection/turn_relay.rs`、`wrp-zeroconf turn-server`/`turn-host`、`discovery` 的 `turn` 配置 | `cargo test -p wrp-node --locked --test zero_config_e2e`（3 项 TURN）；`python tools/verify_zero_config_multihost.py local` | 真实 `wrp-world-client` 经 `turn` crate 的 TURN 服务完成：进程内单边转发、CLI 单边、以及双端 `turn-host` 分配（客户端与主机各一个 allocation，经 TURN 中继互通到真实 `wrp-world-host`）；多机脚本 `turn` 模式用双端分配通过；不含 MASQUE/跨服务商自动权限/生产凭证治理 |
| 多机验证脚本 | `tools/verify_zero_config_multihost.py` | `python tools/verify_zero_config_multihost.py local --bin-dir target/debug` | `serve`/`host`/`client`/`local`/`preflight` 角色；本机多进程用局域网地址验证 rendezvous 直连与 relay 隧道；证据写入 `artifacts/zero-config-multihost-local-20261221/verification.json`（仅单物理机、非公网证据） |

阶段对应：ZC-P0 记录/控制消息与跨语言向量、ZC-P1 的引导/中继/隧道与标准 TURN 适配、ZC-P2 的 `wrp-world-client`/`wrp-social-client` 发现与隧道/TURN 回退以及副本组 `discovery_file`、ZC-P3 的单机多进程与局域网地址验收已落地；ZC-P4 多运营者运维、公网 N2 与 MASQUE 适配未开始。

## 14. 两机连接原型用法（`tools/wrp_zeroconf.py`）

冻结设计对应的可运行原型，用 §6.1 的控制消息在单一 UDP 端口实现引导与中继。适用于 LAN 内多机，或经一台有可达 UDP 端口的服务器（如 VPS）跨网互联；不是 Rust `wrp-node` 的生产接入，不含 TLS/QUIC、记录签名或 enrollment 验证。

同一局域网（A 机兼作服务器与节点，B 机连接）：

```powershell
# A 机（新开两个终端）
python tools/wrp_zeroconf.py serve --listen 0.0.0.0:9000
python tools/wrp_zeroconf.py node --id alice --listen 0.0.0.0:7810 --rendezvous <A的局域网IP>:9000

# B 机
python tools/wrp_zeroconf.py node --id bob --rendezvous <A的局域网IP>:9000 --peer alice --text hello
```

- `serve` 同时提供服务发现记录与中继；节点自动把本机局域网地址作为 `near-local` 候选并附加 `relay` 候选。发送方按选择顺序探测直连，全部失败才经中继转发；结果以 JSON 输出 `status` / `path` / `result`。
- 无公网 IPv6 的跨网测试：把 `serve` 部署在任一有可达 UDP 端口的主机（如 VPS），两端 `node` 指向该地址即可；仍保持“业务只发一次、未知保留原操作键”的语义。
- 验证回退路径：被叫节点加 `--no-direct`，只广播 `relay` 候选，发送方输出 `path: relay`。
- 默认回执 secret 为演示用共享值，可用 `--secret` 或环境变量 `WRP_ZEROCONF_SECRET` 更换；HMAC 仅作原型回执校验，不是正式身份认证，也不替代域 admission。
- Rust 引导/中继服务与节点 CLI（与 Python 节点/服务线格式互通）：

  ```text
  cargo run -p wrp-node --bin wrp-zeroconf -- serve --listen 0.0.0.0:9000
  cargo run -p wrp-node --bin wrp-zeroconf -- node --id alice --listen 0.0.0.0:7810 --rendezvous <引导IP>:9000
  cargo run -p wrp-node --bin wrp-zeroconf -- node --id bob --rendezvous <引导IP>:9000 --peer alice --text hello
  ```

  支持 `--peer-invite`、`--no-direct`、`--advertise HOST[:PORT]`、`--revoke`。2026-12-21 交叉验证：Rust 节点 ↔ Python/Rust 服务的 direct/relay/invite 均 `status: ok`。
- 2026-12-21 子进程实测：同一 `serve` 下 `direct/near-local` 与 `relay` 两条路径均返回 `status: ok`。
- 其他可用选项：`--rendezvous a:9000,b:9000` 多引导/中继回退；`--peer-invite '@invite.json'` 或邀请 JSON 走离线发现；`--advertise ADDR[:PORT],...` 追加上报地址（带端口时可指向外部 QUIC 服务的真实监听端口）；`--listen [::]:7810` 双栈节点；`--listen [::1]:7810` IPv6 回环；`--revoke` 撤销本节点记录。

## 15. 全连接方式完成矩阵

| # | 方式 | 设计 | 当前可运行/验证 | 状态与缺口 |
| --- | --- | --- | --- | --- |
| 1 | 原生公网 IPv6 直连（global-v6） | §5/§6；拒绝文档前缀与非全局地址 | 记录校验（Rust+Node 向量）；原型 IPv6 套接字（`[::1]`/`[::]` 实测） | 结构/回环已测；公网三物理机证据 `blocked_external` |
| 2 | 公网 IPv4 直连（ipv4） | §5/§6；拒绝私网/回环/CGNAT/文档地址 | 记录向量与负向检查；原型 IPv4 套接字探测（回环实测） | 逻辑/回环已测；双运营商公网实测待做 |
| 3 | 局域网/授权近端（near-local） | §5；RFC1918/ULA/链路本地 | 原型直连实测（IPv4、IPv6 回环、双栈节点）+ 7 场景实验室 | 可用（LAN）；不是全球路径 |
| 4 | STUN 类映射发现 | §6.1 `registered.observed` | `serve` 返回 observed；节点追加映射候选并重注册 | 消息已冻结并实现；真实 NAT 映射变化待实测 |
| 5 | NAT 打洞 | §7；探测首包开启映射，失败回退中继 | 原型探测/回退实测；实验室覆盖直连失败→中继 | 真实对称 NAT/移动网络待实测（不承诺必成） |
| 6 | 认证中继（原生会话数据面） | §6.1 attach/allocate/data/error、§7 配额与元数据 | `serve` 实测 relay（在线+邀请）；实验室覆盖配额隔离、故障切换、伪造拒绝；Rust `wrp-zeroconf` 提供 serve/node、签名广告注册与撤销、`--trust-key` 信任锚、tunnel_* 转发；Python `serve` 亦实现 tunnel_* 转发（子进程场景 8/8）；标准 TURN 适配与内置 TURN 服务已接入 | 原型已通；TURN 生产凭证/审计治理与 MASQUE 未实现 |
| 7 | 发现：在线引导/多源回退 | §4/§6；入口可替换 | 多引导子进程实测（首个停机仍连）；签名记录经 `trusted_keys` 校验（`zero_config_e2e` signed 发布+刷新测试） | 已测；跨节点/多中继撤销传播未实现 |
| 8 | 发现：离线邀请/显式端点 | §4 最小恢复路径 | `--peer-invite` 实测（免引导，直连/中继均通）；邀请过期/节点绑定/签名校验（单测） | 已测；签名邀请跨主机验收待补 |
| 9 | 浏览器与 companion | D-4；门户现有 companion 接入 | 门户 `src/protocol` 现有连接 | companion 路径可用；WebTransport 直连未做 |
| 10 | 跨网部署（VPS 承载 `serve`） | §7；把 `serve` 放在可达 UDP 主机 | `node --rendezvous/--relay` 指向 VPS 即可 | 可部署；多运营者/配额治理未做 |
| 11 | 隧道/VPN（6in4、WireGuard） | 非 WRP 协议路径，仅运行环境选项 | 不在客户端实现 | 不计入原生 IPv6 证据 |
| 12 | 故障恢复（unknown/原键、离线缓存、伪造拒绝） | §2 不变量 Z-1..Z-8 | 实验室 7 场景 + 原型 7 场景 | 已测（回环原型） |
| 13 | 公告签名与信任 | §6；Ed25519 over canonical bytes with signature zeroed | Rust `sign/verify_signature` + Node 独立验签；Rust 服务 `--trust-key`、发现 `trusted_keys`（默认 fail-closed）、`node --signing-key` 签名发布与刷新已接入，单测/端到端测试覆盖篡改/错锚/未授信/自签拒绝 | 已测结构/签名/信任锚/发布刷新；完整 enrollment 链与密钥轮换未实现 |
| 14 | 撤销 | §6.1 `revoke` + 单调撤销阈值 + `revoke_sync` | 简化撤销实测（原型 + Rust 服务）；签名撤销由密钥认证（不要求同端点）；`serve --revocation-store` 持久化阈值、`--propagate-to` 向对端传播并多跳止环；单测 + 双服务端进程测试（传播 + 重启持久化） | 已测；enrollment 链/密钥轮换未实现；记录本身仍未持久化 |
| 15 | Rust 初版客户端发现接入 | §16；单权威用 CLI `DISCOVERY.json`，副本组用配置 `discovery_file` | `wrp-node::discovery` 解析 rendezvous 记录或邀请、校验/排序候选、按序尝试 QUIC `connect`（保留证书 pin 与只发一次）；端到端测试覆盖真实 world host；`replica_group` 目标按发现展开（config 单测） | 已接入 world/social 单权威及副本组（含 asset/Alpine/account 共用路径）；公网验收未做 |
| 17 | 副本组发现展开 | §16 `replica_group.discovery_file` / `alternates[].discovery_file` | `open_service_client` 为主目标与各副本目标解析独立 `DISCOVERY.json`，按该目标固定证书 pin 展开多个 `ClientTarget`，按 bind/alternate_bind 过滤地址族；不支持 family 的候选跳过，无可用候选则拒绝 | 已测（config 单测）；真实多副本发现联调未做 |
| 16 | QUIC 数据报经中继（隧道） | §6.1 tunnel_* / §16 `tunnel` 配置 | `wrp-zeroconf serve` 分配双向中继端口；`tunnel-host` 监听/显式加入；`wrp-node::tunnel` 客户端本地转发；`zero_config_e2e` 与多机脚本实测真实 `wrp-world-client → wrp-world-host` Describe | 已通（明文 UDP 隧道原型；无公网 N2 多运营者证据） |
| 18 | 标准 TURN 适配（RFC 8656） | §7 TURN 适配实现、§16 `turn` 配置 | `wrp-node::turn_relay`（turn crate）客户端/主机侧转发 + `wrp-zeroconf turn-server`/`turn-host`；`DISCOVERY.json` 的 `turn` 回退；单边与双端分配端到端（进程内、CLI、多机脚本 `turn` 模式） | 已通（长期凭证、同服务双端分配；跨 TURN 服务需 `--allow-peer`；MASQUE、生产审计/治理未实现） |

验证命令（2026-12-21 全部通过）：

```powershell
cargo test -p wrp-protocol --locked connectivity   # 6 tests
node tools/verify_zero_config_v1.mjs               # 2 vectors, 31 negative checks (27 structural + 4 signature)
python tools/zero_config_lab.py                    # 7/7 scenarios
python tools/verify_zero_config_net.py             # 8/8 subprocess paths (incl. Python tunnel forwarding)
cargo test -p wrp-node --locked --bin wrp-zeroconf # 9 tests (server + node + revocation propagation/persistence)
cargo test -p wrp-node --locked --lib config::tests # 1 test (replica discovery expansion)
cargo test -p wrp-node --locked --test zeroconf_cli # 3 tests (Rust serve/node processes + revocation propagation/restart)
cargo test -p wrp-node --locked --test zero_config_e2e # 6 tests (real world host/client: discovery, tunnel, TURN in-process + CLI)
python tools/verify_zero_config_multihost.py local --bin-dir target/debug # rendezvous + tunnel + TURN checks on LAN address
```

仍属实现缺口的项：跨 TURN 服务商权限自动协商（当前 `--allow-peer` 静态配置）、TURN 生产凭证/审计/配额治理、MASQUE/CONNECT-UDP 适配、完整 enrollment 链/密钥轮换、真实 NAT/公网双运营商验收（N2）、副本组发现的真实多机联调、Python 原型的签名发布/撤销传播。

## 16. Rust 初版客户端发现接入（wrp-world-client / wrp-social-client）

`wrp-world-client CONFIG.json [DISCOVERY.json]` 与 `wrp-social-client CONFIG.json [DISCOVERY.json]` 已接入 §6.1 发现；TLS 证书 pinning、`server_name`、`world`/`actor` 与 profile 校验仍全部来自原 `ClientConfig`，发现只解析候选地址，不改变信任或业务原键语义。

`DISCOVERY.json`：

```json
{"rendezvous": ["<host>:9000"], "peer": "alice", "timeout_ms": 600}
```

离线邀请：`{"invite_file": "invite.json", "peer": "alice"}`（路径相对该配置）。

可选字段：

- `trusted_keys`: 64 位小写 hex Ed25519 公钥列表；签名记录必须命中，否则拒绝（`allow_self_signed: true` 才允许未锚定自签）。
- `allow_loopback: true`: 仅本机联调时允许 `near-local` 回环候选；默认拒绝。
- `tunnel`: 中继隧道回退，总是追加在直连候选之后：
  ```json
  {"relay": "<relay>:9000", "node_id": "bob", "session": "auto", "peer": "alice-tunnel", "quota_bytes": 65536}
  ```
  `session: "auto"` 每次解析生成唯一会话 ID；主机侧 `wrp-zeroconf tunnel-host --id alice-tunnel --relay <relay>:9000 --target <host>:<port>` 以监听模式接受多个会话。
- `turn`: 标准 TURN (RFC 8656) 适配，位于直连候选之后、`tunnel` 之前：
  ```json
  {"server":"turn.example:3478","username":"user","password":"pass","realm":"wrp","peer_address":"<host>:<port>","local_bind":"127.0.0.1:0"}
  ```
  `peer_address` 缺省取首个直连候选；客户端本地 UDP 端口经 TURN allocation 转发不透明数据报到该 peer。双端都无入站地址时：在主机侧运行 `wrp-zeroconf turn-host --server turn.example:3478 --username user --password pass --realm wrp --target 127.0.0.1:<world_port>`，把输出的 `relayed` 写入客户端 `turn.peer_address`，双方都只需出站访问 TURN 服务；跨不同 TURN 服务时在 `turn-host` 追加 `--allow-peer <客户端 TURN 公网 IP>`。内置 TURN 服务：`wrp-zeroconf turn-server --listen 0.0.0.0:3478 --public-ip <公网IP> --realm R --user name=pass`。凭证只在内存中使用且不记录日志。

行为：

1. 按 `rendezvous` 顺序发 `lookup`，取首个含有效候选的 `record`；或读取邀请文件的 `candidates`。
2. 用 `wrp-protocol::connectivity::Candidate` 校验候选（拒绝私网/回环/文档地址等非法项），丢弃 `relay` 候选（QUIC 经中继未接入），按 `scope rank → priority↓ → generation↓ → address → port` 排序。
3. 依次以现有 QUIC + TLS 1.3 + 证书 pin 尝试 `connect`（直连候选在前，配置了 `tunnel` 时本地隧道监听地址在最后）；首个成功连接发送唯一一次业务请求。连接尝试是只读的，发送业务后的失败不换地址重发（保留“只发一次、未知保留原键”）。
4. 候选地址族与 `bind` 不同时需在 `ClientConfig` 配置 `alternate_bind`（沿用既有双地址族机制）；`replica_group` 与发现互斥。
4b. 可选 `trusted_keys: ["<64位小写hex公钥>", ...]`：记录携带 `advertisement` 时发现层校验 Ed25519 签名并要求 `signing_key` 在信任锚列表中；未配置时默认拒绝签名广告，只有显式 `allow_self_signed: true` 才接受未锚定自签广告。
5. 公开记录的候选不含回环地址：本机/局域网联调时请使用真实局域网 IPv4 地址，不要依赖 `127.0.0.1` 候选。

注册真实 QUIC 服务的记录示例（发现节点自身不必监听 QUIC 端口，用 `--advertise HOST:PORT` 指向 `wrp-world-host`/`wrp-social-host` 的监听地址）：

```powershell
python tools/wrp_zeroconf.py serve --listen 0.0.0.0:9000
python tools/wrp_zeroconf.py node --id alice --listen 0.0.0.0:7811 `
    --rendezvous <引导IP>:9000 --advertise <A的局域网IP>:7810
wrp-world-client config.json discovery.json < request.json
```

副本组发现（`world`/`social`/`asset`/`Alpine`/`account` 共用 `open_service_client`）：在客户端配置顶层用 `discovery_file` 指向主目标的 `DISCOVERY.json`，在任一 `replica_group.alternates[]` 上添加可选 `discovery_file` 指向该副本成员的 `DISCOVERY.json`（路径相对客户端配置）。解析结果按该目标固定的 `server_certificate` pin 展开为多个 `ClientTarget`；与 `bind`/`alternate_bind` 地址族不匹配的候选会被跳过，若没有可用候选则拒绝配置。`discovery_file` 必须与 `replica_group` 同时出现（单权威世界/社交客户端继续用命令行第二个参数）。

当前范围：单权威 `wrp-world-client`/`wrp-social-client` 与副本组客户端（含资产/Alpine/账户）均已接入发现；QUIC 数据报经中继已通过 `tunnel` 回退实现（明文 UDP 隧道原型，TLS/QUIC 端到端保持不变；中继只看不透明数据报）；标准 TURN (RFC 8656) 适配已接入（支持客户端单边分配与 `turn-host` 双端分配；MASQUE/CONNECT-UDP 未实现）；`wrp_zeroconf.py` 为 §6.1 简化控制面原型，含隧道转发但不含 TURN、签名发布与撤销传播。

## 17. 预发布多机互联验证（2026-12-21）

在“普通用户零配置、不改路由器、不配 IPv6”的目标下，预发布阶段的多机互联验证拆成两条可执行路径，并统一由 `tools/verify_zero_config_multihost.py` 驱动：

| 路径 | 条件 | 机制 | 证据边界 |
| --- | --- | --- | --- |
| 直连发现 | 同一局域网/可达地址，或公网 IPv4/IPv6 | 记录/邀请发现 → 候选校验排序 → QUIC + TLS pin 直连 | 局域网/本机多进程已验证；公网 N2 仍未完成 |
| 中继隧道 | 双方只需能出站访问一台可达 UDP 的 `serve`（VPS、办公室主机等） | `tunnel-host` 监听 → 客户端 `tunnel` 回退 → 中继双向端口转发不透明 QUIC 数据报 | 本机多进程 + 真实 world host/client 端到端已通过；未在真实跨网/对称 NAT 上实测 |
| 标准 TURN（含双端分配） | 有一台可达的标准 TURN 服务；双方都能出站访问它（无需公网入站地址） | 主机侧 `turn-host` 分配 + 客户端 `turn` 回退（turn crate 分配/权限）→ 两个 relayed 地址经 TURN 互通 | 本机单边（进程内/CLI）与双端 `turn-host` 端到端均已通过；多机脚本 `turn` 模式使用双端分配通过；跨 TURN 服务需 `--allow-peer` |

### 17.1 在一台机器上先做预检与本地验收

```powershell
cargo build -p wrp-node --locked --bins
python tools/verify_zero_config_multihost.py preflight --bin-dir target/debug
python tools/verify_zero_config_multihost.py local --bin-dir target/debug `
    --output artifacts/zero-config-multihost-local-20261221/verification.json
```

`local` 会启动 `wrp-zeroconf serve`、`wrp-zeroconf turn-server`、真实 `wrp-world-host`、记录发布节点、`tunnel-host`、`turn-host`，再分别以 `rendezvous`（本机局域网 IPv4 非回环直连）、`tunnel`（仅经中继隧道）与 `turn`（客户端与主机各做标准 TURN allocation，经 TURN 互通）三种模式运行 `wrp-world-client` 发 `Describe`，输出 `verification.json`（包含二进制 sha256、检查用时、命令输出与诚实边界）。当前本机结果：`passed: true`（`rendezvous`、`tunnel`、`turn` 均通过）。

### 17.2 两台真实机器（局域网直连 + 跨网隧道）

1. 任选一台可达主机（如 VPS 或其中一台机器）运行中继/引导：
   ```powershell
   python tools/verify_zero_config_multihost.py serve --listen 0.0.0.0:9000 --bin-dir target/debug
   ```
   （云安全组/防火墙放行 UDP 9000；如需只接受签名记录可加 `--trust-key <公钥hex>`。）
2. 主机侧（运行真实世界服务）：
   ```powershell
   python tools/verify_zero_config_multihost.py host --workdir host --relay <中继IP>:9000 --bin-dir target/debug
   ```
   输出 `host-ready` 后保持运行；把 `host` 目录下的 `client-info.json`、`client.cert.der`、`client.key.der`、`host.cert.der` 四个文件复制到客户端机器（均为本次验证生成的临时合成凭据）。主机侧同时启动世界宿主、记录发布节点（`alice`）和隧道监听转发器（`alice-tunnel`）。
3. 客户端机器：
   ```powershell
   python tools/verify_zero_config_multihost.py client --workdir client --info client-info.json --mode all --bin-dir target/debug
   ```
   - `direct`：离线邀请 + 局域网直连（跨网时预期失败，属正常）；
   - `tunnel`：只配置 `tunnel`，强制经中继隧道连接真实世界宿主；
   - `turn`：只配置 `turn`，经标准 TURN 分配连接真实世界宿主（主机侧可用 `wrp-zeroconf turn-server` 或外部 TURN，并以 `--turn-server` 写入 info）；
   - `auto`：rendezvous 查找 + 隧道/TURN 回退；
   - 输出 `client-result` JSON，`passed: true` 表示对应路径成功到达并收到 `Description`。

### 17.3 这轮达到的“预发布”范围与未完成项

达到（有本地可复现证据）：

- 真实 WRP QUIC 世界服务可通过零配置发现直连（含签名记录、信任锚、序列刷新）；
- 无公网 IP 的双方可经一台可达 `serve` 的中继隧道互通真实 WRP QUIC 流量（`wrp-world-client`/`wrp-world-host` 原样使用，证书 pin 与业务“只发一次”语义不变）；
- 多客户端/重复会话可连续工作（`session: "auto"` + 隧道监听模式），断线重连不受旧 `attach` 阻塞（隧道客户端临时身份）；
- 多机验证脚本与 `local`/`host`/`client`/`turn-serve` 角色命令可在真实第二台机器上直接执行；
- 标准 TURN (RFC 8656) 适配：真实 WRP QUIC 客户端经 `turn` crate 的 TURN 服务（进程内、`turn-server` CLI 单边）以及客户端+主机双端 `turn-host` 分配互通到真实世界宿主；
- 副本组客户端（含 asset/Alpine/account）支持通过 `discovery_file` 展开发现候选；
- 签名撤销可由任意端点发起（密钥认证），支持 `--revocation-store` 持久化与 `--propagate-to` 跨服务端传播。

未完成（不得宣称预发布已完成）：

- **真实两台/三台物理机的验收记录**：本机只有单物理机（`local` 模式在局域网地址上以多进程模拟），尚需按 §17.2 在第二台机器上跑一次并归档 `verification.json`；
- **公网原生 IPv6（N2）**：本机网络没有公网 IPv6 且无法从当前环境获取；多运营者证据缺失；
- **MASQUE/CONNECT-UDP 适配**、跨 TURN 服务商自动权限协商（当前静态 `--allow-peer`）与 TURN 生产凭证/审计/配额治理；
- 真实 NAT 打洞、对称 NAT、CGNAT 实测；隧道目前是明文 UDP 转发（QUIC 载荷仍端到端加密，但缺少流量混淆、速率控制与持久化撤销）；
- 完整 enrollment 链/密钥轮换、记录持久化（当前仅撤销阈值持久化）；Python 原型的签名发布与撤销传播。

## 18. 常驻部署与第二台机器接入（2026-12-22）

为了让“第二台机器拉取仓库后可以直接接入”，新增常驻部署工具 `tools/wrp_zeroconf_deploy.py`（profile `wrp-zero-config-deploy/1`）。它管理持久进程、状态文件、日志与可移植连接包，不修改路由或系统防火墙。

| 子命令 | 运行位置 | 作用 |
| --- | --- | --- |
| `host` | 主机（运行世界宿主的机器） | 启动 `wrp-world-host`（固定端口 7810，SQLite 持久化）、本机 `wrp-zeroconf serve`（引导+中继+隧道）、`tunnel-host`（监听模式 `auto` 会话）、本机 `turn-server` 与主机侧 `turn-host`、记录发布节点（60 秒刷新）；生成 `deploy/zeroconf/bundle/` 与 `join-bundle.zip`；默认自动执行自检（`auto`/`direct`/`tunnel`/`turn` 四种模式 `Describe`） |
| `relay` | 公网可达主机（VPS） | 只启动 `serve` 与 `turn-server`，输出引导/中继/TURN 端口与一次性 TURN 凭证，供跨网络场景使用 |
| `join` | 第二台机器 | 从 `join-bundle.zip` 或解包目录写入工作目录，用 `wrp-world-client` 按 `auto`/`direct`/`tunnel`/`turn`/`all` 模式发 `Describe`；`--watch N` 持续探活 |
| `status` | 主机 | 核对记录进程是否存活、端点与连接包路径；`--probe [mode]` 在本机重新自检 |
| `stop` | 主机 | 只终止状态文件中记录的进程（`host` 与 `relay` 的 `--dir` 相互独立） |

连接包内容：`client.json`、`client.cert.der`、`client.key.der`、`host.cert.der`、`invite.json`、`host-info.json`、`discovery-{auto,direct,tunnel,turn}.json`、`JOIN.txt`。凭据为每套部署生成的合成凭据，有效期 3650 天（`verify_zero_config_multihost.py` 的 `generate_credentials` 增加 `days` 参数），连接包含私钥，不得提交到仓库或公开发布；`deploy/` 已加入 `.gitignore`。

典型流程：

```powershell
# 1. 本机部署（同局域网可直接对接；跨网络时改在第 2 步部署 relay 后用 --relay-addr）
python tools/wrp_zeroconf_deploy.py host --bin-dir target/debug
# 2. 把 deploy/zeroconf/join-bundle.zip 复制到第二台机器（私密传输）
# 3. 第二台机器（branch wrp-v1-alpha）：
cargo build --locked -p wrp-node --bins
python tools/wrp_zeroconf_deploy.py join --bundle join-bundle.zip --workdir client-bob --mode all
python tools/wrp_zeroconf_deploy.py join --bundle join-bundle.zip --workdir client-bob --mode auto --watch 10
```

跨网络（第二台机器不在同一局域网）：先在一台双方都能出站访问的公网主机执行 `python tools/wrp_zeroconf_deploy.py relay --public-ip <VPS_IP> --turn-password <PW>`（云安全组/防火墙放行 UDP 9000、3478、49152-65535），再在主机执行 `python tools/wrp_zeroconf_deploy.py host --relay-addr <VPS_IP>:9000 --turn-server <VPS_IP>:3478 --turn-password <PW>`。此时记录发布节点只发布中继范围候选；发现层已修正为：`rendezvous` 查询失败或无可用直连候选且配置了 `turn`/`tunnel` 时不再整体失败，而是继续尝试 TURN/隧道回退（单测 `rendezvous_failure_falls_back_to_tunnel_listener`），符合 §5 第 7 步“引导不可达不阻塞回退”的语义。

防火墙：部署工具不静默改动系统防火墙。Windows 下在部署目录生成 `firewall.ps1`（为 `wrp-zeroconf.exe`、`wrp-world-host.exe` 添加入站允许规则），非管理员运行时不会应用，需在管理员 PowerShell 执行一次；Linux 生成 `firewall.sh`（ufw UDP 规则）。未放行时同机自检仍会通过（本机流量不验证入站规则），但第二台机器可能被主机防火墙拦截。

已验证（2026-12-22，单台 Windows 主机、局域网地址 192.168.1.101、进程常驻）：`host` 启动 6 个守护进程（世界宿主、中继、TURN 服务、隧道主机、TURN 主机、发布节点），自检 `auto/direct/tunnel/turn` 全部通过；跨一次独立命令调用后 `status --probe` 仍 4/4 通过（进程未被父进程退出回收）；对 `join-bundle.zip` 解包后的 `join --mode all` 4/4 通过；`relay` 独立角色与 `host --relay-addr` 外部中继模式的自检同样 4/4 通过。`cargo test -p wrp-node --locked` 全量通过（lib 27 含新增发现回退单测、bin 9、`zero_config_e2e` 7、`zeroconf_cli` 3 等），`cargo clippy -p wrp-node --all-targets --locked -- -D warnings` 与 `cargo fmt --all -- --check` 通过，`verify_zero_config_multihost.py local` 三模式通过。

边界：上述验证均在单台物理机完成，仍不构成“两台独立物理机”的 N2/public 验收记录；本机只有局域网 IPv4（无公网 IPv6/公网 UDP 入站），跨网络对接必须依赖 §17 的可达 `relay`/TURN 部署；本工具不实现 NAT 打洞、不自动配置防火墙/路由器，MASQUE、TURN 生产凭证审计、enrollment 链与密钥轮换仍属未完成项。

## 19. 记录持久化、主动 STUN 与 TURN 权限/治理增量（2026-12-22）

本轮补齐 §17.3/§18 中列出的本机可验证缺口：

- **引导记录持久化**：`wrp-zeroconf serve --records-store FILE` 启动时加载并校验记录仓库（节点 ID、seq、过期时间、候选校验、签名广告验签与信任锚过滤；损坏/超限拒绝启动，且在存储校验成功前不打印 `listening`），注册、撤销、过期清理与 `revoke_sync` 后写回；写入使用同目录临时文件 + `sync_all` + 原子重命名，失败不破坏旧文件。未过期且通过校验的记录在服务重启后仍可 `lookup`，不再依赖发布节点在重启后重新注册；已过期或低于撤销阈值的记录加载时丢弃；撤销后持久化条目同步移除。`wrp_zeroconf_deploy.py` 的 `host` 与 `relay` 均默认写入 `relay/records.json`。
- **主动 STUN 映射探测**：新增 `wrp-node::stun`（RFC 5389 Binding 请求/响应，XOR-MAPPED-ADDRESS IPv4/IPv6，事务 ID 校验）。`serve` 在同一 UDP 控制端口多路复用 Binding 请求（仍受来源令牌桶约束）；`wrp-zeroconf stun-probe --server HOST:PORT [--timeout-ms N]` 主动探测并输出 `{"event":"stun-mapping","address":"...","ip":"...","port":...}`。节点注册时仍同时使用 `registered.observed` 映射候选；STUN 接口用于独立探测与后续打洞信令。
- **跨 TURN 权限自动协商**：§6.1 新增 `turn_listen` / `turn_permit`；发现层 `turn.host_id` 存在时，客户端在 TURN allocation 后把自身 relayed 地址经引导转发给目标主机 `turn-host`；`turn-host` 动态建立 permission（空/单字节探测到对方 relayed 端口，避免 ICMP 不可达误杀分配）。端到端测试 `cross_turn_allocations_negotiate_permission_via_rendezvous` 使用两个不同 `--public-ip`/`--relay-bind` 的 TURN 服务，无 `--allow-peer` 场景下经协商打通真实 world host/client。
- **TURN 审计与准入治理（原型）**：`turn-server --audit-log FILE` 写 JSONL（认证成功/失败原因、用户名截断、来源、分配关闭的 relay/五元组）；`--credential-ttl SECONDS` 过期拒绝；`--auth-rate N` 按来源 IP 限速。单测覆盖 TTL/限速，CLI 测试覆盖审计文件写入。
- **部署工具**：`host`/`relay` 启动 `turn-server` 时写 `logs/turn-audit.jsonl`，`turn-host` 接收 `--rendezvous`/`--id`，连接包 `turn.host_id` 自动生成；端点输出新增 `stun`（与中继同 UDP 端口），`JOIN.txt` 注明 STUN 探测地址。新增 `tools/verify_zero_config_deploy.py`：在临时目录与备用端口自动执行 `host` 启动与自检、`status --probe`、`stun-probe`、`join --mode all`、记录/审计产物检查与 `stop` 清理（当前 6 项检查全部通过，证据 `artifacts/zero-config-deploy-20261222/verification.json`）。

验证（单台 Windows 主机）：`wrp-node` 全量测试通过（lib 30 含 STUN 3 项、bin 12 含记录原子持久化/撤销清理、`zero_config_e2e` 8 含跨 TURN 协商、`zeroconf_cli` 6 含记录重启持久化、损坏记录仓库拒绝启动、STUN 与审计），Clippy `-D warnings` 与 fmt 通过；`verify_zero_config_deploy.py` 6 项通过；部署工具重启后自检 `auto/direct/tunnel/turn` 仍 4/4 通过。

尚未完成（诚实边界）：**真实 NAT 打洞状态机**（需要主机 QUIC 监听套接字参与主动出站打洞、双向同时探测与真实 NAT/CGNAT 验证；本轮只落地主动 STUN 映射探测，未宣称打洞完成）；MASQUE/CONNECT-UDP；TURN 生产凭证外部签发/持久化配额账本/多进程审计聚合；enrollment 链与密钥轮换；真实第二台物理机/公网 N2 证据。

## 20. 双机免网络配置试用（2026-12-22）

[WRP Link](../../experiments/wrp-link/README.md) 以独立 Rust 程序验证 §4 的邀请流程。双方在本机生成临时身份，房主生成一条私密邀请。访客校验主机公钥，房主把首次有效邀请绑定到经过认证的访客公钥。明文地址、私钥、TURN 密码和任意中继 URL 均不进入邀请码。仅支持临时 Helios 房间，未将临时身份映射到持久账户。

该试验允许在中继上先建连，再由 iroh 选择可达的直连路径。与 §5 的直连优先顺序不同，这有助于避免等待所有直连超时。中继选择限于预置的 n0 服务。服务中断且没有局域网发现或有效直连路径时，跨网接入可能失败。正式部署仍需多运营者备用中继、域授权、身份恢复、配额和独立网络验收。

原生 wrp-node 发现路径也修正了回退行为。合法候选不会因为可选 TURN 或隧道启动失败而丢失，成功分配 TURN 后仍通知跨服务权限。没有可用路径时返回错误。证书绑定、签名邀请校验和协议内授权继续独立执行。

两台真实设备已分别完成自动直连和禁用 IP 直连的中继验证。结果仅适用于本节的临时会话，详见试用记录。§17–19 的运营者部署、多副本跨网、公网 IPv6 和真实 CGNAT 验收仍独立跟踪。
