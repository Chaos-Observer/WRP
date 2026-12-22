# F2 多数接纳与完整封帧

F2 是可选的单域实验规约。使用 [W1](witness.md) 同一条日志保存输入和裁决边界，沿用 [F1](frames.md) 席位、动作、轮转和资源规则。由三个独立持久化见证中的至少两个确认每一批输入。任期中只有一个指定提议者。宿主必须固定可信计划和组配置，见证只能运行绑定的规约。F1 和 F2 分开建组，不允许同组降级。

## 线上格式

使用核心实验 CBOR 的唯一编码。下列字符串域标签末尾均追加一个零字节，H 为 SHA-256。plan 为随机 32 字节作用域标识、两名玩家及代理和授权者的四把 Ed25519 公钥，顺序见 F1。plan 五项、三个见证及两个提议者的公钥共十项必须互异。

~~~text
scope  = H("WRP-F2-PLAN" || 00 || CBOR(plan))
fields = [scope, region, members, writers]
config = H("WRP-W1-GROUP" || 00 || CBOR(fields))
body   = [config, [actor, operation, tick, verb, target]]
packet = CBOR([body, Sign(actorKey, "WRP-F2-INPUT" || 00 || CBOR(body))])
admit  = CBOR(["admit", sorted(packetBytes)])
close  = CBOR(["close", tick, H("WRP-F2-SET" || 00 || CBOR(sorted(allPendingPacketBytes)))])
proof  = CBOR([term, history, votes])
~~~

每份 proof 都使用 W1 的完整历史和多数证书。签名输入绑定具体区域和成员配置。封帧记录经 W1 历史链绑定全部前项、配置和顺序。按原始字节升序排列包，拒绝重复包，批次边界不参与业务优先级。

## 接纳、封帧与恢复

1. 客户端保存签名原包。相同席位和操作号只能指向同一命令。重试先查证明，禁止再次追加已出现的键。操作号和帧号均为正 63 位整数。仅接受下一逻辑帧，初始为 1。封帧顺序决定截止时间，不使用发送端时钟。
2. 每批至少一个输入，整批成功或拒绝。每名行动者每帧最多两条，授权者最多一条，合计七条。F1 继续限制同席同种动作。代理可以在接纳后、裁决前被撤权，接纳不会提前改变库存、生命或权限。预留席位不保证授权者一定能及时送达。
3. 每次接纳必须为当前完整集合预留一次 close 的字节和条目。单项上限 2048 字节，整段最多 128 项、12288 字节。超过限制须停止接纳，已接纳的一帧仍能封闭。尚未实现段间延续。
4. 每个见证独立重放历史，在投票前拒绝签名错误、跨组输入、过期或未来帧、重复键及容量超限。close 必须严格匹配所有待裁决原包，禁止空帧、删减、添加或指定子集。裁决调用 F1 状态转换，先撤权再按轮转顺序处理同帧动作。只在 close 取得多数证书后发布效果。
5. 客户端以预先固定的计划、组和原包调用 receipt。证明必须通过成员、签名、任期、长度和历史根检查。ADMITTED 只证明该前缀接纳了输入，ACQUIRED、DENIED 等是该动作的历史结果。历史查询不授予新权限。旧证明不能证明最新进度。缺失、超时或单份投票均不能表明操作失败，应在恢复后查询，再按需重交原包。
6. 换主必须遵循 W1 承诺和采纳规则，从新多数恢复并重新确认历史。重放必须保留未封帧的集合。少数写入可能被采纳，未承诺给客户端的请求也可能生效。外部应用效果仍需独立的幂等投递策略。

## 复核与边界

~~~text
python conformance/check_ingress.py
python conformance/recovery/check_ingress_recovery.py
python conformance/ssh_ingress.py kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB evidence.json
node conformance/node/audit_ingress.mjs evidence.json expectedRoot
~~~

Node.js 复核器使用固定场景预期值。接管矩阵遍历三个旧多数、三个新多数、接纳或封帧两种中断位置，以及零、一、两份落盘。单份落盘固定写至旧多数中的较小编号。三机驱动使用 SSH 传输，强制中止已落盘的一个见证进程，并丢弃另一份响应。

每帧 k 批输入需要 k+1 次 W1 多数提交，换主另计。完整历史重放和全量证明适合短轨迹复核。无多数时停写。安全性依赖 W1 的故障假设和持久化连续性。未保证接纳前无审查、恶意多数下的正确性、封帧活性、实时延迟、身份轮换、跨域交易或拜占庭容错。
