# F1 单域签名交互帧实验

在一个固定规则域中，玩家 0、代理 1 和玩家 2 共用两份额度，席位 3 为授权者。三个无主物品各需一份额度。这是验证 W1 能否接纳交互结果的实验规则。席位由宿主固定，代理由模拟脚本签署请求。

~~~text
plan = [nonce32, player0, agent, player2, owner]
scope = SHA256("WRP-F1-PLAN" || 0x00 || CBOR(plan))
body = [scope,[seat,operation,target_tick,verb,target]]
packet = CBOR([body,Ed25519.sign(key,"WRP-F1-INPUT" || 0x00 || CBOR(body))])
frame = CBOR([tick, sorted_unique_packet_bytes])
~~~

每席独立密钥，操作号和帧号为正 63 位整数。首帧为 1，逐帧递增，每帧一至八份去重后输入，沿用 W1 单条 2048 字节与单段 12288 字节上限。应用在外部确定封闭输入集。见证独立验签、复算完整历史，再参与投票。

- 字节排序固定编码。业务裁决优先执行授权者对席位 1 的永久撤权，再从席位 (tick-1) mod 3 起轮转，席内按操作号递增。同一席位每帧每种动作仅受理一次新请求。
- 唯一操作键为席位和操作号。同一批次同键不同内容拒绝整帧。已记录操作的相同输入重试返回原决定，修改内容返回 ID_CONFLICT。当前撤权优先于历史查询。未见过的过期输入返回 LATE，未来输入拒绝整帧。
- 取物时先判断帧开始时的存活状态，再检查物品和共享额度。归属只允许从无主变为持有。开枪依据帧起点状态判定，允许同帧互相命中。死亡不自动丢弃物资。
- 每帧结果只在取得 W1 多数确认后发布。恢复时通过承诺选取历史并重新投票。未获回复依然可能已经接受。实验不发出对外付款等副作用。

~~~text
python conformance/check_frames.py
python conformance/ssh_frames.py kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB evidence.json
node conformance/node/audit_frames.mjs evidence.json expectedRoot
~~~

三机环境与 [M1](membership.md) 一致。独立验证器只针对本组固定预期动作及结果，检查输入签名、证书前缀、状态和回执字节。席位轮转无法保证跨帧公平，未验证输入遗漏、真实玩家延迟、跨域原子交易、回滚、物理引擎或实时帧率。
