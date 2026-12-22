# W2 分段封存与区域恢复

**v0.6 实验草案**。一个区域的历史超过单份 [W1 日志](witness.md) 容量后，接管者可以从创世配置逐个验证段头，加载最新快照，最后向多数见证恢复活动段。封存位置只统计业务记录，包含拒绝和重试。封存标记本身不占业务位置。W2 使用独立配置域，不能将 W1 的现有证明直接当成 W2 证明。

[安全恢复补充](segment-safety.md)规定投票前容量预检、独立锚点和八个安装中断点的恢复行为。字节格式保持不变。

## 1. 信任与职责

W2 沿用 W1 的三个固定见证、两个候选写者、每任期一个顺序提案者及 Ed25519 签名。调用方预置 [E1 清单](escrow.md)、成员、公钥和区域。见证从本地持久状态选择当前段，对本机请求串行处理。协调端验证业务、重放投影，获得同一任期同一历史的至少两张不同成员的有效票后才可对外发布结果。见证校验协议、历史与快照摘要并保存数据。多数签名不证明恶意写者提供的业务计算正确。

## 2. 线格式

H 是 SHA-256，B 是确定性 CBOR，P 是 ASCII 文本后接一个零字节。group、签名域、proof 与 W1 相同。start 初始为 0，config 初始为 genesis。L 是本段业务记录的原始字节串数组。用当前 config 按 W1 计算前缀根。所有摘要均为 32 字节。

~~~text
genesis = H(P("WRP-W2-GENESIS") || H(P("WRP-W1-GROUP") || B(group)))
pos     = start + len(L)
prefix  = W1.head(config, L)
digest  = H(P("WRP-W2-STATE") || snapshot)
seal    = B(["seal", pos, prefix, digest])
root    = H(P("WRP-W1-LINK") || prefix || H(seal))
header  = B([term, seal, proof])
next    = H(P("WRP-W2-NEXT") || config || uint64be(pos) || root)
~~~

封存只能在非空段最后出现一次。完整证书对应 L 末尾追加 seal。紧凑验证者从段头恢复 root，逐票核对 WRP-W1-VOTE 的签名和 [config, term, pos - start + 1, root]，检查成员资格、去重、条数和位置范围。随后将 (pos, next) 用作下一段的 (start, config)。任期和投票者组合只用于验证。同一封存在接管后重新获证仍派生同一后继。

## 3. 快照 v1

snapshot 为 B([1, planDigest, region, tables])。tables 按下表从上到下排列，每张表是行数组，每行按表中顺序编码为数组。表内按完整行的 CBOR 字节串以无符号字节作字典升序排列。空表编码为空数组。

| 表 | 行字段 | 保留目的 |
| --- | --- | --- |
| pool | 1, owner, world, domain, name, resource, action, balance | 资源范围与可用余额 |
| spending | grant_hash, used | 防止恢复后重复使用额度 |
| revoked | grant_hash | 继续执行撤权 |
| allocation | agent, op, grant_hash, units | 保留已成功预留 |
| wrp_decision | position, world, domain, actor, operation, digest, status | 重试、冲突与原拒绝结果 |
| outgoing | op, dest, units, status | 重发尚未确认的同一转移 |
| incoming | src, op, units | 重复到达时避免重复入账 |

grant_hash 使用原始摘要字节。代理标识使用 wrp:agent: 加代理原始公钥的 SHA-256 小写十六进制。决定表的 position 属于决定表自身，与绝对封存位置分开。投影在独立临时库中根据受信清单初始化，仅恢复上述固定表。恢复时核对状态摘要、版本、清单、区域、表和行宽、预算范围及账务约束。重新编码必须逐字节相同。失败时丢弃整个临时投影。快照不携带可执行 SQL 或私钥。

## 4. 封存、安装和接管

1. 写者在私有投影执行已接纳历史，生成快照并提出 seal。见证先持久化匹配摘要的快照，再记录投票。单独存入正文不能移动归档位置。
2. 缺少多数回复时写者进入 FENCED。接管者按 W1 选择历史并重放，遇到封存必须重算相同快照。已获证的写者进入 SEALED，禁止向该段继续追加。
3. 各见证检查多数段头与正文，预建下一段日志，已有预建日志须属于该成员及新配置且为空。归档以事务核对前驱、保存段头并推进位置。切换后才清理旧日志行。重复安装相同段头和正文可安全返回。
4. 重启时逐段核对绑定，只读取最新快照正文。缺少当前投票日志、绑定不符或历史损坏的见证不得重新投票。禁止用快照重建空的活动日志来替代丢失的承诺。
5. 调用 Archive.recover 时可传入独立保存的可信 floor，包含位置和配置。链必须经过该点才可接受。没有外部锚点时，无法识别完整但过时的归档。恢复快照后仍须对活动段执行 W1 多数接管，不能凭归档取得写权。

## 5. 资源与验证边界

每段最多 127 条业务记录，每条至多 2048 字节，写者将总载荷限制在 12160 字节，预留一条和 128 字节供封存使用。绝对位置须小于 2^63。调用方主动调用 seal，达到边界会收到 seal required。快照必须为 1 至 24576 字节。去重和转移记录会增长。写者在正式提案前用隔离投影检查候选快照，超过上限时拒绝受理，保持当前状态仍可封存。旧活动历史若已超限，则恢复保持停止。段头校验成本随段数增长。清理旧行不保证释放磁盘空间，旧快照与孤立正文尚无自动回收策略。

本实验只验证固定成员的崩溃恢复。尚未处理全部见证同时回退、密钥克隆、恶意成员、在线成员变更、真实时钟下的授权过期和公网传输。快照对见证可见。跨区转移继续遵循 E1 的重试与确认规则。

## 6. 复核

在源码或评审包根目录运行以下脚本，Python 路径重新执行场景并与固定向量比对，Node.js 路径独立验证段头、全量重放、三份快照和增量恢复后的最终字节。

~~~sh
python conformance/check_segments.py
python conformance/recovery/check_segment_safety.py
node conformance/node/check_segments.mjs
~~~

[固定向量](../../specs/v0.6/segments-1.json) 每段 48 条，切点为 48、96、144。第二次封存模拟落盘后丢回复，换多数接管。最后一次恢复从 144 重放两条，确认发往 C 的转移并再执行一次被拒绝的请求，到达 148。三地合计可用 72、预留 28、在途 0。参考 [归档实现](../../wrp/segments.py)、[协议适配](../../conformance/segment_wire.py) 与 [复核记录](../history/reviews/segments-review.md)。
