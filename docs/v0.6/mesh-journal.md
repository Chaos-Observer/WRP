# MESH 持久化请求与恢复契约

本增量适用于 WRP-MESH-2、WRP-MESH-2S 与 WRP-MESH-2T 的参考协调客户端。既有创世配置、意图编码和决定根保持不变。节点新增相同已安装记录的幂等重试行为，第三方旧节点仍可能拒绝该重试，必须通过能力或实际兼容测试确认。

## 故障问题与目标

2T 的未决传输权限投票会暂停普通查询。恢复若先读取 head 或 pending，就可能无法继续原投票。客户端需要在首次网络发送前持久保存原签名请求，在安装前持久保存独立验证的多数决定。进程重启后直接使用这两类材料恢复。

协调者不拥有额外授权。账户密钥、节点密钥与 TLS 私钥都留在各自原有保管位置。日志保存签名请求、已验证公开历史和安装观察，内容可能包含社交关系、消息密文、授权范围及资产引用，须使用用户私有目录、操作系统权限和受控备份。日志当前未加密。

## 日志状态

| 阶段 | 持久内容 | 恢复操作 |
| --- | --- | --- |
| idle | 已验证历史，无活跃请求 | 显式同步或提交新请求 |
| prepared | 原签名请求、前置高度与状态根 | 对显式席位名单重投同一请求 |
| certified | 原请求与已验证多数决定 | 重发同一安装记录并观察节点状态 |
| installed | certified 内容，加至少两席对目标记录的安装观察 | 可提交下一请求或显式同步 |

installed 是本客户端当次观测结果。该结果没有独立签名，不构成新的共识证明，也不保证节点此后始终在线。submit 与 resume 的返回值为已验证决定，调用者仍须检查 status 以区分 certified 与 installed。安装观察不足时仍会返回已确认决定。

一个日志最多保留一个活跃请求。未知结果的 prepared 不允许被另一请求覆盖。新请求发送前，旧决定必须再次补装并取得至少两席观察。操作键冲突和历史决定继续采用已有 SDK 语义。一个日志只允许一个写入者，跨进程锁覆盖网络等待与分阶段持久提交。

## 节点幂等安装

已安装位置只接受与本地原记录逐字节一致的重试，返回该历史记录的 post-state root。即使节点已继续前进，也不会回退状态。同位置不同记录直接拒绝。新位置仍执行原有签名、状态转换与多数证书验证，传输身份授权检查仍在数据库事务内执行。

install_page 保持其原有返回语义，返回整批执行后的当前状态根。历史单条 install 返回历史根与批量安装返回当前根的差异应由调用者明确处理。

## SDK

```python
from wrp_runtime.mesh_journal import JournalClient

client = JournalClient(plan, journal_path, page_size=8)
peers = [(seat_id, authenticated_rpc), (other_seat_id, other_authenticated_rpc)]
decision = client.submit(signed_packet, peers)
status = client.status()

# 进程重启后不依赖 head-first 查询
reopened = JournalClient(plan, journal_path)
decision = reopened.resume(peers)
```

peers 必须明确声明预计席位身份，投票响应须与预计身份及本地确定性结果匹配。成员替换的决定仍须满足前后成员多数，安装观察只计入后继成员。此处成员轮换测试使用普通 MESH 席位，2T 在预先固定候选席位范围内的动态健康名单与成员替换已有四进程 IPv6 回环测试，跨运营者身份托管尚未验证。

## CLI

日志模式的端点清单每行有五项，证书相对路径以该清单目录为基准。

```json
[
  ["seat-public-key-1", "node1.example", 7443, "server-spki-sha256-1", "node1.pem"],
  ["seat-public-key-2", "node2.example", 7443, "server-spki-sha256-2", "node2.pem"],
  ["seat-public-key-3", "node3.example", 7443, "server-spki-sha256-3", "node3.pem"]
]
```

先显式同步新日志，再提交签名包。恢复命令直接使用已保存原请求或决定，不预先读取远端 head。

```powershell
python -m wrp_runtime.mesh_cli sync plan.json --pin PLAN_DIGEST --tls client-tls --peers journal-peers.json --journal coordinator.db
python -m wrp_runtime.mesh_cli submit plan.json --pin PLAN_DIGEST --tls client-tls --peers journal-peers.json --journal coordinator.db --packet signed.json
python -m wrp_runtime.mesh_cli resume plan.json --pin PLAN_DIGEST --tls client-tls --peers journal-peers.json --journal coordinator.db
python -m wrp_runtime.mesh_cli journal-status plan.json --pin PLAN_DIGEST --journal coordinator.db
```

cache 与 journal 互斥。已有无日志命令仍保持其四字段端点格式。journal-status 只读取本地状态，无需 TLS 或远端节点。CLI 决定输出位于标准输出，提交与恢复后的日志状态位于标准错误输出。

## 验证与边界

- 三个剖面各执行 prepared、voted、certified、installed 与 receipts 阶段真实进程退出，共十五个退出场景。
- 三个独立 2T CLI 节点在 IPv6 回环使用独立证书与数据库。另起 CLI 协调者进程，分别在投票、证书确认与安装阶段退出，恢复后全部三席一致。
- 单元场景覆盖少数响应、身份不符、重复席位、日志损坏、写入者竞争、安装回执丢失、退役席位与新成员确认。
- 身份加入、社交同意、密文消息去重、资产发行、AI 预算与撤销均通过同一持久客户端。独立 SDK 能在无门户进程情况下读取并验证相同历史。

当前日志从创世重放完整历史，空间和启动成本随历史增长。尚未整合 MESH 长期归档裁剪。日志与同目录 writer 文件应共同保管，不得在进程运行时替换或删除锁文件。该锁是并发协调措施，没有提供防回滚锚点。SQLite FULL 同步及进程退出测试不能代表突然掉电、磁盘损坏或任意文件系统的全部行为。

安装观察支持两种形式。节点恰在日志目标高度时核对完整 head。节点已经继续推进时，客户端核对目标位置的逐字节历史记录。历史证明只说明该决定已经进入该节点的持久历史，不能代替当前 head 的新状态观察。缺少观察且远端已推进时，resume 可以先使用历史证明完成当前决定，下一请求仍需要显式 follow 同步到最新历史。prepared 请求已由别处完成时，可采用[已安装历史恢复规约](mesh-reconciliation.md)中的 reconcile。该路径先独立验证连续后缀，再原子解决活跃请求。prepared 允许逐字节相同原请求已在更后位置确认，certified 继续绑定原位置与决定。原请求没有出现在有效后缀中时，保留原请求，不会自动重签或重提。多个不同未决请求的分裂票恢复继续使用既有剖面规则，本日志没有自动选举或任意丢弃请求功能。

若请求撤销了当前 TLS 身份，继续安装可能需要参与者原先已授权且未被撤销的另一传输身份。resume 不提供越权通道。健康观察仍未建立线性化全网撤权屏障，外部副作用仍需执行点授权代次与已确认顺序。

本增量的网络验收全部在一台机器。没有新增三物理主机、跨运营商、公网 IPv6、NAT、中继或多运营者证据。传输服务为应用会话保留 8 个槽位，并为节点健康探测保留 2 个独立槽位，总接入上限为 16。健康探测不会因 8 个长应用会话而被阻断。每条连接按首个请求固定到一个容量池，不能在健康和应用类别间切换。该设计仍需公网压力测试，不能宣称已经解决全部拒绝服务风险。

## 后缀恢复与源码安装

跨协调者恢复见[已安装历史恢复规约](mesh-reconciliation.md)。独立安装入口与历史实验模块的限制见[源码安装说明](../history/lab/mesh-source-install.md)。

## 连接中断后的未知结果

传输连接发送失败、回复丢失或超时后会关闭，后续调用该连接直接失败。服务停止可以发生在持久化之后、回复之前，此时必须保留原请求并用新认证连接执行 resume 或 reconcile。不得根据连接中断断言业务没有执行。相关验证见[连接生命周期契约](mesh-service-lifecycle.md)。
