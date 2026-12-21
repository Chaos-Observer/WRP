# 运行框架应用状态机适配与社交复制

## 目标

运行时抽出确定性应用边界，使社交使用独立域、独立日志和独立授权配置。同一套持久 Raft 日志、QUIC 身份绑定、快照限制和运行生命周期可复用。世界和社交仍分别组成独立复制组，不让世界 voter 因托管世界自动读取或决定社交数据。

## 应用接口

应用定义 marker/profile、request、response、state、初始状态、apply、encode、decode_validate、extends_history。应用转移不得访问墙钟、网络、模型或宿主文件系统。返回业务拒绝也必须随一致日志应用，内部错误终止应用而不制造成功。应用可只导出明确授权的只读投影。复制层不能将原始状态编码暴露给用户连接。

OpenRaft 类型配置由应用类型实例化，仍使用既定 u64 member、OpenRaft 默认多数派及既定日志类型，不发明共识或密码算法。存储和网络的 wire profile 与应用 marker 都要绑定，泛型抽取本身不得改变世界已验收字段编码。类型安全防止社交命令误入世界状态机。若无法保持旧 schema/字节兼容，则显式新profile和migration门槛，不自动打开旧库。

## 社交状态编码

先提供有界、版本化、按接受 revision 排序的 intent+decision 历史快照。重新安装必须从空状态完整重放，比对每个决定、连续性、操作键、成员代次和消息范围。快照只在受信 voter 之间传输，不能作为公共账户导出。只比较 revision 不足以保证不丢旧历史，必须核对旧接受记录是新状态的相同前缀。

基础模型仍是 4096 接受操作、1024 消息及 4 MiB 信封预算。不会通过增大常量声称解决长期运行。长期保留需要独立 receipt与内容保留契约。现阶段全历史快照包含投递载荷，使用合成信封，真实消息须在成熟E2EE完成后开放。

## 社交应用命令与读取

写请求是由用户 TLS enrollment 推导的 actor、operation 和 WireCommand 解码后的领域命令。不同客户端并发 follow/block/post由同一社交域排序。查询 relationship、room role、mailbox、lookup必须使用全新 quorum read-index并等待已提交应用。描述返回 social-raft-host/1、actor、domain及静态授权摘要，replicated=true且E2EE=false，禁止伪装已有端到端保密。

用户社交单宿主social-single-host/1继续独立。新社交复制服务具有显式profile，浏览器严格schema和companion必须分别识别。世界 replica_group不能直接作为社交配置使用，复用的只是底层固定目标与探测机制，社交组独立配置 domain和policy及证书。主节点退出后同一合成消息原键可恢复，少数派不返回最新邮箱或成员授权。

## 关键故障路径

- 失去多数派时禁止新消息、入群或授予读取权限。已缓存页面标明旧值并在权限重新读取失败时清空。
- block和RemoveMember在日志中先提交，后来的读屏障必须看到撤权。无法撤销对方曾合法解密或下载的字节。
- 同意检查与入队在同一条状态转移，不依赖客户端先读状态。
- Submit确认丢失只允许原键lookup或显式原字节重试，不新建message id。
- 快照损坏、成员代次回退、丢弃accepted历史、错domain或错policy拒绝，不清空旧库。
- 请求槽耗尽与底层I/O失败返回Unavailable，不能把原键已接受的事实改为普通拒绝。

## 验收顺序

先应用trait与现有世界回归，证明泛型抽取没有改变世界应用和QUIC/数据库契约。再社交快照边界、确定性重放、前缀验证。随后独立三进程社交复制，包括同意、并发block/send、入群历史、移除后读、主节点退出、minority拒绝、保留数据库重启、原键查重。然后双浏览器和三物理设备，最后公网与多运营者。所有实测标注相应拓扑，E2EE、生产身份和长期retention维持独立未完成门槛。


## 实现和运行

Rust 的 ApplicationConfig、ApplicationStore 与 ApplicationNetwork 按 WorldApplication 和 SocialApplication 实例化。世界保留 SQLite 应用标识 0x57525231、postcard 和 wrp-raft-quic-alpha/2。社交使用 0x57525232 和 wrp-social-raft-quic-alpha/1。为保持世界持久布局，State.world 字段名沿用，内部字节按应用解释。跨应用打开和快照替换有拒绝测试。历史版本原始生产库的升级演练仍待开展。

1. 运行 `cargo build -p wrp-node --bins --locked`。配置使用独立的本地私有目录。生成测试配置可运行 `python tools/create_browser_replica_fixture.py EMPTY_DIRECTORY --social`，仅用于 IPv6 回环。生产环境不能沿用测试身份。
2. 每个投票节点分别配置 member、domain、replica_bind、client_bind、database、certificate、private_key、members 和 clients。成员各有 id、address、server_name 和 certificate。客户登记 certificate 和 actor。各端分别保存自身密钥，所有节点核对同一成员集合和授权策略。
3. 先运行 `wrp-social-replica voter-2.json` 和 `wrp-social-replica voter-3.json`，首次建组时最低编号节点运行 `wrp-social-replica voter-1.json --initialize`。保留库重启均省略初始化参数。listeners_bound 只确认监听。已绑定的授权配置不能通过编辑配置覆盖。
4. 客户配置 world 字段填写社交 domain。actor、bind、certificate、private_key、server_address、server_name、server_certificate 均来自本地可信登记。必须设置 replica_group.host_profile 为 social-raft-host/1，未标明类型的旧配置仅适用于世界。配置 replica_group.enrollment_policy 和 alternates 启用复制组选路。各备用目标包含独立的 server_address、server_name、server_certificate。该字段结构与世界服务共用，必须单独登记社交证书与策略。主路径加备用路径最多八个。全组重启后若端口变化，须刷新地址。
5. 运行 `wrp-social-client CLIENT.json < REQUEST.json`，或启动 `wrp-social-companion CLIENT.json EXACT_ALLOWED_WEB_ORIGIN` 后在 /inbox 连接。会话口令只留在内存。每次选路核对 Describe 并通过 Lookup 取得多数派读确认，业务写只发给选出的同一连接。探测上限 4 秒，整次请求上限 12 秒。原生未配置组的直接模式仅面向指定端点，不能提供组选路检查。伴随程序无组时使用单宿主版本。
6. 单机独立进程测试运行 `cargo test -p wrp-node --test social_replica_cli --locked`。三机工具 verify_rust_replica_multihost.py 带 --include-social 顺序建立世界和社交组。双浏览器测试 connected-social.spec.ts 在两种模式运行。

## 运行上限

基础模型的队列载荷上限为 4 MiB。社交复制组另限制完整编码状态为 520192 字节，先达到任一上限即拒绝新增。此值为 (8 MiB − 64 KiB) / 16，给现有嵌套 JSON 字节数组和成员元数据预留空间。不能以 4 MiB 宣传复制组容量。后续需要二进制分块快照、保留策略与磁盘故障测试。

每个投票节点可读取关系和消息信封。仅允许合成测试消息。没有端到端加密、投递回执、生产级撤权或联邦。静态可信投票节点只处理崩溃故障。接受的原操作可查重，拒绝没有永久回执。
