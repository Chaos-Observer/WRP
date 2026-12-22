# FW1-C1 · 固定信任组的资产保管交接实验

[候选契约](../project/domains/federation-contracts.md)的有限实现。独立运行库位于 [custody.py](../../wrp_runtime/custody.py)。只需 Python、SQLite 和 cryptography。无官方门户、全局数据库或账户服务依赖。每个域有一个可信签发者，独立保管私钥。调用方负责主体授权和业务许可。该剖面不能证明签发者没有双签，不能直接用于互不信任的运营者。

## 逻辑记录与字节

本实验使用仅含数组、受限 ASCII 串和非负整数的紧凑 JSON，禁止多余空白和转义别名。单条上限 65,536 字节，链上限 32 步。符号由 1 至 64 个英文字母、数字、下划线或连字符组成。H 是紧凑记录的 SHA-256 小写十六进制。公钥和摘要均为 64 位十六进制，签名 128 位，操作随机数 32 位。签名记录为 [body, signature]。Ed25519 签名输入为 ASCII 的 WRP-FW1-C1、一个零字节和 body 的紧凑编码。信任组包含 2 至 32 个不同的域和公钥，按域名 ASCII 升序构造 [域,公钥] 数组的列表，H 得到 scope。

~~~text
issue = signed(["issue","FW1-C1",issuer,serial,owner,policyDigest])
root = H(issue)
lock = signed(["lock",root,previous,source,target,generation,nonce,scope])
final = signed(["final","accept" | "reject",H(lock)])
step = [lock,final]
request = [issue,history,lock]
evidence = [issue,history]
~~~

首次 previous 为 root，以后为 H(前一步)。第 0 步从发行域开始，之后使用上一步的保管域。generation 必须等于前面已关闭的步数。拒绝也递增代次，保管地保持。锁由源域签署，终局由目标域签署。每个发行域内同一 serial 只允许一份创设记录。相同操作键与相同目标及代次重试返回原请求，改变参数拒绝。达到长度上限必须停止新交接，不能静默截断。

源端把锁和待发请求写入同一事务。目标端先验证完整历史与本地前缀，再同事务写入唯一终局、库存和收件去重记录。迟到的竞争决定得到原终局。执行源端完成时必须匹配原请求并核验目标终局。资产返回的完整链包含旧锁时，先据链中的真实终局关闭旧待办，再安装返回结果。旧回执只提供原事务的历史答案，调用者必须另查当前代次。

## 重要边界

只核验一份自带公钥的文件不足以建立外部信任。示例 CLI 把文件的 pins 当测试输入。真实验证端要从预先选择的信任起点取得这些公钥。对历史快照的有效签名不能证明最新状态。修改保管权仍需当前域确认。数据库回滚保护、成员证书链、用户签名、动态发现和稳定密钥轮换仍待接入。

[换届检查](../../wrp_runtime/custody_checkpoint.py)是独立的冻结状态实验。旧组三席中至少两席确认冻结，新组三席中至少两席确认安装，新旧集合恰好替换一席，确认分别绑定阶段、版本、相邻代次和同一快照。摘要覆盖 issuance、assets、inbox、outbox 各表的有序行和行数。缺任一终局或待发锁时不得安装。调用者须事先固定成员与代次，并在快照期间真正停写。实验未实现自动停写、私钥迁移、宕机后选举或换届期间在线提交。不能把本地换届测试解释成三机动态换届。

## 复现

在 WRP 根目录运行以下命令。Python 创建和核对固定测试向量，Node.js 使用独立验证代码核验同一份链。测试私钥只由公开的固定测试材料生成。三机记录采用各设备临时生成的独立密钥，复核文件仅含公钥与签名。

~~~text
python -B conformance/scenarios/check_custody.py
python -B conformance/scenarios/check_custody_checkpoint.py
node conformance/node/custody_audit.mjs artifacts/design-fw1/three-host.json
python -B tools/models/model_federated_transfer.py
python -B tools/models/model_delegation.py
~~~

[三机驱动](../../conformance/ssh_custody.py)的输入依次为两个用户名与主机、各自主机公钥指纹、一个尚不存在的报告路径，凭据经交互提示输入。临时工作目录在退出时清理。传输为局域网 SSH，经发起端调度。各域无共享数据库。该路径验证跨设备交接语义，未验证公网直连和独立运营者的信任建立。
