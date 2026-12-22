# WRP 真机验证与可审查观测规约 v1

本文定义如何在用户提供的真实 Windows、Linux 或其他受支持主机上运行 WRP 验证，并把结果安全地收集为可复核证据。它补充全球部署手册和验收矩阵，不能把收集到的日志自动升级为公网或生产结论。

## 1. 目标和原则

真机验证的目标是回答四个问题：

1. 目标主机是否具备声明的网络、时间、资源和防火墙条件。
2. WRP 节点是否以唯一身份、正确 profile 和正确授权加入测试域。
3. 多写入者、故障转移、路径变化、恢复和门户退出时，协议结果是否保持不变量。
4. 证据是否能由另一台机器在不信任测试主机的情况下复核。

必须遵守以下边界：

- 观测工具只读取测试所需的系统信息，不读取个人文件、浏览器凭据、私钥、环境变量中的秘密或未授权业务数据。
- 真实机器使用专用 staging 目录、专用测试账户、专用 WRP profile 和明确的测试端口。
- 测试控制器不能成为业务权威。它只编排测试、发送故障指令和汇总证据。
- 节点身份、账户身份、业务操作键和传输路径必须分开记录。IP 地址不能当作身份。
- 所有写入测试使用合成数据。真实资产、真实社交关系和现实执行器默认禁止接入。
- 测试失败证据必须保留。重跑成功不能覆盖先前失败，也不能抹掉故障发生时的原始轨迹。
- 只有在报告中明确写出测试层级、故障域、网络运营者和源码摘要后，结果才可以进入 release gate。

## 2. 四类数据来源

### 2.1 节点自采集

每个 `wrp-node` 进程在测试 profile 启用后，写出受限的事件流。事件包含：

- `run_id`、`node_id`、`service_profile`、`domain_id`
- 事件 UTC 时间、单调时钟偏移和序号
- 当前配置摘要、源码摘要、toolchain、操作系统和架构
- 连接建立、TLS/QUIC profile、地址族和路径类别
- Describe、quorum read、业务写入和 lookup 的结果词汇
- operation key、payload digest、状态根、日志位置和结果摘要
- leader 变化、成员状态、快照安装、恢复、unknown 结果和 fencing
- CPU、内存、磁盘剩余量、文件描述符或 Windows handle 计数
- 事件脱敏规则版本

节点不能记录私钥、TLS 明文、完整业务 payload、访问 token 或未授权的用户标识。默认只保存摘要和必要的字段长度。

### 2.2 测试控制器

控制器只保存测试编排事件：

- 测试阶段开始和结束
- 目标节点集合及其声明角色
- 预期故障注入和实际执行结果
- 控制器到节点的命令摘要
- 远端命令退出码、超时和连接错误
- 收集到的 bundle 文件名、长度和 SHA-256

控制器不得把远程登录密码、私钥、令牌或完整命令行参数写入日志。需要秘密的动作由用户本机安全代理执行，控制器只看到成功、失败和错误类别。

### 2.3 独立客户端复核

至少有一套不共享 WRP 运行库的客户端或 Node.js/Python 向量验证器，复核：

- Describe 响应和 profile
- 公共协议向量
- 状态根或 checkpoint 摘要
- 原始 operation key 的重试结果
- 传输路径变化前后的身份连续性
- portal 关闭后的直接节点读写

独立客户端不能直接修改节点数据库，也不能依赖门户返回的业务真相。

### 2.4 离线证据包

每个测试 run 结束后生成一个离线 bundle。bundle 至少包含：

```text
manifest.json
source-manifest.json
node-<node_id>/events.ndjson
node-<node_id>/system.json
node-<node_id>/network.json
node-<node_id>/process.json
controller/events.ndjson
faults.json
cleanup.json
checks/<check-name>.json
checksums.sha256
signature.json          # 有签名工具时生成，没有则明确标记 absent
```

`manifest.json` 必须记录 schema、run_id、开始/结束 UTC、测试等级、主机角色、网络运营者声明、源码摘要、锁文件摘要、工具链、执行命令摘要、结果、边界和是否包含受保护数据。每个文件都必须在 `checksums.sha256` 中出现。

## 3. 运行标识和时间

### 3.1 run_id

`run_id` 使用随机 128 bit 值表示一次测试。它不能包含用户名、IP、主机名或业务名称。节点、控制器、故障注入和离线 bundle 都使用同一个 run_id。

### 3.2 node_id 和 host_id

- `node_id` 是 WRP 节点长期身份，由节点自己生成并由 enrollment 绑定。
- `host_id` 是本次测试的短期匿名标识，由控制器为 run 生成。
- 报告可以同时展示 node_id 和匿名 host_id 的关系，但不能把公网 IP 写成长期身份。

### 3.3 时钟

每台机器记录 UTC 时间源、当前偏差估计和单调时钟可用性。跨主机延迟分析使用事件序号和控制器接收时间作为第二参考。不能因为墙上时钟不同就修改业务历史，也不能把本机时间当成全局提交时间。

## 4. 真机运行阶段

### 阶段 A：只读预检

预检必须先于节点启动，内容包括：

- 操作系统版本、架构、Rust/Node/Python 版本
- CPU 核数、内存、磁盘空间和文件系统类型
- 全局 IPv6 单播、默认路由、DNS AAAA、MTU 和 IPv6-only HTTPS
- 目标 UDP 端口的本机绑定状态和现有防火墙规则摘要
- UTC 偏差和时间同步状态
- 当前工作区源码、Cargo.lock、pnpm-lock.yaml 和验证工具摘要

预检只读失败时，测试标记为 `blocked_external` 或 `preflight_failed`，不自动修改路由、防火墙、系统服务或隧道。

### 阶段 B：安全 enrollment

每个节点使用独立生成的测试证书和明确的 domain profile。enrollment bundle 只包含：

- node_id
- service profile
- 允许的 listener
- 信任锚摘要
- 成员席位或观察者角色
- 过期时间和撤销位置

私钥在目标主机生成或由用户的安全代理注入，绝不通过聊天、普通环境变量、验证日志或项目目录传输。

### 阶段 C：基线

先执行 `Describe`、只读 quorum read 和公开协议向量。基线失败时不得继续跑写入压力，以免混淆环境错误和协议错误。

### 阶段 D：受限写入和故障矩阵

按以下顺序运行：

1. 相同 key 的并发提交和重复 lookup。
2. leader 已提交但客户端丢失响应。
3. leader 停止、重新加入和旧 leader fencing。
4. 少数派停止写入。
5. 快照 catch-up、进程重启和数据目录重开。
6. IPv6 路径变化、IPv4 回退或授权 relay。
7. portal 和 discovery 关闭后由原生客户端继续运行。
8. 设备撤销、账户恢复和旧 companion 失效。
9. 资源边界，包括磁盘逼近阈值、并发连接和消息大小。

每个故障动作都必须有 `fault_id`、预期不变量、开始/结束时间、目标 node_id、控制器返回码和清理结果。测试程序不能用换业务 key 的方式掩盖 unknown 结果。

### 阶段 E：soak

首版真机验证先运行 24 小时。至少收集：

- 日志增长和 outbox 数量
- CPU、内存、磁盘和网络流量曲线
- leader 变化和重连次数
- unknown 结果及其最终 lookup 结果
- 快照和恢复耗时
- 连接失败按地址族、错误类别和路径分类

24 小时 soak 只证明该测试 profile 的短期稳定性，不代表年度可用性或长期数据保留。

### 阶段 F：清理和封存

测试结束后必须：

- 停止测试进程
- 关闭临时监听器和临时防火墙规则
- 清点残留进程、端口、文件和任务计划
- 固化节点事件、控制器事件、故障清单和 checksums
- 将原始 bundle 复制到只读位置
- 生成脱敏报告和可公开摘要

清理失败必须进入报告，不能只在终端打印后丢失。

## 5. 远程执行方式

### 方式 1：用户在真机本地执行

这是默认方式。用户从固定源码和验证包运行 `preflight`、`run`、`collect` 和 `pack`，然后把脱敏 bundle 放入工作区或通过用户选择的安全传输方式交回。此方式不需要开放 SSH，也不需要把机器凭据交给 WRP 项目。

### 方式 2：受控 SSH/WinRM 编排

控制器只传输已签名的测试计划和非秘密工具。登录由用户本机的 SSH agent、Windows 凭据代理或组织批准的跳板机处理。控制器不保存密码，远程命令使用固定 allowlist，禁止任意 shell 文本拼接。所有远程结果先在目标机生成 bundle，再进行摘要传输。

### 方式 3：反向拉取

目标机主动连接用户指定的收集器，只上传经过本地打包和脱敏的 bundle。收集器不能向目标机开放业务写入权限。连接失败时保留 bundle，允许人工离线转移。

### 方式 4：完全离线回传

目标机在无公网环境运行 loopback、局域网或受控跨网测试，导出 bundle 和 checksums。另一台机器使用独立验证器复核，不把离线结果标记为 global evidence。

## 6. 报告分类

报告必须同时给出 `result` 和 `scope`。

```json
{
  "result": "passed|failed|blocked_external|preflight_failed|inconclusive",
  "scope": "L1|L2|L3|L4|L5",
  "network_scope": "loopback|private_lan|global_ipv6|dual_stack|relay",
  "fault_domains": ["host-a", "host-b"],
  "operator_domains": 1,
  "source_unchanged": true,
  "signed_bundle": false,
  "boundaries": [
    "same-host process evidence",
    "no independent operator evidence"
  ]
}
```

`passed` 只表示列出的场景在列出的范围通过。`global_ipv6` 需要两条不同外部网络的双向 QUIC 证据。`L3` 需要至少三台独立物理主机。`L4` 需要至少两个网络运营商和独立控制者。`L5` 可以包含模拟节点，但必须说明哪些节点共享物理主机、网络和密钥控制者。

## 7. 需要在 WRP 中实现的观测接口

以下接口是首版真机调试前应冻结的候选接口：

- `wrp-node describe --json`，返回 profile、node_id 摘要、监听器、功能集和限制，不返回私钥。
- `wrp-node preflight --json`，只读输出网络、时间、资源和配置检查。
- `wrp-node diagnostics start --run-id <id>`，在本地开启有界事件流。
- `wrp-node diagnostics stop --output <bundle>`，封存事件、checksums 和清理结果。
- `wrp-node fault apply --plan <signed-plan>`，只接受 allowlist 内的故障动作，并记录 fault_id。
- `wrp-node verify-bundle --offline <path>`，不连接网络验证 manifest、checksums、事件序号和签名。
- `wrp-node export-public-report`，只输出脱敏、可公开分享的摘要。

这些命令必须遵循现有的 bounded input、身份绑定、unknown result 和 portal-independent 原则。没有 `diagnostics` 权限的普通账户不能读取节点私有事件，也不能改变复制或成员状态。

## 8. 数据安全和隐私

默认证据包只包含摘要、计数、时间、错误类别、地址类别和性能统计。公网 IPv6 地址、主机名、组织名称和日志文本都属于可配置的敏感字段。公开报告应使用匿名 host_id，并将地址截断到足以分类的范围。只有运行者明确授权时，才把原始地址和完整错误堆栈交给内部审查。

bundle 若包含受保护数据，manifest 必须设置 `contains_sensitive_data: true`，并记录加密方式、接收者、保留期限和删除状态。没有密钥或解密权限的情况下，不得宣称 bundle 已经被审查。

## 9. 真机验收的最小交付物

拿到真实机器后，第一轮不要求直接运行完整世界。最小交付物是：

1. 每台机器一个只读 preflight bundle。
2. 两节点或三节点的 `Describe`、quorum read 和公共向量结果。
3. 一次相同 key 丢回执恢复。
4. 一次 leader 停止和少数派 fencing。
5. 一次 portal-offline 直接客户端操作。
6. 一份跨机器 checksums 和脱敏公开报告。

只有这些结果完整后，才运行资产、社交、账户恢复和真实 3D 世界场景。这样可以先确定网络、证书、时间和存储基础，避免把环境故障误判为应用协议故障。

## 10. 本文的完成边界

本文完成了真机数据获取、远程编排、证据封存、脱敏、复核和发布分类的设计。它还不等于 `diagnostics` CLI、故障执行器、签名 bundle、跨主机自动编排或公网 relay 已经实现。对应代码和真实机器证据必须单独通过实现和验收状态更新。

当前已经提供一个只读 Windows 预检工具 [`tools/evidence/collect_real_machine_preflight.ps1`](../../../tools/evidence/collect_real_machine_preflight.ps1)。它输出操作系统、架构、时间偏差、IPv4/IPv6 地址分类、IPv6 路由、可选 AAAA 结果、目标 UDP/TCP 端口、磁盘资源、错误列表和隐私标记。它不会修改网络或防火墙，不读取凭据，也不会启动 WRP 服务。示例：

```powershell
powershell -NoProfile -File tools/evidence/collect_real_machine_preflight.ps1 `
  -OutputDirectory artifacts/preflight-<machine>-<run-id> `
  -SourceRoot . `
  -RunId <random-run-id> `
  -NodeId <node-id>
```

预检包可以由用户在真机本地生成，再通过用户选择的安全方式放回工作区。当前开发机的自测结果只证明工具可运行，显示为 private/loopback 网络范围，不能作为全球 IPv6 证据。
