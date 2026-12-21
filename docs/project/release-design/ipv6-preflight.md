# Windows 公网 IPv6 只读预检

这是多机验证的第一道外部前置检查。脚本只查询接口、地址、默认路由和 AAAA，并尝试经 IPv6 访问指定 HTTPS 测试主机。它不改地址、路由、网卡、Windows 防火墙、路由器或 ISP 设置。脚本退出为 0 表示观察到 outbound IPv6 基本条件，退出为 2 表示至少一项失败，参数和报告路径错误使用 PowerShell 异常。

从 WRP 仓库根目录运行：

```powershell
pwsh -NoProfile -File .\tools\check_public_ipv6.ps1 -ReportPath .\ipv6-preflight.json -RedactAddresses
```

Windows PowerShell 5.1 亦可使用 `powershell.exe -File`。如果安装版本不接受 `-NoProfile`，删去该参数即可。`-RedactAddresses` 会遮掉报告中的主机 IPv6 地址和默认网关。报告和控制台 JSON 都可能包含主机名、网卡名称、DNS 主机和外网探测状态，分享前复核隐私字段。脚本不读取 credential、密钥或用户文件。

退出成功还必须在输出里看见全球单播地址、`::/0` 默认路由和 IPv6-only HTTPS 成功。只显示路由本身不足以满足条件。`2000::/3` 分类只表示该地址属于 IANA global-unicast 分配范围，不证明 ISP 已正确路由或外部节点能连接回来。

预检成功不等于 WRP 节点能被公网访问。需要之后从两个外部网络对实际绑定 QUIC UDP listener 做服务证书认证、双向 `Describe`、quorum read、故障恢复和业务原键查询。Windows 入站防火墙、企业出口过滤、光猫/路由器 ACL、运营商过滤和 CGNAT/IPv6 防火墙策略仍各自需要验证。不得以临时开放所有 UDP 端口代替精确规则测试。

测试失败则报告给出缺项，不自动运行 `netsh`、DHCPv6 renew 或改路由器。网络所有者应让上游提供 prefix delegation 与 LAN RA。启用隧道可能获得 IPv6 出站，但隧道不自动证明原生 IPv6 或外部入站可达，必须在报告中单独说明。
