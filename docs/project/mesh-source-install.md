# MESH 独立源码安装与运行边界

WRP 的 MESH 节点与客户端可以通过项目源码安装，无需启动官方门户。此处描述已验证的源码开发安装，不构成公开分布式首版发布声明，也没有生成供用户分发的新归档包。

## 安装入口

在 Python 3.10 及以上的独立虚拟环境中安装项目的 mesh 可选依赖。当前实测环境为 Windows 与 Python 3.14，其他系统和 Python 版本仍需独立验证。

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install ".[mesh]"
.venv/Scripts/wrp-mesh --help
```

在 Linux 虚拟环境中，解释器与入口位于 .venv/bin。MESH 可选依赖当前声明 cryptography 50.0.2 至 51 之前的版本，本轮只对验证报告记录的具体版本做了实测。该声明没有完成所有候选版本或平台组合的安全评审。

安装保留原有 wrp 工坊入口，新增 wrp-mesh 入口。安装的发行名称暂时沿用 wrp-workshop，版本保持既有 0.1.0a1，避免把开发安装误标成新的正式发布。

## 已验证的运行范围

独立运行闭包包含 wrp_runtime 的 custody、mesh、mesh_sdk、mesh_journal、mesh_transport 和 mesh_cli。它们使用现成密码库与标准库，MESH 的模型或应用回调由调用者提供。

源码包同时包含历史实验模块，其中 node、live_room、cluster_live 等仍存在对旧合规目录的依赖。当前不能把 wrp-mesh 的独立安装结果扩大到整个历史运行库，也不能将 python -m wrp_runtime 视为本轮已验收入口。后续仍需整理这些旧入口及实验边界。

## 全球节点部署原则

节点地址由运营者配置。生产部署需要可达的全球地址或经过验证的中继路径。文档与测试使用的 IPv6 回环地址只能验证本机套接字行为，文档中的保留地址也不能直接作为公网地址运行。

```powershell
wrp-mesh serve plan.json --pin PLAN_DIGEST --tls node-tls --client-keys allowed.json --client-certs trusted.json --fresh-peers freshness.json --key seat.pem --store seat.db --bind :: --port 7443
```

2T 节点必须配置另外两席的独立身份、端点和证书。监听所有 IPv6 地址会扩大暴露面，运营者仍需配置防火墙、网络路径和明确的客户端授权。不会自动向公网发布本机地址，也不会自动修改路由器或系统防火墙。

签名私钥使用已有加密文件与交互口令。TLS 凭据由运营者提供，证书与公钥固定值通过独立可信渠道核对。部署不依赖官方门户或官方签名密钥。

## 可重复执行的安装检查

```powershell
python tools/verify_mesh_install.py --report artifacts/mesh-install-run.json
```

此检查显式使用网络和 pip，在临时虚拟环境中从源码安装 mesh 依赖。随后从仓库之外的目录使用隔离解释器运行三席持久化操作、重开日志、多写入者占位后原请求结果恢复、检查 console 入口，并比较安装模块与源码的 SHA-256 摘要。pip 内部构建可能刷新源码树的 build 与安装元数据，不保留或发布新的分发归档。不读取现有私钥，不修改 SSH 信任记录，不对外发布，也不要求门户运行。报告路径必须未被占用，以保留既有证据。

普通核心回归不会自动反复执行联网安装检查。安装证据记录实际依赖版本，仍不等同于带所有依赖哈希的跨平台锁文件或可重复构建认证。


完整本地 conformance 套件需要测试依赖。安装方式为 `python -m pip install ".[test]"`，然后运行 `python tools/verify.py`。这只安装可选测试依赖，不会增加默认运行时依赖。

## 读取响应适配器的独立安装验证

安装检查现已覆盖 call_contract、read_permit、read_permit_store 与 read_permit_replica，核对安装元数据中的模块路径及安装文件与当前源码的摘要。检查从仓库之外运行，未导入 conformance 或门户。

新增场景创建三把临时成员密钥，核验两席签名绑定的固定响应，完成 SQLite 原子安装、重开恢复和原响应重复读取，并拒绝载荷变化。MESH 原有的三席持久化与占位后原请求恢复继续验证。这里的两组场景分别运行，没有把读取许可适配器接入 MESH 的授权决定流。

本次结果见[独立安装报告](../../artifacts/architecture-v1.2-install-followup/installation.json)。该结果仅适用于报告中的单机环境与具体依赖版本。三把本机生成的密钥不构成三物理主机或独立运营者证明，签名记录也不证明成员已经保存响应。内部安装工件随临时目录清理，没有制作供分发的发布包。

## 已保存证书的恢复核验

安装检查进一步验证响应证书原件与载荷共同落盘，重开后按相同成员配置重新核验签名和内容绑定。最新证据见[响应证明恢复安装报告](../../artifacts/response-proof-recovery/installation.json)。存储 schema 2 可原子迁移 schema 1 的既有响应，原响应缺少证书时保留其未认证状态，后续只能为相同内容附加证书。升级前保留可恢复备份，升级后禁止旧软件写入该数据库。

使用已有测试依赖运行并记录完整回归时，可执行以下命令。输出目录必须不存在，工具不会安装依赖或覆盖既有证据。

```powershell
python tools/record_verification.py --output artifacts/my-local-run --jobs 4
```

工具记录当前解释器环境，保存原始日志字节及测试前后源码摘要。通过结论只适用于输入清单和报告范围，不能替代公网、多运营者、磁盘掉电或长期运行验收。
