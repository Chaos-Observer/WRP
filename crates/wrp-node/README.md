# wrp-node

本包把协议、确定性规则、持久化和 QUIC 适配成可运行的服务。现有二进制名称与命令行保持兼容。独立客户端直接访问已登记服务。门户只通过本机伴随进程使用获准接口。

| 要找的实现 | 入口 | 责任 |
| --- | --- | --- |
| 客户端 | [clients](src/clients/mod.rs) | 选择已登记的路径、校验回执、处理原操作查询和本机日志 |
| 连接 | [connection](src/connection/mod.rs) | 候选发现、探测和中继。发现记录不能赋予业务权限 |
| 运行管理 | [runtime](src/runtime/mod.rs) | 读取配置、启动节点、管理伴随进程和服务生命周期 |
| 服务 | [services](src/services/mod.rs) | 使用认证身份执行请求，检查授权、决定一致性和视图范围 |
| CLI | [bin](src/bin) | 解析参数、装配服务并转交业务逻辑 |
| 跨进程验证 | [tests](tests) | 实际启动独立进程，验证断连、切主、重启和未授权行为 |

新代码可使用 `wrp_node::clients::workshop_client` 或 `wrp_node::connection::discovery`。原有的 `wrp_node::workshop_client` 和 `wrp_node::discovery` 等路径由 [lib.rs](src/lib.rs) 重导出。单宿主世界类型移到 [services/world.rs](src/services/world.rs)，保留根级公开类型。没有改变线协议、组成员、数据文件格式或业务键。

## 账户与角色目录

[目录副本](src/bin/wrp-directory-replica.rs)和[原生客户端](src/bin/wrp-directory-client.rs)通过双向 TLS 和 QUIC 通信。每个复制组在创世时选择账户目录或角色目录。连接绑定证书、登记号和代次。裁决器在日志应用时复核写入，读取和签名要求多数派。完整约束见[账户和权限](../../docs/current/architecture/account-authorization.md)。

运行 `cargo +1.89.0 test --locked -p wrp-node --test directory -- --test-threads=1` 可在 IPv6 回环重现多设备并发、撤权、策略升级、少数派停止服务和独立进程重启恢复。[测试配置](tests/directory/fixture.rs)只使用临时密钥。不要复用测试登记。历史预览包没有这两个新程序。

## 节点装配与本地宿主

[wrp-framework](../wrp-framework/src/lib.rs)提供纯 Rust 组合接口和[生命周期契约](../wrp-framework/src/lifecycle.rs)。节点通过[装配入口](src/runtime/assembly.rs)读取随程序编译的契约目录，通过[本地宿主](src/runtime/host.rs)核对适配器、资源和各域恢复结果。目录不依赖官方门户，用户模板不能替换模块定义。

从当前源码执行 `cargo +1.89.0 run --locked -p wrp-node --bin wrp-trial -- plan world-and-community` 可离线检查两套域绑定。此命令不启动节点。宿主测试使用进程内适配器，已有复制服务另行验证。参见[命令、模板与验收范围](../../docs/current/architecture/implementation-composition.md#用源码检查节点组合)。

用 `wrp-trial plan --architecture` 查看层次关系，`plan --gaps` 查询各角色仍缺的场景和验收门槛。运行 [`wrp-trial create 42 --quorum-ipv6`](../../docs/current/architecture/implementation-composition.md#用一条创作链验证组合) 可在本机验证从创作授权、工作者改派和主节点切换到世界发布的完整示例。三个域使用九个回环副本，采用合成授权，跨域准入在进程内进行。

用 `plan --services` 与 `plan --applications` 对照哪些复制应用有独立程序入口。`plan --workflow region-handoff` 展开跨区参与者、调用条件和验收门槛。运行 [`wrp-trial cross --quorum-ipv6`](../../docs/current/architecture/implementation-composition.md#两个区域交接一个化身) 可在本机两个复制组中验证取消、源区切主恢复和化身唯一激活。另支持 `--quorum-ipv4` 回环。

## 账户与资产

[共享运行组](src/runtime/group/mod.rs)负责 QUIC、持久化、复制与生命周期。[策略装配](src/runtime/group/governance.rs)把服务及创世配置绑定到登记策略。[账户资产服务](src/services/account_assets/mod.rs)在同一复制组处理设备控制与资产操作，使用独立的[请求与回复](src/services/account_assets/wire.rs)。[原生客户端](src/clients/account_assets/mod.rs)分开处理[回复校验](src/clients/account_assets/verify.rs)、[私有操作日志](src/clients/account_assets/journal.rs)和[只读诊断](src/clients/account_assets/diagnostics.rs)。

使用 `wrp-account-assets-replica` 与 `wrp-account-assets-client`。参见[操作与故障说明](../../docs/current/domains/assets.md)和[三副本试验](../../tools/multihost/README.md)。保留原账户与资产程序的独立 profile、日志和数据库。

## 零配置试验程序

[wrp-zeroconf](src/bin/wrp-zeroconf/main.rs) 使用 Cargo 的多文件二进制布局。该程序供连接试验使用，和独立 [WRP Link](../../experiments/wrp-link/README.md) 的邀请协议分别验证。

- [参数](src/bin/wrp-zeroconf/args.rs)和[公共字段](src/bin/wrp-zeroconf/common.rs)定义 CLI 边界和候选限制。
- [目录](src/bin/wrp-zeroconf/directory/mod.rs)处理登记、查找、撤销、租约与传播。[存储](src/bin/wrp-zeroconf/directory/store.rs)处理本机文件。[提交](src/bin/wrp-zeroconf/directory/commit.rs)决定能否确认。[租约](src/bin/wrp-zeroconf/directory/leases.rs)维护连接配额。[转发](src/bin/wrp-zeroconf/directory/relay.rs)处理有界消息，[隧道](src/bin/wrp-zeroconf/directory/tunnels.rs)管理端口和监听通知。
- [节点](src/bin/wrp-zeroconf/node/mod.rs)组合路径与登记，[发布端](src/bin/wrp-zeroconf/node/publisher.rs)分配持久序号并补发撤销，[通告](src/bin/wrp-zeroconf/advertisement.rs)生成签名候选，[试验客户端](src/bin/wrp-zeroconf/node/client.rs)执行消息交换。
- [隧道主机](src/connection/tunnel/host.rs)在中继重启后重新监听。[签名撤销与恢复规则](../../docs/current/architecture/network.md)说明持久化、部分确认和旧版升级条件。
- [TURN 服务适配](src/bin/wrp-zeroconf/turn_service.rs)由独立子命令启动。

[目录](tests/zeroconf_cli/directory.rs)、[发布端](tests/zeroconf_cli/publisher.rs)和[中继](tests/zeroconf_cli/relay.rs)使用同一[进程测试入口](tests/zeroconf_cli.rs)，可按 `cargo test --locked -p wrp-node --test zeroconf_cli publisher::` 分组运行。

## 复验

从仓库根执行以下命令。需要 Rust 1.89、锁定依赖与本机回环套接字。多机试验另行登记，证据范围见[模块索引](../../docs/current/architecture/module-index.md)。

```sh
cargo +1.89.0 fmt -p wrp-node -- --check
cargo +1.89.0 clippy --locked -p wrp-node --all-targets -- -D warnings
cargo +1.89.0 test --locked -p wrp-node
```
