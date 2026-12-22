# 历史验证摘要

这些文件让[架构需求](../../../specs/architecture/v1.2.json)和[发布清单](../../../specs/release/v1-design-plan.json)可以脱离工作站上的原始报告阅读和检查。每份摘要只摘录原报告中的部分观测，保留适用范围。所有摘要的 `establishes_full_acceptance` 均为 `false`。

| 记录 | 可以说明的范围 |
| --- | --- |
| [MESH-2S 三机](mesh-2s-three-host-20261220.json) | R10，旧协议在单一运营方私网的多域试验 |
| [MESH 生命周期](mesh-lifecycle.json) | R11，单机连接关闭和未知结果恢复 |
| [36 个逻辑席位](mesh-scale-36.json) | R31，12 个域各三席，不能据此估算同区用户上限 |
| [历史源码安装](mesh-source-install.json) | R38，单机 Python 安装 |
| [账户区](account-region-20261221.json) | AUTH-001，单机三个回环副本和两个账户 |
| [交接协调器](transfer-coordinator-20261221.json) | TRANSFER-001，单机模型与快照恢复，未接真实库存 |
| [本机回归](mesh-regression-20261220.json) | 2026-12-20 的 116 项历史检查 |
| [响应许可](mesh-response-20261220.json) | 两台 Linux 主机分别执行本机测试 |
| [Windows pilot](pilot-alpha10-20261221.json) | 旧试用包的完整性及启动检查，未签名、未上传 |

`source_sha256` 针对原始报告的文件字节。交接协调器对应原目录中的 `verification.json`。pilot 摘要中 `observations.sha256` 才是压缩包本身的摘要。摘要不附带私有日志和设备配置。拥有原报告的复核者可核对来源并比较摘录，单靠一个散列值无法验证运行过程或发布人身份。

在仓库根目录执行 `python conformance/review/check_portable_catalogs.py` 可以检查清单、主要文档链接和摘要结构。要复核现行 Rust 实现，请查看[模块索引](../architecture/module-index.md)与[工坊复验说明](../architecture/workshop-service.md)。
