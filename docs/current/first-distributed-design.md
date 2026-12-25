# 分布式首版的运行边界

参与者选择运行节点和信任域。身份控制、资产持有、世界状态与社区成员资格分别由各域决定。稳定账户标识可跨域引用，每个域单独检查授权。门户、目录、中继与渲染客户端均无权替代域提交状态。

| 实现问题 | 设计依据 | 必须能观察到的行为 |
| --- | --- | --- |
| 谁负责决定 | [分层与装配](architecture/implementation-composition.md) | Framework 生成计划，Runtime 管理本机角色，已登记的域服务负责决定 |
| 谁可以操作 | [账户与权限](architecture/account-authorization.md) | 会话有明确主体、域和代次，撤权后不能继续执行旧请求 |
| 多人如何写入 | [并发写入](runtime/distributed-write-semantics-v1.md) | 竞争按提交顺序裁决，丢失确认后查询原操作，少数派不确认写入 |
| 如何跨域 | [控制权迁移](runtime/control-migration-v1.md)与[资产](domains/assets.md) | 验证来源与阶段，未决操作不会被重复执行，恢复时保留代次 |
| 节点失联怎么办 | [连接与网络](architecture/network.md)与[恢复](runtime/client-recovery.md) | 路径切换保留原身份和操作，门户退出后独立客户端可继续查询 |
| 什么可以分发 | [发布门槛](architecture/first-release-readiness.md)与[验收命令](architecture/first-release-verification.md) | 包、源码和运行场景可以相互核对，独立标注回环、私网与跨运营者范围 |

这些是首版的设计要求。各项目前达到的范围见[模块证据](architecture/module-index.md)、[非公网缺口](architecture/nonpublic-readiness.md)与[实际验收记录](acceptance.md)。
