# WRP 文档入口

想运行代码，先读[根目录说明](../README.md)和[Rust 节点目录](../crates/wrp-node/README.md)。想实现一个兼容节点，从[设计基线](project/first-distributed-design.md)、[协议与接口](project/architecture/protocol.md)和[机器规约](../specs/README.md)开始。

## 按问题查找

| 需要回答的问题 | 对应文档 | 如何核对 |
| --- | --- | --- |
| 系统由谁运行，关闭门户后还能做什么 | [项目总览](project/overview.md) · [模块与边界](project/architecture/modules.md) | [模块到代码与实测的映射](project/architecture/module-index.md) |
| 一个操作怎样授权、排序、恢复 | [写入语义](project/runtime/distributed-write-semantics-v1.md) · [原键恢复](project/architecture/client-journal.md) | [协作工坊](project/architecture/workshop-service.md) · [三机工坊记录](project/architecture/workshop-journal-physical-20261222.json) |
| 如何找到同伴，目录失效怎么办 | [全球网络](project/global-p2p-network-v1.md) · [自动选路](project/zero-config-connectivity-v1.md) · [路由撤销与恢复](project/architecture/directory-recovery.md) | [Link 试用说明](project/link-field-trial.md) · [进程测试](../crates/wrp-node/tests/zeroconf_cli.rs) |
| 个人账户和设备怎样管理 | [账户区](project/domains/account-region-v1.md) · [身份恢复](project/domains/identity-recovery-v1.md) | [服务约束](project/domains/personal-service-contracts.md) |
| 谁可以操作资产、发送消息或委托 AI | [物品与资源](project/domains/asset-object-world-interactions-v1.md) · [社交与消息](project/domains/social-and-messaging-v1.md) · [代理授权](project/domains/ai-agent-delegation-v1.md) | [代理共享预算](project/architecture/shared-agent.md) · [固定成员三机记录](project/replica-physical-20261222.json) |
| 世界实例要验证什么 | [代表世界](project/worlds/playable-worlds-v1.md) · [沧海环礁](project/worlds/pelagos-atoll-v1.md) · [并发交互](project/worlds/interaction-study.md) | [内容清单](project/domains/content-manifest-v1.md) · [Alpine 互操作样例](../specs/alpine-station/README.md) |
| 什么时候可以分发 | [发布设计](project/release-design/README.md) · [发布规则](project/publication.md) | [真机验证](project/operations/real-machine-validation-and-observability-v1.md) · [发布清单](../specs/release/v1-design-plan.json) |

## 目录分工

- [工程目录布局](project/architecture/repository-layout-v1.md)规定源码、规约、验证和生成物边界。
- [architecture](project/architecture/README.md) 解释跨服务约束、故障模型与验收场景。[release-design](project/release-design/README.md) 记录首版交付条件。设计版本与具体线协议版本分别管理。
- [runtime](project/runtime/) 保存 Rust 运行时与服务实现设计。[domains](project/domains/) 定义用户和世界能观察到的语义。[worlds](project/worlds/) 描述试验场景。[operations](project/operations/) 面向运行节点和复核结果的人。
- [evidence](project/evidence/README.md) 保存可公开复核的限定范围摘要。历史实测以其对应提交、运行条件和时间为准。文中的本地 `artifacts/` 路径和门户 `reports/` 路径不随源码分发。
- [history](history/README.md) 归档早期提案、实验和评审。按版本引用的 [v0.4](v0.4/)、[v0.5](v0.5/README.md)、[v0.6](v0.6/) 保留独立入口，方便旧数据和离线包复验。

改动文件位置时同步更新相对链接、机器清单、打包脚本和跨仓库引用。不要用新路径重写旧机器实测的指纹或输入清单。详见[贡献指南](../CONTRIBUTING.md)。
