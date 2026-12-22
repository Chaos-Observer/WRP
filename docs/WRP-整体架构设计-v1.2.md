# WRP 整体架构设计 v1.2 候选版

[总体设计包](project/architecture/README.md)是当前统一架构入口。它承接 v1.1、首版分布式设计和既有实验，分别记录新增候选契约与历史线协议，不追溯改变原证据。

## 交付范围

项目共同交付世界运行协议、可检验规约、可扩展框架、SDK 与工具、合规基准和代表实例。全球去中心化运行、稳定个人主体、积累式资产库、社交与消息、人与 AI 共创，以及世界和规则演进均属于范围。WRP-Platform 为可替换门户。

## 结构与追踪

- [系统与组件](project/architecture/system.md)定义 12 项不变量和 16 个组件。
- [协议与接口](project/architecture/protocol.md)定义 16 组逻辑接口及现有剖面共存规则。
- [调用观察](project/architecture/call-contracts.md)和[协议冻结](project/architecture/freeze.md)细化终局、读取授权与发布检查。
- [运行框架契约](project/architecture/implementation.md)定义插件、原子安装、待发箱和取消。
- [状态与故障](project/architecture/state.md)定义并发、撤权、跨域终局、归档与未知结果。
- [个人服务](project/architecture/personal.md)、[空间世界](project/architecture/worlds.md)和[全球网络](project/architecture/network.md)覆盖业务与运行边界。
- [需求追踪](project/architecture/coverage.md)与[验收场景](project/architecture/scenarios.md)对应 40 项需求和 24 个场景。
- [验证计划](project/architecture/validation.md)、[交付与演进](project/architecture/delivery.md)和[架构决策](project/architecture/decisions.md)分别约束证据、7 个里程碑和 16 项选择。

## 当前成熟度

本版为可实施的总体设计候选。现有实现和测试继续以[当前验收状态](project/current-acceptance.md)及其源码范围为准。统一新线协议字节格式、成熟 E2EE 与 BFT 集成、有界 MESH 归档、全球公网和独立运营者证据等尚未全部具备。设计结构检查通过不意味着这些能力已完成，继续暂停分发包制作。

[机器清单](../specs/architecture/v1.2.json)可通过 `python tools/verify_architecture.py` 核对。`python conformance/review/check_architecture.py` 检查正常目录和错误变体。该测试已由现有完整验证器自动发现。

历史 [v1.1](history/proposals/WRP-整体架构设计-v1.1.md)和[首版分布式设计](project/first-distributed-design.md)保留原内容，作为来源与实验约束。
