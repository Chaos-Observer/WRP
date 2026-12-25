# WRP 模块目录与架构层次

WRP 的架构目录包含 27 项不同类型的契约与能力索引。每项分别标明架构类型、功能组、实现角色和证据范围。C01–C16 描述系统责任，目录项描述标准化能力，Framework、Node、Runtime、域实例、用户应用和工程包装各在不同位置。完整分类和角色绑定见[生成的模块功能与组合契约](module-functions.md)。

## 先区分架构实体

架构采用多条独立分类轴。标准、开发框架、模块契约、运行实例、域边界、工程包装和发布证据分别记录。下表给出各概念的职责，后面的部署视图再说明它们如何组成运行系统。

| 架构概念 | 交付或运行形式 | 责任和边界 |
| --- | --- | --- |
| WRP 标准体系 | 规约、Schema、版本规则与一致性向量 | 规定协议和各领域能力的互通语义。第三方可以独立实现兼容节点和客户端 |
| WRP-Framework | 开发与组合框架 | 提供模块类型接口、能力解析、组合校验、可复用服务、适配器边界及 SDK 支持。它实现标准，不拥有全网状态 |
| WRP-Node | 可安装的参考节点程序 | 打包所选框架实现、模块与适配器。程序工件与运行中的节点身份分别建模 |
| 节点实例 | 具体进程及受控子进程 | 使用明确节点身份、运营者配置、存储与资源运行。同一机器可运行多个实例，但共享物理故障风险 |
| WRP-Runtime | 节点本地宿主子系统 | 定义本地装配、监督、恢复、调用上下文、就绪和关闭。每个参考节点实例拥有自己的 Runtime 实例 |
| 模块契约与角色 | 版本化能力及其实现角色 | 声明功能、输入输出语义、状态责任、依赖和失败规则。角色区分客户端、节点服务、具体域服务和验证材料 |
| 域实例与复制组 | 跨节点配置的状态与决定边界 | 身份、资产、社区或世界等域各自解释规则、成员和历史。复制组依本域故障模型形成决定 |
| 部署剖面 | 运营者配置 | 选择本地角色、域绑定、远端服务、版本、工件、权限及预算 |
| WRP-Platform 与独立客户端 | 可替换应用 | 使用用户选择的服务呈现、创作和交互，不决定账户、资产或世界终局 |

### 标准与工程组合

```mermaid
flowchart TB
    S[WRP 标准体系<br/>协议、模块规约、版本与一致性] -.约束互通.-> F[WRP-Framework<br/>类型接口、组合工具、服务与适配器]
    S -.约束互通.-> T[第三方独立框架与客户端]
    F --> N[WRP-Node 分发程序]
    N --> I[节点实例]
    P[运营者部署剖面] --> I
    I --> R[本节点 Runtime 实例]
    R --> M[所选本地模块角色]
    M --> D[明确绑定的本地域实例]
    D <-->|认证协议与证明| X[其他节点上的域角色或服务]
```

图中的 Framework 不在业务路径中充当全网中心。第三方实现可直接遵守规约。参考节点中的 Runtime 是本地宿主，一个宿主可以监督多个进程。域实例通过跨节点的角色绑定与复制协议运行。

### 从契约到实例

模块名称只回答承担什么职责。以 IM 为例，`client_session` 在个人设备保存端到端会话和明文，`mailbox_service` 在邮箱域处理获准密文与投递状态。两种角色属于同一模块契约，却有不同状态、权限和故障边界。

每个选中的域级角色都必须绑定具体域。一个节点托管两个世界域时，分别产生两组域级角色实例。它们不能借用对方的 State、Store 或 Authorization 来满足同域约束。同进程和同数据库产品均不会自动合并事务。

远端绑定只描述所用的服务 API、用途与消费域。客户端无需掌握对方的投票、存储和内部模块拓扑。模板别名需要在真实配置中绑定已认证域身份、信任材料和网络端点。

## 模块目录分层

| 架构组 | 目录项 | 分层职责 |
| --- | --- | --- |
| 协议与接入 | Protocol、Security、IO、Connection | 统一线上编码、安全验证、本机 I/O 边界和认证连接路径。传输路径不产生投票权 |
| 身份与治理 | Identity、Domain、Authorization | 管理稳定主体与设备、域配置和成员规则、业务范围内的授权与撤销 |
| 状态与复制 | State、Event、Store、Replication | 定义确定性状态转换，安装持久决定与事件，按域成员配置复制和恢复 |
| 节点运行时 | Runtime | 组合和监督本节点服务，控制启动、就绪、恢复、排空及故障隔离 |
| 资源与计算 | Content、Compute、Asset、Things、Vault | 管理内容可用性、受限作业、资产权利、对象状态和个人资产视图 |
| 应用体验 | Interaction、Social、IM、Agent、Arbitration、World | 面向用户的交互、社区、私信、AI 委托、争议处理以及世界空间与时间体验 |
| 开发运维与演进 | SDK、Ops、Evolution、Examples | 提供客户端接口、节点运营工具、兼容迁移规则、参考实例和验证材料。其中 Examples 保存参考与测试资产 |

上面的功能组用于导航。Security 和 Evolution 等横向能力会约束多个功能组。每个目录项还要声明其架构类型，区分协议契约、基础设施服务、领域服务、运行子系统、客户端库、运维工具与参考实例。功能、类型、实现入口、现状与验收门槛以[生成模块索引](module-index.md)、[功能与组合契约](module-functions.md)和[机器映射](../../../specs/architecture/module-map-v1.json)为准。Runtime 不依赖 Authorization、Event 或 Replication 领域模块才能作为节点宿主。具体域能力通过部署剖面选定，并由域绑定决定其共同状态边界。Runtime 的局部证据不意味着已经具备通用插件平台。

### 哪些是服务模块

27 项中有 **19 项服务契约**。6 项基础设施服务为 IO、Connection、State、Event、Store 和 Replication。13 项领域服务为 Identity、Domain、Authorization、Content、Compute、Asset、Things、Interaction、Social、IM、Agent、Arbitration 和 World。服务契约可以包含独立的客户端角色。

其余 8 项分别索引 Protocol 基础契约、Security 横向策略、Runtime 本地宿主、Vault 与 SDK 客户端库、Ops 运维工具、Evolution 演进契约和 Examples 验证材料。Framework、Node 不占模块编号。Runtime 只索引一次，归类为节点子系统。

## 工程映射

当前 Rust 主工作区有 12 个 crate，Link 在独立实验工作区。[wrp-framework](../../../crates/wrp-framework/src/lib.rs) 提供模块描述、静态组合和生命周期接口，供节点和第三方工具按需使用。它不依赖节点、门户、网络或存储实现。架构目录统一使用 Connection，早期 Link、ID、Calc、Society、Interact、Arbitrament 等名称的导航映射见[功能契约](module-functions.md#目录命名)。这些映射不修改已发布的线上标识。模块与 crate 不要求一一对应。只有当部署隔离、信任边界或版本节奏要求独立时，才拆分进程或仓库。

| 架构组 | 主要实现入口 |
| --- | --- |
| 协议与接入 | [协议](../../../crates/wrp-protocol/)、[QUIC](../../../crates/wrp-transport-quic/)、[连接管理](../../../crates/wrp-node/src/connection/) |
| 身份与治理 | [核心状态与身份](../../../crates/wrp-core/)、[节点服务](../../../crates/wrp-node/src/services/) |
| 状态与复制 | [存储](../../../crates/wrp-store/)、[复制](../../../crates/wrp-replication/)、[世界存储](../../../crates/wrp-world-store/) |
| 节点运行时 | [装配与宿主](../../../crates/wrp-node/src/runtime/host.rs)、[现有复制组](../../../crates/wrp-node/src/runtime/group/) |
| 资源与计算 | [物品模型](../../../crates/wrp-core/src/asset_instance.rs)、[个人资产视图](../../../crates/wrp-core/src/vault.rs)、[Link 计算实验](../../../experiments/wrp-link/) |
| 应用体验 | [社交](../../../crates/wrp-social/)、[即时通讯](../../../crates/wrp-im/)、[世界](../../../crates/wrp-world/)、[代理模型](../../../crates/wrp-core/src/agent/) |
| 开发运维与演进 | [节点程序](../../../crates/wrp-node/)、[多机验证](../../../tools/multihost/)、[世界实例](worlds.md) |

## 变更入口

- 新增状态动作时，先明确[冲突顺序、原操作键和恢复规则](state.md)。确定性逻辑放在领域 crate，持久化、认证和网络留在适配器。
- 修改消息时，同时更新[机器规约](../../../specs/)、[独立向量](../../../conformance/)和[协议边界](protocol.md)。只改变页面或输入方式时在独立门户仓库处理。
- 添加服务时，在 [wrp-node](../../../crates/wrp-node/README.md) 中分离命令行、客户端、服务与运行组。用同一场景验证直接客户端、门户退出和故障恢复。
- 新测试按职责进入 [conformance](../../../conformance/README.md) 或 [tools](../../../tools/README.md)。发布数据只允许使用去除私密信息的[验证记录](../../../specs/validation/)。
- 调整职责或证据先改[模块清单](../../../specs/architecture/module-map-v1.json)，变更角色、功能或组合规则时同步[功能契约](../../../specs/architecture/module-contracts-v2-candidate.json)。依次运行 `python tools/verify_module_map.py --write` 和 `python tools/verify_module_contracts.py --write`。变更架构清单时另运行 `python tools/verify_architecture.py --write`。

## 能力与证据

[模块功能与组合契约](module-functions.md)定义 27 项目录的目标职责、状态所有权、151 个候选逻辑操作、失败路径、55 个实现角色、具名远端绑定、逐操作必查与条件服务门控、20 种节点模板及本地装配阶段、9 个端到端流程和 6 个候选交付阶段。它用于规划协议与框架实现，不表示对应功能已达到发布状态。

[模块索引](module-index.md)列出每项能力的源码、责任人、依赖、验证范围和下一项验收。[追踪表](traceability.md)将具体架构决策、场景和要求关联起来。两份索引由机器清单生成。[仲裁状态机](../../../crates/wrp-core/src/arbitration.rs)已覆盖单案登记、固定门限、回避、独立复审与补救提案。裁决不会直接改写其他域的资产。受限输入、外部履约、离线迁移和创作复制已有各自的局部实现。跨运营者授权、通用隔离、真实外部执行及在线升级仍需分别验收。一个模块的某项三机检查通过只支持对应场景。

模块怎样组合成可运行实例见[实现组合与实例剖面](implementation-composition.md)。源码构建后可用 `wrp-trial plan --architecture` 查询架构实体与关系，`plan --list` 选择模板，`plan --gaps` 核对尚缺操作场景的位置及各项验收条件。节点和组合框架使用 Rust。Python 在 `conformance/` 与 `tools/` 中负责模型、规约核验、工程工具与试验编排。
