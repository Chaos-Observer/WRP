# WRP 模块功能与组合契约

此页由 `python tools/verify_module_contracts.py --write` 根据[候选功能契约](../../../specs/architecture/module-contracts-v2-candidate.json)生成。
本文是架构目标与候选接口定义。表中操作名称不代表已经发布的线上端点。设计结构、源码实现、验证证据和发布验收分别记录。

[架构与层次](#架构实体与层次) · [责任交叉表](#c01c16-系统责任与模块交叉表) · [模块目录](#目录分类) · [调用结果](#通用调用与状态结果) · [依赖](#模块依赖与角色绑定) · [宿主](#runtime-本地子系统) · [部署模板](#候选部署剖面) · [组合流程](#端到端组合流程) · [交付条件](#候选交付阶段)

要查看当前可运行范围，请先读[实现组合与源码命令](implementation-composition.md)和[实现证据](module-index.md)。

## 架构实体与层次

分别描述标准、开发框架、可安装程序、运行实例、模块契约、域与工程边界，并通过明确关系组合。分类、组合、部署和证据各自维护。

以下概念处于不同架构位置，不能当作平级模块或可部署服务。

| 概念 | 架构类别 | 责任范围 |
| --- | --- | --- |
| `Specifications` | `normative_standard_system` | 协议、领域语义、模块契约、版本规则、扩展约束和一致性要求的标准体系。Protocol 目录项只索引基础线上契约，其他模块也有各自规约。 |
| `Framework` | `development_composition_framework` | 面向开发者的可复用框架，提供模块类型接口、能力解析、组合校验、服务与适配器边界、SDK 实现支持和一致性工具。它实现 WRP 标准，无全网请求入口或领域权威。 |
| `Node` | `installable_distribution` | 可安装的 Rust 参考节点程序和分发包。它包含所选实现与适配器代码，安装工件与运行中的节点身份分别建模。 |
| `Runtime` | `node_local_host_subsystem` | 节点本地宿主子系统的契约和实现，定义装配、监督、恢复、调用上下文、就绪和关闭。每个节点实例拥有自己的宿主实例。 |
| `ModuleContract` | `typed_capability_contract` | 有版本的逻辑职责与能力契约。目录项具有各自架构类型和功能组，未必对应服务、crate、进程或分发包。 |
| `SystemComponent` | `system_responsibility` | C01–C16 表达端到端系统责任，通过交叉表映射多个模块契约与实现。 |
| `DomainInstance` | `configured_authority_instance` | 参与者配置的身份、资产、社交、世界或其他决定域，具有自己的状态命名空间、规则、成员与决定边界，可由多个节点上的角色实现。 |
| `ReplicaGroup` | `domain_decision_membership` | 某个域配置授权的复制成员与协议角色。其故障模型、配置切换和决定条件由域规则定义。 |
| `Platform` | `replaceable_application` | 官方门户与体验应用，使用用户选择的服务和受限客户端接口。账户连续性、领域权威与原操作恢复独立于门户存活。 |
| `EngineeringUnit` | `implementation_packaging_dimension` | 仓库、crate、库、进程与工件等工程包装维度，依据版本节奏、信任和故障隔离选择。 |
| `NodeInstance` | `running_node_instance` | 使用明确节点身份运行的节点实例，拥有本地宿主和所选角色。同一物理机上的多个节点实例共享物理故障风险。 |
| `RuntimeInstance` | `node_local_runtime_instance` | 一个节点实例内部的运行宿主实例，仅管理本节点获准资源与角色，可监督多个受控子进程。 |
| `HostBoundary` | `operating_system_trust_boundary` | 物理机、容器或进程所构成的信任与故障边界。容器或不同进程不能自动等价于独立运营者或独立物理机。 |
| `DeploymentProfile` | `operator_configuration` | 运营者拥有的节点配置，选择模块角色、域绑定、远端服务关系，以及版本、权限、预算和工件。 |
| `ModuleRoleBinding` | `implementation_role_selection` | 某模块契约在节点上的角色选择及实现绑定。域级角色还要声明具体域实例。 |
| `CapabilityBinding` | `protocol_endpoint_binding` | 调用方配置的远端协议能力引用，声明用途、消费域和所需服务角色，不假定掌握对端内部拓扑。 |

WRP 标准体系规定互通语义。WRP-Framework 提供开发与组合支持，独立实现可直接遵守规约。WRP-Node 是可安装的参考程序，运行后形成各自的节点实例和本地 Runtime 实例。域通过绑定角色与成员规则跨节点运行。WRP-Platform 是可替换应用。关闭门户不得改变账户、资产、域权威或恢复能力。

工程包装的选择属于另一组维度。一个 crate 可以承载多个契约实现，一个契约可以跨 crate 或进程。进程隔离按信任与故障边界决定。同机部署不自动产生域内事务，跨进程也不会自动形成新的协议域。

### 独立建模维度

- 系统责任编号（C01–C16）
- 模块契约及架构类型
- 功能组
- 实现所用的 crate 或库
- 进程和操作系统信任边界
- 域实例及成员配置
- 节点部署剖面
- 仓库及分发工件
- 运行中的节点实例及宿主的物理故障域
- Runtime 子系统与各节点的 Runtime 实例
- 被选中的模块角色与域实例绑定
- 具名远端能力绑定与逐次调用选择的目标

### 组合不变量

- 标准体系规定互通语义与一致性要求。Framework 提供其开发实现支持，第三方可独立实现兼容节点、客户端与宿主。
- Node 是可安装程序。NodeInstance 是实际运行并持有节点身份的实例，二者不以同一名称替代。
- Runtime 是本地宿主子系统，RuntimeInstance 是各节点自己的宿主实例。它不代管其他运营者节点，也不裁定全网终局。
- 节点选择角色，域绑定决定这些角色共同参与哪个状态与决定边界。复制通过认证协议连接各节点上的域角色。
- 同机、同进程、同 crate 或同仓库均不自动形成共同事务、共同权威或相同生命周期。
- 同机多个节点共享物理故障风险，除非另有证据，不能作为多个独立运营者或多个物理故障域。
- 系统责任、模块功能、工程实现、部署拓扑和验收证据分别维护并交叉引用。
- 门户、目录和中继可改善发现或体验，不能由默认配置变成全网强制权威或必经业务入口。
- 模板继承采用追加语义。减少权限或改变既有权威边界时使用新的明确根模板，实际配置更新还要验证升级与治理规则。
- 远端绑定中的别名是调用方配置引用，不是全球唯一域名，也不等于网络地址。多个节点或端点可以实现同一已认证服务。
- 远端依赖分别列出每次必查和按功能或策略启用的操作。实际服务在调用边界受信任地评价条件，无请求字段可以撤销已激活的安全检查。

### 组合关系

| 起点 | 关系 | 终点 | 数量关系 | 边界 |
| --- | --- | --- | --- | --- |
| `Specifications` | `standardizes` | `ModuleContract` | 一对多 | 所有模块的互通语义均受对应规约约束，Protocol 目录项不会代替领域契约。 |
| `Framework` | `implements` | `Specifications` | 多对一 | 兼容实现可以采用其他框架，不能通过替换实现改变标准化语义。 |
| `Node` | `packages` | `Framework` | 由剖面定义 | 本参考节点采用所选框架与模块实现，分发工件本身不持有运行身份。 |
| `NodeInstance` | `runs_distribution` | `Node` | 多对一 | 每个实例独立配置节点身份、存储所有者和资源。 |
| `HostBoundary` | `hosts` | `NodeInstance` | 一对多 | 同一宿主可以运行多个节点实例，相关性必须计入故障模型。 |
| `NodeInstance` | `owns_local_host` | `RuntimeInstance` | 一对一 | 这是本参考架构的本地管理边界，宿主可监督多个进程，不能越权管理其他节点。 |
| `RuntimeInstance` | `implements_subsystem` | `Runtime` | 多对一 | 实例遵守宿主契约，实际健康和资源状态按实例报告。 |
| `RuntimeInstance` | `supervises` | `ModuleRoleBinding` | 一对多 | 监督生命周期不授予领域写权或复制投票权。 |
| `ModuleRoleBinding` | `realizes` | `ModuleContract` | 多对一 | 一个模块可以拥有多种角色，一个实现也可同时实现多个模块契约。 |
| `DeploymentProfile` | `selects` | `ModuleRoleBinding` | 一对多 | 可选模块只有同时选择有效角色和依赖后才真正启用。 |
| `DomainInstance` | `binds_roles` | `ModuleRoleBinding` | 多对多 | 一个域可横跨多个节点。一个节点可托管多个域，每个角色实例的状态命名空间分别隔离。 |
| `DomainInstance` | `governs` | `ReplicaGroup` | 由剖面定义 | 复制组和成员切换由该域剖面定义，独立节点数量不自动构成法定集合。 |
| `DeploymentProfile` | `declares_remote_relationship` | `CapabilityBinding` | 一对多 | 配置关系声明目标用途和信任，不能证明远端此刻可达或写就绪。 |
| `CapabilityBinding` | `references_api_of` | `ModuleContract` | 多对多 | 只引用可公开协商的受限服务 API，不把存储、投票或客户端内部角色当远端服务。 |
| `Platform` | `uses_protocol_contracts` | `Specifications` | 多对一 | 可用框架 SDK 或独立兼容客户端接入，门户不持有全网状态权威。 |
| `SystemComponent` | `crosswalks` | `ModuleContract` | 多对多 | C01–C16 通过交叉表描述责任覆盖，不决定模块数量、进程数量或部署层级。 |

### 目录命名

早期讨论中的名称映射如下。别名只用于导航，不会自动改名线上剖面、crate、目录或签名字节。

| 讨论名称 | 当前目录项 | 说明 |
| --- | --- | --- |
| WRP-Link | WRP-Connection | 架构讨论中的连接与发现别名，实验目录 wrp-link 仍按自己的实现和证据范围说明。 |
| WRP-ID | WRP-Identity | 稳定账户、设备控制与恢复能力的早期命名。 |
| WRP-Calc | WRP-Compute | 受限计算、作业与生成能力的早期命名。 |
| WRP-Society | WRP-Social | 联系人、社区和关系同意能力的早期命名。 |
| WRP-Interact | WRP-Interaction | 动作与交互能力的早期命名。 |
| WRP-Arbitrament | WRP-Arbitration | 争议与治理程序能力的早期命名。 |

## C01–C16 系统责任与模块交叉表

C01–C16 描述端到端责任。一个责任可以由多个模块共同实现，一个模块也可以支持多个责任。机器交叉表必须与模块映射中各项组件引用一致。

| 系统责任 | 关联目录契约 |
| --- | --- |
| `C01` 剖面与验证内核 | [WRP-Protocol](#wrp-protocol)、[WRP-Security](#wrp-security)、[WRP-IO](#wrp-io)、[WRP-Domain](#wrp-domain)、[WRP-Replication](#wrp-replication)、[WRP-Evolution](#wrp-evolution) |
| `C02` 身份控制 | [WRP-Identity](#wrp-identity)、[WRP-Authorization](#wrp-authorization)、[WRP-IM](#wrp-im)、[WRP-Vault](#wrp-vault) |
| `C03` 授权与计量 | [WRP-Security](#wrp-security)、[WRP-Authorization](#wrp-authorization)、[WRP-Runtime](#wrp-runtime)、[WRP-Compute](#wrp-compute)、[WRP-Interaction](#wrp-interaction)、[WRP-Agent](#wrp-agent)、[WRP-Arbitration](#wrp-arbitration) |
| `C04` 决定与协调 | [WRP-Domain](#wrp-domain)、[WRP-State](#wrp-state)、[WRP-Authorization](#wrp-authorization)、[WRP-Event](#wrp-event)、[WRP-Replication](#wrp-replication)、[WRP-Runtime](#wrp-runtime)、[WRP-Asset](#wrp-asset)、[WRP-Arbitration](#wrp-arbitration) |
| `C05` 日志与归档 | [WRP-State](#wrp-state)、[WRP-Event](#wrp-event)、[WRP-Store](#wrp-store)、[WRP-Replication](#wrp-replication)、[WRP-Runtime](#wrp-runtime)、[WRP-Ops](#wrp-ops) |
| `C06` 发现与传输 | [WRP-IO](#wrp-io)、[WRP-Connection](#wrp-connection)、[WRP-Replication](#wrp-replication) |
| `C07` 内容服务 | [WRP-Content](#wrp-content)、[WRP-Compute](#wrp-compute) |
| `C08` 资产与交易 | [WRP-Asset](#wrp-asset)、[WRP-Things](#wrp-things)、[WRP-Interaction](#wrp-interaction)、[WRP-Vault](#wrp-vault) |
| `C09` 社交与消息 | [WRP-Social](#wrp-social)、[WRP-IM](#wrp-im)、[WRP-Examples](#wrp-examples) |
| `C10` 创作与 AI 作业 | [WRP-IO](#wrp-io)、[WRP-Content](#wrp-content)、[WRP-Compute](#wrp-compute)、[WRP-Agent](#wrp-agent)、[WRP-Examples](#wrp-examples) |
| `C11` 空间与仿真 | [WRP-Things](#wrp-things)、[WRP-Interaction](#wrp-interaction)、[WRP-World](#wrp-world)、[WRP-Examples](#wrp-examples) |
| `C12` 个人资产索引 | [WRP-Vault](#wrp-vault) |
| `C13` SDK 与客户端 | [WRP-Event](#wrp-event)、[WRP-SDK](#wrp-sdk)、[WRP-Examples](#wrp-examples) |
| `C14` 门户与目录界面 | [WRP-SDK](#wrp-sdk)、[WRP-Examples](#wrp-examples) |
| `C15` 观测与运维 | [WRP-Security](#wrp-security)、[WRP-Connection](#wrp-connection)、[WRP-Store](#wrp-store)、[WRP-Runtime](#wrp-runtime)、[WRP-Ops](#wrp-ops) |
| `C16` 扩展与演进 | [WRP-Protocol](#wrp-protocol)、[WRP-Domain](#wrp-domain)、[WRP-Arbitration](#wrp-arbitration)、[WRP-Ops](#wrp-ops)、[WRP-Evolution](#wrp-evolution) |

## 目录分类

架构类型回答目录项承担什么契约责任。功能组回答它主要服务于哪类能力。两者都是独立分类轴。

| 目录项 | 架构类型 | 功能组 | 状态所有权 | 目标职责 |
| --- | --- | --- | --- | --- |
| [WRP-Protocol](#wrp-protocol) | 协议契约 | 协议与接入 | 无业务权威 | 提供可独立实现的线上消息、规范编码、能力标识、版本协商和证明类型契约。 |
| [WRP-Security](#wrp-security) | 横向策略与验证机制 | 协议与接入 | 本地所有 | 跨接入、调用、持久化、扩展和发布流程执行安全边界，并为上层提供经过验证的上下文。 |
| [WRP-IO](#wrp-io) | 基础设施服务 | 协议与接入 | 本地所有 | 提供操作系统、文件、流、设备和外部工具的受控适配边界，隔离确定性决定与现实副作用。 |
| [WRP-Connection](#wrp-connection) | 基础设施服务 | 协议与接入 | 本地所有 | 把稳定对端与域标识解析为经过认证的可用路径，适配全球网络和用户零手工端口配置的接入目标。 |
| [WRP-Identity](#wrp-identity) | 领域服务 | 身份与治理 | 按域所有 | 让个人跨世界保持稳定主体，独立管理设备、控制代次、委托和恢复策略。 |
| [WRP-Domain](#wrp-domain) | 领域服务 | 身份与治理 | 按域所有 | 定义每个自治域的标识、责任范围、信任模型、成员和配置演进，保持去中心化权威边界。 |
| [WRP-State](#wrp-state) | 基础设施服务 | 状态与复制 | 按域所有 | 提供领域状态机、并发前提和确定性结果接口，由每个领域拥有自己的状态。 |
| [WRP-Authorization](#wrp-authorization) | 领域服务 | 身份与治理 | 按域所有 | 在每个 DomainId 内维护角色定义、能力授权、资源范围、用途、数据分类、预算和撤销位置。账户控制权、域角色和设备能力分层评估，不能跨域隐式继承。 |
| [WRP-Event](#wrp-event) | 基础设施服务 | 状态与复制 | 按域所有 | 为已提交领域事件和可恢复订阅提供边界，区分业务事实、观察和实时瞬态数据。 |
| [WRP-Store](#wrp-store) | 基础设施服务 | 状态与复制 | 本地所有 | 为每个领域提供符合其持久承诺的原子安装、日志、投票、检查点、去重和恢复。 |
| [WRP-Replication](#wrp-replication) | 基础设施服务 | 状态与复制 | 按域所有 | 按每个域声明的故障模型协调合法写入者，复制决定和配置，保持域内安全性。 |
| [WRP-Runtime](#wrp-runtime) | 节点运行子系统 | 节点运行时 | 本地所有 | 组织单节点的模块实例、服务适配器与受控执行器，管理本地生命周期和安全就绪。 |
| [WRP-Content](#wrp-content) | 领域服务 | 资源与计算 | 按域所有 | 管理创作产物、场景和代码等不可变内容及版本清单，分开字节可用性与权利。 |
| [WRP-Compute](#wrp-compute) | 领域服务 | 资源与计算 | 按域所有 | 在参与者授权和资源预算内组织可调度、可取消、可核验的计算与生成作业。 |
| [WRP-Asset](#wrp-asset) | 领域服务 | 资源与计算 | 按域所有 | 维护可积累资产、稀缺权利、库存和跨域保管，区别对象、内容与可转让权利。 |
| [WRP-Things](#wrp-things) | 领域服务 | 资源与计算 | 按域所有 | 描述世界和现实映射中的对象实例、组件、关系和可交互状态，与资产权利建立显式绑定。 |
| [WRP-Interaction](#wrp-interaction) | 领域服务 | 应用体验 | 按域所有 | 把人和 AI 的动作意图转换为受约束的世界或业务命令，组合对象、状态与授权。 |
| [WRP-Social](#wrp-social) | 领域服务 | 应用体验 | 按域所有 | 围绕稳定账户组织联系人、社区、成员和内容分发，允许独立运营与用户迁移。 |
| [WRP-IM](#wrp-im) | 领域服务 | 应用体验 | 客户端与投递域分工 | 提供多设备私信和群聊的端到端加密会话与可恢复密文投递，分离身份、群密钥和投递状态。 |
| [WRP-Agent](#wrp-agent) | 领域服务 | 应用体验 | 按域所有 | 把用户 AI、NPC 和自动化代理作为受委托参与者，安全协作创作与体验。 |
| [WRP-Arbitration](#wrp-arbitration) | 领域服务 | 应用体验 | 按域所有 | 为参与域自愿接受且无法由自动规则裁定的争议提供可追踪治理流程。 |
| [WRP-World](#wrp-world) | 领域服务 | 应用体验 | 按域所有 | 组织可持续运行的空间、时间、区域仿真与场景实例，支持游戏、星球、城市、孪生和多代理环境。 |
| [WRP-Vault](#wrp-vault) | 客户端库与本地视图 | 资源与计算 | 本地所有 | 为个人提供可持续积累、可迁移的资产与创作索引，聚合多个自主域的可验证引用。 |
| [WRP-SDK](#wrp-sdk) | 客户端库与本地视图 | 开发运维与演进 | 本地所有 | 把协议和恢复语义提供给原生、Web、引擎和第三方客户端，不绑定官方门户。 |
| [WRP-Ops](#wrp-ops) | 运维工具 | 开发运维与演进 | 本地所有 | 让独立运营者安装、观察、诊断、备份和退役节点，获取可信且隐私受控的真实运行数据。 |
| [WRP-Evolution](#wrp-evolution) | 演进契约 | 开发运维与演进 | 按域所有 | 约束协议、模块、规则、持久化格式与部署的长期演进，让系统可升级且保留历史责任。 |
| [WRP-Examples](#wrp-examples) | 参考实例与验证材料 | 开发运维与演进 | 无业务权威 | 通过代表性组合实例验证规约与框架，提供可分发、可复现和可玩可交互的参考应用。 |

## 通用调用与状态结果

操作表列出角色提供的逻辑接口。输入列补充业务参数，具体线协议另行约定必填字段、格式和上限。SDK 的 submit 负责向所选域提交请求，决定权始终属于目标域。

领域命令在适用时携带目标域和配置代次、认证主体与设备、完整原操作引用、契约与规则版本、授权引用、预期状态版本、时限与资源预算，以及因果引用。原操作引用保留 profile、domain、subject、stream、key 和 body_ref。纯函数、传输初始化和本地管理只携带相关字段。

领域命令复用[调用观察契约](../../../specs/architecture/call-observation-1.schema.json)及[结果语义](protocol.md#结果结构与八种状态)。其观察状态为 `locally_prepared`、`request_refused`、`accepted`、`decided`、`installed`、`fulfilled`、`rejected`、`unknown`。

传输确认、持久受理、域内决定、指定节点安装和外部履约各自携带对应证据。历史缺口或证明不可用按现有错误及重试语义报告。后续未知观察不撤销已核验终局。

同一决定域内，业务状态、操作去重记录和待发事件按该域承诺原子安装。跨域调用使用显式协议和恢复状态。它们不共享隐式事务。历史重放不再次调用模型、设备或其他外部执行方。

## 模块依赖与角色绑定

依赖记录描述逻辑能力，并分别列出调用方角色、提供方角色、绑定位置和必需程度。部署剖面必须将必需能力绑定到相应的本地角色、同域实例或远端域服务。可选能力缺失时按模块契约降级。

装配要求与调用条件分开。操作表中的必查依赖在相应操作中一律检查。条件依赖由受信任的处理器按数据分类、用途和用户策略启用。缺少获准目标时关闭该操作，禁止通过请求字段跳过检查或把私人访问改为公开读取。纯函数只处理已取得的输入。

| 绑定位置 | 装配语义 |
| --- | --- |
| 节点本地能力 | 同一节点 Runtime 可访问的能力。它形成节点内装配要求，仍不代表共同事务。 |
| 同一域实例的决定边界 | 调用方和提供方角色必须同时绑定到同一个域实例。仅仅同机运行不满足此要求。 |
| 具名远端服务绑定 | 调用方通过所声明用途与作用域的绑定访问独立服务。远端服务不进入本节点启动依赖图。 |
| 按操作选择的服务契约 | 适用操作在调用时指定目标域和证明，信任由用户批准的配置提供。缺少可验证目标时拒绝该操作。 |
| 参考或测试依赖 | 仅用于示例、测试或验证材料，不装载为在线业务服务。 |

<details><summary>展开全部依赖与提供角色</summary>

| 调用方模块与依赖 | 调用方角色 | 提供方契约 | 提供方角色 | 绑定位置 | 要求 |
| --- | --- | --- | --- | --- | --- |
| WRP-Security/`codec` | policy_provider | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-IO/`codec` | resource_provider、effect_executor、device_adapter | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-IO/`effect_policy` | effect_executor、device_adapter | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-IO/`effect_journal` | effect_executor | WRP-Store | node_store | 节点本地能力 | 必需 |
| WRP-IO/`device_effect` | device_adapter | WRP-IO | effect_executor | 节点本地能力 | 必需 |
| WRP-Connection/`codec` | origin_client、node_service、directory_provider、relay_provider | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Connection/`resources` | origin_client、node_service、directory_provider、relay_provider | WRP-IO | resource_provider | 节点本地能力 | 必需 |
| WRP-Connection/`security` | origin_client、node_service、directory_provider、relay_provider | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Connection/`transport_version` | origin_client、node_service、directory_provider、relay_provider | WRP-Protocol | transport_profile | 节点本地能力 | 必需 |
| WRP-Identity/`codec` | client_verifier、authority_service | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Identity/`security` | client_verifier、authority_service | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Identity/`identity_state` | authority_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Identity/`identity_events` | authority_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Identity/`selected_authority` | client_verifier | WRP-Identity | authority_service | 按操作选择的服务契约 | 可选 |
| WRP-Identity/`client_sdk` | client_verifier | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Domain/`codec` | governance_authority、replica | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Domain/`security` | governance_authority、replica | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Domain/`domain_state` | governance_authority、replica | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Domain/`governance_policy` | governance_authority | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Domain/`governance_events` | governance_authority | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Authorization/`protocol` | client_enforcer、policy_engine、domain_instance | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Authorization/`security` | client_enforcer、policy_engine、domain_instance | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Authorization/`identity_authority` | domain_instance | WRP-Identity | authority_service | 具名远端服务绑定 | 必需 |
| WRP-Authorization/`authorization_state` | domain_instance | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Authorization/`selected_policy` | client_enforcer | WRP-Authorization | domain_instance | 按操作选择的服务契约 | 可选 |
| WRP-Authorization/`evaluate_policy` | domain_instance | WRP-Authorization | policy_engine | 节点本地能力 | 必需 |
| WRP-Authorization/`client_sdk` | client_enforcer | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-State/`codec` | transition_engine、domain_instance | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-State/`domain_configuration` | domain_instance | WRP-Domain | replica | 同一域实例的决定边界 | 必需 |
| WRP-State/`deterministic_transition` | domain_instance | WRP-State | transition_engine | 节点本地能力 | 必需 |
| WRP-Event/`codec` | subscriber、domain_instance | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Event/`committed_state` | domain_instance | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Event/`outbox_store` | domain_instance | WRP-Store | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Event/`selected_stream` | subscriber | WRP-Event | domain_instance | 按操作选择的服务契约 | 必需 |
| WRP-Event/`client_sdk` | subscriber | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Store/`codec` | client_journal、node_store、domain_instance | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Store/`resources` | client_journal、node_store、domain_instance | WRP-IO | resource_provider | 节点本地能力 | 必需 |
| WRP-Replication/`transport` | voter、learner | WRP-Connection | node_service | 节点本地能力 | 必需 |
| WRP-Replication/`domain` | voter、learner | WRP-Domain | replica | 同一域实例的决定边界 | 必需 |
| WRP-Replication/`state` | voter、learner | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Replication/`store` | voter、learner | WRP-Store | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Content/`codec` | consumer、storage_provider、domain_service | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Content/`retrieval_transport` | consumer | WRP-Connection | origin_client、node_service | 节点本地能力 | 必需 |
| WRP-Content/`serving_transport` | storage_provider、domain_service | WRP-Connection | node_service | 节点本地能力 | 必需 |
| WRP-Content/`block_store` | storage_provider | WRP-Store | node_store | 节点本地能力 | 必需 |
| WRP-Content/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Content/`store_domain` | domain_service | WRP-Store | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Content/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Content/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Content/`private_content_policy` | storage_provider | WRP-Authorization | domain_instance | 具名远端服务绑定 | 可选 |
| WRP-Content/`selected_provider` | consumer | WRP-Content | storage_provider | 按操作选择的服务契约 | 必需 |
| WRP-Compute/`protocol` | coordinator、worker | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Compute/`security` | coordinator、worker | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Compute/`worker_resources` | worker | WRP-IO | resource_provider | 节点本地能力 | 必需 |
| WRP-Compute/`worker_transport` | worker | WRP-Connection | origin_client、node_service | 节点本地能力 | 必需 |
| WRP-Compute/`coordinator_transport` | coordinator | WRP-Connection | node_service | 节点本地能力 | 必需 |
| WRP-Compute/`state_domain` | coordinator | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Compute/`authorization_domain` | coordinator | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Compute/`event_domain` | coordinator | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Compute/`job_coordinator` | worker | WRP-Compute | coordinator | 具名远端服务绑定 | 必需 |
| WRP-Compute/`job_content` | coordinator、worker | WRP-Content | storage_provider | 按操作选择的服务契约 | 可选 |
| WRP-Compute/`attempt_journal` | worker | WRP-Store | node_store | 节点本地能力 | 必需 |
| WRP-Asset/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Asset/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Asset/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Asset/`selected_service` | client_view | WRP-Asset | domain_service | 按操作选择的服务契约 | 必需 |
| WRP-Asset/`client_sdk` | client_view | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Things/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Things/`selected_service` | client_view | WRP-Things | domain_service | 按操作选择的服务契约 | 必需 |
| WRP-Things/`asset_binding` | domain_service | WRP-Asset | domain_service | 按操作选择的服务契约 | 可选 |
| WRP-Things/`client_sdk` | client_view | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Interaction/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Interaction/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Interaction/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Interaction/`things_domain` | domain_service | WRP-Things | domain_service | 同一域实例的决定边界 | 必需 |
| WRP-Interaction/`selected_service` | client_input | WRP-Interaction | domain_service | 按操作选择的服务契约 | 必需 |
| WRP-Interaction/`client_sdk` | client_input | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Social/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Social/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Social/`selected_service` | client_view | WRP-Social | domain_service | 按操作选择的服务契约 | 必需 |
| WRP-Social/`identity_authority` | domain_service | WRP-Identity | authority_service | 具名远端服务绑定 | 必需 |
| WRP-Social/`client_sdk` | client_view | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-IM/`security` | mailbox_service、client_session | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-IM/`identity_authority` | mailbox_service、client_session | WRP-Identity | authority_service | 具名远端服务绑定 | 必需 |
| WRP-IM/`community_policy` | mailbox_service、client_session | WRP-Social | domain_service | 按操作选择的服务契约 | 必需 |
| WRP-IM/`authorization_domain` | mailbox_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-IM/`event_domain` | mailbox_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-IM/`mailbox` | client_session | WRP-IM | mailbox_service | 具名远端服务绑定 | 必需 |
| WRP-IM/`client_sdk` | client_session | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Agent/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Agent/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Agent/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Agent/`protocol` | planner、executor、domain_service | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Agent/`security` | planner、executor、domain_service | WRP-Security | policy_provider | 节点本地能力 | 必需 |
| WRP-Agent/`tool_executor` | executor | WRP-IO | effect_executor | 节点本地能力 | 必需 |
| WRP-Agent/`task_authority` | executor | WRP-Agent | domain_service | 具名远端服务绑定 | 必需 |
| WRP-Agent/`execution_policy` | executor | WRP-Authorization | domain_instance | 具名远端服务绑定 | 必需 |
| WRP-Agent/`selected_task_service` | planner | WRP-Agent | domain_service | 按操作选择的服务契约 | 可选 |
| WRP-Agent/`selected_compute` | planner、executor | WRP-Compute | coordinator | 按操作选择的服务契约 | 可选 |
| WRP-Agent/`executor_route` | executor | WRP-Connection | origin_client、node_service | 节点本地能力 | 必需 |
| WRP-Agent/`client_sdk` | planner | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Arbitration/`domain_domain` | case_service | WRP-Domain | replica | 同一域实例的决定边界 | 必需 |
| WRP-Arbitration/`authorization_domain` | case_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Arbitration/`event_domain` | case_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-World/`state_domain` | region_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-World/`interaction_domain` | region_service | WRP-Interaction | domain_service | 同一域实例的决定边界 | 必需 |
| WRP-World/`things_domain` | region_service | WRP-Things | domain_service | 同一域实例的决定边界 | 必需 |
| WRP-World/`selected_service` | viewer | WRP-World | region_service | 按操作选择的服务契约 | 必需 |
| WRP-World/`world_content` | region_service、viewer | WRP-Content | storage_provider | 按操作选择的服务契约 | 必需 |
| WRP-World/`published_manifest` | region_service | WRP-Content | storage_provider | 具名远端服务绑定 | 必需 |
| WRP-World/`client_sdk` | viewer | WRP-SDK | client_library | 节点本地能力 | 必需 |
| WRP-Vault/`client_store` | personal_index | WRP-Store | client_journal | 节点本地能力 | 必需 |
| WRP-Vault/`identity_authority` | personal_index | WRP-Identity | authority_service | 具名远端服务绑定 | 必需 |
| WRP-Vault/`asset_authority` | personal_index | WRP-Asset | domain_service | 具名远端服务绑定 | 必需 |
| WRP-Vault/`asset_policy` | personal_index | WRP-Authorization | domain_instance | 具名远端服务绑定 | 可选 |
| WRP-Vault/`selected_content` | personal_index | WRP-Content | storage_provider | 按操作选择的服务契约 | 可选 |
| WRP-Vault/`selected_events` | personal_index | WRP-Event | domain_instance | 按操作选择的服务契约 | 可选 |
| WRP-SDK/`protocol` | client_library | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-SDK/`connection` | client_library | WRP-Connection | origin_client、node_service | 节点本地能力 | 必需 |
| WRP-SDK/`store` | client_library | WRP-Store | client_journal | 节点本地能力 | 必需 |
| WRP-SDK/`selected_identity` | client_library | WRP-Identity | authority_service | 按操作选择的服务契约 | 可选 |
| WRP-SDK/`selected_events` | client_library | WRP-Event | domain_instance | 按操作选择的服务契约 | 可选 |
| WRP-Ops/`resources` | operator_tools | WRP-IO | resource_provider | 节点本地能力 | 必需 |
| WRP-Ops/`selected_events` | operator_tools | WRP-Event | domain_instance | 按操作选择的服务契约 | 可选 |
| WRP-Evolution/`codec` | migration_tool、domain_service | WRP-Protocol | codec | 节点本地能力 | 必需 |
| WRP-Evolution/`migration_store` | migration_tool | WRP-Store | node_store | 节点本地能力 | 必需 |
| WRP-Evolution/`selected_governance` | migration_tool | WRP-Domain | governance_authority | 具名远端服务绑定 | 可选 |
| WRP-Evolution/`domain_domain` | domain_service | WRP-Domain | governance_authority | 同一域实例的决定边界 | 必需 |
| WRP-Evolution/`state_domain` | domain_service | WRP-State | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Evolution/`store_domain` | domain_service | WRP-Store | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Evolution/`event_domain` | domain_service | WRP-Event | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Evolution/`authorization_domain` | domain_service | WRP-Authorization | domain_instance | 同一域实例的决定边界 | 必需 |
| WRP-Examples/`runtime_reference` | test_suite、reference_app | WRP-Runtime | node_host | 参考或测试依赖 | 必需 |
| WRP-Examples/`sdk_reference` | test_suite、reference_app | WRP-SDK | client_library | 参考或测试依赖 | 必需 |

</details>

## Runtime 本地子系统

Runtime 负责单节点装配、运行和恢复。它不持有领域决定权，也不管理其他运营者的节点。

| 子系统 | 责任 |
| --- | --- |
| `assembly` | 读取运营者授权的模块描述和部署配置，解析本地能力，在打开可变存储前拒绝版本、所有权和资源冲突。 |
| `supervision` | 执行生命周期钩子，传播本地必需依赖故障，限制重启次数，区分进程内合作式取消和操作系统隔离。 |
| `invocation` | 建立不可被负载覆盖的认证上下文，仅路由到已声明能力，实施受理、队列和截止时间预算。 |
| `recovery` | 由状态所有者和存储适配器恢复可信前缀、去重与未决工作，不补造缺失的领域决定。 |
| `dispatch` | 用稳定履约键投递已提交待发任务，由领域模块裁定业务结果，外部执行器如实报告未知效果。 |
| `readiness` | 分别报告各域和能力的本地存活、可读位置、过期读取支持、写意图受理与形成决定的就绪状态。 |
| `shutdown` | 停止新请求，持久保留可恢复的已受理工作，关闭订阅，保存未知效果，按本地依赖逆序释放资源。 |

| 候选接口 | 责任 |
| --- | --- |
| `ModuleDescriptor` | 稳定模块和实例标识、契约版本、提供能力、本地依赖、远端绑定、权限、状态命名空间、预算和运行角色。 |
| `AssemblyPlan` | 确定性的本地启动和逆序停止计划，以及已验证绑定。远端可用性不是本地启动依赖。 |
| `ModuleLifecycle` | 提供 validate、restore、start、health、drain 和 stop 钩子。验证不修改状态，恢复完成也不自动表示可以写入。 |
| `InvocationContext` | 认证主体、设备、委托、目标域、规则和配置版本、操作身份、因果引用与资源上限。 |
| `ModuleHealth` | 生命周期阶段、降级原因、可读及已应用位置、受理积压、存储安全与能力就绪。这些观测不替代决定证明。 |
| `RecoveryReport` | 经验证前缀、规则和存储版本、去重保留、未决操作与失败原因，不包含私人载荷。 |

就绪状态分别表示进程存活、历史可读位置、过期读取能力、写意图受理和严格决定能力。监听端口绑定、请求排队或成功转发均不表示业务决定已确认。

## 候选部署剖面

剖面描述一个节点的本地装配。域绑定说明哪些本地角色共同处于某个域实例，远端绑定只描述调用方所需的协议表面。模板中的别名尚未绑定真实地址、域身份、凭据或工件，不能直接当成生产配置。

提供方模板只说明一个节点服务或单个域实例能否同时提供要求的接口。实际选择还需验证身份、配置、成员和在线能力。模板匹配不会建立信任或自动路由。

| 模板 | 用途 | 域实例数 | 本地角色实例数 | 启动阶段数 |
| --- | --- | --- | --- | --- |
| [participant](#participant) | 个人原生或伴随节点，保留稳定账户、本地恢复日志、个人资产视图和 IM 客户端状态。 | 0 | 11 | 6 |
| [domain-replica](#domain-replica) | 参与一个或多个明确域复制组的通用域节点，各域分别拥有成员配置和状态命名空间。 | 1 | 15 | 5 |
| [world-region](#world-region) | 在域节点上启用世界、对象和交互规则，提供局部区域仿真与兴趣裁剪。 | 1 | 18 | 5 |
| [community-mailbox](#community-mailbox) | 运行社区权限与密文信封投递，支持独立客户端和社区运营。 | 1 | 17 | 5 |
| [content-node](#content-node) | 存储、检索和镜像授权内容块，不强制每个存储节点加入一个全局共识。 | 0 | 9 | 5 |
| [compute-worker](#compute-worker) | 在本地硬隔离和限额内执行明确授权作业，连接用户选择的作业协调域。 | 0 | 9 | 5 |
| [directory-relay](#directory-relay) | 提供可替换的发现目录或授权中继，改善全球互联而不成为业务权威。 | 0 | 8 | 4 |
| [identity-authority](#identity-authority) | 从该域独立认可的创世配置和控制策略恢复主体、设备、撤销与恢复历史。 | 1 | 14 | 5 |
| [asset-authority](#asset-authority) | 在独立资产域中发行、转交和预留权利，向个人资产库提供带出处和历史位置的视图。 | 1 | 16 | 5 |
| [content-authority](#content-authority) | 维护作品版本、授权与保留责任。内容块由独立的内容存储提供者保存。 | 1 | 16 | 5 |
| [compute-coordinator](#compute-coordinator) | 记录任务、预算、指派、取消和候选结果接纳。 | 1 | 16 | 5 |
| [agent-authority](#agent-authority) | 保存个人或组织授予 AI 的任务、预算、动作提案及执行记录。 | 1 | 16 | 5 |
| [agent-executor](#agent-executor) | 将已批准的工具意图交给有资源上限的执行器，单独维护履约日志。 | 0 | 10 | 6 |
| [governance](#governance) | 在一个已授权域内审议成员配置、能力与规则版本的变更。 | 1 | 17 | 5 |
| [case-review](#case-review) | 演示自愿加入的争议程序，仅用于候选流程验证。 | 1 | 16 | 5 |
| [creator](#creator) | 个人使用独立客户端进入世界、创作内容、提出 AI 任务并查看自己的授权与资产。 | 0 | 22 | 6 |
| [world-and-community](#world-and-community) | 同一节点托管世界和社区的两个独立域实例，分别恢复、排空和复制。 | 2 | 26 | 5 |
| [history-learner](#history-learner) | 按配置追赶一个域的已验证历史，准备受控迁移或恢复。 | 1 | 15 | 5 |
| [twin-adapter](#twin-adapter) | 模拟外设与获准工具执行，设备的现实动作需另行启用安全互锁。 | 0 | 11 | 6 |
| [migration-tool](#migration-tool) | 在独立的本地副本上预演兼容性与存储格式迁移。 | 0 | 6 | 5 |

角色数包括运行宿主。域角色按域分别计数。阶段只反映必需本地依赖，不能据此推断投票权、写就绪或并发容量。

### 装配规则

- 剖面继承采用集合追加。必需本地模块覆盖同名可选项，模块角色按二元组去重，域绑定按别名追加角色。
- 继承后的每个本地模块必须选择有效角色。域级角色必须绑定至少一个明确的本地域实例，域实例只包含域级角色。
- 同名本地或远端域绑定不能在子模板中悄悄改为其他角色、用途或调用域。减少权限或改变权威边界时使用新的独立根剖面。
- 远端绑定按用途和消费域选择。消费域的专属绑定优先于节点默认绑定，同一用途与作用域只能有一个默认目标。
- 显式远端绑定必须提供当前角色所依赖的全部声明能力，包括可选依赖。完全省略可选绑定时关闭对应功能，已经配置的错误绑定则拒绝该装配。
- 本地必需依赖按角色实例生成稳定的启动阶段。可替代提供角色采用规范顺序中已经就绪的首个可用角色，不等待同阶段尚未启动的提供者。
- 同域约束参与组合与恢复验收，远端和按操作选择的协议依赖参与调用就绪。它们都不转换为本地模块启动顺序。
- 可选模块列表仅声明可选择范围，不会自动启用。启用某模块时必须同时补齐角色、域绑定和该角色实际激活的必需依赖。
- 此处生成的是候选模板的结构装配计划。真实工件、版本、凭据、存储所有权和资源预算还要由生产模块描述与运营者配置验证。
- 每个复制域独立选择投票或学习角色。学习副本不计入决定条件。选择投票角色也必须取得成员配置授予的席位。
- 具名远端用途必须对应已选择角色的声明依赖。同一绑定声明的服务由同一个目标提供，不能把不同域分别提供的接口拼成一个权威。

### participant

个人原生或伴随节点，保留稳定账户、本地恢复日志、个人资产视图和 IM 客户端状态。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Connection、IM、IO、Ops、Protocol、Runtime、SDK、Security、Store、Vault。
- 可选本地目录项为 Agent、Content。
- 本节点已选择的模块角色如下。
  - WRP-Connection 承担 origin_client。
  - WRP-IM 承担 client_session。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-SDK 承担 client_library。
  - WRP-Security 承担 policy_provider。
  - WRP-Store 承担 client_journal。
  - WRP-Vault 承担 personal_index。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `asset-home` 为 `asset_authority` 的节点默认绑定，提供 WRP-Asset/domain_service、WRP-Authorization/domain_instance、WRP-Event/domain_instance。
    - 能提供整组接口的模板为 `asset-authority/primary`。
  - `community` 为 `community_authority` 的节点默认绑定，提供 WRP-Event/domain_instance、WRP-IM/mailbox_service、WRP-Social/domain_service。
    - 能提供整组接口的模板为 `community-mailbox/primary`、`world-and-community/community`。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/origin_client`、`node/Ops/operator_tools`、`node/Store/client_journal`。
  - 阶段 4 启用 `node/SDK/client_library`、`node/Vault/personal_index`。
  - 阶段 5 启用 `node/IM/client_session`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/IM/client_session/identity_authority` 使用 `identity`。
  - `node/IM/client_session/mailbox` 使用 `community`。
  - `node/Vault/personal_index/asset_authority` 使用 `asset-home`。
  - `node/Vault/personal_index/asset_policy` 使用 `asset-home`。
  - `node/Vault/personal_index/identity_authority` 使用 `identity`。
- 角色约束如下。
  - IM 在此剖面中只启用客户端密钥和会话角色，不自动运行社区或邮箱权威。
  - 个人节点不因启动而获得任何域投票权，客户端只使用用户选择且可验证的域服务。
  - 本地规划器和内容消费者可增量启用，外部工具执行器必须另行声明执行权限和远端委托服务。
- 验收条件如下。
  - 关闭官方门户后可直接查询和恢复原账户操作。
  - 设备重启保留原键、最低可信位置与有权限的 IM 客户端状态。

</details>

### domain-replica

参与一个或多个明确域复制组的通用域节点，各域分别拥有成员配置和状态命名空间。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Authorization、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。

</details>

### world-region

在域节点上启用世界、对象和交互规则，提供局部区域仿真与兴趣裁剪。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Authorization、Connection、Domain、Event、IO、Interaction、Ops、Protocol、Replication、Runtime、Security、State、Store、Things、World。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、Content、IM、Identity、Social。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Interaction 承担 domain_service。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
  - WRP-Things 承担 domain_service。
  - WRP-World 承担 region_service。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Interaction/domain_service、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance、WRP-Things/domain_service、WRP-World/region_service。
- 远端域服务绑定如下。
  - `content` 为 `content_provider` 的节点默认绑定，提供 WRP-Content/storage_provider。
    - 能提供整组接口的模板为 `content-node/node`。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`、`primary/Interaction/domain_service`、`primary/Things/domain_service`、`primary/World/region_service`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
  - `primary/World/region_service/published_manifest` 使用 `content`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 同一组合状态机中的动作可按明确规则原子提交，独立资产域仍通过预留与交接协议协作。
  - 邻接区域交换边界与责任信息，不要求共享全局时间流速、物理引擎或实时帧。
  - 渲染客户端可独立选择，区域服务不以官方 Web 页面作为权威。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 两个独立参与者能进入、竞争、交接并恢复同一实例。
  - 区域和资源故障不制造重复责任或重复物品。

</details>

### community-mailbox

运行社区权限与密文信封投递，支持独立客户端和社区运营。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Authorization、Connection、Domain、Event、IM、IO、Ops、Protocol、Replication、Runtime、Security、Social、State、Store。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、Content、Identity、Interaction、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IM 承担 mailbox_service。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Social 承担 domain_service。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-IM/mailbox_service、WRP-Replication/voter、WRP-Social/domain_service、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`、`primary/Social/domain_service`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/IM/mailbox_service`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
  - `primary/IM/mailbox_service/identity_authority` 使用 `identity`。
  - `primary/Social/domain_service/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - IM 在此剖面中启用密文邮箱与资格校验角色，群密钥和消息明文留在客户端。
  - 社区成员资格与 IM 群协议成员变更分别验证，不能直接互相替代。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 联系人和社区角色变化、离线补投与重启恢复可复验。
  - 邮箱运营者不获得端到端私钥或私人明文。

</details>

### content-node

存储、检索和镜像授权内容块，不强制每个存储节点加入一个全局共识。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Connection、Content、IO、Ops、Protocol、Runtime、Security、Store。
- 可选本地目录项为 Authorization、Domain、Event、Replication。
- 本节点已选择的模块角色如下。
  - WRP-Connection 承担 node_service。
  - WRP-Content 承担 storage_provider。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Store 承担 node_store。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `authorization` 为 `content_authority` 的节点默认绑定，提供 WRP-Authorization/domain_instance。
    - 能提供整组接口的模板为 `agent-authority/primary`、`asset-authority/primary`、`case-review/primary`、`community-mailbox/primary`、`compute-coordinator/primary`、`content-authority/primary`、`domain-replica/primary`、`governance/primary`、`world-and-community/community`、`world-and-community/primary`、`world-region/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/node_service`、`node/Ops/operator_tools`、`node/Store/node_store`。
  - 阶段 4 启用 `node/Content/storage_provider`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/Content/storage_provider/private_content_policy` 使用 `authorization`。
- 角色约束如下。
  - 仅保存内容块的本地持久承诺与域发布决定分开。
  - 需要自治复制的保留或发布权威时另选域剖面，不能把缓存节点自动当成员。
- 验收条件如下。
  - 损坏与缺失块可诊断，迁移保持摘要与访问约束。
  - 一处缓存退出不改变资产所有权，内容可用性按实际副本报告。

</details>

### compute-worker

在本地硬隔离和限额内执行明确授权作业，连接用户选择的作业协调域。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Compute、Connection、IO、Ops、Protocol、Runtime、Security、Store。
- 可选本地目录项为 Agent、Content。
- 本节点已选择的模块角色如下。
  - WRP-Compute 承担 worker。
  - WRP-Connection 承担 node_service。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Store 承担 node_store。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `work` 为 `job_authority` 的节点默认绑定，提供 WRP-Compute/coordinator。
    - 能提供整组接口的模板为 `compute-coordinator/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/node_service`、`node/Ops/operator_tools`、`node/Store/node_store`。
  - 阶段 4 启用 `node/Compute/worker`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/Compute/worker/job_coordinator` 使用 `work`。
- 角色约束如下。
  - Compute 在此剖面中只作为执行器，不自动拥有任务账本或授权预算权威。
  - 是否发送私人输入和秘密由用户策略决定。声明硬隔离时必须实际配置操作系统隔离。
- 验收条件如下。
  - 越权资源与超额执行被阻止，执行结果按约定验证后才能产生领域效果。
  - 超时、重启和重复投递保持任务及履约键可追查。

</details>

### directory-relay

提供可替换的发现目录或授权中继，改善全球互联而不成为业务权威。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Connection、IO、Ops、Protocol、Runtime、Security。
- 可选本地目录项为 Store。
- 本节点已选择的模块角色如下。
  - WRP-Connection 承担 directory_provider、relay_provider。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - 无。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/directory_provider`、`node/Connection/relay_provider`、`node/Ops/operator_tools`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 角色约束如下。
  - Connection 只启用目录与中继角色，目录记录是候选，不改变域信任或身份。
  - 支持多来源发现与多个独立中继，局域网优化不能替代公网路径验收。
- 验收条件如下。
  - 单目录或单中继退出仍能经已配置独立来源恢复接入。
  - 中继不可伪造对端身份、扩大授权或增加复制票数。

</details>

### identity-authority

从该域独立认可的创世配置和控制策略恢复主体、设备、撤销与恢复历史。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Connection、Domain、Event、IO、Identity、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Identity 承担 authority_service。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Domain/replica、WRP-Event/domain_instance、WRP-Identity/authority_service、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - 无。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/Identity/authority_service`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 角色约束如下。
  - 创世信任来自参与者核准的配置和控制策略。设备注册与恢复使用身份域自己的控制证明和成员决定，禁止通过外部身份服务为自身授权。
  - 服务不要求统一的全球账户注册点。其他域绑定受信任的身份域与主体，分别裁定业务权限。
- 验收条件如下。
  - 移除门户、目录缓存和外部身份服务后仍可从可信配置与连续历史恢复，缺少信任材料时拒绝创建新身份根。
  - 设备撤销后拒绝旧代次写入。跨域只传递获准的主体证明，不把设备密钥交给目标域。

</details>

### asset-authority

在独立资产域中发行、转交和预留权利，向个人资产库提供带出处和历史位置的视图。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Asset、Authorization、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Arbitration、Compute、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Asset 承担 domain_service。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Asset/domain_service、WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`、`primary/Asset/domain_service`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 同一权利只在原资产域结算，资产库、道具显示和已缓存证明均不增加可用额度。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 两个世界同时申请支配同一份权利时最多有一个合法消耗，超时恢复使用原操作和预留凭据。

</details>

### content-authority

维护作品版本、授权与保留责任。内容块由独立的内容存储提供者保存。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Authorization、Connection、Content、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Content 承担 domain_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Content/domain_service、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Content/domain_service`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 内容域接受清单前核验许可引用和要求的可用性证据。存储端持有块不产生发布权。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 清单和规则版本可追溯，存储缺失触发明确降级，受限内容无法从公共路径绕过授权。

</details>

### compute-coordinator

记录任务、预算、指派、取消和候选结果接纳。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Authorization、Compute、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Arbitration、Asset、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Compute 承担 coordinator。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Compute/coordinator、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Compute/coordinator`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 执行尝试绑定任务键、执行器和预算。协调者只对本作业域负责。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 执行器断开后保留未决尝试，重复回执不重复扣减，过期结果无法直接写入世界。

</details>

### agent-authority

保存个人或组织授予 AI 的任务、预算、动作提案及执行记录。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Agent、Authorization、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Arbitration、Asset、Compute、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Agent 承担 domain_service。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Agent/domain_service、WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Agent/domain_service`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 规划、外部工具执行和领域授权分开。授权不随模型、工作节点或设备自动迁移。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 撤权后拒绝新动作，已投递的未知履约按原键核对，恢复不重复调用外部模型。

</details>

### agent-executor

将已批准的工具意图交给有资源上限的执行器，单独维护履约日志。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Agent、Connection、IO、Ops、Protocol、Runtime、Security、Store。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Agent 承担 executor。
  - WRP-Connection 承担 origin_client。
  - WRP-IO 承担 effect_executor、resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Store 承担 node_store。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `delegation` 为 `agent_authority` 的节点默认绑定，提供 WRP-Agent/domain_service、WRP-Authorization/domain_instance。
    - 能提供整组接口的模板为 `agent-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/origin_client`、`node/Ops/operator_tools`、`node/Store/node_store`。
  - 阶段 4 启用 `node/IO/effect_executor`。
  - 阶段 5 启用 `node/Agent/executor`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/Agent/executor/execution_policy` 使用 `delegation`。
  - `node/Agent/executor/task_authority` 使用 `delegation`。
- 角色约束如下。
  - 执行前复核目标、授权代次、预算和工具权限。真实设备需要额外的安全互锁，默认关闭。
- 验收条件如下。
  - 工具返回前中断后按同一履约键复核。缺少工具权限和持久记录时拒绝执行。

</details>

### governance

在一个已授权域内审议成员配置、能力与规则版本的变更。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Authorization、Connection、Domain、Event、Evolution、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 governance_authority、replica。
  - WRP-Event 承担 domain_instance。
  - WRP-Evolution 承担 domain_service。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/governance_authority、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Evolution/domain_service、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`、`primary/Evolution/domain_service`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/governance_authority`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 治理权限由原配置和变更程序授予。角色选择本身不构成生效决定。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 旧版拒绝、新旧成员交接和升级中断均可复验，保留原操作、撤销与未决义务。

</details>

### case-review

演示自愿加入的争议程序，仅用于候选流程验证。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [domain-replica](#domain-replica)。
- 必需本地目录项为 Arbitration、Authorization、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 Agent、Asset、Compute、Content、IM、Identity、Interaction、Social、Things、World。
- 本节点已选择的模块角色如下。
  - WRP-Arbitration 承担 case_service。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（replica）绑定 WRP-Arbitration/case_service、WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`、`primary/Arbitration/case_service`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 只有被明确接受的仲裁程序可提出修复。目标域仍要独立验证管辖范围和补偿权限。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 回避和申诉期间不能提前结算，重复的修复请求不会产生第二份赔付。

</details>

### creator

个人使用独立客户端进入世界、创作内容、提出 AI 任务并查看自己的授权与资产。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [participant](#participant)。
- 必需本地目录项为 Agent、Asset、Authorization、Connection、Content、Event、IM、IO、Identity、Interaction、Ops、Protocol、Runtime、SDK、Security、Social、Store、Things、Vault、World。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Agent 承担 planner。
  - WRP-Asset 承担 client_view。
  - WRP-Authorization 承担 client_enforcer、policy_engine。
  - WRP-Connection 承担 origin_client。
  - WRP-Content 承担 consumer。
  - WRP-Event 承担 subscriber。
  - WRP-IM 承担 client_session。
  - WRP-IO 承担 resource_provider。
  - WRP-Identity 承担 client_verifier。
  - WRP-Interaction 承担 client_input。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-SDK 承担 client_library。
  - WRP-Security 承担 policy_provider。
  - WRP-Social 承担 client_view。
  - WRP-Store 承担 client_journal。
  - WRP-Things 承担 client_view。
  - WRP-Vault 承担 personal_index。
  - WRP-World 承担 viewer。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `asset-home` 为 `asset_authority` 的节点默认绑定，提供 WRP-Asset/domain_service、WRP-Authorization/domain_instance、WRP-Event/domain_instance。
    - 能提供整组接口的模板为 `asset-authority/primary`。
  - `community` 为 `community_authority` 的节点默认绑定，提供 WRP-Event/domain_instance、WRP-IM/mailbox_service、WRP-Social/domain_service。
    - 能提供整组接口的模板为 `community-mailbox/primary`、`world-and-community/community`。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/origin_client`、`node/Ops/operator_tools`、`node/Store/client_journal`。
  - 阶段 4 启用 `node/Content/consumer`、`node/SDK/client_library`、`node/Vault/personal_index`。
  - 阶段 5 启用 `node/Agent/planner`、`node/Asset/client_view`、`node/Authorization/client_enforcer`、`node/Event/subscriber`、`node/IM/client_session`、`node/Identity/client_verifier`、`node/Interaction/client_input`、`node/Social/client_view`、`node/Things/client_view`、`node/World/viewer`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/IM/client_session/identity_authority` 使用 `identity`。
  - `node/IM/client_session/mailbox` 使用 `community`。
  - `node/Vault/personal_index/asset_authority` 使用 `asset-home`。
  - `node/Vault/personal_index/asset_policy` 使用 `asset-home`。
  - `node/Vault/personal_index/identity_authority` 使用 `identity`。
- 角色约束如下。
  - IM 在此剖面中只启用客户端密钥和会话角色，不自动运行社区或邮箱权威。
  - 个人节点不因启动而获得任何域投票权，客户端只使用用户选择且可验证的域服务。
  - 本地规划器和内容消费者可增量启用，外部工具执行器必须另行声明执行权限和远端委托服务。
  - 所有目标按操作验证。规划器没有工具执行权，场景预览不产生可支配资产。
- 验收条件如下。
  - 关闭官方门户后可直接查询和恢复原账户操作。
  - 设备重启保留原键、最低可信位置与有权限的 IM 客户端状态。
  - 官方门户离线时仍能选择已信任的世界、查验设备控制链、取回原操作和查看授权结果。

</details>

### world-and-community

同一节点托管世界和社区的两个独立域实例，分别恢复、排空和复制。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [world-region](#world-region)。
- 必需本地目录项为 Authorization、Connection、Domain、Event、IM、IO、Interaction、Ops、Protocol、Replication、Runtime、Security、Social、State、Store、Things、World。
- 可选本地目录项为 Agent、Arbitration、Asset、Compute、Content、Identity。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IM 承担 mailbox_service。
  - WRP-IO 承担 resource_provider。
  - WRP-Interaction 承担 domain_service。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 voter。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Social 承担 domain_service。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
  - WRP-Things 承担 domain_service。
  - WRP-World 承担 region_service。
- 本地域实例绑定如下。
  - `community`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-IM/mailbox_service、WRP-Replication/voter、WRP-Social/domain_service、WRP-State/domain_instance、WRP-Store/domain_instance。
  - `primary`（replica）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Interaction/domain_service、WRP-Replication/voter、WRP-State/domain_instance、WRP-Store/domain_instance、WRP-Things/domain_service、WRP-World/region_service。
- 远端域服务绑定如下。
  - `content` 为 `content_provider` 的节点默认绑定，提供 WRP-Content/storage_provider。
    - 能提供整组接口的模板为 `content-node/node`。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `community/Social/domain_service`、`node/Protocol/codec`、`node/Protocol/transport_profile`、`primary/Interaction/domain_service`、`primary/Things/domain_service`、`primary/World/region_service`。
  - 阶段 2 启用 `community/Event/domain_instance`、`node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `community/Domain/replica`、`community/IM/mailbox_service`、`community/State/domain_instance`、`community/Store/domain_instance`、`node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `community/Authorization/domain_instance`、`community/Replication/voter`、`primary/Authorization/domain_instance`、`primary/Replication/voter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `community/Authorization/domain_instance/identity_authority` 使用 `identity`。
  - `community/IM/mailbox_service/identity_authority` 使用 `identity`。
  - `community/Social/domain_service/identity_authority` 使用 `identity`。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
  - `primary/World/region_service/published_manifest` 使用 `content`。
- 角色约束如下。
  - 每个启用的领域状态机必须声明规则、存储命名空间、成员配置和授权依赖。
  - 远端身份域失联时按已批准的新鲜度策略限制对应操作，不假设每个节点都本地运行身份权威。
  - 同机多个复制席位属于共同物理故障域，不能计作独立运营者。
  - 同一组合状态机中的动作可按明确规则原子提交，独立资产域仍通过预留与交接协议协作。
  - 邻接区域交换边界与责任信息，不要求共享全局时间流速、物理引擎或实时帧。
  - 渲染客户端可独立选择，区域服务不以官方 Web 页面作为权威。
  - 每个域分别确认成员、读写位置与存储命名空间。两域之间只通过获准协议交互。
- 验收条件如下。
  - 相同域配置的节点能复制、拒绝少数分区写入并恢复原结果。
  - 两个不同域的存储和权限互不越界，同节点托管不合并其业务事务。
  - 两个独立参与者能进入、竞争、交接并恢复同一实例。
  - 区域和资源故障不制造重复责任或重复物品。
  - 隔离社区域后世界仍按本域决定条件处理动作，同机故障仍会同时影响两个域。

</details>

### history-learner

按配置追赶一个域的已验证历史，准备受控迁移或恢复。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Authorization、Connection、Domain、Event、IO、Ops、Protocol、Replication、Runtime、Security、State、Store。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Authorization 承担 domain_instance、policy_engine。
  - WRP-Connection 承担 node_service。
  - WRP-Domain 承担 replica。
  - WRP-Event 承担 domain_instance。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Replication 承担 learner。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-State 承担 domain_instance、transition_engine。
  - WRP-Store 承担 domain_instance。
- 本地域实例绑定如下。
  - `primary`（learner）绑定 WRP-Authorization/domain_instance、WRP-Domain/replica、WRP-Event/domain_instance、WRP-Replication/learner、WRP-State/domain_instance、WRP-Store/domain_instance。
- 远端域服务绑定如下。
  - `identity` 为 `identity_authority` 的节点默认绑定，提供 WRP-Identity/authority_service。
    - 能提供整组接口的模板为 `identity-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`、`node/State/transition_engine`、`primary/Event/domain_instance`。
  - 阶段 3 启用 `node/Authorization/policy_engine`、`node/Connection/node_service`、`node/Ops/operator_tools`、`primary/Domain/replica`、`primary/State/domain_instance`、`primary/Store/domain_instance`。
  - 阶段 4 启用 `primary/Authorization/domain_instance`、`primary/Replication/learner`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `primary/Authorization/domain_instance/identity_authority` 使用 `identity`。
- 角色约束如下。
  - 学习副本不得投票、声称严格决定就绪或从迁移控制权推导治理权。成为投票成员必须经过独立成员变更和新配置。
- 验收条件如下。
  - 断线追赶不会计入多数，过期历史不能报告为最新读取。迁移中断后原历史和最低可信位置仍可用。

</details>

### twin-adapter

模拟外设与获准工具执行，设备的现实动作需另行启用安全互锁。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 继承 [agent-executor](#agent-executor)。
- 必需本地目录项为 Agent、Connection、IO、Ops、Protocol、Runtime、Security、Store。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Agent 承担 executor。
  - WRP-Connection 承担 origin_client。
  - WRP-IO 承担 device_adapter、effect_executor、resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec、transport_profile。
  - WRP-Runtime 承担 node_host。
  - WRP-Security 承担 policy_provider。
  - WRP-Store 承担 node_store。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - `delegation` 为 `agent_authority` 的节点默认绑定，提供 WRP-Agent/domain_service、WRP-Authorization/domain_instance。
    - 能提供整组接口的模板为 `agent-authority/primary`。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`、`node/Protocol/transport_profile`。
  - 阶段 2 启用 `node/IO/resource_provider`、`node/Security/policy_provider`。
  - 阶段 3 启用 `node/Connection/origin_client`、`node/Ops/operator_tools`、`node/Store/node_store`。
  - 阶段 4 启用 `node/IO/effect_executor`。
  - 阶段 5 启用 `node/Agent/executor`、`node/IO/device_adapter`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 必需或已配置的远端依赖解析如下。
  - `node/Agent/executor/execution_policy` 使用 `delegation`。
  - `node/Agent/executor/task_authority` 使用 `delegation`。
- 角色约束如下。
  - 执行前复核目标、授权代次、预算和工具权限。真实设备需要额外的安全互锁，默认关闭。
  - 默认使用模拟输入。缺少设备级安全互锁、明确权限或原结果查询能力时禁止自动物理重试。
- 验收条件如下。
  - 工具返回前中断后按同一履约键复核。缺少工具权限和持久记录时拒绝执行。
  - 回放和恢复不会再次驱动设备。未确认的外部动作需等待原设备回执或人工对账。

</details>

### migration-tool

在独立的本地副本上预演兼容性与存储格式迁移。

<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>

- 独立模板。
- 必需本地目录项为 Evolution、IO、Ops、Protocol、Runtime、Store。
- 可选本地目录项为 无。
- 本节点已选择的模块角色如下。
  - WRP-Evolution 承担 migration_tool。
  - WRP-IO 承担 resource_provider。
  - WRP-Ops 承担 operator_tools。
  - WRP-Protocol 承担 codec。
  - WRP-Runtime 承担 node_host。
  - WRP-Store 承担 node_store。
- 本地域实例绑定如下。
  - 无。
- 远端域服务绑定如下。
  - 无。
- 候选本地启动阶段如下。
  - 阶段 0 启用 `node/Runtime/node_host`。
  - 阶段 1 启用 `node/Protocol/codec`。
  - 阶段 2 启用 `node/IO/resource_provider`。
  - 阶段 3 启用 `node/Ops/operator_tools`、`node/Store/node_store`。
  - 阶段 4 启用 `node/Evolution/migration_tool`。
  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。
- 角色约束如下。
  - 离线时只在隔离副本上评估。正式切换需另行验证治理决定以及所需的授权和连接。
- 验收条件如下。
  - 迁移失败时生产数据未修改，原操作、预算、撤销和最低位置保留。

</details>

## 端到端组合流程

每步列出候选调用示例，用于核对参与者、模板、域实例与操作角色。表中顺序用于说明业务过程，实际消息依具体协议执行。source 和 destination 代表两个独立实例，reference 只运行验证材料。

在同一流程内，以参与者和本地域别名定位角色。相同的决定域名称要求实际域标识、配置代次、规则版本和存储版本一致。不同名称必须使用不同域标识。名称只在当前流程内有效。对照这些字段不能证明身份、授权、日志终局或独立运营。

[同一账户进入不同世界](#account-across-worlds)、[同域争用稀缺物品](#same-domain-scarce-interaction)、[跨域使用资产](#cross-domain-asset-use)、[AI 协作创作与发布](#ai-create-and-publish)、[私密社区与消息](#private-community-messaging)、[区域交接](#region-handoff)、[数字孪生与设备履约](#device-twin-effect)、[升级与恢复](#upgrade-and-recover)、[全球连接与自愿反馈](#global-connectivity-and-feedback)

### account-across-worlds

**同一账户进入不同世界**

[WRP-SDK](#wrp-sdk)、[WRP-Connection](#wrp-connection)、[WRP-Identity](#wrp-identity)、[WRP-Domain](#wrp-domain)、[WRP-Authorization](#wrp-authorization)、[WRP-World](#wrp-world)、[WRP-Vault](#wrp-vault)

**决定域绑定**　`identity-authority/primary` → `identity`、`world-region/primary` → `world`。

1. 客户端从自己保留的主体与设备材料开始，通过已认证路径解析目标域。
   - `creator` 由 `origin_client` 提供 `Connection.connectAuthenticated`。
   - `creator` 由 `client_verifier` 提供 `Identity.fetchControl`。
   - `creator` 由 `client_verifier` 提供 `Identity.verifyControl`。
   - `world-region/primary` 由 `replica` 提供 `Domain.describeDomain`。
2. 目标域校验账户控制绑定与所需新鲜度，再按本域策略决定准入及角色。
   - `identity-authority/primary` 由 `authority_service` 提供 `Identity.resolveControl`。
   - `creator` 由 `viewer` 提供 `World.fetchRegion`。
   - `world-region/primary` 由 `domain_instance` 提供 `Authorization.checkScope`。
   - `world-region/primary` 由 `region_service` 提供 `World.enterOrLeave`。
3. 世界实例引用同一账户，个人库聚合各出处域资产。离开不删除账户或重新发行资产。
   - `creator` 由 `client_library` 提供 `SDK.lookupOrResume`。
   - `creator` 由 `personal_index` 提供 `Vault.syncAuthorizedViews`。

**安全边界**　身份连续性与域内准入分开。目标域不能给用户悄悄创建替代账户来绕过真实绑定。

**故障注入**　身份服务暂不可达、设备已撤销、目标域拒绝准入以及门户关闭。

### same-domain-scarce-interaction

**同域争用稀缺物品**

[WRP-SDK](#wrp-sdk)、[WRP-Interaction](#wrp-interaction)、[WRP-Things](#wrp-things)、[WRP-Authorization](#wrp-authorization)、[WRP-State](#wrp-state)、[WRP-Replication](#wrp-replication)、[WRP-Store](#wrp-store)、[WRP-Event](#wrp-event)

**决定域绑定**　`world-region/primary` → `world`。

1. 客户端先保存原操作键与摘要，再提交拾取、交易或建造意图。
   - `creator` 由 `client_journal` 提供 `Store.prepareOriginal`。
   - `creator` 由 `client_input` 提供 `Interaction.prepareIntent`。
   - `creator` 由 `client_input` 提供 `Interaction.sendIntent`。
   - `creator` 由 `client_library` 提供 `SDK.submit`。
2. 同一域的组合状态机在决定时复核权限、版本和稀缺约束。
   - `world-region/primary` 由 `domain_service` 提供 `Interaction.submitIntent`。
   - `world-region/primary` 由 `domain_service` 提供 `Things.inspect`。
   - `world-region/primary` 由 `domain_instance` 提供 `Authorization.checkScope`。
   - `world-region/primary` 由 `voter` 提供 `Replication.propose`。
   - `world-region/primary` 由 `domain_instance` 提供 `State.applyDecision`。
3. 状态、去重结果和待发事件原子安装，客户端验证回执。失败后按原键恢复。
   - `world-region/primary` 由 `domain_instance` 提供 `Store.installCommittedBatch`。
   - `world-region/primary` 由 `domain_instance` 提供 `Event.resume`。
   - `creator` 由 `client_view` 提供 `Things.fetchObject`。
   - `creator` 由 `client_library` 提供 `SDK.lookupOrResume`。

**安全边界**　只有明确配置为同一决定域的组合规则具有这一原子边界。同机独立服务并不会自动获得原子性。

**故障注入**　双写竞争、提交后丢回复、少数分区、存储错误和主节点重启。

### cross-domain-asset-use

**跨域使用资产**

[WRP-Asset](#wrp-asset)、[WRP-Domain](#wrp-domain)、[WRP-Authorization](#wrp-authorization)、[WRP-Interaction](#wrp-interaction)、[WRP-State](#wrp-state)、[WRP-Replication](#wrp-replication)、[WRP-Event](#wrp-event)、[WRP-SDK](#wrp-sdk)

**决定域绑定**　`asset-authority/primary` → `assets`、`world-region/primary` → `world`。

1. 双方分别认可资产类型、许可、源权威与交接契约，并为同一交接保存相关原操作键。
   - `asset-authority/primary` 由 `replica` 提供 `Domain.describeDomain`。
   - `world-region/primary` 由 `replica` 提供 `Domain.describeDomain`。
   - `creator` 由 `client_library` 提供 `SDK.submit`。
2. 源域先形成不可重复消费的锁定或导出决定，目标域校验指定证明并形成自己的准备或接受记录。
   - `asset-authority/primary` 由 `domain_instance` 提供 `Authorization.consumeOrReserve`。
   - `asset-authority/primary` 由 `domain_service` 提供 `Asset.prepareTransfer`。
   - `asset-authority/primary` 由 `voter` 提供 `Replication.propose`。
   - `world-region/primary` 由 `domain_service` 提供 `Interaction.submitIntent`。
   - `world-region/primary` 由 `domain_instance` 提供 `State.applyDecision`。
3. 双方按契约分别决定终局，未决时查询原交接，不凭超时或本地缓存解锁并复制权利。
   - `asset-authority/primary` 由 `domain_service` 提供 `Asset.finalizeTransfer`。
   - `asset-authority/primary` 由 `domain_service` 提供 `Asset.resolveTransfer`。
   - `asset-authority/primary` 由 `domain_instance` 提供 `Event.resume`。
   - `creator` 由 `client_view` 提供 `Asset.refreshInventory`。
   - `creator` 由 `client_library` 提供 `SDK.lookupOrResume`。

**安全边界**　不声称跨域无条件可用或零等待原子提交。不兼容世界可以展示内容但拒绝使用该资产能力。

**故障注入**　任意阶段断网、一方永久停运、重复证明、规则不兼容与双方重启。

### ai-create-and-publish

**AI 协作创作与发布**

[WRP-Agent](#wrp-agent)、[WRP-Authorization](#wrp-authorization)、[WRP-Compute](#wrp-compute)、[WRP-IO](#wrp-io)、[WRP-Content](#wrp-content)、[WRP-State](#wrp-state)、[WRP-World](#wrp-world)、[WRP-Event](#wrp-event)

**决定域绑定**　`agent-authority/primary` → `delegation`、`compute-coordinator/primary` → `compute`、`content-authority/primary` → `content`、`world-region/primary` → `world`。

1. 用户授予有目标、期限和预算的委托，代理请求受限计算产生候选。
   - `creator` 由 `planner` 提供 `Agent.draftPlan`。
   - `agent-authority/primary` 由 `domain_instance` 提供 `Authorization.grant`。
   - `creator` 由 `planner` 提供 `Agent.submitPlan`。
   - `agent-authority/primary` 由 `domain_service` 提供 `Agent.delegateGoal`。
   - `compute-coordinator/primary` 由 `coordinator` 提供 `Compute.submitJob`。
2. 输入、生成器或模型标识、输出工件与来源形成可引用记录，外部调用按原履约键追查。
   - `compute-worker` 由 `worker` 提供 `Compute.runAttempt`。
   - `agent-executor` 由 `effect_executor` 提供 `IO.lookupEffect`。
   - `compute-coordinator/primary` 由 `coordinator` 提供 `Compute.acceptResult`。
   - `content-node` 由 `storage_provider` 提供 `Content.put`。
3. 候选经人或领域规则验证后发布内容并提交世界变更。状态重放使用已记录输出。
   - `content-authority/primary` 由 `domain_service` 提供 `Content.publishManifest`。
   - `world-region/primary` 由 `region_service` 提供 `World.publishWorldVersion`。
   - `creator` 由 `consumer` 提供 `Content.fetchBlock`。
   - `creator` 由 `viewer` 提供 `World.fetchWorldContent`。
   - `world-region/primary` 由 `domain_instance` 提供 `State.applyDecision`。
   - `world-region/primary` 由 `domain_instance` 提供 `Event.resume`。

**安全边界**　模型和生成器不直接修改权威状态。没有把异构 GPU 或外部模型视为确定性共识执行器。

**故障注入**　提示注入、工具越权、预算竞争、撤权、模型超时与重放恢复。

### private-community-messaging

**私密社区与消息**

[WRP-Identity](#wrp-identity)、[WRP-Authorization](#wrp-authorization)、[WRP-Social](#wrp-social)、[WRP-IM](#wrp-im)、[WRP-Connection](#wrp-connection)、[WRP-Event](#wrp-event)、[WRP-SDK](#wrp-sdk)

**决定域绑定**　`community-mailbox/primary` → `community`。

1. 客户端验证对端账户设备绑定和社区及收件权限，按成熟端到端协议更新客户端会话。
   - `creator` 由 `origin_client` 提供 `Connection.connectAuthenticated`。
   - `creator` 由 `client_verifier` 提供 `Identity.verifyControl`。
   - `creator` 由 `client_view` 提供 `Social.fetchCommunity`。
   - `creator` 由 `client_session` 提供 `IM.advanceEncryptedGroup`。
   - `community-mailbox/primary` 由 `domain_service` 提供 `Social.exportAuthorizedGraph`。
   - `community-mailbox/primary` 由 `domain_instance` 提供 `Authorization.checkScope`。
2. 投递域只受理获准密文信封并记录投递位置，接收设备用自己的状态处理群代次、解密和去重。
   - `creator` 由 `client_session` 提供 `IM.sendEnvelope`。
   - `community-mailbox/primary` 由 `mailbox_service` 提供 `IM.deliverEnvelope`。
   - `community-mailbox/primary` 由 `domain_instance` 提供 `Event.resume`。
   - `creator` 由 `client_session` 提供 `IM.advanceEncryptedGroup`。
3. 重连按设备游标恢复密文，送达、解密与用户已读分别表达。
   - `creator` 由 `client_library` 提供 `SDK.lookupOrResume`。
   - `creator` 由 `client_session` 提供 `IM.fetchMailbox`。
   - `community-mailbox/primary` 由 `mailbox_service` 提供 `IM.resumeMailbox`。

**安全边界**　身份恢复不等于群密钥或历史消息恢复。社区角色决定不代替端到端群协议。

**故障注入**　错误设备绑定、成员移除、过期群代次、离线补投与设备群状态丢失。

### region-handoff

**区域交接**

[WRP-World](#wrp-world)、[WRP-Things](#wrp-things)、[WRP-Interaction](#wrp-interaction)、[WRP-Domain](#wrp-domain)、[WRP-State](#wrp-state)、[WRP-Replication](#wrp-replication)、[WRP-Event](#wrp-event)、[WRP-Connection](#wrp-connection)

**决定域绑定**　`destination/primary` → `target`、`source/primary` → `origin`。

1. 邻接区域按共同契约映射坐标、单位、时间速率和对象能力，只交换所需边界视图。
   - `source@world-region/primary` 由 `replica` 提供 `Domain.describeDomain`。
   - `source@world-region/primary` 由 `region_service` 提供 `World.observe`。
   - `destination@world-region/primary` 由 `replica` 提供 `Domain.describeDomain`。
   - `creator` 由 `origin_client` 提供 `Connection.connectAuthenticated`。
2. 交出区域在责任边界冻结或限制相关严格动作，接收区域准备指定实体与责任版本。
   - `source@world-region/primary` 由 `domain_service` 提供 `Interaction.checkAffordance`。
   - `source@world-region/primary` 由 `region_service` 提供 `World.migrateRegion`。
   - `source@world-region/primary` 由 `voter` 提供 `Replication.propose`。
   - `destination@world-region/primary` 由 `domain_service` 提供 `Things.inspect`。
   - `destination@world-region/primary` 由 `region_service` 提供 `World.migrateRegion`。
3. 责任迁移得到契约要求的双方决定后启用，客户端用同一账户接续，未决状态只允许安全观察。
   - `creator` 由 `subscriber` 提供 `Event.followStream`。
   - `source@world-region/primary` 由 `domain_instance` 提供 `Event.resume`。
   - `destination@world-region/primary` 由 `domain_instance` 提供 `State.applyDecision`。
   - `destination@world-region/primary` 由 `region_service` 提供 `World.enterOrLeave`。

**安全边界**　边界代理和渲染副本没有资产发行权。单个实体在同一交接版本不能拥有两个独立结算责任者。

**故障注入**　高速越界、两个方向并发交接、区域分区、规则差异、接收节点崩溃和重复交接。

### device-twin-effect

**数字孪生与设备履约**

[WRP-IO](#wrp-io)、[WRP-Things](#wrp-things)、[WRP-Authorization](#wrp-authorization)、[WRP-State](#wrp-state)、[WRP-Event](#wrp-event)、[WRP-Agent](#wrp-agent)、[WRP-SDK](#wrp-sdk)

**决定域绑定**　`agent-authority/primary` → `delegation`、`world-region/primary` → `world`。

1. 适配器采集带来源、观察时间与质量信息的设备数据，领域规则决定是否接受成状态。
   - `twin-adapter` 由 `device_adapter` 提供 `IO.readInput`。
   - `world-region/primary` 由 `domain_service` 提供 `Things.updateComponents`。
   - `world-region/primary` 由 `domain_instance` 提供 `State.applyDecision`。
2. 控制意图经过明确授权和安全策略决定，再由已提交事件驱动受限执行器。
   - `creator` 由 `client_library` 提供 `SDK.submit`。
   - `agent-authority/primary` 由 `domain_instance` 提供 `Authorization.checkScope`。
   - `agent-authority/primary` 由 `domain_service` 提供 `Agent.proposeAction`。
   - `agent-authority/primary` 由 `domain_instance` 提供 `Event.resume`。
3. 执行器保存原履约键并返回成功、失败或未知，领域按回执更新观察与后续流程。
   - `twin-adapter` 由 `executor` 提供 `Agent.executeAuthorizedTool`。
   - `twin-adapter` 由 `effect_executor` 提供 `IO.executeEffect`。
   - `twin-adapter` 由 `effect_executor` 提供 `IO.lookupEffect`。

**安全边界**　数字孪生状态不是现实绝对真值。不可逆真实动作不能因回滚仿真或重复重放而重做。

**故障注入**　伪造或过期观察、设备执行后丢回执、重复控制、撤权与执行器重启。

### upgrade-and-recover

**升级与恢复**

[WRP-Evolution](#wrp-evolution)、[WRP-Domain](#wrp-domain)、[WRP-Runtime](#wrp-runtime)、[WRP-Store](#wrp-store)、[WRP-State](#wrp-state)、[WRP-Replication](#wrp-replication)、[WRP-Ops](#wrp-ops)、[WRP-SDK](#wrp-sdk)

**决定域绑定**　`governance/primary` → `history`、`history-learner/primary` → `history`。

1. 运营者验证工件来源并预演迁移，域治理分别决定规则或成员升级的生效边界。
   - `migration-tool` 由 `operator_tools` 提供 `Ops.preflight`。
   - `migration-tool` 由 `migration_tool` 提供 `Evolution.assessCompatibility`。
   - `governance/primary` 由 `governance_authority` 提供 `Domain.proposeConfiguration`。
   - `governance/primary` 由 `domain_service` 提供 `Evolution.stageUpgrade`。
2. 节点排空或限制写入，保留去重、撤销、预算、未决交接与最低历史位置，再迁移或追赶。
   - `governance` 由 `node_host` 提供 `Runtime.drainAndStop`。
   - `governance/primary` 由 `domain_instance` 提供 `Store.checkpoint`。
   - `migration-tool` 由 `migration_tool` 提供 `Evolution.migrateOrRetire`。
   - `history-learner/primary` 由 `learner` 提供 `Replication.catchUp`。
3. 恢复与新旧能力协商通过后按能力重新开放，失败时停留在可诊断安全状态。
   - `governance/primary` 由 `domain_instance` 提供 `State.replayCheckpoint`。
   - `governance` 由 `node_host` 提供 `Runtime.readiness`。
   - `creator` 由 `client_library` 提供 `SDK.lookupOrResume`。

**安全边界**　安装程序不自动改变域权威。程序回退不能撤销已确认业务历史，备份恢复需遵守最低可信位置。

**故障注入**　新旧节点混跑、迁移中断、旧快照、磁盘满、未决跨域事务和回退不兼容。

### global-connectivity-and-feedback

**全球连接与自愿反馈**

[WRP-Connection](#wrp-connection)、[WRP-Security](#wrp-security)、[WRP-Runtime](#wrp-runtime)、[WRP-Ops](#wrp-ops)、[WRP-Examples](#wrp-examples)、[WRP-SDK](#wrp-sdk)

1. 用户启动默认配置客户端，探测经认证的 IPv6、IPv4 及可替换中继路径，不要求手动开放端口。
   - `participant` 由 `origin_client` 提供 `Connection.resolvePeer`。
   - `participant` 由 `policy_provider` 提供 `Security.authenticatePeer`。
   - `participant` 由 `origin_client` 提供 `Connection.connectAuthenticated`。
   - `directory-relay` 由 `relay_provider` 提供 `Connection.openRelay`。
2. 运行实例和故障用例，记录程序版本、实际路径、模块就绪、吞吐与恢复范围。
   - `reference` 由 `test_suite` 提供 `Examples.runScenario`。
   - `participant` 由 `node_host` 提供 `Runtime.readiness`。
   - `participant` 由 `operator_tools` 提供 `Ops.healthAndMetrics`。
   - `participant` 由 `client_library` 提供 `SDK.lookupOrResume`。
3. 用户预览并选择导出脱敏反馈包，开发者按具体版本与拓扑复验，不根据节点数量推断独立网络能力。
   - `participant` 由 `operator_tools` 提供 `Ops.collectEvidence`。
   - `reference` 由 `test_suite` 提供 `Examples.exportTrialBundle`。

**安全边界**　零手工配置是接入产品目标。没有可达协助路径时如实报告不可达，不承诺穿越全部网络策略。

**故障注入**　无公网 IPv6、UDP 被封、多目录和中继退出、网络切换、诊断关闭及拒绝上传。

## 候选交付阶段

这些阶段组织实现工作，不能替代发布需求的运行证据和验收。

| 阶段 | 目标 | 前置阶段 | 退出条件 |
| --- | --- | --- | --- |
| D1 | 候选设计收敛 | 无 | 类型与功能契约、部署剖面、关键流程、失败语义、验收边界和结构回归齐全。这一阶段不提升运行完成状态。 |
| D2 | 节点装配与恢复基础 | D1 | Rust 主实现具备静态装配验证、按能力的健康与就绪、排空、错误隔离和原操作恢复测试。 |
| D3 | 统一参与者与核心业务组合 | D2 | 多设备和多个服务中稳定账户、资产积累、社区与加密消息在已声明范围内可用，门户退出不破坏操作恢复。 |
| D4 | 代表实例与外部执行 | D2、D3 | 多个可交互参考世界与社交、资产、代理的实际组合和边界可复验，可选仲裁仍按独立实验等级报告。 |
| D5 | 全球与独立运营者验收 | D2、D3 | 独立运营者和不同网络验证自动接入、受限网络回退、故障恢复、升级与真实反馈。缺条件时标明阻塞，不用私网数据代替。 |
| D6 | 有范围的首版分发 | D4、D5 | 按已满足的发布需求形成工件、许可证、独立启动步骤和反馈材料，公开保留未通过或未包含功能，不把候选设计等同产品完成。 |

## 逐项模块功能契约

状态与权威部分描述模块承担的整体责任。具体角色的作用域及域绑定决定权威状态所在位置。客户端视图、纯函数引擎和节点执行器均不继承领域服务角色的决定权。

### WRP-Protocol

协议契约，属于“协议与接入”功能组。

提供可独立实现的线上消息、规范编码、能力标识、版本协商和证明类型契约。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `codec` | 节点本地 | 本地接口 | 规范编解码、边界校验和确定性协议值。 |
| `transport_profile` | 节点本地 | 本地接口 | 传输剖面和版本能力的本地描述。 |

#### 功能范围

- 定义有长度上限的消息信封、错误分类、请求关联和域标识。
- 分离传输、业务、证明、存储与规则版本，不通过单个版本号暗示全面兼容。
- 支持命名空间化能力与扩展，识别必需和可选字段，保留签名原始字节。
- 为独立语言实现提供正反向量和资源耗尽边界。

#### 状态与权威

- 状态归属为无业务权威。
- 自有责任包括规范类型、编码约束和消息语义。
- 派生或缓存内容包括一次会话协商出的能力交集。
- 权限边界排除账户权限、域成员权力、领域业务状态。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `negotiate` | transport_profile | offered_versions、required_capabilities、local_policy | 查询 | 会话 | 支持的契约与能力交集及明确拒绝原因 |
| `decodeAndValidate` | codec | profile、bounded_bytes、limits | 纯计算 | 无副作用 | 保留原始字节的已校验消息或有界解析错误 |
| `verifyTypedProof` | codec | proof_kind、statement、trust_context | 纯计算 | 无副作用 | 在指定信任配置和证明类型下的验证结果 |

#### 失败规则

- 未知必需扩展、非规范编码、越界长度和证明类型不符时在状态变更前拒绝。
- 旧端点不得通过忽略关键字段接受自己不理解的业务。

#### 首版目标范围

- 收敛当前实际服务剖面的编码与结果状态。
- 公开独立 Rust、Python 与 JavaScript 向量，区分生产实现和测试预言。

#### 暂缓范围

- 任意第三方扩展的自动语义兼容

#### 验收条件

- 独立实现对有效、截断、未知必需和超限输入给出一致结论。
- 原始签名字节不经隐式重新编码，跨证明类型不能互相替用。

#### 逻辑依赖

- 无模块运行依赖。

#### 当前证据与下一项验收

帧、签名发现记录与内容清单各有实现，覆盖范围随记录族变化。

**下一项验收**　独立 Rust 与非 Rust 编解码器互验所有首发记录族，拒绝未知必要扩展和超限输入。

[WRP-Protocol 源码与证据](module-index.md#wrp-protocol) · [返回目录](#目录分类)

</details>

### WRP-Security

横向策略与验证机制，属于“协议与接入”功能组。

跨接入、调用、持久化、扩展和发布流程执行安全边界，并为上层提供经过验证的上下文。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `policy_provider` | 节点本地 | 本地接口 | 验证本机信任材料、权限上下文和安全策略。 |

#### 功能范围

- 采用成熟库完成传输认证、用途分离和凭据验证，区分节点、设备、账户与委托。
- 为调用建立不可由负载覆盖的安全上下文，实施最小权限、访问审计和速率预算。
- 管理凭据轮换、撤销、新鲜度、隔离与受控恢复的验证边界。
- 约束秘密存储、插件宿主权限、供应链来源与隐私化诊断。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括本地信任配置、秘密引用和安全策略。
- 派生或缓存内容包括认证会话、验证缓存和审计视图。
- 权限边界排除目标域业务授权决定、任意全网身份根。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `authenticatePeer` | policy_provider | peer_evidence、challenge、local_policy | 查询 | 会话 | 经验证的对端与配置上下文 |
| `validateCredential` | policy_provider | credential、purpose、trust_context、evaluation_time | 纯计算 | 无副作用 | 用途、时效、撤销和信任边界验证结果 |
| `isolateLocalCredential` | policy_provider | credential_ref、operator_authority、reason | 本地控制 | 本地 | 本地隔离状态，不替代远端域的撤销决定 |

#### 失败规则

- 无法确认必需信任材料或撤销新鲜度时关闭受影响写入，不能降低验证要求。
- 凭据泄露时轮换与隔离，不借用新凭据重写已确认历史。

#### 首版目标范围

- 明确当前固定证书信任模型、设备与账户分离和软件更新来源。
- 覆盖资源限制、凭据轮换和撤权后旧会话拒绝。

#### 暂缓范围

- 未经验证的新密码原语
- 任意被攻陷节点下的业务正确性保证

#### 验收条件

- 错误用途、旧代次、撤销设备和过期策略不能继续产生获准写入。
- 日志、诊断和发行工件不包含私钥、令牌或私人明文。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。安全验证使用统一编码和受限协议值。

#### 当前证据与下一项验收

三机互信组用双向 TLS 与固定证书绑定。路由发布和撤销签名在本机独立验证，不授予账户权限。个人客户端的共享凭据引用已支持当次进程内隔离。

**下一项验收**　轮换和撤销成员凭据，旧会话不能继续写入。模拟信任根更换，其他域不越权。

[WRP-Security 源码与证据](module-index.md#wrp-security) · [返回目录](#目录分类)

</details>

### WRP-IO

基础设施服务，属于“协议与接入”功能组。

提供操作系统、文件、流、设备和外部工具的受控适配边界，隔离确定性决定与现实副作用。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `resource_provider` | 节点本地 | 本地接口 | 提供受限文件、网络、时钟、随机源和进程资源。 |
| `effect_executor` | 节点本地 | 本地接口 | 按稳定履约键执行已授权外部意图并报告已知或未知结果。 |
| `device_adapter` | 节点本地 | 本地接口 | 适配真实设备，执行设备范围、速率和安全互锁。 |

#### 功能范围

- 提供有界读写、背压、截止时间、取消和资源句柄生命周期。
- 通过能力句柄限制文件、目录、设备与网络访问，不把任意路径字符串当权限。
- 区分纯输入采集、持久操作意图、外部执行与执行回执。
- 为模拟设备和真实设备提供相同结果分类，标注来源、观察时刻和可信范围。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括适配器句柄、执行意图和外部履约查询记录。
- 派生或缓存内容包括带来源的采集值与流状态。
- 权限边界排除真实物理世界的绝对真值、领域决定或用户无限权限。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `openCapability` | resource_provider | resource_ref、permitted_actions、budget | 本地控制 | 本地 | 受限资源句柄及预算 |
| `executeEffect` | effect_executor | fulfillment_key、committed_intent、capability、deadline | 命令 | 外部履约 | 按稳定履约键记录的成功、失败或未知结果 |
| `lookupEffect` | effect_executor | fulfillment_key、executor_ref、read_authority | 查询 | 外部履约 | 原执行方可核验的原履约状态 |
| `readInput` | resource_provider、device_adapter | input_handle、limit、deadline | 查询 | 本地 | 有界、带来源与采集语义的输入 |

#### 失败规则

- 超时和取消不能被解释成设备未执行，按原履约键查询或对账。
- 传感器值只形成观察或提案，未获领域接受时不修改权威状态。

#### 首版目标范围

- 统一现有文件、伴随程序和受限作业的适配接口。
- 提供模拟外设和结果未知的故障向量。

#### 暂缓范围

- 任意操作系统设备的通用驱动
- 未经授权的真实设备控制

#### 验收条件

- 重复回执与超时恢复不产生第二次履约。
- 不具备对应句柄的模块无法访问其他服务文件、私钥或外设。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。资源和执行结果使用统一边界值。
- `effect_policy` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。外部执行和设备访问只能使用宿主提供的认证权限上下文。
- `effect_journal` 使用 Store 的 node_store，由节点本地能力提供，属于必需能力。持久保存原履约键与未决结果，写入失败禁止触发外部副作用。
- `device_effect` 使用 IO 的 effect_executor，由节点本地能力提供，属于必需能力。真实外设只能通过已记录履约键的受控执行器发出指令。

#### 当前证据与下一项验收

本机资源句柄和模拟设备受宿主运行期、主体、时限、预算和撤权约束。单执行器在调用前持久记录未知结果。SQLite 并发认领、模拟设备丢回复、进程退出、重启对账和撤权已在本机验证。未接入真实外设，未保证物理动作恰好执行一次。

**下一项验收**　验证真实适配器的身份、互锁、取消和背压，以及跨机器接管时旧执行器的隔离。未知结果只允许查询原执行器。

[WRP-IO 源码与证据](module-index.md#wrp-io) · [返回目录](#目录分类)

</details>

### WRP-Connection

基础设施服务，属于“协议与接入”功能组。

把稳定对端与域标识解析为经过认证的可用路径，适配全球网络和用户零手工端口配置的接入目标。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `origin_client` | 客户端本地 | 本地接口 | 建立用户或工具发起的认证连接。 |
| `node_service` | 节点本地 | 成员或对端协议 | 接受并维护节点及域协议连接。 |
| `directory_provider` | 节点本地 | 受限域或服务 API | 提供受限、可替换的候选发现记录。 |
| `relay_provider` | 节点本地 | 受限域或服务 API | 转发受授权流量，保留端到端身份边界。 |

#### 功能范围

- 发现多来源候选，处理全球 IPv6、IPv4、NAT 穿透与可替换中继。
- 在认证约束下探测、迁移和重选路径，隔离路径地址与节点及账户身份。
- 在可验证且更优时使用同网段直连或发现，避免把局域网广播或组播当全球路由。
- 为可靠请求、订阅和可丢实时状态提供明确传输剖面、拥塞和流量预算。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括本地路径选择、连接状态和候选缓存。
- 派生或缓存内容包括经校验的端点声明、延迟和可达性观察。
- 权限边界排除域成员列表的权威、目录排名产生的权限、多路径产生的额外票数。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `resolvePeer` | origin_client、node_service | peer_ref、allowed_sources、freshness | 查询 | 会话 | 带出处、代次和失效期的候选集合 |
| `connectAuthenticated` | origin_client、node_service | peer_ref、route_candidates、trust_policy | 本地控制 | 会话 | 保持信任绑定的可用连接或明确失败 |
| `migratePath` | origin_client、node_service | session_ref、candidate_path | 本地控制 | 会话 | 同一身份的已验证替代路径 |
| `observeConnectivity` | origin_client、node_service | session_ref、window | 订阅 | 会话 | 脱敏的路径和降级事件 |
| `publishCandidate` | directory_provider | peer_ref、signed_routes、lease、sequence | 命令 | 本地 | 限定租期内可撤销的候选记录，不授予成员资格。 |
| `openRelay` | relay_provider | session_ref、relay_grant、limits | 本地控制 | 会话 | 有界会话转发许可。对端身份由端到端认证确定。 |

#### 失败规则

- 候选或中继不能更改原目标身份与成员配置，认证失败时拒绝该路径。
- 所有路径失败时返回不可达或未知业务结果，不把重发换路变成新的操作。

#### 首版目标范围

- 在默认无公网 IPv6、UDP 受限和双栈环境明确自动连接与中继回退行为。
- 证明门户与单一目录退出后仍有独立接入路径。

#### 暂缓范围

- 所有防火墙和审查环境的无条件连通
- 无需任何可达协助节点的任意 NAT 互穿

#### 验收条件

- 跨独立运营网络验证 IPv6 可用、仅 IPv4、UDP 受限、多中继失效和网络切换。
- 同一成员的多路径响应只计一个成员，业务原键与授权保持不变。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。连接协商和帧边界遵守所选协议剖面。
- `resources` 使用 IO 的 resource_provider，由节点本地能力提供，属于必需能力。发起和接受连接均受本机网络、队列和截止时间预算约束。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。所有路径均验证对端身份和所选信任，不由地址决定权威。
- `transport_version` 使用 Protocol 的 transport_profile，由节点本地能力提供，属于必需能力。协商前固定传输剖面、版本与能力下限。

#### 当前证据与下一项验收

Link 有三机自动和强制公共中继记录。两台 Linux 原生客户端对固定成员的直连探测超时，经私网 WRP 中继取得多数读。目录撤销补发和短租约恢复限本机试验。另有单会话同地址族 UDP 换端口试验，仅本机回环。

**下一项验收**　跨运营商及 UDP 受限网络中切换直连和独立中继，主体、权限和原操作键保持一致。

[WRP-Connection 源码与证据](module-index.md#wrp-connection) · [返回目录](#目录分类)

</details>

### WRP-Identity

领域服务，属于“身份与治理”功能组。

让个人跨世界保持稳定主体，独立管理设备、控制代次、委托和恢复策略。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `client_verifier` | 客户端本地 | 本地接口 | 验证主体与设备绑定及所选身份历史。 |
| `authority_service` | 具体域实例 | 受限域或服务 API | 维护本身份域主体控制、设备、撤销和恢复决定。 |

#### 功能范围

- 定义账户标识与可验证控制链，分离人、账户、设备、节点和会话身份。
- 支持多设备登记、轮换、撤销与基于既定策略的控制恢复。
- 按目标域验证身份绑定，避免每个世界重新创建账户实体。
- 为域间验证提供控制状态和新鲜度证明，最小披露不相关个人资料。
- 支持在用户选择的身份控制域自助创建稳定账户，并读取和更新字段级账户资料。
- 以延迟关闭和不可复用墓碑定义账户关闭语义，不声称能删除其他域已经持有的数据。
- 通过来源域与目标域分别记录决定的迁移流程，在不更换 AccountId 的条件下迁移控制权威。
- 为恢复策略变更使用控制代次和已配置阈值，普通资料更新不能降低密钥安全门槛。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括账户设备绑定、控制代次、恢复策略和撤销记录、公开身份文档与可选的字段级资料引用、账户资料 revision 与生命周期状态、关闭等待、最终墓碑和控制权迁移检查点。
- 派生或缓存内容包括目标域验证过的主体绑定缓存。
- 权限边界排除目标世界的准入和角色、任意资产余额、MLS 群组历史状态。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `enrollDevice` | authority_service | subject、device_key_ref、control_proof、expected_epoch | 命令 | 域内 | 已决定的设备绑定和控制代次 |
| `revokeDevice` | authority_service | subject、device_ref、control_proof、expected_epoch | 命令 | 域内 | 可被目标域校验的撤销状态 |
| `recoverControl` | authority_service | subject、recovery_proof、replacement_key_ref、expected_epoch | 命令 | 域内 | 满足恢复策略的新控制代次 |
| `resolveControl` | authority_service | subject、minimum_epoch、read_authority | 查询 | 域内 | 带配置和历史位置的控制状态 |
| `verifyControl` | client_verifier | subject、control_chain、trusted_floor | 纯计算 | 无副作用 | 验证控制链和最低位置，供后续目标域校验。 |
| `fetchControl` | client_verifier | authority_ref、subject、trusted_floor | 查询 | 域内 | 从所选域取回待独立校验的控制链与新鲜度信息 |
| `createAccount` | authority_service | operation_ref、account_id、initial_controller、proof_of_possession、recovery_policy、admission_profile、expected_domain_revision | 命令 | 域内 | 在选择的身份控制域创建或登记账户控制状态及首个恢复策略。 |
| `readAccount` | authority_service | account_id、requester、field_mask、purpose、data_class、minimum_control_epoch、minimum_profile_revision、read_authority | 查询 | 域内 | 读取带字段过滤、用途和新鲜度约束的身份文档或账户资料视图。 |
| `updateAccountProfile` | authority_service | operation_ref、account_id、field_patch、field_authority、expected_profile_revision、control_epoch | 命令 | 域内 | 更新可编辑资料字段与公开性设置，不改变账户控制密钥或恢复策略。 |
| `updateRecoveryPolicy` | authority_service | operation_ref、account_id、proposed_policy、approval_proofs、expected_control_epoch | 命令 | 域内 | 按当前恢复策略阈值批准并提交新的恢复策略和控制代次。 |
| `requestAccountClosure` | authority_service | operation_ref、account_id、closure_scope、known_obligation_manifest、export_policy、grace_period、expected_control_epoch | 命令 | 域内 | 登记带等待期的关闭请求、已知义务清单与资料导出选择。 |
| `cancelAccountClosure` | authority_service | operation_ref、account_id、closure_ref、control_proof、expected_closure_revision | 命令 | 域内 | 在最终关闭边界前按有效控制策略取消待关闭状态。 |
| `finalizeAccountClosure` | authority_service | operation_ref、account_id、closure_ref、threshold_approvals、settlement_proofs、retention_policy_ref、expected_closure_revision | 命令 | 域内 | 等待期后撤销控制凭证并形成保留策略绑定的账户墓碑。 |
| `proposeControlMigration` | authority_service | operation_ref、account_id、migration_ref、target_identity_domain、source_checkpoint、control_proof、expected_control_epoch | 命令 | 域内 | 在来源身份域创建控制权迁移提案并围栏新的冲突迁移。 |
| `acceptControlMigration` | authority_service | operation_ref、account_id、migration_ref、source_domain、source_checkpoint、recovery_proof、admission_proof | 命令 | 域内 | 由目标身份域验证稳定 AccountId、来源检查点和恢复能力后接受迁移。 |
| `finalizeControlMigration` | authority_service | operation_ref、account_id、migration_ref、destination_acceptance_proof、expected_control_epoch | 命令 | 域内 | 在目标接受已提交后关闭来源控制权威并记录迁移完成证明。 |
| `activateControlMigration` | authority_service | operation_ref、account_id、migration_ref、source_final_checkpoint、expected_target_revision | 命令 | 域内 | 目标身份域以来源最终让渡证明激活同一 AccountId 的控制状态。 |
| `cancelControlMigration` | authority_service | operation_ref、account_id、migration_ref、control_proof、expected_control_epoch | 命令 | 域内 | 在来源最终让渡前取消迁移并解除来源域中的待迁移围栏。 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_authority` | fetchControl | 无 |


#### 失败规则

- 恢复材料不足时不升级控制权，旧设备和旧控制代次不能复活。
- 目标域无法满足身份或撤销新鲜度要求时限制对应写入，不依赖门户登录兜底。
- 注册冲突只在用户选定的控制域内裁定，不暗示全网唯一账户注册服务。
- 字段读取按接收者、用途、数据分类和历史位置过滤，拒绝不能泄漏无权读取的资料或主体存在性。
- 资料更新不能改变控制者、设备、恢复门槛或安全 epoch，这些变更走独立高风险控制流程。
- 关闭墓碑不能撤销其他域已记录的事实，也不能宣称收回其他用户持有的数据副本。
- 控制权迁移必须由来源域和目标域分别确认，未完成迁移不得让双方同时声称唯一控制权威。

#### 首版目标范围

- 把已有账户与设备行为明确绑定到可移植账户主体。
- 记录跨设备恢复、旧设备拒绝及跨服务主体映射边界。
- 为创建、读取、更新资料、请求关闭、取消关闭和最终墓碑提供候选域接口与状态转移。
- 提供来源域冻结、目标域接收、来源域完成三阶段的控制权迁移流程。
- 将控制策略变更与一般资料更新分开，并明确阈值审批与旧控制代次围栏。

#### 暂缓范围

- 自动判定唯一自然人
- 丢失所有恢复材料后的无条件账户或历史消息恢复
- 对现实自然人或组织身份作出无需参与者验证的全球唯一性断言。
- 承诺在没有任何恢复材料的情况下恢复账户控制或历史私密消息。
- 向所有世界强制传播身份域的关闭决定；目标域必须依据自己的规则处理观察到的墓碑。

#### 验收条件

- 同一账户在两个域和多台设备上保持主体一致，各域权限独立。
- 恢复与重启后旧设备、旧控制者和旧授权持续被拒绝。
- 两个身份域可以各自接受稳定账户标识，但不会因为同名或同公钥而形成全球唯一性断言。
- 资料更新采用字段授权与前置 revision，拒绝重放、过期和越权字段。
- 关闭在等待期内可按规则取消，完成后留下不可复用墓碑且不删除域外历史。
- 控制权迁移中断后能从原交易引用继续查询，任何时刻都不能同时激活两套来源权威。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。主体、配置和证明使用规范协议值。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。使用明确的本地信任配置和验证上下文。
- `identity_state` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。身份控制和撤销在本身份域状态中决定。
- `identity_events` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。设备与恢复变化随本域决定产生可恢复事件。
- `selected_authority` 使用 Identity 的 authority_service，由按操作选择的服务契约提供，属于可选能力。需要新鲜身份时查询用户认可的身份域，离线证明按明确策略受限使用。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

Pelagos 和账户资产组分别验证了守护者恢复。后者在三个设备上核对同一账户的不同证书、两人门限与新设备延续余额。两组不共享创世、代次或撤权决定。工坊与 Link 仍独立。个人读取器按出处保留可信前缀，撤销时也抬高最低位置。账户目录服务现在有 transport-neutral 的签名公开读取、已认证会话绑定和严格 durable checkpoint 发布模式，能把会话固定到一个 AccountId、控制代次和登记操作，并要求宿主在当前 revision 安装复制组已确认的 checkpoint。真实 QUIC 会话、复制组自动注入和密钥轮换仍未接入。起点和时间须由调用者妥善留存。

**下一项验收**　同一账户换设备、换世界后保留授权范围。撤销、恢复和同键重登均隔离旧请求。

[WRP-Identity 源码与证据](module-index.md#wrp-identity) · [返回目录](#目录分类)

</details>

### WRP-Domain

领域服务，属于“身份与治理”功能组。

定义每个自治域的标识、责任范围、信任模型、成员和配置演进，保持去中心化权威边界。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `governance_authority` | 具体域实例 | 受限域或服务 API | 按本域治理规则形成配置、成员和规则生效决定。 |
| `replica` | 具体域实例 | 成员或对端协议 | 承载本域配置和成员验证，参与明确的域实例。 |

#### 功能范围

- 声明域类型、规则剖面、成员身份、故障假设和决定验证要求。
- 提供受信任配置链、配置代次和成员变更的治理入口。
- 定义与其他域的兼容契约、时间和空间映射及可接受证明。
- 支持域停运、迁移和分叉命名，保留历史出处与权利责任。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括域配置、信任与治理规则、已批准的互操作契约。
- 派生或缓存内容包括目录镜像和本地配置视图。
- 权限边界排除全网唯一成员表、所有世界的统一规则、连接节点数自动产生的治理权。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `describeDomain` | replica、governance_authority | domain_ref、minimum_epoch | 查询 | 域内 | 域配置、信任模型和能力剖面 |
| `proposeConfiguration` | governance_authority | base_epoch、change、approval_refs | 命令 | 域内 | 由当前治理规则决定的配置提案状态 |
| `activateConfiguration` | governance_authority | proposal_ref、activation_position、transition_proof | 命令 | 域内 | 按有效切换边界生效的配置代次 |
| `negotiateInterop` | governance_authority | counterparty、contract_ref、scope、expiry | 命令 | 域内 | 双方分别认可的互操作契约及生效条件 |

#### 失败规则

- 配置链缺口、过期成员和不同故障模型的证明不能混用。
- 互操作不兼容时拒绝具体交互，已存在的域内部状态继续按本域规则处理。

#### 首版目标范围

- 显式固定成员与授权策略，明确 CFT 证据范围。
- 为配置切换、未知能力和跨域契约保留升级路径。

#### 暂缓范围

- 无准入与身份成本的开放共识
- 自动解决所有域规则冲突

#### 验收条件

- 移除官方门户后配置仍可解析和验证，错误配置不能取得写入权。
- 成员切换期间与重启后，旧代次无法独立形成新有效决定。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。主体、配置和证明使用规范协议值。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。使用明确的本地信任配置和验证上下文。
- `domain_state` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。成员和规则配置属于明确的域状态。
- `governance_policy` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。治理动作按本域规则检查资格和批准条件。
- `governance_events` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。配置生效与升级边界形成可追踪事件。

#### 当前证据与下一项验收

既有三机试验验证固定成员和授权策略。新增受控换席使用治理签名、状态前提和联合配置，仅单机回环验证。双域契约有跨语言合成向量，尚未承载真实库存。

**下一项验收**　移除门户并切换域配置，拒绝过时成员和不同故障模型的证明混用。

[WRP-Domain 源码与证据](module-index.md#wrp-domain) · [返回目录](#目录分类)

</details>

### WRP-State

基础设施服务，属于“状态与复制”功能组。

提供领域状态机、并发前提和确定性结果接口，由每个领域拥有自己的状态。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `transition_engine` | 节点本地 | 本地接口 | 执行无网络和外部副作用的确定性状态转换。 |
| `domain_instance` | 具体域实例 | 本地接口 | 保存本域规则和已安装状态，并应用合法决定。 |

#### 功能范围

- 区分意图、命令、决定、已安装状态、预测值和可重建投影。
- 按规则版本校验预期状态、容量、稀缺性和所有权谓词。
- 对强约束状态选择明确的域内决定顺序，对可合并数据显式声明合并策略。
- 输出确定性状态差量、业务结果与待发事件，不隐式调用外部服务。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括每个已装配领域状态机的版本、约束与决定应用接口。
- 派生或缓存内容包括可重放投影和带版本视图。
- 权限边界排除全网单一状态库、客户端预测的终局、未经定义的跨域原子提交。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `validateCommand` | transition_engine、domain_instance | rules、state、command | 纯计算 | 无副作用 | 确定性前提与业务拒绝原因 |
| `applyDecision` | transition_engine、domain_instance | rules、state、verified_decision | 纯计算 | 无副作用 | 纯计算得到候选下一状态与事件。只有已验证的决定和原子安装才能改变持久状态。 |
| `readAtVersion` | domain_instance | state_ref、position、consistency、read_authority | 查询 | 域内 | 带历史位置与规则版本的视图 |
| `replayCheckpoint` | transition_engine、domain_instance | checkpoint、history、rules、minimum_position | 纯计算 | 无副作用 | 在相同规则下可重复的状态恢复结果 |

#### 失败规则

- 同一版本的竞争命令只能按明确冲突规则决定，不能各自按本地缓存成功。
- 未知规则或恢复缺口阻止继续应用，不以空状态替代历史。

#### 首版目标范围

- 收敛世界、账户资产与社交的确定性应用接口。
- 为重复、乱序、过期和竞争写入提供一致结果分类。

#### 暂缓范围

- 对全部数据使用一个全局串行日志
- 未声明冲突规则的任意多写自动合并

#### 验收条件

- 相同决定前缀与规则版本得到相同状态摘要和原操作结果。
- 同一稀缺资源竞争只有合法赢家，重启后结果不改变。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。确定性状态转换只接受受限的规范值。
- `domain_configuration` 使用 Domain 的 replica，由同一域实例的决定边界提供，属于必需能力。规则版本和状态解释绑定本域配置。
- `deterministic_transition` 使用 State 的 transition_engine，由节点本地能力提供，属于必需能力。使用无外部副作用的状态转换引擎计算本域的下一状态。

#### 当前证据与下一项验收

世界和资产在争用时仅有一名获胜者，已确认操作可按原键恢复。

**下一项验收**　重复、乱序、过期和同键异参经过快照、切主后仍有唯一可解释的结果。

[WRP-State 源码与证据](module-index.md#wrp-state) · [返回目录](#目录分类)

</details>

### WRP-Authorization

领域服务，属于“身份与治理”功能组。

在每个 DomainId 内维护角色定义、能力授权、资源范围、用途、数据分类、预算和撤销位置。账户控制权、域角色和设备能力分层评估，不能跨域隐式继承。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `client_enforcer` | 客户端本地 | 本地接口 | 执行客户端权限提示和本地秘密保护，不产生远端写权限。 |
| `policy_engine` | 节点本地 | 本地接口 | 对明确输入进行确定性的策略求值，不独立持有授权账本。 |
| `domain_instance` | 具体域实例 | 受限域或服务 API | 在决定边界维护并验证本域权限、委托、预算和撤销。 |

#### 功能范围

- 将已认证主体、账户控制 epoch、设备、Agent 委托、目标域和目标资源绑定到一个决定上下文。
- 维护每个域自己的固定角色目录和能力集合。默认拒绝，角色不继承，角色名不会自动映射成未登记能力。
- 对授权授予执行主体、资源范围、作用域、用途、数据分类、有效期、预算和委托条件校验。
- 授权只能由域所有者或明确有管理能力的委托者执行，委托者不得授予自己没有的能力或扩大自己持有的资源范围。
- 对撤权、授权版本、决定位置和调用观察进行持久记录，重试复用同一个操作标识。
- 在写入决定边界重新检查当前授权和撤权位置。缓存的会话或客户端角色不能单独授权状态变化。
- 对有界的角色和授权列表先过滤访问范围，再分页；返回游标绑定域、主体、策略版本与历史位置。
- 提供确定性纯检查函数。权限未知、角色过期、时钟倒退、历史位置不足或跨域时失败关闭。
- 以不可变角色标识和策略 epoch 管理角色目录，禁止修改既有角色定义造成已签发授权静默扩权。
- 通过提案、治理审批和决定位置激活角色目录变更；角色退役阻止新授予，存量授权按其原角色定义继续到期或撤销。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括域内角色目录、授权主体和设备类型、域与资源范围、用途和数据分类约束、有效期与预算、授权与撤权历史、权限策略版本和授权 revision、角色目录 epoch、角色定义摘要和退役标记、角色目录提案、审批引用和生效位置。
- 派生或缓存内容包括按当前策略和决定位置计算的角色及能力视图。
- 权限边界排除账户密钥和恢复材料、其他域的角色或授权、未经过域决定的全局管理员状态、现实世界外部效果终局。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `grant` | domain_instance | operation_ref、actor、subject、domain_id、role_id、resource_scope、capabilities、purpose_set、data_class、not_before、expires_at、maximum_budget、expected_revision、authorization_proof | 命令 | 域内 | 持久化授权决定及其域、revision 和历史位置 |
| `revoke` | domain_instance | operation_ref、actor、grant_ref、reason、expected_revision、authorization_proof | 命令 | 域内 | 持久化撤权位置和失效历史游标 |
| `consumeOrReserve` | domain_instance | grant_ref、resource、quantity、expected_version | 命令 | 域内 | 随业务决定原子安装的消费或预留 |
| `checkScope` | domain_instance | authenticated_subject、device_or_agent、domain_id、resource_id、capability_id、purpose、data_class、effective_time、requested_budget、minimum_epoch、read_position | 查询 | 域内 | 当前域授权观察，绑定 epoch、revision、角色、能力和匹配授权引用 |
| `evaluatePolicy` | policy_engine | policy_profile、role_catalog、grant_snapshot、domain_id、resource_id、subject、capability、purpose、data_class、effective_time、requested_budget、read_position | 纯计算 | 无副作用 | 可重现的允许或拒绝及失败原因，不执行网络或状态副作用 |
| `allowDisclosure` | client_enforcer | resource_ref、recipient、purpose、data_class、approved_scope、minimum_position、expiry | 本地控制 | 本地 | 仅限本机获准的披露范围。 |
| `listRoleAssignments` | domain_instance | actor、subject_filter、role_filter、resource_filter、cursor、page_limit、minimum_epoch、read_position | 查询 | 域内 | 有界、按授权过滤的角色和授权视图，游标绑定主体、域、策略版本和历史位置 |
| `listRoleCatalog` | domain_instance | actor、role_filter、include_deprecated、cursor、page_limit、minimum_policy_epoch、read_position | 查询 | 域内 | 读取当前域角色定义、目录 epoch 和退役标记的有界视图。 |
| `proposeRoleCatalog` | domain_instance | operation_ref、actor、proposal_ref、base_policy_epoch、new_roles、retire_roles、migration_plan、approval_refs | 命令 | 域内 | 提出只增补或退役角色的版本化目录变更，不立即改变有效授权。 |
| `activateRoleCatalog` | domain_instance | operation_ref、proposal_ref、expected_policy_epoch、activation_position、governance_proof | 命令 | 域内 | 在治理证明、epoch 和生效位置匹配时激活已批准角色目录版本。 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `identity_authority` | grant、revoke、consumeOrReserve、checkScope | 无 |
| `selected_policy` | 无 | allowDisclosure |

- `selected_policy` · 用户批准披露、付费查询或转交外部服务，且该策略需要询问目标授权域时，由可信客户端执行器启用。允许线下草稿或公开只读结果不表示可以跳过任何已经启用的检查。

#### 失败规则

- 目标域或资源不匹配、授权过期、设备或委托已撤销、主体绑定不一致、时钟倒退、能力未知和历史不连续都失败关闭。
- 管理员只能在自己可管理的域和资源范围内授予权限，不能自助获得或委托高于自己当前权限的能力。
- 无权限、过期和越权回复不得泄漏私密主体是否存在、其他资源的角色或历史内容。
- 客户端缓存允许展示，但不能单独授权写入。域服务和决定副本必须在决定边界重新核验当前权限。
- 同一操作 ID 和同一请求返回原决定。相同操作 ID 绑定不同请求时拒绝，不能覆盖此前结论。
- 角色标识一经激活不能原地修改能力集合；变化必须创建新标识并显式迁移授权。
- 过期或退役角色不能产生新授权，已有授权仍按其绑定的不可变定义评估至到期或撤销。
- 目录更新基于精确 policy epoch 并在决定边界复验治理审批、未决授权和迁移前提。

#### 首版目标范围

- 提供按域隔离的固定角色目录、受限授权授予/撤销和确定性授权评估核心。
- 授权对象绑定账户、设备、Agent 或服务主体，具有域/资源作用域、能力、用途、数据级别、有效期、预算和策略版本。
- 执行最小权限、默认拒绝、无隐式继承和委托能力不超出授权者当前能力。
- 在复制和网络接线完成前，该 Rust 核心模型只作为局部参考算法，不作为所有模块自动共用的生产授权服务。
- 支持角色目录有界查询、角色新增或退役提案和带治理证据的 epoch 激活。
- 为角色定义保持不可变和存量授权兼容提供可验证引用，禁止静默修改既有授权能力。

#### 暂缓范围

- 动态角色目录变更及其阈值治理和迁移 profile
- Web、桌面与移动端的通用角色管理、授权审计和恢复界面
- 所有复制应用的统一授权中间件与跨语言端到端验证
- 法规辖区、现实组织治理和跨运营者申诉裁定

#### 验收条件

- 同一授权在不同节点顺序重放得到完全相同的允许/拒绝和历史引用。
- 不同 DomainId、资源、用途、数据级别或权限 epoch 不能复用角色授权。
- 低权限管理员不能将高于自身的能力授予自己或其他主体。
- 到期和撤权在决定边界生效，旧会话与旧缓存无法继续提交有权限的写入。
- 授权列表分页先执行过滤，游标不能跨域或跨策略版本复用。
- 预算、能力集合、队列、授权条数和请求尺寸有确定上限并能拒绝超限请求。
- 同一角色标识不能在新目录版本中改变能力、数据分类或委托语义。
- 角色退役后拒绝新授予，但按历史绑定评估已有授权，直到显式撤销或到期。
- 目录提案、激活和角色授予都绑定策略 epoch 与决定位置，过期审批不能生效。

#### 逻辑依赖

- `protocol` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。权限求值使用规范值和明确的契约版本。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。策略输入来自宿主认证上下文，负载不能覆盖主体和委托。
- `identity_authority` 使用 Identity 的 authority_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `identity_authority`。域按运营者认可的身份服务及新鲜度策略验证主体和设备。
- `authorization_state` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。权限、预算与撤销在本域决定时复核。
- `selected_policy` 使用 Authorization 的 domain_instance，由按操作选择的服务契约提供，属于可选能力。客户端可查询目标域资格，查询不预留远端写权限。
- `evaluate_policy` 使用 Authorization 的 policy_engine，由节点本地能力提供，属于必需能力。在本域已验证输入上执行确定性授权规则。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

Rust core 已新增按 DomainId 隔离的确定性授权状态模型，支持固定角色目录、能力集合、资源范围、用途、数据分类、可信时间、预算、授权授予/撤销和操作幂等。role-directory wire service 已有 bounded 读取、治理操作和已认证会话适配器，会话绑定域与 policy epoch 并拒绝旧 epoch 写入。仍未接入通用复制服务、真实 QUIC 会话安装、治理签名验证、客户端管理 API 与所有业务域。

**下一项验收**　为授权 profile 提供规范编码和跨语言向量，集成复制决定边界，验证域隔离、管理员防提权、撤权及时性、缓存失效和分区恢复。

[WRP-Authorization 源码与证据](module-index.md#wrp-authorization) · [返回目录](#目录分类)

</details>

### WRP-Event

基础设施服务，属于“状态与复制”功能组。

为已提交领域事件和可恢复订阅提供边界，区分业务事实、观察和实时瞬态数据。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `subscriber` | 客户端本地 | 本地接口 | 消费获授权的流，保留游标并对重复事件去重。 |
| `domain_instance` | 具体域实例 | 受限域或服务 API | 维护本域待发箱、事件位置和有界重放接口。 |

#### 功能范围

- 定义域、事件编号、历史位置、规则版本、因果引用和可见性标签。
- 以本域待发箱发布已安装决定产生的事件，允许重复投递并要求消费者去重。
- 提供有界订阅、确认游标、重放与历史不可用响应。
- 区分可丢实时输入、传感观察和可持久业务事件。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括领域事件流与待发箱的逻辑语义。
- 派生或缓存内容包括消费者游标、投递观察和投影水位。
- 权限边界排除传输送达即业务完成、任意事件触发的跨域隐式事务。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `subscribe` | domain_instance | topic、read_authority、cursor、window | 订阅 | 域内 | 带权限与起始位置的有界事件流 |
| `acknowledge` | subscriber | stream、processed_position、durable_journal_ref | 命令 | 本地 | 消费者已持久处理的位置，不代表远端业务决定 |
| `resume` | domain_instance | subscription_ref、cursor、read_authority、limit | 查询 | 域内 | 原游标之后的事件或历史不可用说明 |
| `followStream` | subscriber | source_ref、authorization_ref、cursor、limit | 订阅 | 域内 | 按已授权来源接收有界事件，标明可重放窗口与缺口 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_stream` | followStream | 无 |


#### 失败规则

- 事件可以重复，业务消费者按事件编号和原履约键去重。
- 游标超出保留范围时要求受权重同步，不能静默跳过缺失事件。

#### 首版目标范围

- 统一领域提交后的事件封装与断线恢复契约。
- 为投影和副作用执行器明确消费水位与退出行为。

#### 暂缓范围

- 全网总序事件总线
- 跨全部系统的物理恰好一次投递

#### 验收条件

- 订阅断开、重复和重启不丢失已确认范围内的业务效果。
- 撤销读取资格后不继续泄露后续事件或补发历史。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。事件与游标使用规范编码。
- `committed_state` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。只从已安装决定导出持久业务事实。
- `outbox_store` 使用 Store 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。待发箱与本域业务状态及去重结果原子安装。
- `selected_stream` 使用 Event 的 domain_instance，由按操作选择的服务契约提供，属于必需能力。消费者显式选择事件出处域并验证权限、游标和历史位置。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

工坊与物品候选应用可按授权账户拉取有界事件。通用宿主下按出处核验并恢复收件。尚缺跨运营者推送和无限期归档。

**下一项验收**　原子提交后通知前退出，重启后补投。重复通知只产生一次消费，撤权后不继续泄露内容。

[WRP-Event 源码与证据](module-index.md#wrp-event) · [返回目录](#目录分类)

</details>

### WRP-Store

基础设施服务，属于“状态与复制”功能组。

为每个领域提供符合其持久承诺的原子安装、日志、投票、检查点、去重和恢复。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `client_journal` | 客户端本地 | 本地接口 | 持久保存客户端原操作、最低历史位置和恢复材料。 |
| `node_store` | 节点本地 | 本地接口 | 提供本节点独立命名空间中的内容或工具持久化。 |
| `domain_instance` | 具体域实例 | 本地接口 | 持久保存单域状态、决定、投票、去重和待发箱。 |

#### 功能范围

- 定义事务边界、持久性等级、单写者或并发控制和崩溃恢复前缀。
- 原子保存决定、业务状态、原操作结果、去重水位与待发箱。
- 支持经验证的检查点导出、增量恢复、保留与压缩。
- 区分本地数据库、复制日志和外部备份，防止共因丢失与静默回滚。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括本地持久副本、投票元数据和原子安装记录。
- 派生或缓存内容包括索引与可重建查询投影。
- 权限边界排除单凭本地文件决定全域终局、未经同意的其他模块数据库访问。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `installCommittedBatch` | domain_instance | verified_prefix、expected_position、state_batch、deduplication、outbox | 命令 | 本地 | 符合声明耐久性的一致安装位置 |
| `checkpoint` | domain_instance | namespace、position、rules_ref | 查询 | 本地 | 绑定规则、配置、去重和未决项的检查点 |
| `restore` | client_journal、node_store、domain_instance | namespace、format_version、trusted_floor | 本地控制 | 本地 | 经验证的连续历史前缀与恢复状态 |
| `compact` | client_journal、node_store、domain_instance | namespace、retention_policy、recovery_floor | 本地控制 | 本地 | 不丢弃必要去重、撤销与未决状态的保留结果 |
| `prepareOriginal` | client_journal | original_operation_ref、canonical_request、trusted_floor | 命令 | 本地 | 恢复时可按原操作引用读取的本机持久记录。 |
| `persistAttempt` | node_store | namespace、attempt_ref、expected_version、observation | 命令 | 本地 | 持久保存尝试和未知履约，重复写入返回原记录。 |

#### 失败规则

- 磁盘满、写入不确定和校验失败时不返回虚假的持久成功。
- 恢复不得覆盖已信任最低位置或用旧快照撤销已确认权利。

#### 首版目标范围

- 固定当前日志和检查点的事务、同步和恢复边界。
- 覆盖损坏、磁盘错误、重启与去重保留。

#### 暂缓范围

- 一份本地备份等价于独立容灾
- 自动修复所有损坏或丢失历史

#### 验收条件

- 在安装关键步骤故障后只能恢复一致前缀，状态与去重及待发事件不分裂。
- 压缩与升级后仍拒绝旧操作重复消费和旧设备复活。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。持久材料具有明确的版本和规范边界。
- `resources` 使用 IO 的 resource_provider，由节点本地能力提供，属于必需能力。持久写入受本地命名空间、容量和耐久性配置约束。

#### 当前证据与下一项验收

复制组保留数据库重启，工坊收件游标和资产原操作均可恢复。账户资产组跨设备只读复核并保留原回执。物理断电与长期归档未验收。本地客户端、履约和资产决定库支持停写后整理 SQLite 页，精确核对内容，不删历史。客户端支持严格重开、按进度原子追加及停写后本地备份。

**下一项验收**　磁盘满、旧快照回灌、损坏、冷恢复和断电分开测试，未决事务与去重键不丢失。

[WRP-Store 源码与证据](module-index.md#wrp-store) · [返回目录](#目录分类)

</details>

### WRP-Replication

基础设施服务，属于“状态与复制”功能组。

按每个域声明的故障模型协调合法写入者，复制决定和配置，保持域内安全性。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `voter` | 具体域实例 | 成员或对端协议 | 按本域配置投票、排序、安装决定并进行安全追赶。 |
| `learner` | 具体域实例 | 成员或对端协议 | 校验和追赶本域历史，未获成员资格时不产生票数。 |

#### 功能范围

- 执行成员身份、选举、排序、法定集合、提交与状态追赶。
- 区分崩溃容错与拜占庭容错剖面，声明各自参与者和信任假设。
- 在分区、主节点切换和恢复中维持已确认前缀与唯一顺序。
- 按协议推进成员切换和安全读取，防止路径重复计票与旧成员单独写入。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括域内复制协议的任期、投票、日志位置与配置切换状态。
- 派生或缓存内容包括落后度和对端可达性观察。
- 权限边界排除传输路径个数产生的票数、把 CFT 签名当作 BFT 保证、领域业务规则。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `propose` | voter | operation_ref、command、membership_epoch | 命令 | 域内 | 达到当前剖面决定条件的提交或未知状态 |
| `readBarrier` | voter | consistency、minimum_position、membership_epoch | 查询 | 域内 | 满足读取一致性策略的历史位置 |
| `catchUp` | voter、learner | peer_ref、trusted_prefix、maximum_batch | 本地控制 | 本地 | 校验后的日志或检查点追赶进度 |
| `changeMembership` | voter | configuration_proof、previous_epoch、activation_position | 命令 | 域内 | 满足配置切换安全要求的新成员代次 |

#### 失败规则

- 缺少决定所需成员时停止严格写入，不改用本地多数猜测。
- 恢复、成员切换和旧领导返回时维持已确认前缀，不接受冲突终局。

#### 首版目标范围

- 明确现有固定成员 CFT 复制与限定证据。
- 补齐跨服务原键恢复和成员变更候选规约的拒绝边界。

#### 暂缓范围

- 当前 CFT 实现自动抵抗恶意多数
- 单个域无限写入吞吐

#### 验收条件

- 故障主节点、少数分区和重启后，竞争操作仍只有一个合法终局。
- 同一成员多条网络路径只计一票，错误模型和旧配置证明不能混用。

#### 逻辑依赖

- `transport` 使用 Connection 的 node_service，由节点本地能力提供，属于必需能力。复制使用认证节点连接，可切换路径但不能重复计票。
- `domain` 使用 Domain 的 replica，由同一域实例的决定边界提供，属于必需能力。使用本域成员和配置代次验证复制席位。
- `state` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。按同一规则应用本域合法决定。
- `store` 使用 Store 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。持久保存本域投票、历史、决定和恢复水位。

#### 当前证据与下一项验收

既有三机记录验证固定成员组接管与恢复。新增仲裁、计算、世界发布、物品组件、社区审核、区域交接、学习者追赶和受控换席仅有单机回环证据。独立运营者、完全退役与容量上限待验。

**下一项验收**　新旧配置联合确认、退役成员回归和快照追赶。未经独立验收不可承诺拜占庭容错。

[WRP-Replication 源码与证据](module-index.md#wrp-replication) · [返回目录](#目录分类)

</details>

### WRP-Runtime

节点运行子系统，属于“节点运行时”功能组。

组织单节点的模块实例、服务适配器与受控执行器，管理本地生命周期和安全就绪。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `node_host` | 节点本地 | 本地接口 | 只装配、监督和恢复本节点授权的模块实例。 |

#### 功能范围

- 校验部署剖面、模块与能力版本、本地依赖图、凭据引用和存储所有者。
- 构建受保护调用上下文、资源预算、模块注册表和明确路由。
- 监督验证、恢复、服务、降级、排空、隔离和关闭，按能力报告读写就绪。
- 提供有界重启、任务取消和背压，区分合作式限制与进程级硬隔离。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括本节点装配计划、模块实例生命周期、资源与健康状态。
- 派生或缓存内容包括各域报告的恢复和决定能力状态。
- 权限边界排除领域业务终局、全网调度权、其他运营者的进程控制、未经治理的成员提升。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `validateAssembly` | node_host | catalog、profile | 纯计算 | 无副作用 | 确定性本地启动计划或完整装配错误 |
| `startAndRecover` | node_host | validated_plan、approved_resources、recovery_floors | 本地控制 | 本地 | 分能力恢复位置和服务状态 |
| `readiness` | node_host | role_instance、capability、consistency | 查询 | 本地 | 按域、能力、操作和新鲜度分类的读写就绪 |
| `drainAndStop` | node_host | target、deadline、handoff_policy | 本地控制 | 本地 | 新请求关闭、已受理任务保留与有界退出结果 |

#### 失败规则

- 端口绑定不等于读就绪或写就绪，恢复缺口必须阻止相关写入。
- 进程内崩溃或资源失控可能影响同进程模块，恶意扩展必须使用更强隔离。
- 重启与隔离不得删除原操作日志或把未知履约当成未执行。

#### 首版目标范围

- 使用 wrp-framework 验证角色装配，在 wrp-node 中管理本地实例、恢复与分能力就绪。
- 统一已有服务的受控启停与恢复，不要求第一版支持任意动态插件。

#### 暂缓范围

- 全网统一 Runtime
- 稳定 Rust 动态插件 ABI
- 进程内任意不可信代码硬资源隔离

#### 验收条件

- 必需能力缺失、版本冲突、依赖环与存储冲突在启动前被拒绝。
- 恢复未完成不能写入，排空后不受理新操作，重启后原键仍可查询。
- 门户停止和可选模块故障不破坏其他独立服务的安全运行。

#### 逻辑依赖

- 无模块运行依赖。

#### 当前证据与下一项验收

七组固定成员服务使用同一登记表。通用宿主另经本机测试，覆盖角色与域装配、逐次调用预检、故障隔离和排空。外部履约、受限输入和客户端日志均接入宿主。七组服务沿用各自的运行路径，历史三机结果不覆盖通用宿主。

**下一项验收**　恢复未完成前拒绝写入，关闭前停止新任务，受控重启后原键可查，停掉门户仍可运行。

[WRP-Runtime 源码与证据](module-index.md#wrp-runtime) · [返回目录](#目录分类)

</details>

### WRP-Content

领域服务，属于“资源与计算”功能组。

管理创作产物、场景和代码等不可变内容及版本清单，分开字节可用性与权利。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `consumer` | 客户端本地 | 本地接口 | 取得并校验内容清单、块、许可引用和可用性。 |
| `storage_provider` | 节点本地 | 受限域或服务 API | 提供受限的内容存取与本地保留承诺，不发行资产权利。 |
| `domain_service` | 具体域实例 | 受限域或服务 API | 决定本内容域的发布版本、访问策略与保留责任。 |

#### 功能范围

- 定义内容摘要、块、清单、依赖、来源、许可和格式能力。
- 支持发布、授权检索、复制保留和可用性观察。
- 让 3D 资源、规则工件、AI 候选与文档复用同一内容引用边界。
- 区分不可变公开内容与可删除的私人载荷，约束缓存与访问日志。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本内容域的发布、保留承诺与访问策略。
- 派生或缓存内容包括副本可用性、检索缓存和索引。
- 权限边界排除持有摘要即拥有字节、持有字节即获得资产或版权、全网不可删除私人数据的默认策略。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `put` | storage_provider | block、expected_digest、retention_policy | 命令 | 本地 | 已校验内容摘要与声明的持久性 |
| `publishManifest` | domain_service | manifest_ref、license_ref、availability_evidence | 命令 | 域内 | 绑定依赖、许可和来源的发布版本 |
| `get` | storage_provider | content_ref、byte_range、read_authority | 查询 | 本地 | 授权内容或明确不可用结果 |
| `retain` | domain_service | manifest_ref、custody_offers、expiry | 命令 | 域内 | 有期限和运营者责任的保留承诺 |
| `verifyBlock` | consumer | block、expected_digest、manifest_ref | 纯计算 | 无副作用 | 内容完整性结论，不证明许可或其他副本可用。 |
| `fetchBlock` | consumer | provider_ref、digest、authorization_ref、byte_limit | 查询 | 会话 | 从获准来源取回有界字节，内容仍需本地摘要和许可检查 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `private_content_policy` | 无 | put、get |
| `selected_provider` | fetchBlock | 无 |

- `private_content_policy` · 存取标为私人或受限的内容时，由内容服务执行器按该内容的安全标签启用。授权不可用时必须拒绝，禁止当作公开块回退。

#### 失败规则

- 摘要存在但内容缺失时报告不可用，不能自动伪造缺失内容。
- 未知格式、超大依赖图和缺失许可在加载或执行前拒绝。
- 公开内容可使用无需授权域的配置。私人内容必须满足所选访问策略和新鲜度，授权依赖缺失时关闭私人读取，不回退公开。

#### 首版目标范围

- 固定世界资源和可发行内容清单，校验工件和依赖。
- 声明副本、缓存、授权与保留范围。

#### 暂缓范围

- 无需存储成本的永久可用
- 自动判断所有版权与内容真实性

#### 验收条件

- 损坏块、缺失依赖、循环依赖和未经授权读取被明确处理。
- 内容副本迁移不制造或改变资产所有权。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。清单、内容引用和边界值可独立校验。
- `retrieval_transport` 使用 Connection 的 origin_client、node_service，由节点本地能力提供，属于必需能力。内容消费者通过可认证路径访问所选来源。
- `serving_transport` 使用 Connection 的 node_service，由节点本地能力提供，属于必需能力。对外内容接口由节点连接层承载。
- `block_store` 使用 Store 的 node_store，由节点本地能力提供，属于必需能力。内容块持久化使用独立节点存储，不借用其他域数据库。
- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。内容发布版本和保留责任由本内容域决定。
- `store_domain` 使用 Store 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。发布、去重与待发事件按本域承诺持久安装。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。受限发布与访问策略受本域权限约束。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。发布版本和保留变化形成可恢复事件。
- `private_content_policy` 使用 Authorization 的 domain_instance，由具名远端服务绑定提供，属于可选能力。绑定用途为 `content_authority`。配置私人内容服务时绑定所选授权域。未配置时关闭依赖该服务的私人访问路径。
- `selected_provider` 使用 Content 的 storage_provider，由按操作选择的服务契约提供，属于必需能力。每次取回内容都明确来源服务、摘要与信任要求。

#### 当前证据与下一项验收

清单有跨语言向量。新增双保管目录和授权回退仅在本机以 16 KiB 内的单块场景验证。缺跨机持续保管证明和自动修复。

**下一项验收**　检查发布者来源、同意和许可。节点离线后从获准副本恢复，缺失与篡改有不同结果。

[WRP-Content 源码与证据](module-index.md#wrp-content) · [返回目录](#目录分类)

</details>

### WRP-Compute

领域服务，属于“资源与计算”功能组。

在参与者授权和资源预算内组织可调度、可取消、可核验的计算与生成作业。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `coordinator` | 具体域实例 | 受限域或服务 API | 决定本作业域预算、指派、结果接纳与取消状态。 |
| `worker` | 节点本地 | 受限域或服务 API | 在本地隔离和限额下执行指派，返回有来源的候选结果。 |

#### 功能范围

- 声明任务输入、工件摘要、执行环境、资源报价与结果验证方法。
- 允许独立作业节点接单，限制并发、CPU、内存、网络和秘密暴露。
- 区分确定性作业、概率生成和外部 AI 调用，结果默认是候选而非业务决定。
- 记录稳定任务键、执行尝试、预算和来源，支持取消和原结果查询。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本计算域任务、预算预留、执行指派和结果接纳记录。
- 派生或缓存内容包括执行器观察和资源可用性。
- 权限边界排除未经验证计算结果的权威性、把秘密自动分发给任意算力节点、全网无条件统一调度。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `submitJob` | coordinator | task_ref、inputs、budget、verification_policy | 命令 | 域内 | 有预算和验证策略的稳定作业引用 |
| `claimAttempt` | coordinator | job_ref、worker_ref、attempt_ref、lease | 命令 | 域内 | 受限执行许可与明确失效语义 |
| `acceptResult` | coordinator | attempt_ref、result_ref、provenance、verification_evidence | 命令 | 域内 | 通过指定验证或人工认可的候选结果记录 |
| `cancelJob` | coordinator | job_ref、expected_revision | 命令 | 域内 | 取消请求状态，不保证撤回已发生外部成本 |
| `lookupJob` | coordinator | job_ref、read_authority、minimum_position | 查询 | 域内 | 原作业的执行、成本与未知结果状态 |
| `runAttempt` | worker | attempt_ref、lease、artifact_ref、budget、sandbox_policy | 命令 | 外部履约 | 隔离执行的候选结果、来源和成本观察。接受结果由作业域决定。 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `job_coordinator` | runAttempt | 无 |
| `job_content` | 无 | submitJob、claimAttempt、acceptResult、runAttempt |

- `job_content` · 提交或执行的任务声明其输入或输出有外部内容引用时，由任务调用方或工作执行器启用。不含外部内容的受限纯计算不依赖该服务。

#### 失败规则

- 执行器失联不能证明没有计算或计费，预算结算按原任务和回执处理。
- 不可信执行器结果必须通过约定验证、冗余复核或人工接受，不能自封正确。

#### 首版目标范围

- 组合已有受限计算实验与可重放作业记录。
- 提供程序化世界生成和代理候选计算的限定执行剖面。

#### 暂缓范围

- 任意计算廉价通用正确性证明
- 异构 GPU 浮点的逐位确定性保证

#### 验收条件

- 超额、越权、重复提交和失联恢复不重复消费同一授权预算。
- 不合格结果不能直接改变世界或资产状态，重放不重复调用模型。

#### 逻辑依赖

- `protocol` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。作业、输入和结果使用可互通的协议值。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。执行许可和结果来源使用宿主提供的安全上下文。
- `worker_resources` 使用 IO 的 resource_provider，由节点本地能力提供，属于必需能力。执行器需要实际可强制的资源与隔离适配。
- `worker_transport` 使用 Connection 的 origin_client、node_service，由节点本地能力提供，属于必需能力。执行器连接用户选择的作业协调域。
- `coordinator_transport` 使用 Connection 的 node_service，由节点本地能力提供，属于必需能力。协调域对外提供授权作业接口。
- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。作业、预留预算和指派由本作业域决定。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。预算及执行委托在本作业域内复核。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。已提交指派与结果通过本域事件接口恢复。
- `job_coordinator` 使用 Compute 的 coordinator，由具名远端服务绑定提供，属于必需能力。绑定用途为 `job_authority`。执行器只执行所选作业域发出的受限指派，不自行获得预算权威。
- `job_content` 使用 Content 的 storage_provider，由按操作选择的服务契约提供，属于可选能力。内容引用型作业按任务指定来源取回输入。纯内联作业可不启用内容检索。
- `attempt_journal` 使用 Store 的 node_store，由节点本地能力提供，属于必需能力。在执行前持久记录任务和尝试，重启后按原尝试查询。

#### 当前证据与下一项验收

既有两台 Worker 实测固定调查。新增 Pelagos 任务租约、改派、取消、切主与确定性复算在本机三投票者验证。通用异构调度和结算待验。

**下一项验收**　分片任务可重派，验证错误结果，重复完成只结算一次。区分冗余校验、持久副本与并行加速。

[WRP-Compute 源码与证据](module-index.md#wrp-compute) · [返回目录](#目录分类)

</details>

### WRP-Asset

领域服务，属于“资源与计算”功能组。

维护可积累资产、稀缺权利、库存和跨域保管，区别对象、内容与可转让权利。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `domain_service` | 具体域实例 | 受限域或服务 API | 维护本资产域发行、持仓、预留、消耗和交接决定。 |
| `client_view` | 客户端本地 | 本地接口 | 读取并标注来源资产域和新鲜度，不以缓存授权消费。 |

#### 功能范围

- 表达唯一资产、可替代单位、发行策略、持有者、数量与使用许可。
- 在本域顺序中实施转交、预留、释放、制作消耗和守恒约束。
- 为跨域导出、锁定、导入和终局复核提供显式恢复状态机。
- 把账户资产引用与世界物体显示分开，避免世界进入或复制内容时重新发行。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本资产域发行、持仓、预留、消耗和跨域保管状态。
- 派生或缓存内容包括个人库存视图与世界展示投影。
- 权限边界排除独立世界的空间位置、全网统一货币、未经源域终局证明的目标域解锁。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `issueOrTransfer` | domain_service | asset_ref、quantity、recipient、expected_version | 命令 | 域内 | 符合发行、授权与守恒规则的决定 |
| `reserveOrRelease` | domain_service | asset_ref、amount、reservation_ref、expected_version | 命令 | 域内 | 有目的、期限和原操作键的预留状态 |
| `prepareTransfer` | domain_service | transfer_ref、asset_ref、destination、contract_ref | 命令 | 域内 | 源或目标域分别决定的准备与锁定记录 |
| `finalizeTransfer` | domain_service | transfer_ref、counterparty_proof、contract_ref | 命令 | 域内 | 在双方契约下确认或取消的交接决定 |
| `resolveTransfer` | domain_service | transfer_ref、minimum_position | 查询 | 域内 | 双方原交接的已确认、取消或未决状态与证明 |
| `inventory` | domain_service | subject、cursor、limit、read_authority | 查询 | 域内 | 带发行域、账户和历史位置的盘点 |
| `presentInventory` | client_view | verified_inventory、source_domain、freshness | 纯计算 | 无副作用 | 标注出处与新鲜度的展示视图，无法由此发起扣减。 |
| `refreshInventory` | client_view | source_ref、subject、read_authority、cursor、limit | 查询 | 域内 | 按出处域取回获准资产页和可信位置，展示与重新支配分别校验 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_service` | refreshInventory | 无 |


#### 失败规则

- 超时与跨域分区保持未决或锁定，不能凭缓存再次铸造或消费。
- 同域稀缺资产竞争、制作消耗和预留以同一相关顺序检查，禁止双花。

#### 首版目标范围

- 先完成统一账户资产域中的持仓、受限发行、转交和预留恢复。
- 跨域状态和失败契约先完整，真实双方运营域验证单列门槛。

#### 暂缓范围

- 任意链或资产自动互认
- 任意世界默认承认所有外来物品能力

#### 验收条件

- 竞争转交只有一个赢家，重复、恢复、全组重启后总供给守恒。
- 跨域任意阶段中断均不能同时产生两个可消费副本。

#### 逻辑依赖

- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `selected_service` 使用 Asset 的 domain_service，由按操作选择的服务契约提供，属于必需能力。调用方按操作显式选择目标域，认证并验证其结果，不获得目标域内部实现权限。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

原资产组验证并发转账、预留和完整原件查询。可选账户资产组在一个日志中排序设备控制和资产决定，两台主机竞争同一版本时只有一笔成功。跨域协调器尚未原子接入库存。本机跨域盘点分列各域资产，不合计同名余额。

**下一项验收**　目标已准备而源失联时不重复花费、不单方面退款，恢复后能查唯一终局。

[WRP-Asset 源码与证据](module-index.md#wrp-asset) · [返回目录](#目录分类)

</details>

### WRP-Things

领域服务，属于“资源与计算”功能组。

描述世界和现实映射中的对象实例、组件、关系和可交互状态，与资产权利建立显式绑定。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `domain_service` | 具体域实例 | 受限域或服务 API | 维护本对象域组件、容器、关系和实例约束。 |
| `client_view` | 客户端本地 | 本地接口 | 呈现按可见性裁剪的对象状态与检查结果。 |

#### 功能范围

- 提供类型、组件、实例标识、容器、装配和对象关系。
- 表达位置引用、数量、耐久、材料、功能和可交互部件。
- 为真实设备保留数字孪生映射、观察来源和执行约束。
- 区分对象的可见形态、仿真状态和所属资产域的稀缺权利。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本对象域组件与关系及其状态约束。
- 派生或缓存内容包括渲染实例和传感器观察映射。
- 权限边界排除外部资产域余额、渲染副本自动拥有稀缺权利、传感器数据的绝对真实性。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `instantiate` | domain_service | type_ref、components、placement、rights_ref | 命令 | 域内 | 符合类型和发行约束的对象实例 |
| `updateComponents` | domain_service | object_ref、delta、expected_version | 命令 | 域内 | 带版本与约束检查的对象变更 |
| `attachOrDetach` | domain_service | object_ref、parent_ref、expected_versions | 命令 | 域内 | 不违反容器、容量和引用完整性的关系变更 |
| `inspect` | domain_service | object_ref、fields、read_authority | 查询 | 域内 | 按可见性和版本裁剪的对象视图 |
| `presentObject` | client_view | authorized_snapshot、type_ref | 纯计算 | 无副作用 | 按获准字段呈现对象，不推导稀缺权利。 |
| `fetchObject` | client_view | source_ref、object_ref、read_authority | 查询 | 域内 | 所属域返回可见组件、约束和对象版本 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_service` | fetchObject | 无 |
| `asset_binding` | 无 | instantiate、updateComponents、attachOrDetach、inspect |

- `asset_binding` · 创建、更新或组合操作涉及唯一资产、稀缺权利或可消耗资源时，由对象和资产域处理器启用。普通对象不引用资产权威。

#### 失败规则

- 缺失类型、过期实例版本和循环容器关系被拒绝。
- 对象引用的权利不可用时，涉及稀缺使用的动作暂停，不用显示副本代替授权。

#### 首版目标范围

- 统一代表世界里的物品、设施、容器和制作材料语义。
- 明确真实设备样例目前是否仅为模拟对象。

#### 暂缓范围

- 通用真实物理世界全精度孪生
- 资产或组件格式无限制无损映射

#### 验收条件

- 竞争拾取、装配、损耗和容器转移维持状态与数量约束。
- 复制场景或资源文件不能复制稀缺物品权利。

#### 逻辑依赖

- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `selected_service` 使用 Things 的 domain_service，由按操作选择的服务契约提供，属于必需能力。调用方按操作显式选择目标域，认证并验证其结果，不获得目标域内部实现权限。
- `asset_binding` 使用 Asset 的 domain_service，由按操作选择的服务契约提供，属于可选能力。稀缺权利明确引用资产出处域和使用契约。普通非稀缺对象可不启用。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

已有唯一实例、容器容量、装备槽和墓碑。个人展示按授权裁剪，复核来源、代次和父容器控制链。带类型的名称和灯光使用独立格式，验证无损升级、容器转手及同版本编辑竞争。通用组件扩展与借用权分离待验。

**下一项验收**　借出、存入容器及世界放置不改变所有权。争同一空槽、同一原料或父容器容量时守恒。

[WRP-Things 源码与证据](module-index.md#wrp-things) · [返回目录](#目录分类)

</details>

### WRP-Interaction

领域服务，属于“应用体验”功能组。

把人和 AI 的动作意图转换为受约束的世界或业务命令，组合对象、状态与授权。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `domain_service` | 具体域实例 | 受限域或服务 API | 在本域决定边界复核并应用动作意图。 |
| `client_input` | 客户端本地 | 本地接口 | 保存原动作键并产生输入，预测与确认结果分开。 |

#### 功能范围

- 定义动作前提、目标、距离、视线、时序、资源成本和结果。
- 分离客户端预测与决定时复核，不接受客户端直接声明成功。
- 在同一决定域内组合移动、拾取、交接、建造与制作的原子约束。
- 跨资产或其他独立域协作时采用预留与恢复，不跨域直接写表。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本交互域动作状态、动作冷却与被接受意图。
- 派生或缓存内容包括客户端预测、可交互提示和动画。
- 权限边界排除独立资产域的直接余额修改、客户端碰撞结果自动成为终局。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `submitIntent` | domain_service | action、target、input_frame、expected_versions | 命令 | 域内 | 已决定、拒绝或按原键可恢复的动作状态 |
| `checkAffordance` | domain_service | subject、target、action、state_position | 查询 | 域内 | 带状态位置的动作提示，不承诺最终成功 |
| `lookupAction` | domain_service | original_operation_ref、read_authority | 查询 | 域内 | 原动作键的已确认或未决结果 |
| `prepareIntent` | client_input | original_operation_ref、target、predicted_input | 命令 | 本地 | 本地原操作和预测，须等待决定域核验。 |
| `sendIntent` | client_input | target_ref、original_operation_ref、intent_ref | 本地控制 | 本地 | 向所选域提交已保存的意图，保留原引用和调用观察，回复丢失时按原键查证 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_service` | sendIntent | 无 |


#### 失败规则

- 决定时重新检查权限、状态和容量，预测动画不能绕过条件。
- 动作超时保留原键查询，客户端换世界或重连不产生第二次效果。

#### 首版目标范围

- 把代表世界已有采集、交接、建造和仪器操作收敛为动作契约。
- 覆盖双人竞争、掉线和重复提交。

#### 暂缓范围

- 任意游戏规则的自动一致转换
- 跨域所有动作无等待原子化

#### 验收条件

- 同位置稀缺资源竞争只有一个合法结果，同键重试不重复消耗。
- 越距、旧状态、权限撤回和容量耗尽给出可解释拒绝。

#### 逻辑依赖

- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `things_domain` 使用 Things 的 domain_service，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `selected_service` 使用 Interaction 的 domain_service，由按操作选择的服务契约提供，属于必需能力。调用方按操作显式选择目标域，认证并验证其结果，不获得目标域内部实现权限。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

采集、协作校准、单域制作与恢复已有三机试验。真实库存仍未接跨域事务。本地操作准备与查询已覆盖物品和工坊。

**下一项验收**　用户、代理和两个区域并发使用同一工具，只有一个有效持有者，跨域等待期间不重复交付。

[WRP-Interaction 源码与证据](module-index.md#wrp-interaction) · [返回目录](#目录分类)

</details>

### WRP-Social

领域服务，属于“应用体验”功能组。

围绕稳定账户组织联系人、社区、成员和内容分发，允许独立运营与用户迁移。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `domain_service` | 具体域实例 | 受限域或服务 API | 维护本社区成员、角色、关系同意和内容规则。 |
| `client_view` | 客户端本地 | 本地接口 | 呈现经授权的关系、社区和动态视图。 |

#### 功能范围

- 支持联系人申请与同意、关系可见性、屏蔽和拒收。
- 定义社区、成员、角色、房间权限及本地治理。
- 为帖子、动态、公告和创作引用提供发布、订阅、审核与删除边界。
- 提供受权导出和迁移，目录推荐与关注图不成为全网身份根。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本社区成员、角色、关系同意与内容分发策略。
- 派生或缓存内容包括动态流、搜索索引和用户授权的关系视图。
- 权限边界排除全网强制公开社交图、群组加密密钥状态、平台推荐决定成员权利。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `requestOrAcceptContact` | domain_service | peer_ref、consent_ref、visibility | 命令 | 域内 | 双方同意和可见性约束下的联系状态 |
| `changeMembership` | domain_service | community_ref、member_ref、role、expected_epoch | 命令 | 域内 | 社区角色与资格决定 |
| `publishOrModerate` | domain_service | community_ref、content_ref、policy_ref、action | 命令 | 域内 | 按社区规则生效的发布或审核记录 |
| `exportAuthorizedGraph` | domain_service | subject、visibility、cursor、limit | 查询 | 域内 | 可移植且不泄露他人秘密的授权数据集 |
| `presentCommunity` | client_view | authorized_view、membership_epoch | 纯计算 | 无副作用 | 符合现有授权范围的关系与社区视图。 |
| `fetchCommunity` | client_view | source_ref、subject、read_authority、cursor、limit | 查询 | 域内 | 取回获准的成员和关系视图，附带政策版本及新鲜度 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_service` | fetchCommunity | 无 |
| `identity_authority` | requestOrAcceptContact、changeMembership、publishOrModerate、exportAuthorizedGraph | 无 |


#### 失败规则

- 成员资格、内容读取和 IM 投递权限分别校验，不能从其中一个推导全部权限。
- 迁移不自动复制他人的隐私资料或被撤销访问内容。

#### 首版目标范围

- 收敛已有联系人、房间权限和消息信封资格。
- 形成社区内容与迁移的最小统一接口。

#### 暂缓范围

- 全网统一审核与推荐规则
- 无需同意迁移他人社交或私信数据

#### 验收条件

- 屏蔽、退出、角色变更和设备撤销在重启后继续生效。
- 官方门户关闭后独立客户端仍可使用社区和导出授权数据。

#### 逻辑依赖

- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `selected_service` 使用 Social 的 domain_service，由按操作选择的服务契约提供，属于必需能力。调用方按操作显式选择目标域，认证并验证其结果，不获得目标域内部实现权限。
- `identity_authority` 使用 Identity 的 authority_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `identity_authority`。社区依据认可的身份域验证账户连续性和设备状态。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

邀请、成员撤销和屏蔽已验证切主与重启。本机分页导出需要逐方同意。独立的邀请制社区应用在回环复制组验证审核和作者撤回。跨域社群管理待实现。

**下一项验收**　迁移托管者时不扩大可见性，退出成员不得接收随后发布的受限内容。

[WRP-Social 源码与证据](module-index.md#wrp-social) · [返回目录](#目录分类)

</details>

### WRP-IM

领域服务，属于“应用体验”功能组。

提供多设备私信和群聊的端到端加密会话与可恢复密文投递，分离身份、群密钥和投递状态。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `mailbox_service` | 具体域实例 | 受限域或服务 API | 决定获准密文信封的受理、投递游标和保留状态。 |
| `client_session` | 客户端本地 | 本地接口 | 使用成熟端到端协议维护用户设备会话、群状态和明文。 |

#### 功能范围

- 使用成熟消息协议及库维护设备密钥、会话或群组代次和成员变更。
- 由客户端验证账户设备绑定与群组成员资格，服务器只持有获准密文投递材料。
- 支持离线邮箱、去重、设备游标和可选送达及已读回执。
- 区分设备签名密钥备份、群组状态备份、历史消息迁移与删除语义。

#### 状态与权威

- 状态归属为客户端与投递域分工。
- 自有责任包括客户端群密钥和会话状态、投递域密文邮箱及设备投递游标。
- 派生或缓存内容包括用户选择开启的送达和已读观察。
- 权限边界排除消息服务器的明文读取权、账户恢复自动恢复全部群组或历史密钥、网络投递即用户已读。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `bindMessagingDevice` | mailbox_service | subject、device_ref、encryption_key_ref、enrollment_proof | 命令 | 域内 | 经账户和设备绑定验证的消息设备资料 |
| `advanceEncryptedGroup` | client_session | group_ref、prior_epoch、verified_commit、local_session_ref | 命令 | 本地 | 由客户端协议验证的群组状态变更 |
| `deliverEnvelope` | mailbox_service | envelope_ref、ciphertext、recipient_device、delivery_policy | 命令 | 域内 | 限定保留与收件资格的密文投递状态 |
| `resumeMailbox` | mailbox_service | device_ref、read_authority、cursor、limit | 查询 | 域内 | 按设备游标恢复的获准密文范围 |
| `sendEnvelope` | client_session | mailbox_ref、original_operation_ref、sealed_envelope、recipient_device | 本地控制 | 本地 | 以原键投递已封装的密文，保留待核验状态，服务器受理不等于用户已读 |
| `fetchMailbox` | client_session | mailbox_ref、device_ref、cursor、read_authority、limit | 查询 | 域内 | 按原邮箱和设备恢复获准密文，解密与重复处理留在本机 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `identity_authority` | bindMessagingDevice、deliverEnvelope、resumeMailbox、sendEnvelope、fetchMailbox | advanceEncryptedGroup |
| `community_policy` | deliverEnvelope、resumeMailbox、sendEnvelope、fetchMailbox | advanceEncryptedGroup |
| `mailbox` | sendEnvelope、fetchMailbox | 无 |

- `identity_authority` · 客户端收到需要账户设备绑定验证的新群成员或撤销证明，且尚未缓存可信身份链时才启用此按需查询。仅推进已通过验证的本机会话状态不把邮箱服务变成身份权威。
- `community_policy` · 任何新群代次、消息投递或邮箱接收涉及具体社区成员资格时，依据已验证的群组证据进行核验。缓存允许脱机准备内容，但不得投递到无权地址，也不能自行增加成员。

#### 失败规则

- 缺失群组状态不能用恢复签名身份代替，须按协议重新加入或使用明确备份。
- 成员移除、设备撤销和旧群代次必须遵守所选端到端协议，不自行拼接密码协议。
- 社区资格的出处域必须显式绑定并复核，独立社区与邮箱之间不存在隐式原子成员变更。

#### 首版目标范围

- 保留当前 MLS/OpenMLS 互操作及实验性绑定证据的真实范围。
- 设备签名备份目前只恢复签名身份，完整群组和消息迁移仍需单独验证。

#### 暂缓范围

- 现有签名密钥备份等价于群组或历史消息恢复
- 恶意终端仍保证消息明文不泄露

#### 验收条件

- 独立库互操作、跨设备绑定、成员变化、乱序、离线补投和重启均可复验。
- 未获准设备不能取得新消息密钥或补读被禁止历史，日志无私人明文。

#### 逻辑依赖

- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。设备和会话使用成熟协议及宿主安全上下文。
- `identity_authority` 使用 Identity 的 authority_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `identity_authority`。消息设备资料绑定用户认可的身份域。
- `community_policy` 使用 Social 的 domain_service，由按操作选择的服务契约提供，属于必需能力。按消息契约明确社区出处域并核验成员资格。相同决定域可本地调用，独立域使用认证证明。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。密文受理、配额和投递权限在邮箱域内复核。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。密文受理、保留与投递位置通过邮箱域事件恢复。
- `mailbox` 使用 IM 的 mailbox_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `community_authority`。客户端只向用户选择的可信邮箱投递，保留端到端会话与设备密钥。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

三机社交服务使用合成信封。独立实验版经 MLS 双向互通、三副本密文投递、设备撤权和本机签名密钥备份向量验证。签名备份按授权登记绑定，不含 MLS 群组状态或旧消息。

**下一项验收**　实现持久且崩溃一致的 MLS 状态、离线补投和跨设备恢复。完成撤销恢复演练、独立运营者互操作和外部安全评审。现有备份仅是实验性设备签名密钥格式，不启用生产通信。

[WRP-IM 源码与证据](module-index.md#wrp-im) · [返回目录](#目录分类)

</details>

### WRP-Agent

领域服务，属于“应用体验”功能组。

把用户 AI、NPC 和自动化代理作为受委托参与者，安全协作创作与体验。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `planner` | 客户端本地 | 本地接口 | 生成和保存候选计划，不直接修改权威状态。 |
| `executor` | 节点本地 | 本地接口 | 按有效委托与稳定履约键调用获准工具。 |
| `domain_service` | 具体域实例 | 受限域或服务 API | 维护代理域任务、委托引用、候选动作和执行记录。 |

#### 功能范围

- 保存目标、计划、记忆引用、候选动作与来源，不赋予模型直接写权。
- 绑定代表主体、允许工具、授权期限、预算和人工确认条件。
- 将推理、提案、领域接受、外部执行和结果观察分离。
- 支持不同模型和独立执行节点，保留用户选择与可导出代理状态。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本代理域委托任务、计划状态、工具意图与回执引用。
- 派生或缓存内容包括模型候选、私有记忆索引和任务进度。
- 权限边界排除无限账户权限、模型输出自动成为世界事实、重放时重新推理。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `delegateGoal` | domain_service | goal_ref、grant_ref、budget、expiry | 命令 | 域内 | 受限目标、授权和预算引用 |
| `proposeAction` | domain_service | task_ref、action_ref、provenance、expected_revision | 命令 | 域内 | 待领域规则或人工接受的候选动作 |
| `executeAuthorizedTool` | executor | tool_ref、approved_intent、grant_ref、fulfillment_key | 命令 | 外部履约 | 绑定原授权和履约键的工具执行记录 |
| `pauseOrRevokeTask` | domain_service | task_ref、expected_epoch、reason | 命令 | 域内 | 阻止新执行的任务状态及未决项说明 |
| `draftPlan` | planner | goal_ref、allowed_inputs、budget | 本地控制 | 本地 | 保存尚未获准执行的候选步骤，不调用真实工具。 |
| `submitPlan` | planner | target_ref、original_operation_ref、approved_plan、delegation_ref | 本地控制 | 本地 | 提交用户批准的计划并保留原引用，执行资格仍由代理域和工具执行方复核 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `task_authority` | executeAuthorizedTool | 无 |
| `execution_policy` | executeAuthorizedTool | 无 |
| `selected_task_service` | submitPlan | 无 |
| `selected_compute` | 无 | draftPlan、executeAuthorizedTool |

- `selected_compute` · 用户明示启用外部模型、生成或计算提供方且任务获批时启用。离线拟定不访问远端。进入工具执行后仍须分别检查任务授权与撤销新鲜度。

#### 失败规则

- 提示注入、工具内容和模型自述不能改变权限上下文或追加预算。
- 撤销后拒绝新工具执行，未知外部结果保留原键查询，已发生行为不能假装撤回。
- 本地规划器可以离线产生候选。执行器和代理域服务分别配置，规划器不会自动启动具有外部副作用的执行器。

#### 首版目标范围

- 组合工坊、受限工具与已有委托模型，验证人和 AI 使用同类动作接口。
- 记录非确定性结果，领域状态机只接受经过验证的明确命令。

#### 暂缓范围

- 完全自治且不受资源或责任约束的全能代理
- 模型推理结果的普遍真实性保证

#### 验收条件

- 恶意提示和越权工具调用被拒绝，竞争预算消费不超额。
- 故障恢复不重复执行工具，撤权后无新效果，原已授权结果仍可追查。

#### 逻辑依赖

- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `protocol` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。代理计划、候选和执行记录使用明确的协议值。
- `security` 使用 Security 的 policy_provider，由节点本地能力提供，属于必需能力。模型和工具内容不能覆盖宿主认证与权限上下文。
- `tool_executor` 使用 IO 的 effect_executor，由节点本地能力提供，属于必需能力。工具执行使用可追查履约键，并由本机 I/O 边界实施权限限制。
- `task_authority` 使用 Agent 的 domain_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `agent_authority`。执行器按指定代理域的已受理任务与执行状态工作。
- `execution_policy` 使用 Authorization 的 domain_instance，由具名远端服务绑定提供，属于必需能力。绑定用途为 `agent_authority`。新工具执行须满足委托有效性和撤销新鲜度要求。
- `selected_task_service` 使用 Agent 的 domain_service，由按操作选择的服务契约提供，属于可选能力。计划可离线形成，提交和持久跟踪任务时才要求所选代理域可用。
- `selected_compute` 使用 Compute 的 coordinator，由按操作选择的服务契约提供，属于可选能力。需要远端推理或生成时使用用户选择的计算服务。
- `executor_route` 使用 Connection 的 origin_client、node_service，由节点本地能力提供，属于必需能力。通过认证路径复核授权和原工具结果。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

受限场景计划及共享根委托已通过本机任务授权、预算、撤销、工具执行和原回执对账。受控试验使用模拟设备和受信任策略。既有三机记录仅覆盖工坊固定动作。通用沙箱与独立执行方未验收。

**下一项验收**　在真实账户与受限执行器之间绑定目标域、费率和原调用回执。未知结果仅按原键补查，高风险动作由人确认。

[WRP-Agent 源码与证据](module-index.md#wrp-agent) · [返回目录](#目录分类)

</details>

### WRP-Arbitration

领域服务，属于“应用体验”功能组。

为参与域自愿接受且无法由自动规则裁定的争议提供可追踪治理流程。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `case_service` | 具体域实例 | 受限域或服务 API | 按自愿接受的程序维护案件、证据权限、裁决和申诉。 |

#### 功能范围

- 明确受理范围、仲裁依据、证据披露权限、回避和申诉。
- 把事实材料、当事人声明、裁决提案与生效决定分别记录。
- 裁决只能产生目标域规则允许的修复、补偿或权限命令。
- 保留裁决责任和跨域契约，不设立全网默认法院。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括争议案件、证据引用、仲裁员资格与裁决流程状态。
- 派生或缓存内容包括按披露规则生成的案件视图。
- 权限边界排除直接改写已确认历史、未接受仲裁契约的其他域、自动产生现实法律强制力。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `openCase` | case_service | dispute_ref、jurisdiction_ref、parties | 命令 | 域内 | 满足受理规则的案件及责任边界 |
| `submitEvidence` | case_service | case_ref、evidence_ref、disclosure_policy | 命令 | 域内 | 有披露权限和来源的证据引用 |
| `decideOrAppeal` | case_service | case_ref、procedure_ref、proposal_ref、decision_proofs | 命令 | 域内 | 按既定程序形成的裁决或申诉状态 |
| `proposeRepair` | case_service | ruling_ref、target_domain、proposed_remedy | 命令 | 域内 | 由目标域独立接受或拒绝的合法修复命令 |

#### 失败规则

- 无管辖权、缺资格或未遵守程序的裁决不能生效。
- 证据缺失或案件超时保留未决状态，不能以运维权限覆盖业务日志。

#### 首版目标范围

- 发布可选仲裁契约、最小状态机及拒绝向量，不冒充已有服务。
- 先用模拟案件验证受理、回避、申诉和合法补偿。

#### 暂缓范围

- 生产案件服务与跨运营者裁决互认
- 全网强制统一治理

#### 验收条件

- 模拟未经管辖、越权披露、冲突角色与申诉流程均可判定。
- 任何裁决都不能直接编辑历史或越过目标域资产与授权约束。

#### 逻辑依赖

- `domain_domain` 使用 Domain 的 replica，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。

#### 当前证据与下一项验收

已有受信任输入的单案件状态机。三个 IPv6 回环 QUIC 投票者验证回避、申诉、重复提案与快照恢复。只生成有上限的修复提案。认证入口、跨域受理和赔付未上线。

**下一项验收**　核验参与域批准、外部披露与回避流程。目标域按原决定去重并原子记录合法补偿，跨域错误和重复提交不得增加权利。

[WRP-Arbitration 源码与证据](module-index.md#wrp-arbitration) · [返回目录](#目录分类)

</details>

### WRP-World

领域服务，属于“应用体验”功能组。

组织可持续运行的空间、时间、区域仿真与场景实例，支持游戏、星球、城市、孪生和多代理环境。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `region_service` | 具体域实例 | 受限域或服务 API | 维护本区域时空规则、仿真责任、兴趣视图和确认状态。 |
| `viewer` | 客户端本地 | 本地接口 | 解释世界能力与资源清单，呈现预测和已确认视图。 |

#### 功能范围

- 定义坐标参考、单位、局部原点、世界尺度、逻辑帧和可选时间速率映射。
- 管理区域责任、兴趣范围、边界代理和实体交接，避免全网统一实时帧。
- 区分高频可丢预测与必须确认的交互、资源和结构变化。
- 把程序化生成视为有种子、生成器版本、工件与差量的发布过程，不要求异构机器重复生成逐位一致结果。
- 使用可替换的渲染和物理适配器，客户端按能力加载 LOD、流式内容与可访问交互。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括本世界或区域的时空剖面、仿真规则、实体责任和已确认空间状态。
- 派生或缓存内容包括兴趣裁剪视图、客户端预测、插值和渲染内容。
- 权限边界排除全宇宙统一帧率或唯一坐标精度、外部资产域余额、任意区域无限活跃个体容量。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `enterOrLeave` | region_service | region_ref、subject、session_ref、action | 命令 | 域内 | 保留稳定账户的准入、责任与离开记录 |
| `input` | region_service | entity_ref、frame、sequence、confirmed_intent | 命令 | 域内 | 按输入剖面处理的瞬态或持久交互状态 |
| `observe` | region_service | region_ref、interest_set、cursor、visibility | 订阅 | 域内 | 有新鲜度和兴趣范围的世界视图 |
| `migrateRegion` | region_service | entity_ref、target_region、custody_proof、handoff_ref | 命令 | 域内 | 按区域交接契约确认的责任迁移状态 |
| `publishWorldVersion` | region_service | manifest_ref、generator_version、rules_ref、activation_position | 命令 | 域内 | 绑定资源、规则与迁移的世界版本 |
| `predictFrame` | viewer | confirmed_snapshot、input_frame、local_rules | 纯计算 | 无副作用 | 可被权威快照校正的本机预测帧。 |
| `observeMotion` | region_service | region_ref、interest_set、sequence_window | 订阅 | 会话 | 有界、可丢弃的运动帧，缺口用快照修复。不可用于稀缺交互结算。 |
| `fetchRegion` | viewer | region_ref、view_scope、trusted_floor、asset_policy | 查询 | 域内 | 取得目标区域的时空规则、授权视图、历史位置和所需内容引用 |
| `fetchWorldContent` | viewer | provider_ref、manifest_ref、byte_limit | 查询 | 会话 | 按获准资源清单读取可验证内容，缺失时不改变领域状态 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_service` | fetchRegion | 无 |
| `world_content` | fetchWorldContent | publishWorldVersion、migrateRegion |
| `published_manifest` | publishWorldVersion | enterOrLeave、migrateRegion |

- `world_content` · 发布新作品清单或区域迁移需要取回清单内的外部工件时，由世界域服务启用。不可用时只关闭依赖该工件的发布或迁移。
- `published_manifest` · 进入具有已发布基础场景的世界，迁移或发布区域并依赖当前资源清单时必须解析版本。无可验证清单时允许对该入口关闭，但不允许在依赖清单的情境下跳过它。

#### 失败规则

- 区域分区和交接未决时保持唯一责任，不能让两个区域同时结算同一稀缺动作。
- 渲染、物理精度或生成器不兼容时限制能力或拒绝进入，不能静默改变权利。
- 容量按帧耗时、带宽、可见集、交互密度和复制预算测量，过载时限流或分区并公布退化。

#### 首版目标范围

- 完善 Helios、Alpine 与账户环礁的共同进入、动作、恢复和内容加载契约。
- 把跨域资产、连续区域交接与大规模人数测试作为独立门槛。

#### 暂缓范围

- 单区无限容量和全球零延迟同步
- 任意物理引擎之间自动确定性一致
- 所有世界强制采用同一种 3D 渲染器

#### 验收条件

- 独立客户端与门户能进入同一实例、可交互、竞争和掉线恢复，账户主体保持一致。
- 按明确拓扑和负载报告帧耗时、吞吐、带宽、错误率及故障恢复，不能用模拟节点数声称真实并发容量。
- 世界资源和规则升级不丢失去重、物品、授权或未决交接。

#### 逻辑依赖

- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `interaction_domain` 使用 Interaction 的 domain_service，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `things_domain` 使用 Things 的 domain_service，由同一域实例的决定边界提供，属于必需能力。本领域动作在明确的共同决定边界内使用该能力，不跨域直接修改状态。
- `selected_service` 使用 World 的 region_service，由按操作选择的服务契约提供，属于必需能力。调用方按操作显式选择目标域，认证并验证其结果，不获得目标域内部实现权限。
- `world_content` 使用 Content 的 storage_provider，由按操作选择的服务契约提供，属于必需能力。资源清单明确可认证的内容出处，可采用本机受限服务或独立节点，内容不可用时按能力降级。
- `published_manifest` 使用 Content 的 storage_provider，由具名远端服务绑定提供，属于必需能力。绑定用途为 `content_provider`。为区域已发布的基础清单绑定获准来源。外部作品的目标仍按各次操作另行选择。
- `client_sdk` 使用 SDK 的 client_library，由节点本地能力提供，属于必需能力。本机客户端库提供受限调用、查询与原操作恢复接口。离线操作只依赖其本地能力。

#### 当前证据与下一项验收

Helios、Alpine 和 Pelagos 调查有三机验证。新版 Pelagos 发布与玩家操作竞争仅经单机回环验收。Helios 运动订阅、丢帧恢复和预测为本机测试。双区通行使用单向有界映射，六个回环副本验证预留、取消、切主和完成。连续行星、动态分区与容量上限待验。

**下一项验收**　在两个独立运营者的节点间验证交接历史、跨网失联与规则升级。测量热点容量与尾延迟，验证双向迁移及动态分区。

[WRP-World 源码与证据](module-index.md#wrp-world) · [返回目录](#目录分类)

</details>

### WRP-Vault

客户端库与本地视图，属于“资源与计算”功能组。

为个人提供可持续积累、可迁移的资产与创作索引，聚合多个自主域的可验证引用。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `personal_index` | 客户端本地 | 本地接口 | 维护用户控制的个人索引、资产引用、备份与授权导出。 |

#### 功能范围

- 组织个人资产、内容、收藏、创作版本、任务和关系引用。
- 记录出处域、版本、读取资格、新鲜度和可用性。
- 支持用户控制的密文备份、导出、设备同步与受权共享。
- 允许本地优先组织与离线草稿，严格消费仍回到权威域。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括个人私有目录、标签、引用和备份策略。
- 派生或缓存内容包括来自独立资产和内容域的持仓与可用性视图。
- 权限边界排除全网所有权账本、本地缓存余额授权消费、缺失解密材料的无条件恢复。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `indexReference` | personal_index | subject、source_domain、object_ref、proof_ref | 命令 | 本地 | 带来源和权限的个人引用 |
| `syncAuthorizedViews` | personal_index | source_domain、cursor、read_authority | 命令 | 本地 | 标注来源与历史位置的聚合视图 |
| `exportOrImportVault` | personal_index | vault_ref、action、protection_policy | 本地控制 | 本地 | 受用户控制的可移植数据与未解析引用说明 |
| `resolveAsset` | personal_index | source_domain、asset_ref、minimum_position | 查询 | 域内 | 由原权威域核验的权利与可用性 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `identity_authority` | syncAuthorizedViews、resolveAsset | exportOrImportVault |
| `asset_authority` | syncAuthorizedViews、resolveAsset | 无 |
| `asset_policy` | 无 | syncAuthorizedViews、resolveAsset |
| `selected_content` | 无 | syncAuthorizedViews、resolveAsset |
| `selected_events` | 无 | syncAuthorizedViews |

- `identity_authority` · 导入或导出资料需要证明主体与设备控制连续性时启用。恢复身份不能重新造出丢失的资产或端到端密钥。
- `asset_policy` · 同步或查询受策略限制的资产视图时启用，并逐个核验出处域与控制者授权。视图不能行使资产权利。
- `selected_content` · 同步或解析的资产带有内容引用且用户授权获取内容时启用。目录记录与已下载字节分别验证。
- `selected_events` · 用户选择从资产和社交出处同步增量事件，而非只看已缓存快照时启用。事件偏移按每个来源单独存储。

#### 失败规则

- 离线和源域不可用时标注过期，不新增可消费权利。
- 导入冲突按出处与版本处理，私人标签不能覆盖权威证明。

#### 首版目标范围

- 组合现有账户资产盘点、只读证明与个人资产索引。
- 提供门户退出后仍可使用的本地导出和原域复核路径。

#### 暂缓范围

- 本地备份自动恢复所有远端内容和群密钥
- 所有世界自动加载用户全部资产

#### 验收条件

- 跨设备导出导入保留账户、出处与引用，源域中真实余额保持一致。
- 伪造、过期或来自不同账户的视图不能产生消费权限。

#### 逻辑依赖

- `client_store` 使用 Store 的 client_journal，由节点本地能力提供，属于必需能力。个人索引和恢复材料持久化在用户控制的客户端命名空间。
- `identity_authority` 使用 Identity 的 authority_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `identity_authority`。个人索引与备份保留稳定主体和设备绑定。
- `asset_authority` 使用 Asset 的 domain_service，由具名远端服务绑定提供，属于必需能力。绑定用途为 `asset_authority`。模板为个人库选择一个起始资产出处域，其他出处按每次引用继续核验。
- `asset_policy` 使用 Authorization 的 domain_instance，由具名远端服务绑定提供，属于可选能力。绑定用途为 `asset_authority`。需要读取受限资产视图时使用明确的出处域权限接口。
- `selected_content` 使用 Content 的 storage_provider，由按操作选择的服务契约提供，属于可选能力。个人内容引用按各自出处和访问资格取回。
- `selected_events` 使用 Event 的 domain_instance，由按操作选择的服务契约提供，属于可选能力。个人库可订阅多个出处域，不假设全网统一事件流。

#### 当前证据与下一项验收

原生客户端有单域三机证据。浏览器仅在单机验证设备授权、分页盘点与跨设备只读复核。版本变化后重新读取。本机个人索引绑定受益人，跨设备加密传递所选引用。跨域在线权利证明和跨域消费仍待验证。

**下一项验收**　同一人换世界仍能重建索引，失效证明标过期，重复引用不叠加可花余额。

[WRP-Vault 源码与证据](module-index.md#wrp-vault) · [返回目录](#目录分类)

</details>

### WRP-SDK

客户端库与本地视图，属于“开发运维与演进”功能组。

把协议和恢复语义提供给原生、Web、引擎和第三方客户端，不绑定官方门户。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `client_library` | 客户端本地 | 本地接口 | 封装协议、可信目标选择、回执验证和原操作恢复。 |

#### 功能范围

- 封装能力协商、目标域信任、认证路径和明确版本选择。
- 持久化原操作键和请求摘要，处理提交、原结果查询与断线恢复。
- 验证回执、读取位置和订阅游标，区分预测、待确认、已确认和未知。
- 为浏览器伴随程序、原生应用和 3D 引擎提供权限受限的同类接口。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括客户端原操作日志、受信任最低位置、游标和显式授权选择。
- 派生或缓存内容包括界面缓存、预测和本地投影。
- 权限边界排除隐式官方账户依赖、远程网页自动访问所有本机密钥、客户端自行产生领域决定。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `submit` | client_library | target_domain、original_operation_ref、canonical_request | 命令 | 域内 | 验证后的业务结果或原键可查询的未知状态 |
| `lookupOrResume` | client_library | target_domain、original_operation_ref、minimum_position | 查询 | 域内 | 原域、原键和最低位置约束下的恢复结果 |
| `subscribe` | client_library | target_domain、scope、read_authority、cursor | 订阅 | 域内 | 按读取授权与游标恢复的流 |
| `exportClientState` | client_library | subject、selected_records、protection_policy | 本地控制 | 本地 | 可移植且不泄露无关秘密的恢复材料 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_identity` | 无 | submit、lookupOrResume、subscribe |
| `selected_events` | subscribe | 无 |

- `selected_identity` · 所选域请求须绑定认证主体、设备或委托时由客户端校验器启用。用户可选择匿名公共查询，匿名模式不授予账户权限，也不改目标域规则。

#### 失败规则

- 掉线或切换路径后继续使用原域与原键，不能把未知写入换成新键重试。
- 无法验证回执或新鲜度时显示明确状态，不以界面乐观更新声称已成交。

#### 首版目标范围

- 统一现有 Rust 客户端与门户伴随边界的结果和恢复模型。
- 提供至少一个不依赖官方门户的直接使用示例。

#### 暂缓范围

- 所有语言 SDK 同时具备完全相同产品界面
- 浏览器无授权自动管理本机私钥

#### 验收条件

- 关闭门户后独立客户端仍可查询、提交和恢复同一账户操作。
- 重复、错误回执、旧配置和重启恢复与服务端契约一致。

#### 逻辑依赖

- `protocol` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。客户端使用版本明确的协议编解码。
- `connection` 使用 Connection 的 origin_client、node_service，由节点本地能力提供，属于必需能力。客户端使用受限认证路径，不绑定官方门户。
- `store` 使用 Store 的 client_journal，由节点本地能力提供，属于必需能力。原操作键、摘要、可信最低位置和游标在重试前持久保存。
- `selected_identity` 使用 Identity 的 authority_service，由按操作选择的服务契约提供，属于可选能力。需要账户操作时使用用户认可的身份域，公共只读协议不强制依赖账户。
- `selected_events` 使用 Event 的 domain_instance，由按操作选择的服务契约提供，属于可选能力。订阅按每次调用的目标域和游标绑定，不设置全网默认事件服务。

#### 当前证据与下一项验收

工坊、资产与账户资产客户端复用本机操作日志。原资产支持从门户导出。账户资产另有独立的原件格式，换设备复核不会带入重发权。多服务迁移和多语言 SDK 尚未完成。本机统一订阅已覆盖两个来源的有界恢复。

**下一项验收**　门户停机后独立客户端继续查询、写入和导出，低带宽及无图形模式得到相同业务结果。

[WRP-SDK 源码与证据](module-index.md#wrp-sdk) · [返回目录](#目录分类)

</details>

### WRP-Ops

运维工具，属于“开发运维与演进”功能组。

让独立运营者安装、观察、诊断、备份和退役节点，获取可信且隐私受控的真实运行数据。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `operator_tools` | 节点本地 | 本地接口 | 提供本地预检、指标、脱敏诊断、备份和退役工具。 |

#### 功能范围

- 提供部署预检、工件清单、配置诊断、日志、指标和告警。
- 按域、模块和故障域记录健康、资源、队列、恢复位置和路径类型。
- 生成用户可预览、可拒绝上传、已脱敏的验证包。
- 为备份恢复、密钥轮换、排空升级和停运迁移提供受控操作。

#### 状态与权威

- 状态归属为本地所有。
- 自有责任包括本地运行配置、遥测保留策略和诊断工件。
- 派生或缓存内容包括节点及域健康视图与脱敏验证报告。
- 权限边界排除运维身份覆盖业务权威、默认上传用户秘密、观测在线即通过共识验收。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `preflight` | operator_tools | approved_configuration、local_limits | 查询 | 本地 | 有范围的环境、网络与配置检查 |
| `healthAndMetrics` | operator_tools | instance_ref、window、redaction_policy | 查询 | 本地 | 带时间范围、来源与隐私策略的健康数据 |
| `collectEvidence` | operator_tools | consent_ref、evidence_scope、retention_limit | 本地控制 | 本地 | 用户可检查的脱敏证据工件 |
| `backupOrRetire` | operator_tools | namespace、recovery_policy、handoff_proof | 本地控制 | 本地 | 明确恢复责任、排空和未决项保留的操作结果 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_events` | 无 | healthAndMetrics、collectEvidence |

- `selected_events` · 运维者明确启用经授权的事件级诊断或审计证据收集时启用。默认健康观测不请求业务历史。

#### 失败规则

- 遥测关闭不能改变业务安全，证据缺失时如实标注而不补造通过。
- 配置错误和备份失败不得静默删库或强行完成升级。

#### 首版目标范围

- 提供离线可分发的真机诊断和反馈包，标注版本、拓扑、路径与故障范围。
- 区分单机、多进程、物理多机、独立运营者和公网证据。

#### 暂缓范围

- 默认集中采集全网个人数据
- 运行日志自动证明安全或容量

#### 验收条件

- 真机反馈可重现版本与场景，同时不包含凭据、原始私人内容和可关联个人地址。
- 错误备份、磁盘满、排空超时与升级失败都产生可诊断结果。

#### 逻辑依赖

- `resources` 使用 IO 的 resource_provider，由节点本地能力提供，属于必需能力。运维只访问运营者明确授权的本机资源。
- `selected_events` 使用 Event 的 domain_instance，由按操作选择的服务契约提供，属于可选能力。诊断仅在获准时读取指定域事件，关闭遥测不影响业务安全。

#### 当前证据与下一项验收

alpha.13 的六个精确原生包已在对应 Windows x64、Linux x64 和 Linux ARM64 机器验证。匹配的三机七服务同时运行七组固定成员副本，共 21 个投票者与 258 项有序检查。摘要绑定已审核资产和源码。结论仍是单控制者、授权私网试验，不能推断公网可达、独立运营者安全、吞吐、电源故障恢复或 24 小时稳定性。创作报告仅供离线复验，不认证拓扑或来源。

**下一项验收**　区分监听就绪、能取得多数派、能安全写入。低磁盘时停写并恢复，发行物可复核。

[WRP-Ops 源码与证据](module-index.md#wrp-ops) · [返回目录](#目录分类)

</details>

### WRP-Evolution

演进契约，属于“开发运维与演进”功能组。

约束协议、模块、规则、持久化格式与部署的长期演进，让系统可升级且保留历史责任。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `migration_tool` | 节点本地 | 本地接口 | 在授权范围内评估、预演和执行本地格式迁移。 |
| `domain_service` | 具体域实例 | 受限域或服务 API | 维护本域升级批准、规则激活位置和迁移阶段。 |

#### 功能范围

- 分别管理线协议、能力、状态规则、存储和工件版本。
- 定义提案、兼容矩阵、分阶段部署、生效位置和旧版拒绝。
- 要求迁移保留去重、撤销、预算、未决事务和最低历史位置。
- 通过域治理激活新规则，支持受限回退和停运导出，避免升级包直接增加权力。

#### 状态与权威

- 状态归属为按域所有。
- 自有责任包括各域认可的升级契约、迁移阶段和生效边界。
- 派生或缓存内容包括节点兼容能力与工件供应链视图。
- 权限边界排除官方发布自动改写所有域规则、回滚已确认历史、承诺百年内固定技术栈。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `assessCompatibility` | migration_tool | installed_versions、proposed_versions、required_features | 纯计算 | 无副作用 | 按版本维度给出的兼容或拒绝结论 |
| `stageUpgrade` | domain_service | proposal_ref、artifact_ref、compatibility_evidence | 命令 | 域内 | 经治理批准且可预演的升级计划 |
| `activateAtBoundary` | domain_service | proposal_ref、activation_position、approval_proof | 命令 | 域内 | 明确生效位置与最低兼容要求 |
| `migrateOrRetire` | migration_tool | namespace、plan_ref、recovery_floor、authorization | 本地控制 | 本地 | 保留安全水位与未决项的格式迁移或停运导出 |

#### 逐次调用的服务条件

| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |
| --- | --- | --- |
| `selected_governance` | 无 | migrateOrRetire |

- `selected_governance` · 本地兼容性演练需要向域提案、提交或确认迁移时启用。纯本地兼容性比较保持离线。

#### 失败规则

- 迁移验证不通过时不切换写入，已有合法历史继续按可支持规则读取。
- 程序回退只在兼容承诺内进行，不能把旧存档恢复当业务终局撤销。

#### 首版目标范围

- 形成版本矩阵、旧版拒绝向量和同一安全状态的升级恢复测试。
- 把长期可替换性落实为格式与接口边界，不预言永久技术选型。

#### 暂缓范围

- 所有未来版本天然兼容
- 无治理批准的强制全网升级

#### 验收条件

- 新旧节点按明确矩阵互通或拒绝，不能以忽略关键能力继续写。
- 迁移、回退失败和重启后去重、撤权、预算与未决交易均保留。

#### 逻辑依赖

- `codec` 使用 Protocol 的 codec，由节点本地能力提供，属于必需能力。协议、规则和存储版本分别解释。
- `migration_store` 使用 Store 的 node_store，由节点本地能力提供，属于必需能力。迁移工具只访问独立授权的本地存储命名空间。
- `selected_governance` 使用 Domain 的 governance_authority，由具名远端服务绑定提供，属于可选能力。绑定用途为 `governance_authority`。需要域批准的迁移必须查询所选治理域。纯兼容性评估可离线进行。
- `domain_domain` 使用 Domain 的 governance_authority，由同一域实例的决定边界提供，属于必需能力。升级批准、生效边界和迁移状态由本域治理及决定机制维护。
- `state_domain` 使用 State 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。升级批准、生效边界和迁移状态由本域治理及决定机制维护。
- `store_domain` 使用 Store 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。升级批准、生效边界和迁移状态由本域治理及决定机制维护。
- `event_domain` 使用 Event 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。升级批准、生效边界和迁移状态由本域治理及决定机制维护。
- `authorization_domain` 使用 Authorization 的 domain_instance，由同一域实例的决定边界提供，属于必需能力。升级批准、生效边界和迁移状态由本域治理及决定机制维护。

#### 当前证据与下一项验收

本机验证宿主、模块、线协议、规则、存储、能力与治理窗口的分项检查。共享委托、计算任务和世界发布状态已实际导出到独立检查点并对照重放。未切换在线数据库，治理凭据和外部状态仍依赖受信任读者。

**下一项验收**　在真实成员滚动切换中复核授权、外部履约、服务降级、旧写入者隔离、原子激活记录与故障重启。

[WRP-Evolution 源码与证据](module-index.md#wrp-evolution) · [返回目录](#目录分类)

</details>

### WRP-Examples

参考实例与验证材料，属于“开发运维与演进”功能组。

通过代表性组合实例验证规约与框架，提供可分发、可复现和可玩可交互的参考应用。

<details><summary>展开完整角色、状态、操作和验收契约</summary>

#### 实现角色

| 角色 | 作用域 | 暴露表面 | 责任 |
| --- | --- | --- | --- |
| `test_suite` | 参考验证 | 无在线接口 | 运行有明确断言、拓扑和证据范围的一致性场景。 |
| `reference_app` | 参考验证 | 无在线接口 | 演示模块组合、用户交互与故障恢复。 |

#### 功能范围

- 用世界、社交、资产、代理和设备仿真组合暴露契约缺口。
- 提供至少两个独立参与者、原生客户端和可替换门户的相同操作路径。
- 为每个实例声明拓扑、模块选择、内容许可、操作清单、故障步骤与退出恢复。
- 把视觉体验、交互正确性、分布式安全和容量指标分别验收。

#### 状态与权威

- 状态归属为无业务权威。
- 自有责任包括示例源码、场景清单、合成向量与可复现实验步骤。
- 派生或缓存内容包括按具体版本和拓扑产生的运行证据。
- 权限边界排除新建全网服务、一例通过代表全部模块完成、合成负载等价于真实用户容量。

#### 候选操作

| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |
| --- | --- | --- | --- | --- | --- |
| `composeScenario` | reference_app、test_suite | topology、fixtures、fault_schedule | 纯计算 | 无副作用 | 模块与配置明确的参考实例定义 |
| `runScenario` | reference_app、test_suite | scenario_ref、assertions、evidence_scope | 验证 | 本地 | 绑定版本、拓扑和逐项结果的复验记录 |
| `exportTrialBundle` | test_suite | scenario_ref、redacted_report、consent_ref | 本地控制 | 本地 | 可独立启动且标注未完成项的试用与反馈材料 |

#### 失败规则

- 缺少某功能时标明模拟、部分或未实现，不能通过界面假装真正互通。
- 离线体验和单机包不替代全球分布式首版门槛，不能虚构真实网络证据。

#### 首版目标范围

- 组合现有 Helios、Alpine、账户环礁、资产、社交与代理工坊，先确认每条依赖与边界。
- 形成分发前完整设计和真机反馈闭环，独立网络条件不足时明确阻塞项。

#### 暂缓范围

- 代表实例替代通用规约
- 一次发布完成所有未来宇宙体验

#### 验收条件

- 每个实例的交互、竞争、掉线恢复和门户退出可由独立操作者复验。
- 实例报告分别列出视觉、功能、可靠性、网络范围与容量证据，未通过项不隐藏。

#### 逻辑依赖

- `runtime_reference` 使用 Runtime 的 node_host，由参考或测试依赖提供，属于必需能力。参考实例检查所选节点宿主的真实行为，不装载为业务服务。
- `sdk_reference` 使用 SDK 的 client_library，由参考或测试依赖提供，属于必需能力。参考实例保留直接客户端和可替换门户路径。

#### 当前证据与下一项验收

三类代表世界各有局部验证。新创作试验在单进程内运行三个三投票者组，计算组换主并重新核对九个库。相邻区域交接另有两个三投票者组，切主后确认唯一接管。没有使用外部模型、独立运营者或真实设备。

**下一项验收**　验证跨客户端共同创作、协作工坊及虚拟设备孪生。门户断开、丢回执、撤权和重启后可逐项对账。

[WRP-Examples 源码与证据](module-index.md#wrp-examples) · [返回目录](#目录分类)

</details>
