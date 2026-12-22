# 在本机运行一座可恢复的轨道城甲板

使用 Python 3.10+、cryptography、支持 TLS 1.3 和 ALPN 的 Python SSL 环境，并启用 IPv6 回环。在仓库根目录执行以下命令。目录第一次使用时必须尚不存在。

~~~powershell
python tools/lab/orbit_node.py --directory artifacts/my-orbit init
python tools/lab/orbit_node.py --directory artifacts/my-orbit run
~~~

启动后会打印一行 JSON。输入以下命令，每行得到一条 JSON 结果。下面的示例针对默认甲板和全新目录。

~~~text
status
remove 0 0 1
switch
history
quit
~~~

再次执行 run，第一行的 cursor 应与关机前相同。接着输入以下命令。

~~~text
remove 1 2 3
map
quit
~~~

最终有 64 个舱室、77 条走廊。初始状态有 79 条走廊。每次拆除都检查所有舱室是否依然连通。若要创建其他布局，在 init 后添加 --world、--seed、--size。world 与 seed 只接受 1 至 48 个小写英文字母、数字或连字符。size 是 3 至 32 的甲板边长。使用自定义布局时先通过 map 确认候选走廊。

| 输入 | 结果 |
| --- | --- |
| status | 本地主协调角色 slot、任期 term、位置 cursor。位置依次包含基线摘要、改建条数和末尾摘要 |
| history | 重新取得当前任期签名并复算历史，列出序号、两个端点和摘要 |
| map | 验证当前任期签名后返回甲板边长和所有走廊端点，舱室从零按行编号 |
| remove P A B | 仅当当前改建条数等于 P 时，尝试移除走廊 [A,B]，要求 A 小于 B。过期位置会被拒绝 |
| switch | 关闭当前协调子进程，等待备用端接管，核对位置并重新启动原角色 |
| quit | 依次结束协调端和成员进程。再次使用相同目录 run 可恢复甲板 |

如果改建时连接中断且未收到回复，请在重启后先查询 history。甲板改建记录用于核对是否生效。这个入口尚未集成持久化监督请求队列。status 反映协调端本地视图，history 与 map 会向多数成员重新申请证明。

本地目录包含配置 orbit.json、三个成员的 SQLite 历史库、两个候选端的任期计数器以及专用证书和私钥。所有者需要保护整份目录。初始化生成的实验凭证有效期 365 天，未实现轮换。目录锁阻止同时开启第二个操作入口。启动要求三个成员都能打开原始文件，运行时才允许在多数在线时继续。每个子进程使用本机 IPv6 回环，全部共享一个操作系统账户。不要把这些目录作为公开世界包分发。

[命令入口](../../../tools/lab/orbit_node.py)使用[本地集群实现](../../../conformance/orbit_cluster.py)和[甲板选主规约](../../v0.6/orbit-handoff.md)。它是源码中的独立实验，最多保存 128 次改建，尚未接入三维渲染、外部个人工坊数据库和公网部署。运行 [check_orbit_cluster.py](../../../conformance/check_orbit_cluster.py) 可复核初始化、重启、双开保护、改建、协调端切换与进程退出。

## 甲板工坊

在全新目录创建带工坊的甲板。运行此功能需要源码树中的 wrp 包。无需安装个人工坊 wheel。

~~~powershell
python tools/lab/orbit_node.py --directory artifacts/yard init --workshop
python tools/lab/orbit_node.py --directory artifacts/yard run
~~~

输入以下命令，每行独立执行。

~~~text
inventory
craft hull-01
switch
finish hull-01
install hull-01 7
inventory
history
map
quit
~~~

初始库存为三份合金。craft 预留三份，finish 生成一块可安装舱板，install 从库存移除该物品并登记在指定舱室。最后 inventory 中 available 和 reserved 都为零，stock 为空，installed 将 hull-01 映射到 7。再次执行 run 后可查到相同结果。map 返回 JSON 结构数据。安装改变舱室记录，不增删走廊。

舱板名称由 1 至 48 个小写英文字母、数字或连字符组成。舱室编号从零开始。重复相同操作返回原始 position、当前库存和 duplicate=true。将同一舱板改装到另一间舱室会被拒绝。不同操作共用历史位置，后续 remove 命令应从最新 cursor 读取改建条数。回执不确定时先读 history 和 inventory，再用相同名称、动作与舱室重试。

配置 orbit-workshop/1 的布局与相同参数的基础甲板相同，基线摘要独立。沿用基础走廊记录。新增记录为 [序号,动作,舱板名,目标,摘要]，未安装时目标字段使用字符串 "-"，安装时为整数。摘要使用 H([配置名,动作,前序摘要,序号,舱板名,目标])。每个成员按顺序重放工坊事务，整体通过后才接受历史页。房间越界、未完工、材料不足、重复安装都会阻止相应状态变化。

每个甲板有独立实验库存，复用个人工坊的预留与结算规则。已存在的个人工坊和默认甲板不自动导入物品。限一个本地主体、固定配方、三份初始合金，工坊动作与走廊改建合计最多 128 条。原 Node.js 复算器仅处理基础 orbit-grid/1。可用 `python conformance/orbit/check_orbit_workshop.py` 复核。

## 舱板拆装与回收

在新目录选择 orbit-workshop/2。原来的 --workshop 仍使用第一版，旧目录不会自动转换。两种初始化选项互斥。

~~~powershell
python tools/lab/orbit_node.py --directory artifacts/refit init --lifecycle
python tools/lab/orbit_node.py --directory artifacts/refit run
~~~

下面的例子以全新默认甲板为起点。末尾数字取自 inventory 返回的 versions 中该舱板的值。该值是最近一次改变这块板的记录序号。其他舱室或走廊的操作不会改变它。

~~~text
craft panel
finish panel
install panel 7 2
uninstall panel 7 3
switch
install panel 7 4
uninstall panel 7 3
inventory
uninstall panel 7 5
install panel 9 6
uninstall panel 9 7
recycle panel 8
craft next
finish next
recycle panel 8
inventory
quit
~~~

第一次查看库存时，panel 在 7 号舱，版本为 5。再次提交版本 3 的拆卸请求只返回操作位置 4 与当前库存。第二次查看时，next 在库存中，panel 在已回收列表中，合金为零。再次提交相同回收请求返回原始位置 9 和当前库存，材料不会再次增加。

| 命令 | 生效条件 |
| --- | --- |
| install PANEL ROOM VERSION | 版本匹配，舱板在库且舱室空闲 |
| uninstall PANEL ROOM VERSION | 版本匹配，舱板正在该舱室使用 |
| recycle PANEL VERSION | 版本匹配且舱板在库。当前示例全额返还三份合金，并永久保留原编号的回收记录 |

创建新的舱板必须使用新编号。库存账按三份合金等于一块舱板计算，预留、库存与安装互斥。原版本已成功的相同请求只返回旧操作位置和最新状态。相同动作与版本更换目标舱室会被拒绝。

新版仍使用五字段工坊记录。安装与拆卸的目标字段为 [舱室编号,上一次变化序号]，回收为 ["-",上一次变化序号]，制作和完工沿用 "-"。摘要包含新版配置名和完整目标字段。成员逐条验证摘要，再按历史顺序重建库存并验证每次状态转换，整页通过后才替换当前状态。仍受每份甲板 128 条历史记录限制。

在项目根目录运行 `python conformance/orbit/check_panel_lifecycle.py` 复核集群和重放行为。
