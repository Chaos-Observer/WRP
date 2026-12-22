# 沧海环礁区域与恢复记录

`pelagos-atoll/1` 是固定版本的生态调查实例。地图和任务可离线重建。共享应用在静态可信投票组中排序操作，浏览器本地记录只用于体验与重放，不可作为资产、身份或共享操作的确认。

## 内容和预算

输入是规范十进制 u32 种子。地形固定为 33 × 33 个整数厘米高度，按 z 行、x 列排列。中心为 (16,16)。半径平方项叠加步长 8、4、2 的三层格点噪声，整除向零截断，混合乘法按低 32 位回绕。种子在三个字节位置决定西、北、东的观测点距离。中心到各站的直线路径高度至少 65 厘米。该约束保证沿线露出水面，坡度和角色碰撞尚未建模。

[参考生成器](../../../crates/wrp-world/src/pelagos.rs) 冻结坐标、系数和字段顺序。[五组互操作向量](../../../specs/content/pelagos-v1.json) 分别固定场景原始字节摘要与清单摘要。scene.json 使用无 BOM 的紧凑 UTF-8 JSON，依次写入 profile、seed、side、spawn、sites 和 height_cm，无尾随换行。manifest.json 遵守[内容清单规约](../domains/content-manifest-v1.md)。扩展生成规则应使用新 profile，既有记录不得自动套用到新规则。

## 持久变化和多写入者

可信初始化只接受固定种子。每处按 Sample、Restore 各一次推进，任一参与者可接手下一阶段。每条记录包含 seed、actor、operation、site、action、expected_revision。操作键绑定精确请求，重试返回原版本，改变主体或内容拒绝。新请求要求版本等于已接受记录数。冲突方需读回现状重新决定。拒绝不占用版本，最多六条记录。服务宿主必须从认证连接绑定 actor。

复制应用只存种子和有序变化，检查点最多 512 字节。安装时重放历史并要求旧历史是新历史前缀。拒绝截断、尾随、回滚、变更种子和历史分叉。应用没有公开监听器，不能用用户上传的记录替代复制组确认。

## 独立操作

在 WRP 工作区运行以下命令。第一条输出带 manifest、scene_json 字符串及 digest 的 JSON 信封。第二条接受浏览器导出的调查记录或原始意图数组，标准输入最多 8192 字节。种子必须与输入相符。输出可供第三方客户端复核。

```powershell
cargo run --locked -p wrp-node --bin wrp-pelagos -- generate 42
Get-Content -Raw survey.json | cargo run --locked -p wrp-node --bin wrp-pelagos -- replay 42
```

[三副本测试](../../../crates/wrp-replication/src/foundation_cluster_tests.rs) 在一台主机运行三套 IPv6 回环 QUIC 端点和独立 SQLite 库。测试覆盖争用、重试、快照、回滚和重开。跨主机、独立运营者、联机浏览器操作、持续世界扩容和真实生态仿真需要单独验收。
