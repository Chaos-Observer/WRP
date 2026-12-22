# 断线续接与平台读取实测

[规约](../../v0.6/subscription.md) · [状态存储](../../../wrp/subscription.py) · [传输适配](../../../conformance/subscription_wire.py) · 复核包（本地 `artifacts/subscription/wrp-recovery-v0.6-lab.zip`） · 平台复核（本地 `artifacts/subscription/platform.log`）

上一轮只读页面从完整证据一次性生成。此次实验让平台记住最后一份已核验证书。断线后请求缺少的条目和新多数签名，校验完成后在 SQLite 事务中替换证书。旧证书的本地前缀始终参与复核。

## 接管过程

1. 在本机创建三个独立见证库。第一任期见证 0、1 接纳玩家请求，观察者得到 ADMITTED。
2. 写入者只向见证 0 追加另一条请求，因缺少多数而停写。观察者无法拉取该未确认内容，已保存的证书保持不变。
3. 第二任期见证 1、2 接管，保留玩家请求。平台重开数据库后收到空增量和新任期证明。此时历史根不变，任期仍从 1 更新到 2。
4. 新写入者接纳第二条请求并封帧。观察者补取两条日志，看到玩家获得物品、另一位申请者收到已领取回执。再次拉取不触发重复更新。

## 验证范围

- [Python 实验](../../../conformance/scenarios/check_subscription.py)从空位置或任一较早证书出发，覆盖十份证书间全部 55 组前向组合。[Node.js](../../../conformance/node/audit_subscription.mjs)独立检查位置与签名，重建证书并逐字节比对。共传输 55097 字节响应体，逐次发送整份证书需 67258 字节。该固定轨迹减少约 18.1% 的响应体字节，不计请求、TLS、重连和存储开销，短历史可能增加开销。
- 六个读取者竞争更新同一数据库，只有一次推进。验证重复页、过时游标、缺项、乱序、重复投票、错误组、错误版本和损坏缓存。
- 平台侧独立实验用三机历史材料作为输入。本机 IPv6 回环和双向 TLS 1.3 下逐份恢复十个 Web 快照，核对十次重复响应、两次重开数据库、错误证书摘要和过旧来源。页面仍是离线版本，本轮没有新增公网或跨物理机传输证据。
- 后续的[本机观察实验](observation-review.md)已覆盖网关时效与断线展示。跨段历史、配置换组、外部防回退和可验证的新鲜度仍待完成。

## 复测记录

首次回归（本地 `artifacts/subscription/regression.log`）中工坊子进程读取源码时报告空字节。原文件再次读取未发现空字节，未修改工坊实现，连续三次独立复测（本地 `artifacts/subscription/workshop-repeat.log`）通过。原因未定位，保留首次失败记录。完整复测日志（本地 `artifacts/subscription/regression-repeat.log`） · 解压离线复核（本地 `artifacts/subscription/offline.log`） · wheel 检查（本地 `artifacts/subscription/wheel.log`） · 两次构建摘要（本地 `artifacts/subscription/build.log`）
