# 从三机证书到只读 Web 回放

离线页面包（本地 `artifacts/web-replay/wrp-replay.zip`） · 桌面截图（本地 `artifacts/web-replay/1440.png`） · 手机尺寸截图（本地 `artifacts/web-replay/390.png`） · 复核日志（本地 `artifacts/web-replay/checks.log`）

解压后打开 web/index.html。固定数据来自 [F2 三机证据](ingress-review.md)。第 3 步有三条已接纳的请求、两份额度和尚未分配的三件物品。第 4 步只消耗一份额度。第 7 步撤权与物品分配同帧裁决。第 8 步任期变化，历史根保持不变。最后一帧玩家同时命中，归属保留。

## 投影契约 wrp.f2.projection/1

[导出工具](../../../tools/project_ingress.py)读取固定证据与单独提供的最终历史根。每个 snapshots 元素对应一份证书。term 与操作 id 是十进制字符串，避免浏览器舍入。entries 为日志长度，closed 为已封闭帧数，signers 是本证书的见证席位。owners 中 -1 表示无主。operations 的 ADMITTED 只表示已接纳，其他取值为 F1 已裁决结果。报告仅用于比对，状态全部来自签名历史重放。

~~~text
python conformance/scenarios/check_projection.py
python tools/project_ingress.py artifacts/ingress/certificates.json 604186e68dc801ef8baa34d3c9d12970c90ba2c8fa46bb13fe0cb7c3721250aa
~~~

导出器验证给定历史的前缀关系、任期进展、各份多数签名、业务规则和最终历史根。单独的历史根不承诺任期切换材料和证书列表的完整性。平台构建另固定原始文件摘要并运行 Node.js 固定场景检查。页面无需联网。当前证据无法证明实时状态、跨世界统一身份或公网可达性。

[F2-R1 续接](subscription-review.md)覆盖同根换主、缺页补取和失去多数时的平台读取行为。浏览器实时订阅仍待接入。长期账户、委托和物品跨域交接需要各自的授权证明。
