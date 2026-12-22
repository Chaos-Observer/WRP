# 区域恢复评审记录 · v0.6 实验

此页保留早期 W1 结果。当前打包命令生成 [W2 评审包](segments-review.md)，下方路径、摘要和脚本数仅对应历史工件。

## 复测入口

项目根目录使用 Python 3.14 与 Node.js 24。依赖见 [wrp_lab/requirements.txt](../../../wrp_lab/requirements.txt)。快速检查与完整回归使用相同的核心向量，数字不相加。

~~~sh
python tools/verify.py --quick
python tools/verify.py
~~~

[打包工具](../../../tools/pack_recovery.py)的旧版按文件清单生成 `artifacts/w1/wrp-recovery-v0.6-lab.zip`。压缩包包含 A1、E1、W1 源码、规约节选、固定测试数据、LICENSE 和 SHA256SUMS。临时密钥、数据库、SSH 驱动器与真实连接参数不在包内。公开固定种子只供复核。

独立解压后在已安装 cryptography 50.0.2、Python 3.14 和 Node.js 24 的目录环境运行 `python verify.py`。包内先检查文件摘要，再执行 7 个脚本。SHA256SUMS 用于发现意外改动。它不提供发布者认证。

## 本轮结果

| 验证 | 结果与边界 |
| --- | --- |
| 全量回归 | 50 个入口通过，包含 Python 场景与 Node.js 复核 |
| 快速检查 | 7 个入口通过，不访问远端 |
| [E1](../../v0.6/escrow.md) | Node.js 独立计算 56 步，三个区域累计预留 32、41、27 |
| [W1](../../v0.6/witness.md) | 四次任期，丢失投票后接管，单票尾部重试，损坏成员被隔离。Node.js 核对 31 组报文、11 份多数证明及 9 条业务历史 |
| [有限模型](../../../conformance/models/check_witness_model.py) | 45315 次状态转移、3022 个终态，错误采用顺序可复现丢失已确认前缀的反例 |
| [双机](../../../conformance/ssh_identity.py) | Ubuntu 见证在撤权落盘后强制退出。Windows 接任者向重启成员和另一名见证恢复。最后两个见证接续完整历史 |
| 安装包 | 重新构建后通过离线安装、源码一致性、CLI 和组件接口校验 |
| 评审包 | 独立临时目录清除 PYTHONPATH 后，清单与 7 个离线入口通过 |

### 工件 SHA-256

- `wrp-recovery-v0.6-lab.zip` 为 `7f4b49901cdcb4631666b7f5391d86d74904ddb9a5e457145caa84cbae0392ae`。
- `wrp_workshop-0.1.0a1-py3-none-any.whl` 为 `82cd376fbc24cd2cd1845bfce16983f298928fe8cb4a4a2828e6c5ea6cbb0635`。此文件保持原实验版本号，位于 artifacts/w1 下。wheel 含 wrp.witness，协议适配器、见证协调端与 E1 投影场景包含于评审包。
- 双机随机密钥运行的最终历史根为 `837dc7869262b3ef9a4461a829f6f25abe0935e508715937448e446717e4fcf6`。换钥后该值会改变。

## 仍须单独验证

W1 只保护实验中 A 区受见证的写入通道。三个见证分布于两台物理机，单独失去承载两个成员的 Windows 主机将失去多数。尚需三个独立物理故障域、动态成员变更、旧见证备份隔离、压缩后恢复、真实时钟、多运行时在线交互和公网 IPv6 路径测试。任何单次通过都不能替代长期故障运行测试。
