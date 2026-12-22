# W1 与 O1 三机投票实测

证书记录（本地 `artifacts/live-votes/certificates.json`） · [三机驱动](../../../conformance/ssh_live_votes.py) · [独立核验](../../../conformance/node/audit_live_votes.mjs)

每次运行生成新的见证密钥和空白 SQLite 日志。三个见证分别在本机和两台 Linux 设备执行。见证在签署前验证代理签名并重放业务，写入者须取得至少两份不同见证的投票。写入者角色和调度均在本机，由两个不同密钥交替承担。远端使用固定主机指纹的私有 IPv4 SSH 通道。测试目录已清理。

| 任期 | 投票成员 | 验证过程 | 可确认余额 |
| --- | --- | --- | ---: |
| 1 | 本机、甲 | 扣 24。再扣 8 时两份回复丢失，甲写入后进程强制退出 | 76，第二笔待核对 |
| 2 | 甲、乙 | 恢复第二笔，拒绝过期写入，重复请求、冲突金额和超额请求均未扣款。仅乙写入的尾项无法取得多数 | 68 |
| 3 | 本机、甲 | 从多数历史接管，重新提交第四项，扣 6 | 62 |
| 4 | 本机、甲、乙 | 三方接受同一历史，重试第四项后再次共同签名 | 62 |

在仓库根运行以下命令核对本次三机证书。最后一个参数是实测时记录的终态根。重新运行会生成新配置和新根。

~~~text
node conformance/node/audit_live_votes.mjs artifacts/live-votes/certificates.json 4af1ffd1bba22f45d052762419bbf25b618ca4c0ac8545ac61e39c437f880385
python conformance/check_live_votes.py
python conformance/ssh_live_votes.py artifacts/live-votes/wrp-recovery-v0.6-lab.zip user@hostA SHA256:pinA user@hostB SHA256:pinB output.json
~~~

Node.js 检查已保存的十份多数证书、历史前缀、业务签名和余额。丢失的回复和未获多数的请求由场景脚本断言，无法从终态证书单独证明。固定成员和诚实写入者是 W1 实验前提。任期由脚本指定，故障注入针对见证进程和回复。自动选主、整机断电、公网 QUIC 和动态成员更替需要独立验证。复核包为三机实测时上传的源包，外部 Node.js 审计器单独提供。
