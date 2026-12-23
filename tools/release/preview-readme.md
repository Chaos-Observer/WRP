# WRP 受控试用版 · Controlled preview

**未签名，仅供小范围验证。** 先通过可信渠道独立核对 ZIP 的 SHA-256，再完整解压到新目录。压缩包内的清单只能检查内容一致性。所有试用账户、资源和密钥均为临时合成数据。请勿输入真实口令、导入资产或将本地端口暴露到公网。

## 开始试用

| 目的 | Windows x64 | Linux x64 / ARM64 |
| --- | --- | --- |
| 测试三副本 | 双击 `Check.cmd` | `./bin/wrp-trial check --report ../feedback.json` |
| 五组服务联动 | 双击 `Suite.cmd` | `./bin/wrp-trial suite` |
| 仅试玩海岸 | 双击 `Play.cmd` | `./bin/wrp-trial play` |
| 仅检查清单 | `powershell -NoProfile -File .\Verify.ps1` | `sha256sum --check SHA256SUMS.txt` |

两种试玩都需要包含 `web/` 的组合包。单独运行原生客户端和副本无需门户。启动后用同一台电脑的两个浏览器标签打开控制台显示的本机地址，分别选择探索者一、探索者二，然后加入共同世界。两个人可以采集资源并建设信标。关闭标签页后，节点在终端中继续运行。按回车停止所有副本并删除本轮临时数据，30 分钟后会话自动结束。启动器意外结束时，副本会随监督管道关闭而退出，清理进程会尝试移除它创建的试用目录。断电或同时强制关闭整组进程仍可能遗留临时目录。

## 五组服务怎样体验

`suite` 在同一台设备上同时启动 15 个 Rust 投票进程。每项任务由三个独立副本维护。若设备负载过高，可先运行单独的 `play`。每位探索者在不同任务中沿用同一合成角色编号，各服务分别认证，不自动转移物品或权限。

- 海岸任务可分头采集，两人距信标均不超过 1.5 米时把样本交给同一人建造。
- 雪山任务按顺序校准仪器，由留在基站的队友汇总。环礁任务使用已登记的合成设备，分工采样和恢复。
- 资产页用各自登记的设备查看「我的持仓」。探索者一发行 10 份实验合金，再转给探索者二 4 份。对方刷新持仓后可预留 1 份，核对可用 3 份、预留 1 份，再释放。第一人应剩 6 份。若回执丢失，先查询原资产操作。资产仅在本轮存在。
- 消息页先由接收方关注发送方，再发送固定的合成测试信封。可创建房间，邀请队友和接受邀请。没有生产级端到端加密，请勿输入真实消息。

在 Windows 上如本机不允许运行脚本，请保留系统策略。在确认包来源及完整性后，可直接在解压目录运行 `.\bin\wrp-trial.exe check --report ..\feedback.json`、`.\bin\wrp-trial.exe play` 或 `.\bin\wrp-trial.exe suite`。原生程序无需安装开发工具。若浏览器无法打开场景，请检查 WebGL 2 支持。若使用已有报告路径，程序会拒绝覆盖。

## 怎样判断结果

- `check` 在一台设备上启动三个独立 Rust 进程，以 QUIC 连接，并使用三个临时数据库。它检查两个写入者竞争、主节点退出、原操作找回、少数派拒绝服务和全组重启。通过时输出 12 个 PASS 以及 `"passed": true`。
- 自动优先尝试 IPv6 回环。可给 `check` 添加 `--ipv4` 或 `--ipv6` 分开测试。该结果只描述本机。三台机器分别通过本机检查仍然是三次本机观察。
- Windows 的 `Check.cmd` 在用户目录中创建名称随机的 `wrp-trial-*.json`，终端会显示位置。命令行仅在指定 `--report` 时落盘。程序不自动上传。可检查 JSON 后，自愿通过双方约定的私有渠道分享该文件。请勿发送密钥、数据库、浏览器会话或未脱敏日志。
- 报告含系统与处理器类型、构建版本、协议、网络地址族、用时、已完成步骤、未完成步骤及清理状态。若 `cleaned` 为 false，应检查本机临时目录。报告没有用户或设备标识、网络地址、消息正文及凭据。

## Scope and compatibility

Verify the outer ZIP SHA-256 with a trusted independent source. Extract to a new folder. Run `bin/wrp-trial check` with an optional new JSON report path. For the combined build, run `bin/wrp-trial suite` for five concurrent local groups or `bin/wrp-trial play` for Helios only, open the printed loopback URL twice, choose different pilots, and join. Press Enter to stop. No Python, Node.js, account registration or inbound Internet connection is required for these trials.

The preview tests one operator, fixed membership and crash faults. It cannot establish Internet reachability, production encryption for messages, Byzantine safety, independent operators, automatic storage migration or global account settlement. Keep versions in separate folders. No persistent data is migrated by the launcher. Stop the current trial before returning to another verified version.

`preview.json` identifies both sources and the binary list. `sbom.spdx.json` covers locked Cargo resolution. Combined builds include `web/sbom.cdx.json` for runtime browser dependencies. WRP code uses Apache-2.0. See LICENSE, NOTICE and the included third-party notices for terms. Additional developer checks are available with Python 3.10+ via `python check_preview.py . --smoke` after independent verification of the archive.
