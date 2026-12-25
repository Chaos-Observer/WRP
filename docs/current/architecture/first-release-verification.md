# 双仓源码与分发包验收

一次核对要回答三个不同的问题。源码结构是否一致，目录里的文件是否自洽，以及这些文件声明的提交是否就是待分发的源码。通过前两项仍可能拿到旧版原生客户端。

## 复核现有目录

在 WRP 根目录用 Python 3.11 以上版本和项目测试依赖运行。脚本始终使用当前 Python 解释器。门户与包可以放在任意目录。

```powershell
python -m pip install ".[test]"
python tools/verify_first_release.py --platform ../WRP-Platform --release ../WRP-Pilot-Release
```

- 无参数时仅检查 WRP 的文档链接、架构、模块、标准和验收矩阵。未提供的可选输入单独显示 `SKIP`。
- `--platform` 检查门户的页面声明、四个世界和工作台入口。浏览器交互由门户测试验证。
- `--release` 接受一个版本目录或父目录。父目录按 alpha 数字选择最新版本，最新版本不完整时直接失败。要复核指定版本，请直接传它的目录。
- [受控目录检查器](../../../tools/release/controlled.py) 仅支持 `wrp-controlled-preview/3`。它核对全部外层文件、`verification.json`、`SHA256SUMS.txt` 及四份 ZIP 内部清单，逐个核实 Windows x64、Linux x64 和 Linux ARM64 的程序、目标、版本和 Rust 来源。整个过程不解压或运行包内程序。

## 分发前核对来源

```powershell
python tools/verify_first_release.py --platform ../WRP-Platform --release ../WRP-Pilot-Release --require-current
```

严格模式要求两个 Git 工作区均干净，原生包和 Web 版本与门户版本一致，三个原生目标的提交和网站声明的 WRP 提交均等于当前 WRP HEAD，门户提交也必须对应。仅靠重写外层记录无法满足内部来源核对。

本地混合版目录的 Web 为 alpha.13，原生包为 alpha.11。它可以通过历史内容核对，必须被严格模式拒绝。GitHub 的[整套组合包](../../../tools/release/catalog.py)有独立的归档格式和验收流程，不能把它的三机记录转给这个本地目录。

**摘要只验证内容一致性。** 同目录校验文件和未签名的提交声明无法独立证明发布者身份、构建可复现性或运行行为。请按[发布流程](../release-design/artifact-procedure.md)保留外部来源、签名、回滚、运行、网络及独立运营者证据。

## 运行验证

```powershell
cargo +1.89.0 check --workspace --all-targets --locked
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --all-targets --locked
python -m pytest -q
python tools/verify.py --jobs 1
```

Windows 遇到页文件或 LLVM 内存不足时，可在当前 PowerShell 会话先运行以下命令。它们只调整构建并发、调试符号和增量缓存，保留所有目标和测试断言。

```powershell
$env:CARGO_BUILD_JOBS = '1'
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_PROFILE_DEV_DEBUG = '0'
$env:CARGO_PROFILE_TEST_DEBUG = '0'
```

在门户仓库运行 `pnpm check`、`pnpm test:browser`、`pnpm test:browser:production`、`pnpm verify:trial` 和 `pnpm verify:suite`。原生程序需要由同一份 WRP 源码构建。保留门户退出后由原生客户端继续操作的证据。回环、私网三机、公网与独立运营者的范围分别见[验收说明](../acceptance.md)。
