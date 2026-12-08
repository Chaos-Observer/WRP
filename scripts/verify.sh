#!/usr/bin/env bash
# WRP 交付验证：一条命令跑完所有「可外部复核」的断言。
#
# 为什么需要它：README 里列了 27 条命令，但没有定义「哪条算通过」。
# 一个只看 `cargo run` 退出码的人，无法区分「真的验证了」和「打印了几行字就退出」。
#
# 判据（两条都要过）：
#   1. 退出码为 0；
#   2. 输出里出现该命令的**成功标记**（如 `SPLIT_OK`）。
# 只查退出码不够：一个忘了写断言、直接 `return SUCCESS` 的命令同样返回 0。
#
# 不做的事：
#   - 不检查耗时（墙钟在 CI 上不可靠）；
#   - 不检查 `flood` / `metrics` 的计数值（按设计含时序抖动），它们各自的验收测试守着呢。

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

# 目标目录必须尊重 CARGO_TARGET_DIR：干净克隆 / CI 常把它指到别处，
# 写死成 $ROOT/target 会让脚本在那边找不到二进制——实测踩过，30 项全红。
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="$TARGET_DIR/debug/wrp-cli"
SETTLEMENT="$TARGET_DIR/debug/settlement"   # 包名 wrp-example-settlement，二进制名 settlement

pass=0
fail=0
failed_names=()

say() { printf '%s\n' "$*"; }

# 跑一条命令，要求退出码 0 且输出含成功标记。
check() {
    local name="$1"
    local marker="$2"
    shift 2
    local out
    out="$("$@" 2>&1)"
    local code=$?
    if [ "$code" -ne 0 ]; then
        say "FAIL  $name  (exit $code)"
        printf '%s\n' "$out" | tail -5 | sed 's/^/        /'
        fail=$((fail + 1))
        failed_names+=("$name")
        return 1
    fi
    if ! printf '%s' "$out" | grep -q -- "$marker"; then
        say "FAIL  $name  (缺少标记 '$marker')"
        printf '%s\n' "$out" | tail -5 | sed 's/^/        /'
        fail=$((fail + 1))
        failed_names+=("$name")
        return 1
    fi
    say "ok    $name"
    pass=$((pass + 1))
}

say "== 1/3 构建 =="
if ! cargo build --workspace -q; then
    say "BUILD FAILED"
    exit 1
fi
say "ok    build"

say ""
say "== 2/3 测试（单元 + 验收 + 文档结构）=="
# 测试失败会返回非零；这一层不需要额外标记。
if cargo test --workspace -q > /tmp/wrp-test.log 2>&1; then
    say "ok    cargo test --workspace"
    pass=$((pass + 1))
else
    say "FAIL  cargo test --workspace（详见 /tmp/wrp-test.log）"
    tail -20 /tmp/wrp-test.log | sed 's/^/        /'
    fail=$((fail + 1))
    failed_names+=("tests")
fi

say ""
say "== 3/3 逐条断言 =="

# 名称 | 成功标记 | 命令参数...
while IFS='|' read -r name marker arg; do
    [ -z "$name" ] && continue
    check "$name" "$marker" "$BIN" "$arg"
done <<'CASES'
vector|RULES_HASH=|vector
replay|REPLAY_OK|replay
tamper|TAMPER_DETECTED|tamper
wasm|AB_CONSISTENT|wasm
checkpoint|CHECKPOINT_OK|checkpoint
proof|PROOF_OK|proof
split|SPLIT_OK|split
net|NET_OK|net
seq|SEQ_OK|seq
world|WORLD_OK|world
recover|RECOVER_OK|recover
root|ROOT_OK|root
threshold|THRESHOLD_OK|threshold
cluster|CLUSTER_OK|cluster
dkg|DKG_OK|dkg
worldroot|WORLDROOT_OK|worldroot
thresholdcp|THRESHOLDCP_OK|thresholdcp
challenge|CHALLENGE_OK|challenge
watch|WATCH_OK|watch
da|DA_OK|da
flood|FLOOD_OK|flood
slash|SLASH_OK|slash
hotregion|HOTREGION_OK|hotregion
coalesce|COALESCE_OK|coalesce
delegate|DELEGATE_OK|delegate
refresh|REFRESH_OK|refresh
metrics|METRICS_OK|metrics
CASES

check "settlement" "SETTLEMENT_OK" "$SETTLEMENT"

say ""
say "== 固定向量 =="
# README 是向量的**唯一来源**：脚本去读它，而不是自己另存一份常量。
# 两边不一致时，说明代码改了编码却没更新文档——那正是最该被发现的情况。
VECTORS="$("$BIN" vector)"
mismatch=0
for key in SPEC_ID FINAL_STATE EVENT_ROOT RULES_HASH; do
    expected="$(grep -E "^${key}[[:space:]]*=" README.md | head -1 | sed -E "s/^${key}[[:space:]]*=[[:space:]]*//" | tr -d '[:space:]')"
    actual="$(printf '%s' "$VECTORS" | grep -E "^${key}=" | head -1 | cut -d= -f2)"
    if [ -z "$expected" ]; then
        say "FAIL  固定向量 $key：README 里找不到记录"
        mismatch=1
        continue
    fi
    if [ "$expected" != "$actual" ]; then
        say "FAIL  固定向量 $key：README=${expected}  二进制=${actual}"
        mismatch=1
    else
        say "ok    $key"
    fi
done
if [ "$mismatch" -eq 0 ]; then
    pass=$((pass + 1))
else
    fail=$((fail + 1))
    failed_names+=("fixed-vectors")
fi

say ""
say "----------------------------------------"
say "通过 $pass 项，失败 $fail 项"
if [ "$fail" -ne 0 ]; then
    say "失败项：${failed_names[*]}"
    exit 1
fi
say "全部通过"
