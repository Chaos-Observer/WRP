//! T-33 外部接入验收。
//!
//! 判据不是「代码能编过」，而是：
//!
//! 1. 本 crate 只依赖 `wrp-sdk`（结构证据见 `Cargo.toml`，只有一个依赖）；
//! 2. 两个**独立进程**跑出逐字节相同的输出（对应 T-01 的确定性要求）；
//! 3. 只凭日志重放、以及只凭检查点恢复，都能重建同一状态（对应 T-02）；
//! 4. 这个世界的规则真的在跑，不是「全都空转所以当然一致」。

use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_settlement"))
}

fn field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|s| s.trim().to_string())
}

fn require(text: &str, key: &str) -> String {
    field(text, key).unwrap_or_else(|| panic!("missing key {}\n{}", key, text))
}

#[test]
fn t33_an_external_world_passes_determinism_and_replay() {
    let out = binary().output().expect("spawn settlement");
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("utf8");

    assert_eq!(require(&text, "WORLD="), "settlement", "{}", text);
    assert_eq!(require(&text, "RUNS="), "2", "{}", text);
    assert_eq!(require(&text, "INPUTS="), "6", "{}", text);

    // 两条独立构造的运行必须一致（状态根 + 事件根都要比：
    // 只比状态根会漏掉「状态相同但历史不同」的分叉）
    assert_eq!(require(&text, "RUNS_AGREE="), "true", "{}", text);
    assert_eq!(require(&text, "HISTORY_AGREES="), "true", "{}", text);
    assert_eq!(require(&text, "REPLAY_AGREES="), "true", "{}", text);
    assert_eq!(require(&text, "RESTORE_AGREES="), "true", "{}", text);
    assert!(text.contains("SETTLEMENT_OK"), "{}", text);

    let genesis = require(&text, "GENESIS_ID=");
    assert_eq!(genesis.len(), 64, "创世 ID 必须是 32 字节十六进制：{}", genesis);
}

#[test]
fn t33_two_processes_produce_byte_identical_output() {
    let a = binary().output().expect("spawn a");
    let b = binary().output().expect("spawn b");
    assert!(a.status.success() && b.status.success());
    assert_eq!(
        a.stdout, b.stdout,
        "外部世界的固定向量必须跨进程逐字节一致，否则「同一个世界」无从谈起"
    );
}

#[test]
fn t33_the_sample_rules_actually_run() {
    use wrp_example_settlement::{definition, script, SettlementKernel};
    use wrp_sdk::{SequencerConfig, World};

    let def = definition();
    let genesis = def.genesis().expect("genesis");
    let mut world =
        World::start(def, SettlementKernel::factory(&genesis), SequencerConfig::default())
            .expect("start");
    script().run(&mut world).expect("run script");

    // 手算的期望（规则见 lib.rs）：
    // 轮 1: 1、2 相邻互相竞争各 -1 → 9/9；3 孤立 +1 → 6
    // 轮 2: 1 迁走（-1 人口）→ 8，三个都不再拥挤 → 9/10/7
    // 轮 3: 2 受 3 点伤害 10→7，再生长 → 8；1→10，3→8
    // 轮 4: 3 被打到 0 消失；1→11，2→9
    // 注意轮 3：受伤与生长在**同一个 tick** 内都发生（先输入、后生长），
    // 漏掉这一点会把 2 号算成 8 —— 我第一版就是这么算错的。
    let state = world.state();
    assert_eq!(state.len(), 2, "3 号聚落应已消失，实际 {:?}", state.entities.keys());
    assert_eq!(state.entities.get(&1).map(|e| e.hp), Some(11));
    assert_eq!(state.entities.get(&2).map(|e| e.hp), Some(9));

    // 若内核真在跑，状态根不可能等于空状态根
    assert_ne!(world.state_root(), wrp_sdk::State::empty().root());
}

#[test]
fn t33_changing_a_rule_constant_changes_the_world() {
    use wrp_example_settlement::definition;

    let base = definition().genesis_id().expect("genesis");
    let other = definition()
        .with_constants(b"settlement/v1;pop_max=99")
        .genesis_id()
        .expect("genesis");
    assert_ne!(base, other, "常量改了却同一个创世，等于两个世界可以互相冒充");
}
