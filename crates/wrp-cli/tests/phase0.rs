//! Phase 0 产品级验收：T-01 双进程回放 / T-02 篡改定位 / T-03 编码向量 / T-04 fuel 耗尽。

use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_wrp-cli"))
}

#[test]
fn t01_vector_is_identical_across_processes() {
    let a = cli().arg("vector").output().expect("spawn cli a");
    let b = cli().arg("vector").output().expect("spawn cli b");
    assert!(a.status.success(), "cli vector failed: {:?}", a);
    assert!(b.status.success(), "cli vector failed: {:?}", b);
    assert_eq!(a.stdout, b.stdout, "two processes must emit identical vectors");

    let text = String::from_utf8(a.stdout).expect("utf8 vector");
    for key in ["GENESIS_ID=", "TICK_1=", "TICK_2=", "TICK_3=", "FINAL_STATE=", "EVENT_ROOT=", "SPEC_ID="] {
        assert!(text.contains(key), "missing vector key: {}", key);
    }
    println!("vector output:\n{}", text);
}

#[test]
fn t02_tamper_is_located_to_tick_2() {
    let out = cli().arg("tamper").output().expect("spawn cli tamper");
    assert!(out.status.success(), "tamper check failed: {:?}", out);
    let text = String::from_utf8(out.stdout).expect("utf8");
    assert!(text.contains("TAMPER_DETECTED tick=2"), "unexpected output: {}", text);
}

#[test]
fn t03_canonical_vector_is_pinned() {
    // 固定向量值由 Phase 0 首次运行生成后固化；改动编码必须显式更新本测试。
    let out = cli().arg("vector").output().expect("spawn cli vector");
    let text = String::from_utf8(out.stdout).expect("utf8");
    let get = |key: &str| -> String {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .expect("missing key")
            .to_string()
    };

    // 固定向量：2026-11-30 首次运行固化。编码变更必须显式更新这里并重审历史兼容性。
    const SPEC_ID: &str = "07af417dc86899ebc8afe78aec736fdc9938cbf474676367e8faf79879038059";
    const FINAL_STATE: &str = "8e255c01b180b710a4a075719da3124fa4151821d4d0ac91d8e316c80d5dad1c";

    let spec_id = get("SPEC_ID=");
    let final_state = get("FINAL_STATE=");
    println!("SPEC_ID={}\nFINAL_STATE={}", spec_id, final_state);
    if SPEC_ID.starts_with("PINNED_") || FINAL_STATE.starts_with("PINNED_") {
        eprintln!("NOTE: 固定向量尚未固化，先用上述输出填入常量");
        return;
    }
    assert_eq!(spec_id, SPEC_ID);
    assert_eq!(final_state, FINAL_STATE);
}

#[test]
fn t04_fuel_exhaustion_does_not_panic() {
    use wrp_kernel::{InputPayload, KernelError, ReferenceKernel, RuleKernel, SignedInput, State};

    let kernel = ReferenceKernel::new([1; 32], 1);
    let inputs = vec![SignedInput {
        actor: [2; 32],
        seq_no: 1,
        payload: InputPayload::Spawn {
            entity_id: 1,
            x: wrp_spec::Fixed64::ZERO,
            y: wrp_spec::Fixed64::ZERO,
            hp: 1,
        },
    }];
    let result = kernel.step(&State::empty(), &inputs, 1);
    assert!(matches!(result, Err(KernelError::FuelExhausted { .. })));
}
