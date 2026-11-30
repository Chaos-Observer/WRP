//! wrp-cli — Phase 0 验收入口。
//! vector 输出固定向量供跨机器 diff；replay 自检；tamper 演示篡改定位。

use std::process::ExitCode;
use wrp_kernel::{InputPayload, State};
use wrp_log::{EventLog, ReplayError};
use wrp_spec::{hex, GenesisSpec};

fn vector() {
    let (log, state, _kernel) = EventLog::demo_scenario();
    println!("GENESIS_ID={}", hex(&log.genesis_id));
    for (tick, h) in &log.tick_commitments {
        println!("TICK_{}={}", tick, hex(h));
    }
    println!("FINAL_STATE={}", hex(&state.hash()));
    println!("EVENT_ROOT={}", hex(&log.event_root()));
    let spec = GenesisSpec::demo();
    println!("SPEC_ID={}", hex(&spec.id()));
}

fn replay() -> ExitCode {
    let (log, state, kernel) = EventLog::demo_scenario();
    match log.replay(&kernel, &State::empty(), 3) {
        Ok(rebuilt) => {
            if rebuilt.hash() != state.hash() {
                eprintln!("REPLAY_FAIL: final hash mismatch");
                return ExitCode::FAILURE;
            }
            println!("REPLAY_OK final={}", hex(&state.hash()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("REPLAY_FAIL: {:?}", e);
            ExitCode::FAILURE
        }
    }
}

fn tamper() -> ExitCode {
    let (mut log, _state, kernel) = EventLog::demo_scenario();
    let target = log.events.iter_mut().find(|e| e.tick == 2).expect("tick 2 event");
    // 把 Spawn 的 hp 从 100 改成 999：payload 仍合法，因此差异必然来自状态哈希而不是非法输入。
    target.payload = InputPayload::Spawn {
        entity_id: 2,
        x: wrp_spec::Fixed64::ZERO,
        y: wrp_spec::Fixed64::ZERO,
        hp: 999,
    }
    .canonical_bytes();

    match log.replay(&kernel, &State::empty(), 3) {
        Err(ReplayError::Diverged { tick, .. }) => {
            println!("TAMPER_DETECTED tick={}", tick);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("TAMPER_NOT_DETECTED: {:?}", other);
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("vector") => {
            vector();
            ExitCode::SUCCESS
        }
        Some("replay") => replay(),
        Some("tamper") => tamper(),
        _ => {
            eprintln!("usage: wrp-cli <vector|replay|tamper>");
            ExitCode::FAILURE
        }
    }
}
