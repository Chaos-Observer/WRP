//! 外部世界的一致性自检入口。
//!
//! 它不需要框架的任何 CLI 子命令：定义、内核、脚本都在本 crate 内，
//! SDK 只提供 `conformance` 与 `World` 的接线。

use std::process::ExitCode;

use wrp_example_settlement::{definition, script, SettlementKernel};
use wrp_sdk::{conformance, hex, SequencerConfig};

fn main() -> ExitCode {
    let def = definition();
    let report = match conformance(
        &def,
        SettlementKernel::factory,
        SequencerConfig::default(),
        &script(),
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("CONFORMANCE_ERROR: {}", e);
            return ExitCode::FAILURE;
        }
    };

    println!("WORLD={}", report.world);
    println!("RULES={:?}", def.rules());
    println!("GENESIS_ID={}", hex(&report.genesis_id));
    println!("THRESHOLD=2-of-3");
    println!("RUNS={}", report.runs);
    println!("INPUTS={}", report.inputs);
    println!("TICKS={}", report.ticks);
    println!("STATE_RUN_A={}", hex(&report.state_run_a));
    println!("STATE_RUN_B={}", hex(&report.state_run_b));
    println!("EVENT_ROOT_A={}", hex(&report.event_root_run_a));
    println!("EVENT_ROOT_B={}", hex(&report.event_root_run_b));
    println!("REPLAY_STATE={}", hex(&report.replay_state));
    println!("CHECKPOINT_HEIGHT={}", report.checkpoint_height);
    println!("CHECKPOINT_STATE={}", hex(&report.checkpoint_state));
    println!("RESTORED_STATE={}", hex(&report.restored_state));
    println!("RUNS_AGREE={}", report.runs_agree());
    println!("HISTORY_AGREES={}", report.history_agrees());
    println!("REPLAY_AGREES={}", report.replay_agrees());
    println!("RESTORE_AGREES={}", report.restore_agrees());

    if !report.is_ok() {
        eprintln!("CONFORMANCE_FAILED");
        return ExitCode::FAILURE;
    }
    println!("SETTLEMENT_OK");
    ExitCode::SUCCESS
}
