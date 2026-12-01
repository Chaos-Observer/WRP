//! wrp-cli — Phase 0/1 验收入口。
//!
//! 每个子命令都对应一条可外部复核的断言：
//! - `vector`     跨进程向量一致（T-01/T-03）
//! - `replay`     删光状态后从事件重建（T-05）
//! - `tamper`     篡改定位到具体 tick（T-02）
//! - `wasm`       两个内核实现同一输入的根一致（T-08）
//! - `checkpoint` 检查点序列化 + 续跑（T-06）
//! - `proof`      每个实体都能出具包含证明（T-09）
//! - `split`      分裂后合并还原同一状态根（T-07）
//! - `net`        topic 预算与带宽模型（T-12）

use std::collections::BTreeSet;
use std::process::ExitCode;
use wrp_kernel::{Entity, InputPayload, ReferenceKernel, RuleKernel, State};
use wrp_log::{EventLog, ReplayError};
use wrp_net::{plan_topics, BandwidthModel, TopicLevel};
use wrp_region::{merge_states, plan_split, split_states};
use wrp_spec::{hex, Checkpoint, Fixed64, GenesisSpec, RegionId};

fn vector() {
    let (log, state, _kernel) = EventLog::demo_scenario();
    println!("GENESIS_ID={}", hex(&log.genesis_id));
    for (tick, h) in &log.tick_commitments {
        println!("TICK_{}={}", tick, hex(h));
    }
    println!("FINAL_STATE={}", hex(&state.root()));
    println!("EVENT_ROOT={}", hex(&log.event_root()));
    println!("SPEC_ID={}", hex(&GenesisSpec::demo().id()));
    match wrp_kernel::wasm_kernel::WasmKernel::new(log.genesis_id, 50_000_000) {
        Ok(k) => println!("RULES_HASH={}", hex(&k.rules_hash())),
        Err(e) => println!("RULES_HASH=unavailable({})", e),
    }
}

fn replay() -> ExitCode {
    let (log, state, kernel) = EventLog::demo_scenario();
    match log.replay(&kernel, &State::empty(), 3) {
        Ok(rebuilt) => {
            if rebuilt.root() != state.root() {
                eprintln!("REPLAY_FAIL: final root mismatch");
                return ExitCode::FAILURE;
            }
            println!("REPLAY_OK final={}", hex(&state.root()));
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
    // 把 Spawn 的 hp 从 100 改成 999：payload 仍合法，因此差异必然来自状态根。
    target.payload = InputPayload::Spawn {
        entity_id: 2,
        x: Fixed64::ZERO,
        y: Fixed64::ZERO,
        hp: 999,
    }
    .canonical_bytes();
    target.event_id = target.compute_id();

    match log.replay(&kernel, &State::empty(), 3) {
        Err(ReplayError::Diverged { tick, .. }) | Err(ReplayError::BrokenChain { tick, .. }) => {
            println!("TAMPER_DETECTED tick={}", tick);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("TAMPER_NOT_DETECTED: {:?}", other);
            ExitCode::FAILURE
        }
    }
}

fn wasm() -> ExitCode {
    let (genesis, batches) = EventLog::demo_inputs();
    let reference = ReferenceKernel::new(genesis, 1_000_000);
    let wasm_kernel = match wrp_kernel::wasm_kernel::WasmKernel::new(genesis, 50_000_000) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("WASM_INIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let mut ref_state = State::empty();
    let mut wasm_state = State::empty();
    for (tick, inputs) in &batches {
        ref_state = reference.step(&ref_state, inputs, *tick).unwrap().0;
        wasm_state = wasm_kernel.step(&wasm_state, inputs, *tick).unwrap().0;
    }

    println!("REF_ROOT={}", hex(&ref_state.root()));
    println!("WASM_ROOT={}", hex(&wasm_state.root()));
    if ref_state.root() == wasm_state.root() {
        println!("AB_CONSISTENT");
        ExitCode::SUCCESS
    } else {
        eprintln!("AB_DIVERGED");
        ExitCode::FAILURE
    }
}

fn checkpoint() -> ExitCode {
    let (log, state, kernel) = EventLog::demo_scenario();
    let cp = log.checkpoint(&state, [0u8; 32]);
    let bytes = cp.canonical_bytes();
    println!("CHECKPOINT_BYTES={}", bytes.len());

    let decoded = match Checkpoint::from_bytes(&bytes) {
        Some(c) => c,
        None => {
            eprintln!("CHECKPOINT_DECODE_FAIL");
            return ExitCode::FAILURE;
        }
    };
    println!("CHECKPOINT_HEIGHT={}", decoded.height);
    println!("CHECKPOINT_STATE_ROOT={}", hex(&decoded.state_root));
    println!("CHECKPOINT_HASH={}", hex(&decoded.hash()));

    match log.replay_from_checkpoint(&kernel, &decoded, &state, 3) {
        Ok(resumed) => {
            println!("RESUMED_ROOT={}", hex(&resumed.root()));
            if resumed.root() != state.root() {
                eprintln!("CHECKPOINT_RESUME_MISMATCH");
                return ExitCode::FAILURE;
            }
            println!("CHECKPOINT_OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("CHECKPOINT_RESUME_FAIL: {:?}", e);
            ExitCode::FAILURE
        }
    }
}

fn proof() -> ExitCode {
    let (_, state, _) = EventLog::demo_scenario();
    let root = state.root();
    let mut verified = 0usize;
    for id in state.entities.keys() {
        match state.prove(*id) {
            Some(p) if p.verify(root) => verified += 1,
            _ => {
                eprintln!("PROOF_FAIL entity={}", id);
                return ExitCode::FAILURE;
            }
        }
    }
    println!("STATE_ROOT={}", hex(&root));
    println!("PROOF_VERIFIED={}/{}", verified, state.len());

    // 反例：篡改实体后必须失败
    let mut forged = state.prove(*state.entities.keys().next().unwrap()).unwrap();
    forged.entity.hp = -1;
    println!("FORGED_REJECTED={}", !forged.verify(root));
    if forged.verify(root) {
        eprintln!("PROOF_ACCEPTS_FORGERY");
        return ExitCode::FAILURE;
    }
    println!("PROOF_OK");
    ExitCode::SUCCESS
}

/// 构造一个铺开的确定性状态，用于分裂/合并验证。
fn spread_state(n: u64) -> State {
    let mut state = State::empty();
    for i in 0..n {
        let x = (i % 10) as i64 * 10;
        let y = (i / 10) as i64 * 10;
        state.entities.insert(
            i + 1,
            Entity {
                id: i + 1,
                x: Fixed64(x << 32),
                y: Fixed64(y << 32),
                hp: 100,
            },
        );
    }
    state
}

fn split() -> ExitCode {
    let state = spread_state(100);
    let original = state.root();

    let plan = match plan_split(&state, wrp_region::Axis::X, Fixed64(5i64 << 32)) {
        Some(p) => p,
        None => {
            eprintln!("SPLIT_PLAN_FAIL");
            return ExitCode::FAILURE;
        }
    };
    let (low, high) = split_states(&state, &plan);
    let merged = match merge_states(&low, &high) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("SPLIT_MERGE_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    println!("ORIGINAL_ROOT={}", hex(&original));
    println!("LOW_ENTITIES={}", low.len());
    println!("HIGH_ENTITIES={}", high.len());
    println!("MIRRORED={}", plan.mirrored_ids.len());
    println!("MERGED_ROOT={}", hex(&merged.root()));

    if merged.root() != original {
        eprintln!("SPLIT_MERGE_DIVERGED");
        return ExitCode::FAILURE;
    }
    println!("SPLIT_OK");
    ExitCode::SUCCESS
}

fn net() -> ExitCode {
    let regions: BTreeSet<RegionId> = (0..30i64)
        .flat_map(|cx| (0..30i64).map(move |cy| ((cx as u64) << 32) | (cy as u64)))
        .collect();
    let plan = plan_topics(&regions, 100);
    let level = match plan.level {
        TopicLevel::Region => "region",
        TopicLevel::SuperRegion => "super_region",
    };
    println!("REGIONS={}", regions.len());
    println!("TOPICS={}", plan.topics.len());
    println!("TOPIC_LEVEL={}", level);
    println!("DOWNGRADED={}", plan.downgraded);

    let model = BandwidthModel::default();
    println!("PER_PLAYER_BPS={}", model.per_player_outbound());
    println!("REGION_100_PLAYERS_BPS={}", model.region_outbound(100));
    println!(
        "REGION_100_PLAYERS_KBPS={}",
        BandwidthModel::kbps(model.region_outbound(100))
    );

    if plan.topics.len() > 100 {
        eprintln!("TOPIC_BUDGET_EXCEEDED");
        return ExitCode::FAILURE;
    }
    println!("NET_OK");
    ExitCode::SUCCESS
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
        Some("wasm") => wasm(),
        Some("checkpoint") => checkpoint(),
        Some("proof") => proof(),
        Some("split") => split(),
        Some("net") => net(),
        _ => {
            eprintln!(
                "usage: wrp-cli <vector|replay|tamper|wasm|checkpoint|proof|split|net>"
            );
            ExitCode::FAILURE
        }
    }
}
