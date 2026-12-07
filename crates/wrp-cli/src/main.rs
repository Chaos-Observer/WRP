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
use wrp_region::{merge_states, plan_split, split_states, RegionPolicy};
use wrp_spec::{hex, Checkpoint, CheckpointProof, Fixed64, GenesisSpec, RegionId};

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
    let regions: BTreeSet<RegionId> = (0..30i32)
        .flat_map(|cx| (0..30i32).filter_map(move |cy| RegionId::cell(cx, cy)))
        .collect();
    let plan = plan_topics(&GenesisSpec::demo().id(), &regions, 100);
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

    // 决策层的结论必须能被传输层直接采用，否则规划就只是一张报表。
    let cfg = wrp_p2p::Config::new(GenesisSpec::demo().id(), RegionId::cell(1, 1).expect("cell"))
        .with_plan(&regions, 100);
    let transport = match cfg.granularity {
        wrp_p2p::Granularity::Region => "region",
        wrp_p2p::Granularity::Super => "super_region",
    };
    println!("TRANSPORT_GRANULARITY={}", transport);

    if plan.topics.len() > 100 {
        eprintln!("TOPIC_BUDGET_EXCEEDED");
        return ExitCode::FAILURE;
    }
    if transport != level {
        eprintln!("PLAN_NOT_PROPAGATED");
        return ExitCode::FAILURE;
    }
    println!("NET_OK");
    ExitCode::SUCCESS
}

/// 单 PC 定序器演示：两个区域并行推进，检查点签发并验签。
fn seq() -> ExitCode {
    use wrp_crypto::{verify_checkpoint_signature, InputSigner, InputVerifier, RootSigner};
    use wrp_seq::{Sequencer, SequencerConfig};

    const ROOT_SEED: [u8; 32] = [0x21; 32];

    // 构造 root set 只含本签名者的世界（单签阶段）
    let mut spec = GenesisSpec::demo();
    spec.initial_root_set = vec![[0u8; 32]];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    let genesis = spec.id();

    let config = SequencerConfig { buffer_ticks: 1, checkpoint_every: 2, ..Default::default() };
    let mut region_a = Sequencer::new(
        config,
        genesis,
        RegionId::from_raw(1),
        std::sync::Arc::new(ReferenceKernel::new(genesis, 50_000_000)),
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );
    let mut region_b = Sequencer::new(
        config,
        genesis,
        RegionId::from_raw(2),
        std::sync::Arc::new(ReferenceKernel::new(genesis, 50_000_000)),
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );

    let alice = InputSigner::from_passphrase("alice", genesis);
    let verifier = InputVerifier::new(genesis);
    let sign = |tick: u64, seq_no: u64, payload| {
        verifier.verify(&alice.sign(RegionId::from_raw(1), tick, seq_no, payload)).expect("verify")
    };

    // 区域 A 放两个实体，区域 B 放一个实体：两侧状态必须互不影响
    region_a.submit(sign(1, 1, InputPayload::Spawn {
        entity_id: 1,
        x: Fixed64::ZERO,
        y: Fixed64::ZERO,
        hp: 100,
    }), 1).unwrap();
    region_a.submit(sign(1, 2, InputPayload::Spawn {
        entity_id: 2,
        x: Fixed64::ONE,
        y: Fixed64::ZERO,
        hp: 100,
    }), 1).unwrap();
    region_b.submit(sign(1, 10, InputPayload::Spawn {
        entity_id: 9,
        x: Fixed64::ZERO,
        y: Fixed64::ZERO,
        hp: 7,
    }), 1).unwrap();

    let out_a = region_a.advance_to(2).unwrap();
    let out_b = region_b.advance_to(2).unwrap();

    println!("REGION_A_ENTITIES={}", region_a.state().len());
    println!("REGION_B_ENTITIES={}", region_b.state().len());
    println!("REGION_A_ROOT={}", hex(&out_a.state_root));
    println!("REGION_B_ROOT={}", hex(&out_b.state_root));
    println!("ISOLATION_OK={}", out_a.state_root != out_b.state_root && region_a.state().len() == 2);

    // 推进到检查点周期
    region_a.advance_to(3).unwrap();
    let cp = region_a.advance_to(4).unwrap().checkpoint.expect("tick 4 应出检查点");
    println!("SEQ_TICK={}", region_a.current_tick());
    println!("SEQ_STATE_ROOT={}", hex(&region_a.state().root()));
    println!("CHECKPOINT_HEIGHT={}", cp.height);
    println!("CHECKPOINT_HASH={}", hex(&cp.hash()));
    println!("CHECKPOINT_SIGNERS={}", cp.signers().len());

    match verify_checkpoint_signature(&cp, &spec) {
        Ok(()) => println!("SIGNATURE_OK=true"),
        Err(e) => {
            eprintln!("SIGNATURE_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    }

    let mut forged = cp.clone();
    forged.state_root = [0xee; 32];
    let forged_rejected = verify_checkpoint_signature(&forged, &spec).is_err();
    println!("FORGED_REJECTED={}", forged_rejected);

    if !forged_rejected || region_a.state().len() != 2 {
        eprintln!("SEQ_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("SEQ_OK");
    ExitCode::SUCCESS
}

/// 延迟基准。注意：这里的计时**不进入裁决路径**，只用于判断是否需要优化。
fn bench() -> ExitCode {
    use std::time::Instant;
    use wrp_kernel::Entity;

    let genesis = [0x5a; 32];
    let reference = ReferenceKernel::new(genesis, 100_000_000);
    let wasm = wrp_kernel::wasm_kernel::WasmKernel::new(genesis, 100_000_000).ok();

    println!("N\tleaves_us\ttree_us\troot_us\tstep_ref_us\tstep_wasm_us");
    for n in [50usize, 200, 1000, 5000] {
        let mut state = State::empty();
        for i in 0..n as u64 {
            state.entities.insert(i + 1, Entity {
                id: i + 1,
                x: Fixed64(((i % 100) as i64) << 32),
                y: Fixed64(((i / 100) as i64) << 32),
                hp: 100,
            });
        }
        let inputs = vec![wrp_kernel::SignedInput {
            actor: [1; 32],
            seq_no: 1,
            payload: InputPayload::Move {
                entity_id: 1,
                dx: Fixed64::ONE,
                dy: Fixed64::ZERO,
            },
        }];

        let iters = if n >= 1000 { 10 } else { 50 };

        std::hint::black_box(state.root());

        // 拆开量：算叶（哈希每个实体）与建树（内部节点）各自的成本，
        // 才知道优化该往哪边使力。
        let t = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(state.leaves());
        }
        let leaves_us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let leaves = state.leaves();
        let t = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(wrp_spec::merkle_root(&leaves));
        }
        let tree_us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let t = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(state.root());
        }
        let root_us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let t = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(reference.step(&state, &inputs, 1).unwrap());
        }
        let step_ref_us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let step_wasm_us = match &wasm {
            Some(k) => {
                let t = Instant::now();
                for _ in 0..iters {
                    std::hint::black_box(k.step(&state, &inputs, 1).unwrap());
                }
                t.elapsed().as_secs_f64() * 1e6 / iters as f64
            }
            None => f64::NAN,
        };

        println!(
            "{}\t{:.1}\t{:.1}\t{:.1}\t{:.1}\t{:.1}",
            n, leaves_us, tree_us, root_us, step_ref_us, step_wasm_us
        );
    }
    println!("NOTE: wall-clock timing is for sizing only; it must never enter the adjudication path.");
    ExitCode::SUCCESS
}

/// 多区域世界：join → 分区 → 跨区迁移 → 归档 → 已签检查点。
/// 演示用世界配置。
///
/// 集中一处，因为**同一个字面量此前复制了五份**：改一个参数要补五遍，
/// 而且已经漏过一次（新增 `region_policy` 时三处编译失败）。
/// 复制粘贴的配置不会报错，只会在某一天让两个演示跑在不同世界里。
fn demo_config(checkpoint_every: u64) -> wrp_world::WorldConfig {
    wrp_world::WorldConfig {
        grid: wrp_region::RegionGrid::new(Fixed64(100i64 << 32)),
        seq: wrp_seq::SequencerConfig {
            buffer_ticks: 0,
            checkpoint_every,
            ..Default::default()
        },
        spawn_hp: 100,
        // 演示关注迁移与快照本身，不引入 drain 等待。
        region_policy: RegionPolicy::immediate(),
    }
}

fn world() -> ExitCode {
    use std::sync::Arc;
    use wrp_crypto::{verify_checkpoint_signature, InputSigner, RootSigner};
    use wrp_world::World;

    const ROOT_SEED: [u8; 32] = [0x31; 32];

    let mut spec = GenesisSpec::demo();
    spec.initial_root_set = vec![[0u8; 32]];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    let genesis = spec.id();

    let config = demo_config(2);
    let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 50_000_000));
    let authority = InputSigner::from_passphrase("world-authority", genesis);
    let mut world = World::new(
        genesis,
        config,
        kernel,
        authority,
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );

    let alice = InputSigner::from_passphrase("alice", genesis);
    let bob = InputSigner::from_passphrase("bob", genesis);

    let a = world
        .join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32)))
        .expect("join alice");
    let b = world
        .join(bob.public_key(), (Fixed64(500i64 << 32), Fixed64(500i64 << 32)))
        .expect("join bob");

    println!("ALICE_REGION={}", a.region);
    println!("BOB_REGION={}", b.region);
    println!("SEPARATE_REGIONS={}", a.region != b.region);

    for _ in 0..2 {
        world.advance().expect("advance");
    }

    let mig = world
        .migrate(&alice.public_key(), (Fixed64(500i64 << 32), Fixed64(510i64 << 32)))
        .expect("migrate");
    println!("MIGRATED={}", mig.migrated);
    println!("MIGRATION_FROM={}", mig.from);
    println!("MIGRATION_TO={}", mig.to);

    for _ in 0..2 {
        world.advance().expect("advance");
    }

    println!("WORLD_TICK={}", world.tick());
    println!("PLAYERS={}", world.player_count());
    println!("ACTIVE_REGIONS={}", world.active_regions().len());
    println!("ARCHIVED_REGIONS={}", world.archived_regions().len());

    let cp = match world.region_checkpoint(mig.to) {
        Some(cp) => cp,
        None => {
            eprintln!("NO_CHECKPOINT");
            return ExitCode::FAILURE;
        }
    };
    println!("CHECKPOINT_HEIGHT={}", cp.height);
    match verify_checkpoint_signature(&cp, &spec) {
        Ok(()) => println!("CHECKPOINT_SIGNED=true"),
        Err(e) => {
            eprintln!("CHECKPOINT_UNSIGNED: {}", e);
            return ExitCode::FAILURE;
        }
    }

    let moved = world
        .session(&alice.public_key())
        .map(|s| s.region == mig.to)
        .unwrap_or(false);
    println!("SESSION_MOVED={}", moved);

    if !mig.migrated || !moved || world.active_regions().len() != 1 {
        eprintln!("WORLD_CHECK_FAILED");
        return ExitCode::FAILURE;
    }

    // 两阶段迁移：begin 之后必须能观测到双份，abort 必须回到原样
    let carol = InputSigner::from_passphrase("carol", genesis);
    let c = world
        .join(carol.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32)))
        .expect("join carol");
    world.advance().expect("advance");

    let ticket = world
        .begin_migrate(&carol.public_key(), (Fixed64(900i64 << 32), Fixed64(900i64 << 32)))
        .expect("begin migrate");
    world.advance().expect("advance");

    let duplicates = world.detect_duplicates();
    println!("BEGIN_DUPLICATES={}", duplicates.len());
    println!("TICKET_OPEN={}", world.open_tickets());

    world.abort_migrate(ticket.id).expect("abort migrate");
    world.advance().expect("advance");

    println!("AFTER_ABORT_DUPLICATES={}", world.detect_duplicates().len());
    let kept_source = world
        .session(&carol.public_key())
        .map(|s| s.region == c.region)
        .unwrap_or(false);
    println!("ABORT_KEPT_SOURCE={}", kept_source);

    if duplicates.len() != 1 || !kept_source || world.open_tickets() != 0 {
        eprintln!("TWO_PHASE_CHECK_FAILED");
        return ExitCode::FAILURE;
    }

    println!("WORLD_OK");
    ExitCode::SUCCESS
}

/// 崩溃恢复：世界 → 快照 → 字节 → 全新进程恢复 → 继续推进，根必须一致。
fn recover() -> ExitCode {
    use std::sync::Arc;
    use wrp_crypto::{InputSigner, RootSigner};
    use wrp_world::{World, WorldSnapshot};

    const ROOT_SEED: [u8; 32] = [0x31; 32];

    let mut spec = GenesisSpec::demo();
    spec.initial_root_set = vec![[0u8; 32]];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    let genesis = spec.id();

    let config = demo_config(2);

    let build = |g: wrp_spec::GenesisId| -> World {
        let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(g, 50_000_000));
        let authority = InputSigner::from_passphrase("world-authority", g);
        World::new(g, config, kernel, authority, Some(RootSigner::from_seed(ROOT_SEED, g)))
    };

    let mut world = build(genesis);
    let alice = InputSigner::from_passphrase("alice", genesis);
    let joined = world
        .join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32)))
        .expect("join alice");
    for _ in 0..4 {
        world.advance().expect("advance");
    }

    let bytes = world.snapshot().encode();
    println!("SNAPSHOT_BYTES={}", bytes.len());

    let decoded = match WorldSnapshot::decode(&bytes) {
        Some(s) => s,
        None => {
            eprintln!("SNAPSHOT_DECODE_FAIL");
            return ExitCode::FAILURE;
        }
    };

    // 模拟进程重启：内核、authority、signer 全部重建，只靠快照
    let mut restored = match World::restore(
        &decoded,
        config,
        Arc::new(ReferenceKernel::new(genesis, 50_000_000)),
        InputSigner::from_passphrase("world-authority", genesis),
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    ) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("RESTORE_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    println!("RESTORED_TICK={}", restored.tick());
    println!("RESTORED_PLAYERS={}", restored.player_count());

    let before = world.region_root(joined.region);
    let after = restored.region_root(joined.region);
    println!("ROOT_MATCH={}", before.is_some() && before == after);

    world.advance().expect("advance");
    restored.advance().expect("advance");
    let continued = restored.region_root(joined.region) == world.region_root(joined.region);
    println!("CONTINUE_MATCH={}", continued);
    println!("TICK_SYNC={}", restored.tick() == world.tick());

    if before != after || !continued || restored.tick() != world.tick() {
        eprintln!("RECOVER_MISMATCH");
        return ExitCode::FAILURE;
    }
    println!("RECOVER_OK");
    ExitCode::SUCCESS
}

/// 根角色：租约到期 → 只读 → 候选接管 → 旧签名被拒 → 双签留证。
fn root() -> ExitCode {
    use wrp_crypto::RootSigner;
    use wrp_root::{CandidateSet, ObserveOutcome, RootError, RootEvent, RootState};

    const SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    let mut spec = GenesisSpec::demo();
    let probe: Vec<RootSigner> =
        SEEDS.iter().map(|s| RootSigner::from_seed(*s, [0u8; 32])).collect();
    spec.initial_root_set = probe.iter().map(|s| s.public_key()).collect();
    spec.threshold_m = 1;
    spec.threshold_n = SEEDS.len() as u16;
    let genesis = spec.id();

    let signers: Vec<RootSigner> =
        SEEDS.iter().map(|s| RootSigner::from_seed(*s, genesis)).collect();
    let candidates = CandidateSet::new(signers.iter().map(|s| s.public_key()).collect());

    let mut state = match RootState::bootstrap(candidates, 0, 100) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("BOOTSTRAP_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let first = state.current_holder().expect("bootstrap grants a holder");
    println!("ROOT_HOLDER={}", wrp_root::short(&first));
    println!("CANDIDATES={}", state.candidates().len());
    println!("LEASE_END=100");

    match state.tick(100) {
        RootEvent::Expired { at, .. } => println!("EXPIRED_AT={}", at),
        other => {
            eprintln!("NO_EXPIRY: {:?}", other);
            return ExitCode::FAILURE;
        }
    }
    println!("HOLDER_NONE={}", state.current_holder().is_none());
    println!("READ_ONLY={}", !state.role().accepts_checkpoint(100));

    let lease = match state.takeover_next(100) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("TAKEOVER_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("TAKEOVER_TO={}", wrp_root::short(&lease.holder));
    println!("GENERATION={}", lease.generation);

    let make_cp = |height: u64, state_root: u8| Checkpoint {
        version: Checkpoint::VERSION,
        height,
        genesis_id: genesis,
        region_id: RegionId::from_raw(0),
        state_root: [state_root; 32],
        event_root: [0x10; 32],
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };

    // 旧持有者签的检查点必须被拒
    let old_signer = signers.iter().find(|s| s.public_key() == first).expect("old signer");
    let mut stale = make_cp(101, 0xaa);
    old_signer.sign_checkpoint(&mut stale);
    let old_rejected = matches!(state.authorize(&stale, 101), Err(RootError::UnauthorizedSigner));
    println!("OLD_SIGNER_REJECTED={}", old_rejected);

    // 同一 height 两份不同内容 → 双签证据
    let new_signer = signers
        .iter()
        .find(|s| s.public_key() == lease.holder)
        .expect("new signer");
    let mut a = make_cp(102, 0xa1);
    new_signer.sign_checkpoint(&mut a);
    let first_seen = matches!(state.observe_checkpoint(&a), ObserveOutcome::FirstSeen);
    let mut b = make_cp(102, 0xb2);
    new_signer.sign_checkpoint(&mut b);

    let (detected, proof_valid) = match state.observe_checkpoint(&b) {
        ObserveOutcome::DoubleSigned(proof) => (true, proof.verify(&spec).is_ok()),
        other => {
            eprintln!("NO_DOUBLE_SIGN: {:?}", other);
            return ExitCode::FAILURE;
        }
    };
    println!("FIRST_SEEN={}", first_seen);
    println!("DOUBLE_SIGN_DETECTED={}", detected);
    println!("PROOF_VALID={}", proof_valid);

    if !old_rejected || !detected || !proof_valid {
        eprintln!("ROOT_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("ROOT_OK");
    ExitCode::SUCCESS
}

/// BLS 门限签名：任意 m 份恢复同一签名，不足 m 份拒绝。
fn threshold() -> ExitCode {
    use wrp_threshold::{aggregate, attest, partial_sign, setup, verify, ThresholdError};

    const SEED: [u8; 32] = [7u8; 32];
    let setup = match setup(2, 3, SEED) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SETUP_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("THRESHOLD={}-of-{}", setup.threshold, setup.total);
    println!("PUBKEY={}", hex(&setup.public_key.0[..8]));

    let message = b"checkpoint-body";
    let sign = |index: u16| {
        partial_sign(setup.share(index).expect("share"), message).expect("partial sign")
    };

    let a = aggregate(&[sign(1), sign(2)], setup.threshold).expect("agg 1+2");
    let b = aggregate(&[sign(2), sign(3)], setup.threshold).expect("agg 2+3");
    let c = aggregate(&[sign(1), sign(3)], setup.threshold).expect("agg 1+3");

    println!("PAIR_12_OK={}", verify(&setup.public_key, message, &a));
    println!("PAIR_23_OK={}", verify(&setup.public_key, message, &b));
    println!("PAIR_13_OK={}", verify(&setup.public_key, message, &c));
    println!("SAME_SIGNATURE={}", a == b && b == c);

    let single = aggregate(&[sign(1)], setup.threshold);
    let single_rejected = matches!(single, Err(ThresholdError::NotEnoughShares { .. }));
    println!("SINGLE_REJECTED={}", single_rejected);

    let wrong = verify(&setup.public_key, b"other-message", &a);
    println!("WRONG_MESSAGE_REJECTED={}", !wrong);

    // 对检查点哈希出具门限证明
    let subject = wrp_spec::hash_bytes(b"sample-checkpoint");
    let attestation = match attest(&setup, subject, &[1, 3]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ATTEST_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("ATTESTATION_OK={}", attestation.verify());
    println!("PARTICIPANTS={}", attestation.participants.len());

    let ok = verify(&setup.public_key, message, &a)
        && verify(&setup.public_key, message, &b)
        && verify(&setup.public_key, message, &c)
        && a == b
        && single_rejected
        && !wrong
        && attestation.verify();
    if !ok {
        eprintln!("THRESHOLD_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("THRESHOLD_OK");
    ExitCode::SUCCESS
}

/// 门限根集群：租约持有者必须参与合签，m 份共同出块。
fn cluster() -> ExitCode {
    use wrp_root::{ClusterError, RootCluster};

    const SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    let mut c = match RootCluster::bootstrap(&SEEDS, 2, [7; 32], 0, 100) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("BOOTSTRAP_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("CLUSTER={}-of-{}", c.threshold(), c.size());

    let make_cp = |height: u64, state_root: u8| Checkpoint {
        version: Checkpoint::VERSION,
        height,
        genesis_id: [0x77; 32],
        region_id: RegionId::from_raw(0),
        state_root: [state_root; 32],
        event_root: [0x10; 32],
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };

    let pick_other = |c: &RootCluster, exclude: wrp_spec::PubKey| -> wrp_spec::PubKey {
        (1..=c.size())
            .map(|i| c.identity_of(i).expect("identity"))
            .find(|pk| *pk != exclude)
            .expect("a cosigner")
    };

    let holder = c.current_holder().expect("holder");
    let cp = make_cp(10, 0xa1);
    let other = pick_other(&c, holder);

    // 正常：持有者 + 一个协签者
    let partials = vec![
        c.partial_for(&holder, &cp).expect("holder partial"),
        c.partial_for(&other, &cp).expect("cosigner partial"),
    ];
    let attestation = match c.assemble(&cp, &partials, 10) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ASSEMBLE_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("ATTEST_OK={}", c.verify_attestation(&cp, &attestation));

    // 绕过持有者：其余候选私下合签
    let bypass: Vec<_> = (1..=c.size())
        .map(|i| c.identity_of(i).expect("identity"))
        .filter(|pk| *pk != holder)
        .map(|pk| c.partial_for(&pk, &cp).expect("partial"))
        .collect();
    let bypass_rejected = matches!(
        c.assemble(&cp, &bypass, 10),
        Err(ClusterError::MissingHolder { .. })
    );
    println!("BYPASS_REJECTED={}", bypass_rejected);

    // 只有持有者一份，达不到门限
    let solo = vec![c.partial_for(&holder, &cp).expect("partial")];
    let solo_rejected = matches!(
        c.assemble(&cp, &solo, 10),
        Err(ClusterError::Threshold(_))
    );
    println!("SOLO_REJECTED={}", solo_rejected);

    // 租约到期后任何人都不能签
    c.tick(100);
    let expired_rejected = matches!(
        c.assemble(&cp, &partials, 100),
        Err(ClusterError::NoActiveLease)
    );
    println!("EXPIRED_REJECTED={}", expired_rejected);

    // 接管后由新持有者发起
    let lease = match c.takeover_next(100) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("TAKEOVER_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let cp2 = make_cp(11, 0xb2);
    let peer = pick_other(&c, lease.holder);
    let fresh = vec![
        c.partial_for(&lease.holder, &cp2).expect("partial"),
        c.partial_for(&peer, &cp2).expect("partial"),
    ];
    let takeover_ok = c
        .assemble(&cp2, &fresh, 100)
        .map(|a| c.verify_attestation(&cp2, &a))
        .unwrap_or(false);
    println!("TAKEOVER_OK={}", takeover_ok);
    println!("GENERATION={}", lease.generation);

    if !c.verify_attestation(&cp, &attestation)
        || !bypass_rejected
        || !solo_rejected
        || !expired_rejected
        || !takeover_ok
    {
        eprintln!("CLUSTER_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("CLUSTER_OK");
    ExitCode::SUCCESS
}

/// 去中心化密钥生成：没有任何一方知道主秘密。
fn dkg() -> ExitCode {
    use wrp_crypto::InputSigner;
    use wrp_root::RootCluster;
    use wrp_threshold::dkg::{simulate, DkgConfig, DkgParticipant, DkgShare};
    use wrp_threshold::{aggregate, partial_sign, verify};

    use rand_chacha::rand_core::SeedableRng;

    const SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];
    const SUBJECT: &[u8] = b"dkg-checkpoint";

    let config = match DkgConfig::new(2, 3) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("DKG_CONFIG_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("DKG={}-of-{}", config.threshold, config.total);

    let outputs = match simulate(config, [0x31; 32]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("DKG_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // 1. 三方各自算出的联合公钥必须一致——这是「没有 dealer」的核心证据
    let agreement = outputs.iter().all(|o| o.public_key == outputs[0].public_key);
    println!("JOINT_KEY_AGREEMENT={}", agreement);

    // 2. 每人只持有一份，且互不相同
    let distinct: BTreeSet<[u8; 32]> = outputs.iter().map(|o| o.secret).collect();
    println!("SHARE_UNIQUE={}", distinct.len() == outputs.len());

    // 3. 任意两份都能聚合出可验证签名；单份不行
    let mut subset_ok = true;
    for pair in [[0usize, 1], [1, 2], [0, 2]] {
        let partials: Vec<_> = pair
            .iter()
            .map(|&i| partial_sign(&outputs[i].into_share(), SUBJECT).expect("partial"))
            .collect();
        let sig = aggregate(&partials, config.threshold).expect("aggregate");
        subset_ok &= verify(&outputs[0].public_key, SUBJECT, &sig);
    }
    println!("SUBSET_SIGN_OK={}", subset_ok);

    let solo = vec![partial_sign(&outputs[0].into_share(), SUBJECT).expect("partial")];
    let solo_rejected = aggregate(&solo, config.threshold).is_err();
    println!("SOLO_REJECTED={}", solo_rejected);

    // 4. 作弊：承诺用 f、份额用别的值——接收方必须当场发现
    let mut rng_a = rand_chacha::ChaCha20Rng::from_seed([0x51; 32]);
    let mut rng_b = rand_chacha::ChaCha20Rng::from_seed([0x52; 32]);
    let alice = match DkgParticipant::new(config, 1, &mut rng_a) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("DKG_PARTICIPANT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let mut bob = match DkgParticipant::new(config, 2, &mut rng_b) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("DKG_PARTICIPANT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = bob.accept_commitment(&alice.commitment()) {
        eprintln!("DKG_COMMIT_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    let mut lie: DkgShare = match alice
        .deal_shares()
        .ok()
        .and_then(|s| s.into_iter().find(|s| s.to == 2))
    {
        Some(s) => s,
        None => {
            // alice 还没收到 bob 的承诺时不会给他发份额，这里手动构造
            DkgShare { from: 1, to: 2, secret: [0u8; 32] }
        }
    };
    lie.secret[0] ^= 0xff;
    let cheat_detected = bob.accept_share(&lie).is_err();
    println!("CHEAT_DETECTED={}", cheat_detected);

    // 5. 用 DKG 产物装配根集群，并真的出一个检查点
    let identities: Vec<_> = SEEDS
        .iter()
        .map(|s| InputSigner::from_seed(*s, [0u8; 32]).public_key())
        .collect();
    let assignments: Vec<_> = identities
        .iter()
        .copied()
        .zip(outputs.iter().cloned())
        .collect();
    let cluster = match RootCluster::from_dkg(&assignments, config.threshold, 0, 100) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("DKG_CLUSTER_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let checkpoint = Checkpoint {
        version: Checkpoint::VERSION,
        height: 9,
        genesis_id: [0x77; 32],
        region_id: RegionId::from_raw(0),
        state_root: [0x3c; 32],
        event_root: [0x10; 32],
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };
    // 持有者是「最小公钥」，不一定是索引 1——DKG 的身份是声明的，不能假设两者重合。
    let holder = match cluster.state().current_holder() {
        Some(h) => h,
        None => {
            eprintln!("DKG_CLUSTER_FAIL: no holder");
            return ExitCode::FAILURE;
        }
    };
    let peer = (1..=3)
        .map(|i| cluster.identity_of(i).expect("identity"))
        .find(|pk| *pk != holder)
        .expect("a cosigner");
    let partials = vec![
        cluster.partial_for(&holder, &checkpoint).expect("partial"),
        cluster.partial_for(&peer, &checkpoint).expect("partial"),
    ];
    let signed = cluster
        .assemble(&checkpoint, &partials, 9)
        .map(|a| cluster.verify_attestation(&checkpoint, &a))
        .unwrap_or(false);
    println!("CLUSTER_FROM_DKG_SIGNED={}", signed);

    if !agreement
        || distinct.len() != outputs.len()
        || !subset_ok
        || !solo_rejected
        || !cheat_detected
        || !signed
    {
        eprintln!("DKG_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("DKG_OK");
    ExitCode::SUCCESS
}

/// 世界目录：一个 32 字节的世界根覆盖全部区域，并能出具区域成员证明。
fn worldroot() -> ExitCode {
    use std::sync::Arc;
    use wrp_crypto::{InputSigner, RootSigner};
    use wrp_root::RootCluster;
    use wrp_world::World;

    const ROOT_SEED: [u8; 32] = [0x31; 32];
    const CLUSTER_SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    let mut spec = GenesisSpec::demo();
    spec.initial_root_set = vec![[0u8; 32]];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    let genesis = spec.id();

    let config = demo_config(2);
    let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 50_000_000));
    let authority = InputSigner::from_passphrase("world-authority", genesis);
    let mut world = World::new(
        genesis,
        config,
        kernel,
        authority,
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );

    let alice = InputSigner::from_passphrase("alice", genesis);
    let bob = InputSigner::from_passphrase("bob", genesis);
    let a = world
        .join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32)))
        .expect("join alice");
    let b = world
        .join(bob.public_key(), (Fixed64(9000i64 << 32), Fixed64(9000i64 << 32)))
        .expect("join bob");
    for _ in 0..4 {
        world.advance().expect("advance");
    }

    let wc = match world.world_checkpoint() {
        Ok(wc) => wc,
        Err(e) => {
            eprintln!("WORLD_CHECKPOINT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let directory = world.directory().expect("directory");
    println!("WORLD_HEIGHT={}", wc.height);
    println!("REGIONS_IN_DIRECTORY={}", directory.len());
    println!("DIRECTORY_ROOT={}", hex(&wc.directory_root));

    let proof_a = match world.region_proof(a.region) {
        Ok(Some(p)) => p,
        _ => {
            eprintln!("MISSING_PROOF_FOR_REGION_A");
            return ExitCode::FAILURE;
        }
    };
    let proof_b = world.region_proof(b.region).expect("proof b").expect("region b present");
    let proof_a_ok = proof_a.verify(&wc.directory_root);
    let proof_b_ok = proof_b.verify(&wc.directory_root);
    println!("REGION_A_PROOF_OK={}", proof_a_ok);
    println!("REGION_B_PROOF_OK={}", proof_b_ok);

    // 把证明里的区域号改掉：叶哈希含 region，必须失败
    let mut forged = proof_a.clone();
    forged.region = b.region;
    println!("TAMPERED_PROOF_REJECTED={}", !forged.verify(&wc.directory_root));
    let tampered_ok = !forged.verify(&wc.directory_root);

    // 世界检查点由根集群门限签名（持有者必须参与）
    let cluster = RootCluster::bootstrap(&CLUSTER_SEEDS, 2, [7; 32], 0, 1000)
        .expect("root cluster");
    let holder = cluster.state().current_holder().expect("holder");
    let peer = (1..=3)
        .map(|i| cluster.identity_of(i).expect("identity"))
        .find(|pk| *pk != holder)
        .expect("cosigner");
    let subject = wc.hash();
    let partials = vec![
        cluster.partial_for_subject(&holder, &subject).expect("holder partial"),
        cluster.partial_for_subject(&peer, &subject).expect("peer partial"),
    ];
    let attestation = match cluster.assemble_subject(subject, &partials, wc.height) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("WORLD_ATTEST_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let attested = attestation.verify() && attestation.meets(2);
    println!("WORLD_ATTESTED={}", attested);
    println!("ATTEST_PARTICIPANTS={}", attestation.participants.len());

    // 推两个 tick 到下一个出块周期，世界根应当变化
    world.advance().expect("advance");
    world.advance().expect("advance");
    let next = match world.world_checkpoint() {
        Ok(wc) => wc,
        Err(e) => {
            eprintln!("WORLD_CHECKPOINT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let chained = next.prev_world_checkpoint == wc.hash();
    println!("WORLD_CHAINED={}", chained);
    let rollback_rejected = !proof_a.verify(&next.directory_root);
    println!("ROLLBACK_REJECTED={}", rollback_rejected);

    if !proof_a_ok || !proof_b_ok || !tampered_ok || !attested || !chained || !rollback_rejected {
        eprintln!("WORLDROOT_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("WORLDROOT_OK");
    ExitCode::SUCCESS
}

/// 检查点内嵌门限证明：只凭「检查点 + 创世」即可验证，无旁挂结构。
fn thresholdcp() -> ExitCode {
    use wrp_crypto::{verify_checkpoint_signature, InputSigner, InputVerifier};
    use wrp_root::RootCluster;
    use wrp_seq::{Sequencer, SequencerConfig};

    const CLUSTER_SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    // 1. 集群先有密钥，创世再锚定它的公钥（顺序反了就没法锚定）
    let cluster = match RootCluster::bootstrap(&CLUSTER_SEEDS, 2, [7; 32], 0, 1000) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("CLUSTER_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let mut spec = GenesisSpec::demo();
    spec.threshold_m = 2;
    spec.threshold_n = 3;
    spec.threshold_public_key = Some(cluster.threshold_public_key().0);
    let genesis = spec.id();
    println!("GENESIS_ANCHORS_THRESHOLD_KEY=true");

    // 2. 真实的区域检查点：区域自己不出签，交由根集群合签
    let mut region = Sequencer::new(
        SequencerConfig { buffer_ticks: 0, checkpoint_every: 1, ..Default::default() },
        genesis,
        RegionId::from_raw(7),
        std::sync::Arc::new(ReferenceKernel::new(genesis, 50_000_000)),
        None,
    );
    let alice = InputSigner::from_passphrase("alice", genesis);
    let verifier = InputVerifier::new(genesis);
    let spawn = verifier
        .verify(&alice.sign(
            RegionId::from_raw(7),
            1,
            1,
            InputPayload::Spawn { entity_id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 100 },
        ))
        .expect("verify");
    if let Err(e) = region.submit(spawn, 0) {
        eprintln!("SUBMIT_FAIL: {:?}", e);
        return ExitCode::FAILURE;
    }
    if let Err(e) = region.advance_to(1) {
        eprintln!("ADVANCE_FAIL: {:?}", e);
        return ExitCode::FAILURE;
    }
    let mut cp = region.make_checkpoint();
    println!("CHECKPOINT_TAG={}", cp.proof.tag());
    println!("UNSIGNED_BEFORE={}", !cp.is_signed());

    // 3. 持有者 + 一个候选合签，证明直接写进检查点
    let holder = match cluster.state().current_holder() {
        Some(h) => h,
        None => {
            eprintln!("NO_HOLDER");
            return ExitCode::FAILURE;
        }
    };
    let peer = (1..=3)
        .map(|i| cluster.identity_of(i).expect("identity"))
        .find(|pk| *pk != holder)
        .expect("cosigner");
    let partials = vec![
        cluster.partial_for(&holder, &cp).expect("holder partial"),
        cluster.partial_for(&peer, &cp).expect("peer partial"),
    ];
    if let Err(e) = cluster.sign_checkpoint(&mut cp, &partials, 1) {
        eprintln!("SIGN_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    println!("CHECKPOINT_TAG_AFTER={}", cp.proof.tag());
    println!("PROOF_PARTICIPANTS={}", match &cp.proof {
        CheckpointProof::Bls { participants, .. } => participants.len(),
        _ => 0,
    });

    // 4. 只凭检查点与创世验证
    let standalone = verify_checkpoint_signature(&cp, &spec).is_ok();
    println!("STANDALONE_VERIFY={}", standalone);

    // 5. 篡改体：证明必须失效
    let mut tampered = cp.clone();
    tampered.state_root = [0x99; 32];
    let tampered_rejected = verify_checkpoint_signature(&tampered, &spec).is_err();
    println!("TAMPERED_BODY_REJECTED={}", tampered_rejected);

    // 6. 换一套密钥签同一个体：公钥对不上创世锚点
    let foreign = RootCluster::bootstrap(&[SEED_A_FOREIGN, [0x12; 32], [0x13; 32]], 2, [8; 32], 0, 1000)
        .expect("foreign cluster");
    let foreign_holder = foreign.state().current_holder().expect("holder");
    let foreign_peer = (1..=3)
        .map(|i| foreign.identity_of(i).expect("identity"))
        .find(|pk| *pk != foreign_holder)
        .expect("cosigner");
    let foreign_partials = vec![
        foreign.partial_for(&foreign_holder, &cp).expect("partial"),
        foreign.partial_for(&foreign_peer, &cp).expect("partial"),
    ];
    let mut forged = cp.clone();
    let foreign_sign_ok =
        foreign.sign_checkpoint(&mut forged, &foreign_partials, 1).is_ok();
    let foreign_rejected =
        foreign_sign_ok && verify_checkpoint_signature(&forged, &spec).is_err();
    println!("FOREIGN_KEY_REJECTED={}", foreign_rejected);

    // 7. 只有一份份额：聚合本身就该失败
    let solo = vec![cluster.partial_for(&holder, &cp).expect("partial")];
    let mut under = cp.clone();
    under.proof = CheckpointProof::Unsigned;
    let subfloor_rejected = cluster.sign_checkpoint(&mut under, &solo, 1).is_err();
    println!("SUBFLOOR_REJECTED={}", subfloor_rejected);

    // 8. 落盘往返后仍可验证
    let decoded = Checkpoint::from_bytes(&cp.canonical_bytes());
    let roundtrip = decoded
        .as_ref()
        .map(|d| verify_checkpoint_signature(d, &spec).is_ok())
        .unwrap_or(false);
    println!("ROUNDTRIP_OK={}", roundtrip);

    if !standalone
        || !tampered_rejected
        || !foreign_rejected
        || !subfloor_rejected
        || !roundtrip
    {
        eprintln!("THRESHOLDCP_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("THRESHOLDCP_OK");
    ExitCode::SUCCESS
}

const SEED_A_FOREIGN: [u8; 32] = [0x11; 32];

/// 检查点审计：让「状态根造假」可被发现、可定位、可回滚。
fn challenge() -> ExitCode {
    use wrp_verify::{Auditor, Challenge, Verdict};

    let (log, state, kernel) = EventLog::demo_scenario();
    let auditor = Auditor::new(log.genesis_id, &kernel);

    let cp_at = |height: u64, state_root: [u8; 32], prev: [u8; 32]| Checkpoint {
        version: Checkpoint::VERSION,
        height,
        genesis_id: log.genesis_id,
        region_id: log.region_id,
        state_root,
        event_root: log.event_root_until(height),
        region_directory_root: [0u8; 32],
        prev_checkpoint: prev,
        proof: CheckpointProof::Unsigned,
    };

    // 1. 诚实检查点必须通过
    let honest = cp_at(3, state.root(), [0u8; 32]);
    let report = match auditor.audit(&log, &honest) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("AUDIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("HONEST_VERDICT={}", report.verdict.label());

    // 2. 状态根造假：必须判为 lies，并报出真实根
    let mut liar = honest.clone();
    liar.state_root = [0xaa; 32];
    let report = auditor.audit(&log, &liar).expect("audit liar");
    println!("LIAR_VERDICT={}", report.verdict.label());
    let computed = match &report.verdict {
        Verdict::CheckpointLies { computed, .. } => Some(*computed),
        _ => None,
    };
    match computed {
        Some(root) => println!("LIAR_COMPUTED_ROOT={}", hex(&root)),
        None => println!("LIAR_COMPUTED_ROOT=missing"),
    }

    // 3. 拿另一段历史的日志来指控：只能判「证据不成立」，不能定罪
    let mut wrong_history = honest.clone();
    wrong_history.event_root = [0xbb; 32];
    let report = auditor.audit(&log, &wrong_history).expect("audit mismatch");
    println!("MISMATCH_VERDICT={}", report.verdict.label());

    // 4. 篡改日志：判为 unsound，并定位到具体位置
    let mut tampered = log.clone();
    tampered.events[0].payload[0] ^= 0xff;
    let report = auditor.audit(&tampered, &honest).expect("audit tampered");
    println!("TAMPERED_VERDICT={}", report.verdict.label());
    let tampered_tick = match &report.verdict {
        Verdict::LogUnsound {
            reason: ReplayError::ForgedEvent { tick, .. } | ReplayError::Diverged { tick, .. },
        } => Some(*tick),
        _ => None,
    };
    match tampered_tick {
        Some(tick) => println!("TAMPERED_TICK={}", tick),
        None => println!("TAMPERED_TICK=unknown"),
    }

    // 5. 回滚点：链上第一个坏点之前，最后一个可信高度
    let s1 = log.replay(&kernel, &State::empty(), 1).expect("state@1");
    let cp1 = cp_at(1, s1.root(), [0u8; 32]);
    let s2 = log.replay(&kernel, &State::empty(), 2).expect("state@2");
    let cp2 = cp_at(2, s2.root(), cp1.hash());
    let mut cp3 = cp_at(3, state.root(), cp2.hash());
    cp3.state_root = [0x01; 32];
    let rollback = auditor
        .rollback_point(&log, &[cp1, cp2, cp3.clone()])
        .expect("rollback")
        .expect("chain has a bad point");
    println!(
        "ROLLBACK_TRUSTED={}",
        rollback
            .trusted_height
            .map(|h| h.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    println!("ROLLBACK_REJECTED={}", rollback.rejected_height);

    // 6. 证据自包含：编码 → 解码 → 独立复核
    let evidence = Challenge::new(&cp3, &log);
    let roundtrip = Challenge::decode(&evidence.encode())
        .map(|c| c.verify(&kernel, &log.genesis_id).map(|r| r.verdict.is_fraud()).unwrap_or(false))
        .unwrap_or(false);
    println!("EVIDENCE_SELF_CONTAINED={}", roundtrip);

    // 7. 挑战窗口
    let window_ok = wrp_verify::within_challenge_window(700, 100, 600);
    let window_closed = !wrp_verify::within_challenge_window(701, 100, 600);
    println!("WINDOW_OPEN_AT_700={}", window_ok);
    println!("WINDOW_CLOSED_AT_701={}", window_closed);

    let liar_ok = computed.is_some();
    let tampered_ok = tampered_tick.is_some();
    if report_is_not(&honest, &auditor, &log)
        || !liar_ok
        || !tampered_ok
        || !roundtrip
        || !window_ok
        || !window_closed
        || rollback.trusted_height != Some(2)
        || rollback.rejected_height != 3
    {
        eprintln!("CHALLENGE_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("CHALLENGE_OK");
    ExitCode::SUCCESS
}

/// 诚实检查点必须判 valid（拆成小函数只为让上面的失败分支保持可读）。
fn report_is_not(cp: &Checkpoint, auditor: &wrp_verify::Auditor<'_>, log: &EventLog) -> bool {
    !auditor
        .audit(log, cp)
        .map(|r| r.verdict.is_valid())
        .unwrap_or(false)
}

/// 真实 libp2p 传输：两个独立进程之间广播检查点与挑战。
fn p2p(args: &[String]) -> ExitCode {
    use std::time::Duration;
    use wrp_p2p::{Config as P2pConfig, Message as P2pMessage, Node};

    let role = args.get(2).map(|s| s.as_str()).unwrap_or("");
    let port: u16 = arg_value(args, "--port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // 两个角色默认用不同种子：同种子会得到同一个 PeerId，互相拨号会被当成「拨自己」。
    let default_seed = if role == "send" { "14" } else { "13" };
    let seed_hex = arg_value(args, "--seed").unwrap_or_else(|| default_seed.repeat(32));
    let seed = match from_hex(&seed_hex).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(s) => s,
        None => {
            eprintln!("BAD_SEED");
            return ExitCode::FAILURE;
        }
    };

    // 两个进程用同一个演示世界：创世与区域都由 demo 固定，不靠参数传递。
    let (log, state, _kernel) = EventLog::demo_scenario();
    let cfg = P2pConfig::new(log.genesis_id, log.region_id);

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("RUNTIME_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match role {
        "listen" => runtime.block_on(async move {
            use std::io::Write;

            let mut node = match Node::from_seed(seed, cfg) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("NODE_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = node.subscribe() {
                eprintln!("SUBSCRIBE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
            let addr = match node.listen(wrp_p2p::loopback(port)).await {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("LISTEN_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            println!("LISTEN={}", wrp_p2p::with_peer(addr, node.peer_id()));
            let _ = std::io::stdout().flush();

            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut got_checkpoint = None;
            let mut got_challenge = false;
            while tokio::time::Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match node.wait_message(remaining).await {
                    Some(P2pMessage::Checkpoint(cp)) => {
                        println!("RECEIVED_CHECKPOINT_HEIGHT={}", cp.height);
                        println!("RECEIVED_CHECKPOINT={}", hex(&cp.hash()));
                        got_checkpoint = Some(cp);
                    }
                    Some(P2pMessage::Challenge(ch)) => {
                        println!("RECEIVED_CHALLENGE={}", hex(&ch.checkpoint.hash()));
                        got_challenge = true;
                    }
                    None => break,
                }
                if got_checkpoint.is_some() && got_challenge {
                    break;
                }
            }

            if got_checkpoint.is_none() {
                eprintln!("NO_CHECKPOINT");
                return ExitCode::FAILURE;
            }
            if !got_challenge {
                eprintln!("NO_CHALLENGE");
                return ExitCode::FAILURE;
            }
            println!("P2P_RECEIVE_OK");
            ExitCode::SUCCESS
        }),
        "send" => runtime.block_on(async move {
            let addr_text = match arg_value(args, "--addr") {
                Some(a) => a,
                None => {
                    eprintln!("MISSING_ADDR");
                    return ExitCode::FAILURE;
                }
            };
            let addr = match wrp_p2p::parse_addr(&addr_text) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("BAD_ADDR: {} (input={:?} len={})", e, addr_text, addr_text.len());
                    return ExitCode::FAILURE;
                }
            };

            let mut node = match Node::from_seed(seed, cfg) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("NODE_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = node.subscribe() {
                eprintln!("SUBSCRIBE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
            if let Err(e) = node.dial(addr).await {
                eprintln!("DIAL_FAIL: {}", e);
                return ExitCode::FAILURE;
            }

            let height = log.last_tick().unwrap_or(0);
            let cp = Checkpoint {
                version: Checkpoint::VERSION,
                height,
                genesis_id: log.genesis_id,
                region_id: log.region_id,
                state_root: state.root(),
                event_root: log.event_root_until(height),
                region_directory_root: [0u8; 32],
                prev_checkpoint: [0u8; 32],
                proof: CheckpointProof::Unsigned,
            };
            // 让握手与 mesh 成形；gossipsub 的 graft 要等心跳
            node.drive_for(Duration::from_millis(1500)).await;

            let mut sent = false;
            for _ in 0..30 {
                if node.publish(&P2pMessage::Checkpoint(cp.clone())).is_ok() {
                    sent = true;
                    break;
                }
                node.drive_for(Duration::from_millis(200)).await;
            }
            if !sent {
                eprintln!("PUBLISH_FAIL: no peers");
                return ExitCode::FAILURE;
            }
            println!("SENT_CHECKPOINT={}", hex(&cp.hash()));
            node.drive_for(Duration::from_millis(600)).await;

            // 挑战：同一个检查点，但声明一个错误的状态根
            let mut forged = cp.clone();
            forged.state_root = [0xaa; 32];
            let challenge = wrp_verify::Challenge::new(&forged, &log);
            let mut sent_challenge = false;
            for _ in 0..30 {
                if node
                    .publish(&P2pMessage::Challenge(challenge.clone()))
                    .is_ok()
                {
                    sent_challenge = true;
                    break;
                }
                node.drive_for(Duration::from_millis(200)).await;
            }
            if !sent_challenge {
                eprintln!("PUBLISH_CHALLENGE_FAIL: no peers");
                return ExitCode::FAILURE;
            }
            println!("SENT_CHALLENGE={}", hex(&forged.hash()));
            node.drive_for(Duration::from_secs(2)).await;
            println!("P2P_SEND_OK");
            ExitCode::SUCCESS
        }),
        _ => {
            eprintln!("usage: wrp-cli p2p <listen|send> [--port N] [--addr M] [--seed HEX]");
            ExitCode::FAILURE
        }
    }
}

/// 刷屏防护演示：一个节点狂发，受害节点限流并在持续超限后断连，
/// 随后**新接入的正常节点**必须照常送达。
///
/// 为什么最后一句是关键：限流写错的典型后果不是「没防住」，而是「把正常人也挡了」。
/// 只断言「刷屏被压住」等于只验证了一半。
/// 罚没演示：抓假 → 扣钱 → 重复提交不重扣 → 诬告与未签名不扣。
///
/// 判据的重点不是「能罚」，而是**不会罚错**：罚错一次，这套机制就变成攻击工具。
fn slash() -> ExitCode {
    use wrp_crypto::RootSigner;
    use wrp_root::DoubleSignProof;
    use wrp_settle::{
        Attribution, IdentityMap, SlashOutcome, SlashPolicy, Settlement, Unattributable,
    };
    use wrp_verify::Challenge;

    const ROGUE: [u8; 32] = [0x91; 32];
    const HONEST: [u8; 32] = [0x92; 32];
    const STAKE: i64 = 1_000;

    // 根集合必须是**真实公钥**：验签要过，否则罚没永远走不到归责那一步。
    let mut spec = GenesisSpec::demo();
    let rogue_signer = RootSigner::from_seed(ROGUE, spec.id());
    let honest_signer = RootSigner::from_seed(HONEST, spec.id());
    spec.initial_root_set = vec![rogue_signer.public_key(), honest_signer.public_key()];
    spec.threshold_m = 1;
    spec.threshold_n = 2;
    let genesis = spec.id();

    let kernel = ReferenceKernel::new(genesis, 10_000_000);
    let mut log = EventLog::new(genesis, RegionId::from_raw(1));
    let mut state = State::empty();
    for tick in 1..=3u64 {
        let inputs = vec![wrp_kernel::SignedInput {
            actor: [0x01; 32],
            seq_no: tick,
            payload: InputPayload::Spawn {
                entity_id: tick,
                x: Fixed64(0),
                y: Fixed64(0),
                hp: 10,
            },
        }];
        state = match log.append_tick(&kernel, &state, &inputs, tick) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("APPEND_FAIL: {:?}", e);
                return ExitCode::FAILURE;
            }
        };
    }

    let base = Checkpoint {
        version: Checkpoint::VERSION,
        height: 3,
        genesis_id: genesis,
        region_id: RegionId::from_raw(1),
        state_root: state.root(),
        event_root: log.event_root_until(3),
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };

    // 诚实检查点（签名者 = honest）
    let mut honest_cp = base.clone();
    honest_signer.sign_checkpoint(&mut honest_cp);

    // 假检查点（状态根伪造，签名者 = rogue）
    let mut rogue_cp = base.clone();
    rogue_cp.state_root = [0xaa; 32];
    rogue_signer.sign_checkpoint(&mut rogue_cp);

    // 未签名的假检查点
    let mut unsigned_cp = base.clone();
    unsigned_cp.state_root = [0xbb; 32];

    let mut settlement = match Settlement::new(spec.clone(), IdentityMap::new(), SlashPolicy::default()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SETTLE_INIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if settlement.deposit(rogue_signer.public_key(), STAKE).is_err()
        || settlement.deposit(honest_signer.public_key(), STAKE).is_err()
    {
        eprintln!("DEPOSIT_FAIL");
        return ExitCode::FAILURE;
    }

    // 裁决结果用紧凑名字输出：数组形式的 Debug 既不可读，也没法做稳定断言。
    fn verdict_name(v: &wrp_verify::Verdict) -> &'static str {
        match v {
            wrp_verify::Verdict::Valid => "valid",
            wrp_verify::Verdict::CheckpointLies { .. } => "checkpoint-lies",
            wrp_verify::Verdict::LogUnsound { .. } => "log-unsound",
            wrp_verify::Verdict::EvidenceMismatch { .. } => "evidence-mismatch",
        }
    }
    fn attribution_name(a: &Attribution) -> &'static str {
        match a {
            Attribution::None => "none",
            Attribution::Fraud { .. } => "fraud",
            Attribution::Unattributable(Unattributable::Unsigned) => "unattributable-unsigned",
            Attribution::Unattributable(Unattributable::BadSignature) => "unattributable-bad-signature",
            Attribution::Unattributable(Unattributable::UnknownParticipants) => {
                "unattributable-unknown-participants"
            }
            Attribution::Unattributable(Unattributable::NoCommonSigner) => {
                "unattributable-no-common-signer"
            }
        }
    }

    println!("GENESIS_ID={}", hex(&genesis));
    println!("ROGUE_KEY={}", hex(&rogue_signer.public_key()));
    println!("HONEST_KEY={}", hex(&honest_signer.public_key()));
    println!("STAKE_EACH={}", STAKE);
    println!("SLASH_RATIO_BPS={}", settlement.ledger().policy().slash_bps);

    // ---- 1. 诚实检查点：谁都不罚 ----------------------------------------
    let (r1, _) = match settlement.handle(&Challenge::new(&honest_cp, &log), &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ADJUDICATE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("HONEST_VERDICT={}", verdict_name(&r1.verdict));
    println!("HONEST_ATTRIBUTION={}", attribution_name(&r1.attribution));
    println!("HONEST_BALANCE_AFTER={}", settlement.ledger().balance(&honest_signer.public_key()));

    // ---- 2. 签名过的假检查点：罚签名者 ----------------------------------
    let rogue_challenge = Challenge::new(&rogue_cp, &log);
    let (r2, o2) = match settlement.handle(&rogue_challenge, &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ADJUDICATE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("ROGUE_VERDICT={}", verdict_name(&r2.verdict));
    println!("ROGUE_ATTRIBUTION_IS_FRAUD={}", matches!(r2.attribution, Attribution::Fraud { .. }));
    let taken = match o2 {
        SlashOutcome::Applied { taken, .. } => taken,
        other => {
            eprintln!("EXPECTED_APPLIED: {:?}", other);
            return ExitCode::FAILURE;
        }
    };
    println!("ROGUE_SLASHED={}", taken);
    println!("ROGUE_BALANCE_AFTER={}", settlement.ledger().balance(&rogue_signer.public_key()));
    println!("HONEST_BALANCE_UNTOUCHED={}", settlement.ledger().balance(&honest_signer.public_key()) == STAKE);

    // ---- 3. 重复提交同一份证据：不重扣 ----------------------------------
    let (_, o3) = match settlement.handle(&rogue_challenge, &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ADJUDICATE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    let double_rejected = matches!(o3, SlashOutcome::AlreadySettled { .. });
    println!("DOUBLE_SUBMIT_REJECTED={}", double_rejected);
    println!(
        "ROGUE_BALANCE_AFTER_DOUBLE={}",
        settlement.ledger().balance(&rogue_signer.public_key())
    );

    // ---- 4. 诬告：拿另一段历史去举证 ------------------------------------
    // 构造一段同创世、不同事件的日志；检查点本身诚实，但 event_root 对不上。
    let mut alt = EventLog::new(genesis, RegionId::from_raw(1));
    let mut alt_state = State::empty();
    for tick in 1..=3u64 {
        let inputs = vec![wrp_kernel::SignedInput {
            actor: [0x02; 32],
            seq_no: tick,
            payload: InputPayload::Spawn {
                entity_id: 100 + tick,
                x: Fixed64(1i64 << 32),
                y: Fixed64(0),
                hp: 5,
            },
        }];
        alt_state = match alt.append_tick(&kernel, &alt_state, &inputs, tick) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("APPEND_FAIL: {:?}", e);
                return ExitCode::FAILURE;
            }
        };
    }
    let framing = Challenge { checkpoint: honest_cp.clone(), log: alt.encode() };
    let (r4, o4) = match settlement.handle(&framing, &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ADJUDICATE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("FRAMING_VERDICT={}", verdict_name(&r4.verdict));
    println!("FRAMING_NO_SLASH={}", matches!(o4, SlashOutcome::NothingToTake { .. }));
    println!(
        "HONEST_BALANCE_AFTER_FRAMING={}",
        settlement.ledger().balance(&honest_signer.public_key())
    );

    // ---- 5. 未签名：没有责任人 ------------------------------------------
    let (r5, o5) = match settlement.handle(&Challenge::new(&unsigned_cp, &log), &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ADJUDICATE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    println!(
        "UNSIGNED_ATTRIBUTION={}",
        matches!(r5.attribution, Attribution::Unattributable(Unattributable::Unsigned))
    );
    println!("UNSIGNED_NO_SLASH={}", matches!(o5, SlashOutcome::NothingToTake { .. }));
    // ---- 6. 双签：同一人在同一高度签了两个不同结果 ------------------------
    let mut ds_first = base.clone();
    ds_first.state_root = [0xcc; 32];
    rogue_signer.sign_checkpoint(&mut ds_first);
    let mut ds_second = base.clone();
    ds_second.state_root = [0xdd; 32];
    rogue_signer.sign_checkpoint(&mut ds_second);
    let proof = DoubleSignProof {
        region: RegionId::from_raw(1),
        height: 3,
        first: ds_first,
        second: ds_second,
    };

    let (ds_ruling, ds_outcome) = match settlement.handle_double_sign(&proof) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("DOUBLE_SIGN_INVALID: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    println!(
        "DOUBLE_SIGN_ATTRIBUTION={}",
        attribution_name(&ds_ruling.attribution)
    );
    let ds_taken = match ds_outcome {
        SlashOutcome::Applied { taken, .. } => taken,
        other => {
            eprintln!("EXPECTED_DOUBLE_SIGN_APPLIED: {:?}", other);
            return ExitCode::FAILURE;
        }
    };
    println!("DOUBLE_SIGN_SLASHED={}", ds_taken);
    println!(
        "ROGUE_BALANCE_AFTER_DOUBLE_SIGN={}",
        settlement.ledger().balance(&rogue_signer.public_key())
    );

    println!("TOTAL_SLASHED={}", settlement.ledger().total_slashed());

    // ---- 7. 持久化：重启后账本与去重表都要还在 ----------------------------
    let mut path = std::env::temp_dir();
    path.push(format!("wrp-slash-{}.ledger", std::process::id()));
    if let Err(e) = settlement.ledger().save(&path) {
        eprintln!("LEDGER_SAVE_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    let reloaded = match wrp_settle::Ledger::load(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("LEDGER_LOAD_FAIL: {}", e);
            let _ = std::fs::remove_file(&path);
            return ExitCode::FAILURE;
        }
    };
    let _ = std::fs::remove_file(&path);

    println!("LEDGER_RELOADED_ROGUE={}", reloaded.balance(&rogue_signer.public_key()));
    println!("LEDGER_RELOADED_HONEST={}", reloaded.balance(&honest_signer.public_key()));
    println!("LEDGER_RELOADED_TOTAL={}", reloaded.total_slashed());
    println!("LEDGER_RELOADED_SETTLED={}", reloaded.settled_count());
    let mut reloaded = reloaded;
    let replay_out = reloaded.apply(&r2);
    let reloaded_double_rejected = matches!(replay_out, SlashOutcome::AlreadySettled { .. });
    println!("RELOADED_DOUBLE_REJECTED={}", reloaded_double_rejected);
    println!(
        "RELOADED_ROGUE_AFTER_REPLAY={}",
        reloaded.balance(&rogue_signer.public_key())
    );

    let ok = r2.verdict.is_fraud()
        && taken == 500
        && ds_taken == 250
        && double_rejected
        && settlement.ledger().balance(&honest_signer.public_key()) == STAKE
        && matches!(o4, SlashOutcome::NothingToTake { .. })
        && matches!(o5, SlashOutcome::NothingToTake { .. })
        && reloaded_double_rejected
        && reloaded.balance(&rogue_signer.public_key()) == 250;
    if !ok {
        eprintln!("SLASH_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("SLASH_OK");
    ExitCode::SUCCESS
}

/// 区域分裂：过载区域一分为二，两半各自可审计。
///
/// 判据不是「切开了」，而是「切开之后**两边都还能被审计**」——
/// 子区域如果继承内存状态却没有对应事件，它自己的诚实检查点会被判成造假。
fn hotregion() -> ExitCode {
    use std::sync::Arc;
    use wrp_crypto::{InputSigner, RootSigner};
    use wrp_region::Axis;
    use wrp_world::World;

    const ROOT_SEED: [u8; 32] = [0x41; 32];

    let mut spec = GenesisSpec::demo();
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let genesis = spec.id();

    let config = demo_config(1);
    let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 50_000_000));
    let authority = InputSigner::from_passphrase("world-authority", genesis);
    let mut world = World::new(
        genesis,
        config,
        kernel.clone(),
        authority,
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );

    let alice = InputSigner::from_passphrase("alice", genesis);
    let bob = InputSigner::from_passphrase("bob", genesis);
    let carol = InputSigner::from_passphrase("carol", genesis);

    let a = match world.join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let _b = match world.join(bob.public_key(), (Fixed64(20i64 << 32), Fixed64(20i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = world.advance() {
        eprintln!("ADVANCE_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    println!("PARENT_REGION={}", a.region);
    println!("ENTITIES_BEFORE={}", world.active_region_state(a.region).map(|s| s.len()).unwrap_or(0));

    let receipt = match world.split_region(a.region, Axis::X) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SPLIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("CHILD_REGION={}", receipt.high);
    println!("CHILD_IS_CHILD_KIND={}", receipt.high.is_child());
    println!("MOVED_PLAYERS={}", receipt.moved_players);
    println!("SPLIT_TICK={}", receipt.tick);

    let parent_len = world.active_region_state(receipt.parent).map(|s| s.len()).unwrap_or(0);
    let child_len = world.active_region_state(receipt.high).map(|s| s.len()).unwrap_or(0);
    println!("PARENT_ENTITIES={}", parent_len);
    println!("CHILD_ENTITIES={}", child_len);

    // 关键：两半都能只凭自己的日志重建状态（审计的前提）
    let mut auditable = true;
    for region in [receipt.parent, receipt.high] {
        let Some((log, root)) = world.region_log_and_root(region) else {
            eprintln!("REGION_MISSING: {}", region);
            return ExitCode::FAILURE;
        };
        let height = log.last_tick().unwrap_or(0);
        match log.replay(&*kernel, &State::empty(), height) {
            Ok(state) if state.root() == root => {}
            _ => auditable = false,
        }
    }
    println!("BOTH_HALVES_AUDITABLE={}", auditable);

    // 路由：新玩家在高半边落地必须进子区域
    let joined = match world.join(carol.public_key(), (Fixed64(90i64 << 32), Fixed64(90i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("NEW_PLAYER_REGION={}", joined.region);
    println!("NEW_PLAYER_IN_CHILD={}", joined.region == receipt.high);

    if parent_len + child_len != 2 || !auditable || joined.region != receipt.high {
        eprintln!("HOTREGION_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("HOTREGION_OK");
    ExitCode::SUCCESS
}

/// 区域合并：把分裂出的子区域折回父区域，父区域历史仍然自包含。
///
/// 判据是「分裂 + 合并 = 恒等」：中间没有输入时，状态根必须逐字节回到原样，
/// 且父区域仍能只凭自己的日志重建状态。
fn coalesce() -> ExitCode {
    use std::sync::Arc;
    use wrp_crypto::{InputSigner, RootSigner};
    use wrp_region::Axis;
    use wrp_world::World;

    const ROOT_SEED: [u8; 32] = [0x51; 32];

    let mut spec = GenesisSpec::demo();
    let probe = RootSigner::from_seed(ROOT_SEED, spec.id());
    spec.initial_root_set = vec![probe.public_key()];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let genesis = spec.id();

    let config = demo_config(1);
    let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 50_000_000));
    let authority = InputSigner::from_passphrase("world-authority", genesis);
    let mut world = World::new(
        genesis,
        config,
        kernel.clone(),
        authority,
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );

    let alice = InputSigner::from_passphrase("alice", genesis);
    let bob = InputSigner::from_passphrase("bob", genesis);
    let a = match world.join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let _ = match world.join(bob.public_key(), (Fixed64(20i64 << 32), Fixed64(20i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = world.advance() {
        eprintln!("ADVANCE_FAIL: {}", e);
        return ExitCode::FAILURE;
    }

    let before = match world.region_root(a.region) {
        Some(r) => r,
        None => {
            eprintln!("ROOT_MISSING");
            return ExitCode::FAILURE;
        }
    };
    println!("ROOT_BEFORE={}", hex(&before));

    let split = match world.split_region(a.region, Axis::X) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SPLIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("CHILD_REGION={}", split.high);
    println!("SPLIT_ENTITIES={}", world.active_region_state(split.high).map(|s| s.len()).unwrap_or(0));

    let merged = match world.merge_region(a.region) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("MERGE_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("MERGED_ENTITIES={}", merged.entities);
    println!("REPLAYED_EVENTS={}", merged.replayed_events);
    println!("CHILD_ARCHIVED={}", world.archived_regions().contains(&split.high));
    println!("ROUTE_REMOVED={}", world.split_of(a.region).is_none());

    let after = world.region_root(a.region).unwrap_or([0u8; 32]);
    println!("ROOT_AFTER={}", hex(&after));
    println!("ROOT_RESTORED={}", after == before);

    // 合并后的父区域必须仍能只凭自己的日志重建状态
    let mut auditable = false;
    if let Some((log, root)) = world.region_log_and_root(a.region) {
        let height = log.last_tick().unwrap_or(0);
        auditable = log
            .replay(&*kernel, &State::empty(), height)
            .map(|s| s.root() == root)
            .unwrap_or(false);
    }
    println!("PARENT_AUDITABLE_AFTER_MERGE={}", auditable);
    println!(
        "BOB_REGION_IS_PARENT={}",
        world.session(&bob.public_key()).map(|s| s.region == a.region).unwrap_or(false)
    );

    if after != before || !auditable || !world.archived_regions().contains(&split.high) {
        eprintln!("COALESCE_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("COALESCE_OK");
    ExitCode::SUCCESS
}

/// 跨区域根委派：世界根授权一个区域组根，组根自己签区域检查点。
///
/// 判据不是「组签名有效」，而是**整条授权链能被离线验证**：
/// 创世锚定世界根公钥 → 世界根门限签名授权 → 组根在授权范围内签名。
fn delegate() -> ExitCode {
    use wrp_root::delegation::{verify_delegated_checkpoint, DelegationInvalid};
    use wrp_root::RootCluster;
    use wrp_spec::delegation::Delegation;
    use wrp_threshold::{aggregate, partial_sign, setup};

    const WORLD_IDS: [[u8; 32]; 3] = [[0x21; 32], [0x22; 32], [0x23; 32]];

    // 1. 世界根：3 个成员、2-of-3
    let cluster = match RootCluster::bootstrap(&WORLD_IDS, 2, [0x5a; 32], 0, 1_000) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("BOOTSTRAP_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    let world_key = cluster.public_key().0;

    // 2. 创世锚定世界根公钥——没有这一步，任何人都能自带一套钥匙自称世界根
    let mut spec = GenesisSpec::demo();
    spec.threshold_public_key = Some(world_key);
    spec.threshold_m = 2;
    spec.threshold_n = 3;
    let genesis = spec.id();

    // 3. 区域组根：另一个 2-of-3 门限
    let group = match setup(2, 3, [0x6b; 32]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("GROUP_SETUP_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };

    // 4. 世界根授权：1、2 号区域，窗口 [10, 100]
    let delegation = match Delegation::new(
        genesis,
        vec![RegionId::from_raw(1), RegionId::from_raw(2)],
        group.public_key.0,
        2,
        3,
        10,
        100,
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("DELEGATION_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let holder = match cluster.current_holder() {
        Some(h) => h,
        None => {
            eprintln!("NO_HOLDER");
            return ExitCode::FAILURE;
        }
    };
    let subject = delegation.signing_subject();
    let mut partials = match cluster.partial_for_subject(&holder, &subject) {
        Ok(p) => vec![p],
        Err(e) => {
            eprintln!("PARTIAL_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    // 再找一位成员合签（不能与持有者重复）
    for index in 1..=3u16 {
        if let Some(identity) = cluster.identity_of(index) {
            if identity == holder {
                continue;
            }
            if let Ok(p) = cluster.partial_for_subject(&identity, &subject) {
                partials.push(p);
                break;
            }
        }
    }
    let attestation = match cluster.authorize_delegation(&delegation, &partials, 0) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("AUTHORIZE_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };

    println!("WORLD_KEY={}", hex(&world_key));
    println!("DELEGATE_KEY={}", hex(&group.public_key.0));
    println!("DELEGATED_REGIONS={}", delegation.regions.len());
    println!("WINDOW={}..{}", delegation.start_tick, delegation.end_tick);
    println!("ISSUERS={}", attestation.participants.len());

    // 5. 组根签一份区域检查点
    let sign_with_group = |region: u64, root: [u8; 32]| -> Checkpoint {
        let mut cp = Checkpoint {
            version: Checkpoint::VERSION,
            height: 50,
            genesis_id: genesis,
            region_id: RegionId::from_raw(region),
            state_root: root,
            event_root: [0u8; 32],
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        };
        let subject = cp.signing_subject();
        let mut parts = Vec::new();
        for index in [1u16, 3] {
            if let Some(share) = group.share(index) {
                if let Ok(p) = partial_sign(share, &subject) {
                    parts.push(p);
                }
            }
        }
        if let Ok(sig) = aggregate(&parts, 2) {
            cp.proof = CheckpointProof::Bls {
                public_key: group.public_key.0,
                participants: parts.iter().map(|p| p.index).collect(),
                signature: sig.0,
            };
        }
        cp
    };

    let cp = sign_with_group(1, [0x11; 32]);
    let accepted = verify_delegated_checkpoint(&cp, &delegation, &attestation, &spec, 50);
    println!("DELEGATED_CP_ACCEPTED={}", accepted.is_ok());
    if let Err(e) = &accepted {
        println!("DELEGATED_CP_REASON={}", e);
    }

    // 6. 越界区域
    let wrong_region = sign_with_group(3, [0x12; 32]);
    let r1 = verify_delegated_checkpoint(&wrong_region, &delegation, &attestation, &spec, 50);
    println!(
        "UNDELEGATED_REGION_REJECTED={}",
        matches!(r1, Err(DelegationInvalid::RegionNotDelegated))
    );

    // 7. 过期窗口（用验证方认为的当前高度，而不是检查点自称的 height）
    let r2 = verify_delegated_checkpoint(&cp, &delegation, &attestation, &spec, 101);
    println!(
        "EXPIRED_WINDOW_REJECTED={}",
        matches!(r2, Err(DelegationInvalid::OutsideWindow { .. }))
    );

    // 8. 另一个组签的检查点：签名有效，但不是被授权的那个组
    let other = match setup(2, 3, [0x7c; 32]) {
        Ok(s) => s,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut foreign = cp.clone();
    let subject = foreign.signing_subject();
    let parts: Vec<_> = [1u16, 2]
        .iter()
        .filter_map(|i| other.share(*i).and_then(|sh| partial_sign(sh, &subject).ok()))
        .collect();
    if let Ok(sig) = aggregate(&parts, 2) {
        foreign.proof = CheckpointProof::Bls {
            public_key: other.public_key.0,
            participants: parts.iter().map(|p| p.index).collect(),
            signature: sig.0,
        };
    }
    let r3 = verify_delegated_checkpoint(&foreign, &delegation, &attestation, &spec, 50);
    println!("FOREIGN_GROUP_REJECTED={}", r3.is_err());

    // 9. 篡改检查点体
    let mut tampered = cp.clone();
    tampered.state_root = [0xee; 32];
    let r4 = verify_delegated_checkpoint(&tampered, &delegation, &attestation, &spec, 50);
    println!("TAMPERED_BODY_REJECTED={}", r4.is_err());

    if accepted.is_ok()
        && matches!(r1, Err(DelegationInvalid::RegionNotDelegated))
        && matches!(r2, Err(DelegationInvalid::OutsideWindow { .. }))
        && r3.is_err()
        && r4.is_err()
    {
        println!("DELEGATE_OK");
        ExitCode::SUCCESS
    } else {
        eprintln!("DELEGATE_CHECK_FAILED");
        ExitCode::FAILURE
    }
}

/// 份额刷新：成员不变、公钥不变、份额全换。
///
/// 判据分成两层，且**故意把「刷新不是撤销」打印出来**：
/// 旧份额仍然能签出有效签名（编码的是同一个秘密）。把它当成撤销会高估安全性。
fn refresh() -> ExitCode {
    use wrp_root::{ClusterError, RootCluster};
    use wrp_threshold::refresh::{deal, refresh as apply_refresh};
    use wrp_threshold::{aggregate, partial_sign, setup, verify};

    // ---- 1. 门限层：公钥不变、份额全换 --------------------------------
    let original = match setup(2, 3, [0x71; 32]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SETUP_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    let world_key = original.public_key;

    let deals = match (deal(1, 2, 3, [0x72; 32]), deal(2, 2, 3, [0x73; 32])) {
        (Ok(a), Ok(b)) => vec![a, b],
        _ => {
            eprintln!("DEAL_FAIL");
            return ExitCode::FAILURE;
        }
    };
    let refreshed = match apply_refresh(&original.shares, &deals, 2, 3) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("REFRESH_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };

    println!("PUBLIC_KEY_BEFORE={}", hex(&world_key.0));
    println!("PUBLIC_KEY_AFTER={}", hex(&refreshed.public_key.0));
    println!("PUBLIC_KEY_UNCHANGED={}", world_key.0 == refreshed.public_key.0);

    let mut all_changed = true;
    for index in 1..=3u16 {
        let before = original.share(index).map(|s| s.secret);
        let after = refreshed.share(index).map(|s| s.secret);
        if before == after {
            all_changed = false;
        }
    }
    println!("ALL_SHARES_CHANGED={}", all_changed);

    let subject = [0x5a; 32];
    let sign_with = |setup: &wrp_threshold::ThresholdSetup, indices: [u16; 2]| {
        let parts: Vec<_> = indices
            .iter()
            .filter_map(|i| setup.share(*i))
            .filter_map(|share| partial_sign(share, &subject).ok())
            .collect();
        aggregate(&parts, 2).ok()
    };

    // 新份额：用**旧公钥**验证通过
    let new_ok = sign_with(&refreshed, [1, 3]).map(|s| verify(&world_key, &subject, &s));
    println!("NEW_SHARES_VERIFY_UNDER_OLD_KEY={}", new_ok.unwrap_or(false));

    // 新旧混用：必须失败（否则跨轮攒份额就能凑够门限）
    let mixed_parts: Vec<_> = [
        original.share(1).and_then(|s| partial_sign(s, &subject).ok()),
        refreshed.share(2).and_then(|s| partial_sign(s, &subject).ok()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mixed_ok = aggregate(&mixed_parts, 2)
        .map(|s| verify(&world_key, &subject, &s))
        .unwrap_or(true);
    println!("MIXED_SHARES_REJECTED={}", !mixed_ok);

    // 旧份额：仍然有效。这是诚实边界，不是缺陷。
    let old_ok = sign_with(&original, [1, 2]).map(|s| verify(&world_key, &subject, &s));
    println!("OLD_SHARES_STILL_VALID={}", old_ok.unwrap_or(false));

    // ---- 2. 集群层：旧的部分签名被拒收、租约不动 ----------------------
    let mut cluster = match RootCluster::bootstrap(
        &[[0x81; 32], [0x82; 32], [0x83; 32]],
        2,
        [0x84; 32],
        0,
        1_000,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("BOOTSTRAP_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    let holder = cluster.current_holder();

    let mut cp = Checkpoint {
        version: Checkpoint::VERSION,
        height: 7,
        genesis_id: GenesisSpec::demo().id(),
        region_id: RegionId::from_raw(1),
        state_root: [0x33; 32],
        event_root: [0u8; 32],
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };
    let cp_subject = cp.signing_subject();
    let mut stale = Vec::new();
    for index in 1..=3u16 {
        if let Some(who) = cluster.identity_of(index) {
            if let Ok(p) = cluster.partial_for_subject(&who, &cp_subject) {
                stale.push(p);
            }
        }
    }

    let only_one = match cluster.refresh_deal(1, [0x85; 32]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("CLUSTER_DEAL_FAIL: {:?}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = cluster.refresh_shares(&[only_one]) {
        eprintln!("CLUSTER_REFRESH_FAIL: {:?}", e);
        return ExitCode::FAILURE;
    }

    let stale_rejected = matches!(
        cluster.sign_checkpoint(&mut cp, &stale, 10),
        Err(ClusterError::PartialMismatch { .. })
    );
    println!("CLUSTER_STALE_PARTIALS_REJECTED={}", stale_rejected);
    println!("CLUSTER_HOLDER_UNCHANGED={}", cluster.current_holder() == holder);

    let ok = world_key.0 == refreshed.public_key.0
        && all_changed
        && new_ok.unwrap_or(false)
        && !mixed_ok
        && stale_rejected
        && cluster.current_holder() == holder;
    if !ok {
        eprintln!("REFRESH_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("REFRESH_OK");
    ExitCode::SUCCESS
}

/// 可观测导出：一个注册表，四个子系统都往它里面打点。
///
/// 判据不是「有指标接口」，而是**每个子系统真的在计数**：
/// 世界分裂/合并、审计判出造假、罚没实际扣款、入站配额丢弃。
/// 只加空钩子的实现会让这里的断言全红——这正是本轮要防的失败。
fn metrics() -> ExitCode {
    use std::sync::Arc;
    use std::time::Duration;
    use wrp_crypto::{InputSigner, RootSigner};
    use wrp_region::Axis;
    use wrp_settle::{IdentityMap, SlashPolicy, Settlement};
    use wrp_verify::{Auditor, Challenge};
    use wrp_world::World;

    let registry = Arc::new(wrp_obs::Metrics::new());

    // ---- 1. 世界：分区 → 分裂 → 合并 ---------------------------------
    const ROOT_SEED: [u8; 32] = [0x61; 32];
    let mut spec = GenesisSpec::demo();
    spec.initial_root_set = vec![RootSigner::from_seed(ROOT_SEED, spec.id()).public_key()];
    spec.threshold_m = 1;
    spec.threshold_n = 1;
    let genesis = spec.id();
    let kernel: Arc<dyn RuleKernel> = Arc::new(ReferenceKernel::new(genesis, 50_000_000));
    let authority = InputSigner::from_passphrase("world-authority", genesis);
    let mut world = World::new(
        genesis,
        demo_config(1),
        kernel,
        authority,
        Some(RootSigner::from_seed(ROOT_SEED, genesis)),
    );
    world.attach_metrics(&registry);

    let alice = InputSigner::from_passphrase("alice", genesis);
    let bob = InputSigner::from_passphrase("bob", genesis);
    let a = match world.join(alice.public_key(), (Fixed64(10i64 << 32), Fixed64(10i64 << 32))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("JOIN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = world.join(bob.public_key(), (Fixed64(20i64 << 32), Fixed64(20i64 << 32))) {
        eprintln!("JOIN_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    if let Err(e) = world.advance() {
        eprintln!("ADVANCE_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    let split = match world.split_region(a.region, Axis::X) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SPLIT_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = world.merge_region(a.region) {
        eprintln!("MERGE_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    println!("WORLD_CHILD_REGION={}", split.high);

    // ---- 2. 审计：一份诚实、一份说谎 --------------------------------
    let (log, state, _) = EventLog::demo_scenario();
    let audit_kernel = ReferenceKernel::new(log.genesis_id, 50_000_000);
    let auditor = Auditor::new(log.genesis_id, &audit_kernel).with_metrics(&registry);
    let last = log.last_tick().unwrap_or(0);
    let honest = Checkpoint {
        version: Checkpoint::VERSION,
        height: last,
        genesis_id: log.genesis_id,
        region_id: log.region_id,
        state_root: state.root(),
        event_root: log.event_root_until(last),
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };
    let mut lying = honest.clone();
    lying.state_root = [0xde; 32];
    if auditor.audit(&log, &honest).is_err() || auditor.audit(&log, &lying).is_err() {
        eprintln!("AUDIT_FAIL");
        return ExitCode::FAILURE;
    }
    println!("AUDIT_DONE=true");

    // ---- 3. 罚没：一份可罚的挑战 ------------------------------------
    const ROGUE: [u8; 32] = [0x91; 32];
    const HONEST: [u8; 32] = [0x92; 32];
    let mut settle_spec = GenesisSpec::demo();
    let rogue_signer = RootSigner::from_seed(ROGUE, settle_spec.id());
    let honest_signer = RootSigner::from_seed(HONEST, settle_spec.id());
    settle_spec.initial_root_set = vec![rogue_signer.public_key(), honest_signer.public_key()];
    settle_spec.threshold_m = 1;
    settle_spec.threshold_n = 2;
    let settle_genesis = settle_spec.id();
    let settle_kernel = ReferenceKernel::new(settle_genesis, 10_000_000);
    let mut settle_log = EventLog::new(settle_genesis, RegionId::from_raw(1));
    let mut st = State::empty();
    for tick in 1..=3u64 {
        let inputs = vec![wrp_kernel::SignedInput {
            actor: [0x01; 32],
            seq_no: tick,
            payload: InputPayload::Spawn {
                entity_id: tick,
                x: Fixed64(0),
                y: Fixed64(0),
                hp: 10,
            },
        }];
        st = match settle_log.append_tick(&settle_kernel, &st, &inputs, tick) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("APPEND_FAIL: {:?}", e);
                return ExitCode::FAILURE;
            }
        };
    }
    let mut rogue_cp = Checkpoint {
        version: Checkpoint::VERSION,
        height: 3,
        genesis_id: settle_genesis,
        region_id: RegionId::from_raw(1),
        state_root: [0xaa; 32],
        event_root: settle_log.event_root_until(3),
        region_directory_root: [0u8; 32],
        prev_checkpoint: [0u8; 32],
        proof: CheckpointProof::Unsigned,
    };
    rogue_signer.sign_checkpoint(&mut rogue_cp);

    let mut settlement =
        match Settlement::new(settle_spec.clone(), IdentityMap::new(), SlashPolicy::default()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SETTLE_INIT_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
    if let Err(e) = settlement.deposit(rogue_signer.public_key(), 1_000) {
        eprintln!("DEPOSIT_FAIL: {}", e);
        return ExitCode::FAILURE;
    }
    settlement.attach_metrics(&registry);
    let _ = settlement.handle(&Challenge::new(&rogue_cp, &settle_log), &settle_kernel);
    println!("SLASH_DONE=true");

    // ---- 4. 传输：两节点刷屏 ----------------------------------------
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("RUNTIME_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let p2p_ok = runtime.block_on(async {
        use wrp_p2p::{Config as P2pConfig, Message as P2pMessage, Node, RateLimits};

        let (plog, _, _) = EventLog::demo_scenario();
        let cfg = P2pConfig::new(plog.genesis_id, RegionId::from_raw(1))
            .with_heartbeat(Duration::from_millis(60))
            .with_limits(RateLimits {
                window: Duration::from_secs(5),
                max_messages_per_peer: 2,
                strikes_before_disconnect: 100,
                ..RateLimits::default()
            });
        let mut victim = match Node::from_seed([0xa1; 32], cfg) {
            Ok(n) => n,
            Err(_) => return false,
        };
        let mut attacker = match Node::from_seed([0xa2; 32], cfg) {
            Ok(n) => n,
            Err(_) => return false,
        };
        victim.attach_metrics(&registry);
        if victim.subscribe().is_err() || attacker.subscribe().is_err() {
            return false;
        }
        let addr = match victim.listen(wrp_p2p::loopback(0)).await {
            Ok(a) => a,
            Err(_) => return false,
        };
        if attacker
            .dial(wrp_p2p::with_peer(addr, victim.peer_id()))
            .await
            .is_err()
        {
            return false;
        }
        let _ = tokio::join!(
            attacker.drive_events_for(Duration::from_millis(400)),
            victim.drive_events_for(Duration::from_millis(400))
        );

        for i in 0..20u8 {
            let cp = Checkpoint {
                version: Checkpoint::VERSION,
                height: 1,
                genesis_id: plog.genesis_id,
                region_id: RegionId::from_raw(1),
                state_root: [i; 32],
                event_root: plog.event_root_until(1),
                region_directory_root: [0u8; 32],
                prev_checkpoint: [0u8; 32],
                proof: CheckpointProof::Unsigned,
            };
            let _ = attacker.publish(&P2pMessage::Checkpoint(cp));
            let _ = tokio::join!(
                attacker.drive_events_for(Duration::from_millis(60)),
                victim.drive_events_for(Duration::from_millis(60))
            );
        }
        true
    });
    if !p2p_ok {
        eprintln!("P2P_FAIL");
        return ExitCode::FAILURE;
    }

    // ---- 5. 导出 ----------------------------------------------------
    let snapshot = registry.snapshot();
    print!("{}", snapshot.to_text());
    // 导出总行数（含直方图的 le/count/sum/max）
    println!("METRIC_COUNT={}", snapshot.exported_lines());

    // 每个子系统都必须**真的**计到数。少一个就说明那处只是空钩子。
    let required: [(&str, i64); 6] = [
        ("world.splits", 1),
        ("world.merges", 1),
        ("verify.verdict.valid", 1),
        ("verify.verdict.checkpoint_lies", 1),
        ("settle.slash.applied", 1),
        ("p2p.flood.dropped", 1),
    ];
    let mut ok = true;
    for (name, min) in required {
        let value = snapshot.get(name).unwrap_or(-1);
        println!("CHECK {}={}", name, value);
        if value < min {
            ok = false;
        }
    }

    // 直方图：不仅要有，还要**真的观测过**、能算出分位。
    // 只注册不观测的直方图，导出里全是 0，和没有一样。
    let mut p99_audit = 0u64;
    for (name, key) in [
        ("verify.audit.duration_us", "AUDIT_LATENCY"),
        ("world.advance.duration_us", "WORLD_ADVANCE_LATENCY"),
    ] {
        let Some(histogram) = snapshot.histogram(name) else {
            println!("{}_COUNT=-1", key);
            ok = false;
            continue;
        };
        let p99 = histogram.quantile(0.99).unwrap_or(0);
        println!("{}_COUNT={}", key, histogram.count);
        println!("{}_MAX_US={}", key, histogram.max_us);
        // 分位数只能给到桶上界，所以这里明确标注 UB（upper bound）
        println!("{}_P99_UB_US={}", key, p99);
        if histogram.count == 0 || p99 == 0 || histogram.max_us == 0 {
            ok = false;
        }
        if key == "AUDIT_LATENCY" {
            p99_audit = p99;
        }
    }
    println!("P99_AUDIT_US={}", p99_audit);
    if !ok {
        eprintln!("METRICS_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("METRICS_OK");
    ExitCode::SUCCESS
}

fn flood() -> ExitCode {
    use std::time::Duration;
    use wrp_p2p::{Config as P2pConfig, Message as P2pMessage, Node, RateLimits};

    const PER_PEER: u32 = 4;
    const BURST: u64 = 40;

    let (log, _state, _kernel) = EventLog::demo_scenario();
    let limits = RateLimits {
        window: Duration::from_millis(250),
        max_messages_per_peer: PER_PEER,
        max_bytes_per_peer: 1 << 20,
        max_messages_total: 10_000,
        max_bytes_total: 64 << 20,
        strikes_before_disconnect: 2,
    };
    let cfg = P2pConfig::new(log.genesis_id, log.region_id)
        .with_heartbeat(Duration::from_millis(100))
        .with_limits(limits);

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("RUNTIME_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let last = log.last_tick().unwrap_or(0);
        let cp_at = |height: u64| Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root: [0x5a; 32],
            event_root: log.event_root_until(last),
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        };

        let mut victim = match Node::from_seed([0x61; 32], cfg) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("NODE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        let mut attacker = match Node::from_seed([0x62; 32], cfg) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("NODE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        if victim.subscribe().is_err() || attacker.subscribe().is_err() {
            eprintln!("SUBSCRIBE_FAIL");
            return ExitCode::FAILURE;
        }
        let addr = match victim.listen(wrp_p2p::loopback(0)).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("LISTEN_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = attacker
            .dial(wrp_p2p::with_peer(addr.clone(), victim.peer_id()))
            .await
        {
            eprintln!("DIAL_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
        let _ = tokio::join!(
            attacker.drive_for(Duration::from_millis(600)),
            victim.drive_for(Duration::from_millis(600))
        );

        // ---- 阶段 1：一次性突发 -------------------------------------------------
        // 40 条互不相同的检查点（同内容会被 gossipsub 自己去重，测不到本层配额）
        let burst: Vec<P2pMessage> = (0..BURST)
            .map(|k| P2pMessage::Checkpoint(cp_at(1_000 + k)))
            .collect();
        println!("FLOOD_PUBLISHED={}", burst.len());

        let (mut delivered, mut flooded, mut disconnected) = (0usize, 0usize, false);
        // 一次全发出去，只在**一个** 150ms 的窗口内 pump：
        // 这才是「单次突发」，用来证明突发只丢不断连。
        for m in &burst {
            let _ = attacker.publish(m);
        }
        {
            let events = tokio::join!(
                attacker.drive_events_for(Duration::from_millis(150)),
                victim.drive_events_for(Duration::from_millis(150))
            )
            .1;
            for e in events {
                match e {
                    wrp_p2p::NodeEvent::Message(_) => delivered += 1,
                    wrp_p2p::NodeEvent::Flood { disconnected: d, .. } => {
                        flooded += 1;
                        disconnected |= d;
                    }
                    _ => {}
                }
            }
        }
        println!("VICTIM_DELIVERED={}", delivered);
        println!("VICTIM_FLOODED={}", flooded);
        println!("VICTIM_DISCONNECTED_IN_BURST={}", disconnected);

        // ---- 阶段 2：持续刷屏 → 连续两个窗口超限后断连 -------------------------
        // 阶段 1 的突发只落在 1~2 个窗口里，按设计不该断连；要断连必须持续。
        let mut disconnected = false;
        for round in 0..8u64 {
            for k in 0..8u64 {
                let _ = attacker.publish(&P2pMessage::Checkpoint(cp_at(2_000 + round * 8 + k)));
            }
            let events = tokio::join!(
                attacker.drive_events_for(Duration::from_millis(120)),
                victim.drive_events_for(Duration::from_millis(120))
            )
            .1;
            for e in events {
                if let wrp_p2p::NodeEvent::Flood { disconnected: d, .. } = e {
                    disconnected |= d;
                }
            }
            if disconnected {
                break;
            }
        }
        println!("VICTIM_DISCONNECTED_UNDER_SUSTAINED={}", disconnected);

        // ---- 阶段 3：新来的正常节点必须照常送达 --------------------------------
        let mut honest = match Node::from_seed([0x63; 32], cfg) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("NODE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        if honest.subscribe().is_err() {
            eprintln!("SUBSCRIBE_FAIL");
            return ExitCode::FAILURE;
        }
        if let Err(e) = honest
            .dial(wrp_p2p::with_peer(addr, victim.peer_id()))
            .await
        {
            eprintln!("DIAL_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
        let _ = tokio::join!(
            honest.drive_for(Duration::from_millis(600)),
            victim.drive_for(Duration::from_millis(600))
        );

        let honest_cp = P2pMessage::Checkpoint(cp_at(7_777));
        let mut honest_delivered = false;
        for _ in 0..25 {
            let _ = honest.publish(&honest_cp);
            let events = tokio::join!(
                honest.drive_events_for(Duration::from_millis(100)),
                victim.drive_events_for(Duration::from_millis(100))
            )
            .1;
            if events
                .into_iter()
                .any(|e| matches!(e, wrp_p2p::NodeEvent::Message(m) if *m == honest_cp))
            {
                honest_delivered = true;
                break;
            }
        }
        println!("HONEST_DELIVERED_AFTER_FLOOD={}", honest_delivered);
        println!("VICTIM_DROPPED_TOTAL={}", victim.dropped_total());

        // 判据：刷屏被压住（放行数远小于发布数）、确实上报了丢弃、
        // 且正常节点没有被连坐。
        let capped = delivered < BURST as usize;
        let reported = flooded > 0;
        println!("CAP_ENFORCED={}", capped);
        println!("FLOOD_REPORTED={}", reported);

        if !capped || !reported || !honest_delivered {
            eprintln!("FLOOD_CHECK_FAILED");
            return ExitCode::FAILURE;
        }
        println!("FLOOD_OK");
        ExitCode::SUCCESS
    })
}

/// 观察者闭环：收到假检查点 → 审计 → 广播证据 → 对方独立复核。
fn watch() -> ExitCode {
    use std::time::Duration;
    use wrp_observer::{Observation, Observer};
    use wrp_p2p::{Config as P2pConfig, Message as P2pMessage, Node};

    const FAKE: [u8; 32] = [0xaa; 32];

    let (log, state, kernel) = EventLog::demo_scenario();
    let cfg = P2pConfig::new(log.genesis_id, log.region_id)
        .with_heartbeat(Duration::from_millis(100));

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("RUNTIME_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let cp_at = |height: u64, root: [u8; 32], prev: [u8; 32]| Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root: root,
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: prev,
            proof: CheckpointProof::Unsigned,
        };

        let mut observer = match Observer::new(&kernel, log.clone()) {
            Some(o) => o,
            None => {
                eprintln!("OBSERVER_INIT_FAIL");
                return ExitCode::FAILURE;
            }
        };

        let mut watcher = match Node::from_seed([0x31; 32], cfg) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("NODE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        let mut publisher = match Node::from_seed([0x32; 32], cfg) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("NODE_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        if watcher.subscribe().is_err() || publisher.subscribe().is_err() {
            eprintln!("SUBSCRIBE_FAIL");
            return ExitCode::FAILURE;
        }
        let addr = match watcher.listen(wrp_p2p::loopback(0)).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("LISTEN_FAIL: {}", e);
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = publisher
            .dial(wrp_p2p::with_peer(addr, watcher.peer_id()))
            .await
        {
            eprintln!("DIAL_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
        // 握手 + 订阅传播 + mesh 成形。此刻还没有业务消息，丢弃是安全的。
        let _ = tokio::join!(
            watcher.drive_for(Duration::from_millis(800)),
            publisher.drive_for(Duration::from_millis(800))
        );

        println!(
            "OBSERVER_TRUSTED_BEFORE={}",
            observer
                .trusted_height()
                .map(|h| h.to_string())
                .unwrap_or_else(|| "none".to_string())
        );

        let s1 = match log.replay(&kernel, &State::empty(), 1) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("REPLAY_FAIL: {:?}", e);
                return ExitCode::FAILURE;
            }
        };

        // ---- 阶段 1：诚实检查点建立可信基线 ----------------------------------
        // 注意：这段必须「边收边判」，不能先 drive_for 再去看历史——
        // 空转会消费掉消息并丢弃，观察者就永远看不到它。这个坑我踩过一次。
        let honest = cp_at(1, s1.root(), [0u8; 32]);
        if !publish_until(
            &mut publisher,
            &mut watcher,
            &P2pMessage::Checkpoint(honest.clone()),
        )
        .await
        {
            eprintln!("PUBLISH_HONEST_FAIL");
            return ExitCode::FAILURE;
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline && observer.trusted_height() != Some(1) {
            let (_, watcher_events) = tokio::join!(
                publisher.drive_events_for(Duration::from_millis(150)),
                watcher.drive_events_for(Duration::from_millis(150))
            );
            for event in watcher_events {
                let wrp_p2p::NodeEvent::Message(msg) = event else { continue };
                let P2pMessage::Checkpoint(cp) = *msg else { continue };
                if let Observation::Valid { trusted_height, .. } = observer.observe(&cp) {
                    println!("OBSERVER_ACCEPTED={}", trusted_height);
                }
            }
        }
        if observer.trusted_height() != Some(1) {
            eprintln!("OBSERVER_TRUST_NOT_ESTABLISHED");
            return ExitCode::FAILURE;
        }

        // ---- 阶段 2：伪造状态根 → 审计 → 广播证据 ----------------------------
        let mut forged = cp_at(3, state.root(), honest.hash());
        forged.state_root = FAKE;
        println!("FORGED_CP={}", hex(&forged.hash()));
        if !publish_until(
            &mut publisher,
            &mut watcher,
            &P2pMessage::Checkpoint(forged.clone()),
        )
        .await
        {
            eprintln!("PUBLISH_FORGED_FAIL");
            return ExitCode::FAILURE;
        }

        let mut fraud = false;
        let mut evidence_sent = false;
        let mut reverified = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);

        while tokio::time::Instant::now() < deadline && !(evidence_sent && reverified) {
            let (publisher_events, watcher_events) = tokio::join!(
                publisher.drive_events_for(Duration::from_millis(150)),
                watcher.drive_events_for(Duration::from_millis(150))
            );

            for event in watcher_events {
                let wrp_p2p::NodeEvent::Message(msg) = event else { continue };
                let P2pMessage::Checkpoint(cp) = *msg else { continue };
                match observer.observe(&cp) {
                    Observation::Fraud { height, evidence, rollback } => {
                        fraud = true;
                        println!("OBSERVER_FRAUD_HEIGHT={}", height);
                        println!(
                            "OBSERVER_ROLLBACK_TO={}",
                            rollback
                                .trusted_height
                                .map(|h| h.to_string())
                                .unwrap_or_else(|| "none".to_string())
                        );
                        // 关键动作：把证据广播出去，而不是自己知道就算了
                        if watcher.publish(&P2pMessage::Challenge(*evidence)).is_ok() {
                            evidence_sent = true;
                            println!("EVIDENCE_BROADCAST=true");
                        }
                    }
                    Observation::CannotJudge { reason } => {
                        println!("OBSERVER_CANNOT_JUDGE={}", reason);
                    }
                    Observation::Ignored { reason } => {
                        println!("OBSERVER_IGNORED={}", reason);
                    }
                    Observation::Valid { .. } => {}
                }
            }

            // 发布者此刻扮演「收到证据的第三方」：独立复核，不信提交者
            for event in publisher_events {
                let wrp_p2p::NodeEvent::Message(msg) = event else { continue };
                let P2pMessage::Challenge(ch) = *msg else { continue };
                match ch.verify(&kernel, &log.genesis_id) {
                    Ok(report) if report.verdict.is_fraud() => {
                        reverified = true;
                        println!("EVIDENCE_REVERIFIED=true");
                    }
                    _ => println!("EVIDENCE_REVERIFIED=false"),
                }
            }
        }

        println!("OBSERVER_VERDICT={}", if fraud { "fraud" } else { "none" });
        println!("ROLLBACK_TRUSTED={}", observer.trusted_height().unwrap_or(0));

        if !fraud || !evidence_sent || !reverified || observer.trusted_height() != Some(1) {
            eprintln!("WATCH_CHECK_FAILED");
            return ExitCode::FAILURE;
        }
        println!("WATCH_OK");
        ExitCode::SUCCESS
    })
}

/// 反复尝试发布，直到成功或超时。gossipsub 在 mesh 未成形时会报 InsufficientPeers。
async fn publish_until(
    publisher: &mut wrp_p2p::Node,
    watcher: &mut wrp_p2p::Node,
    message: &wrp_p2p::Message,
) -> bool {
    use std::time::Duration;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if publisher.publish(message).is_ok() {
            return true;
        }
        let _ = tokio::join!(
            publisher.drive_for(Duration::from_millis(150)),
            watcher.drive_for(Duration::from_millis(150))
        );
    }
    false
}

/// 数据可用性：多副本写入、丢副本仍可重建、健康副本不足时拒绝服务。
fn da() -> ExitCode {
    use std::fs;
    use wrp_da::{Bundle, DaConfig, DaError, ReplicaState, ReplicaStore};

    let (log, state, kernel) = EventLog::demo_scenario();
    let root = std::env::temp_dir().join(format!("wrp-da-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);

    let config = match DaConfig::new(3, 2) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("DA_CONFIG_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let store = match ReplicaStore::open(&root, config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("DA_OPEN_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("REPLICAS={}", config.replicas);
    println!("REQUIRED={}", config.required);

    // 1. 写入三个高度的 bundle（每个高度都是一份自包含的检查点 + 日志）
    let mut prev = [0u8; 32];
    let mut bundles = Vec::new();
    for height in 1..=3u64 {
        let s = match log.replay(&kernel, &State::empty(), height) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("REPLAY_FAIL: {:?}", e);
                return ExitCode::FAILURE;
            }
        };
        let cp = Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root: s.root(),
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: prev,
            proof: CheckpointProof::Unsigned,
        };
        prev = cp.hash();
        bundles.push(Bundle { checkpoint: cp, log: log.clone() });
    }
    let mut written_all = true;
    for bundle in &bundles {
        match store.put(bundle) {
            Ok(r) if r.written.len() == config.replicas => {}
            _ => written_all = false,
        }
    }
    println!("PUT_BUNDLES={}", bundles.len());
    println!("PUT_ALL_REPLICAS={}", written_all);

    let region = log.region_id;
    let top = 3u64;
    let path_of = |index: usize| {
        store
            .replica_dir(index)
            .join(region.to_string())
            .join(format!("{}.wrp", top))
    };

    // 2. 删掉一份副本，仍能读（3 份里丢 1 份 = 2 份，达到 required）
    if fs::remove_file(path_of(0)).is_err() {
        eprintln!("DELETE_REPLICA_FAIL");
        return ExitCode::FAILURE;
    }
    let survived_loss = store.get(region, top).is_ok();
    println!("SURVIVES_ONE_LOSS={}", survived_loss);

    // 3. 修回去，再单独演示「坏副本」——否则两件事叠在一起，健康数会掉到 1
    if store.put(&bundles[2]).is_err() {
        eprintln!("RESTORE_FAIL");
        return ExitCode::FAILURE;
    }
    let mut bytes = match fs::read(path_of(2)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("READ_REPLICA_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    if fs::write(path_of(2), &bytes).is_err() {
        eprintln!("CORRUPT_REPLICA_FAIL");
        return ExitCode::FAILURE;
    }
    println!("CORRUPT_REPLICA_STATE={:?}", store.read_one(2, region, top));
    let read = match store.get(region, top) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("GET_AFTER_CORRUPTION_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("CORRUPT_DETECTED={}", !read.corrupt.is_empty());
    println!("HEALTHY_AFTER_CORRUPTION={}", read.healthy);

    // 4. 健康副本降到 1 < required 2：必须拒绝服务，而不是「尽力而为」
    if fs::remove_file(path_of(1)).is_err() {
        eprintln!("DELETE_REPLICA_FAIL");
        return ExitCode::FAILURE;
    }
    let quorum_refused = matches!(
        store.get(region, top),
        Err(DaError::Unavailable { healthy: 1, required: 2 })
    );
    println!("QUORUM_REFUSED={}", quorum_refused);
    println!(
        "HEALTH={:?}",
        store.health(region, top)
            .iter()
            .map(|s| match s {
                ReplicaState::Ok => "ok",
                ReplicaState::Missing => "missing",
                ReplicaState::Corrupt => "corrupt",
            })
            .collect::<Vec<_>>()
    );

    // 5. 修复：健康副本已经归零，从手里的 bundle 重新写满（运维动作，不是自动修复）
    if store.put(&bundles[2]).is_err() {
        eprintln!("REPAIR_FAIL");
        return ExitCode::FAILURE;
    }
    let repaired = store.get(region, top).is_ok();
    println!("REPAIRED={}", repaired);

    // 6. 从存储重建：重放到检查点高度，状态根必须与检查点一致
    let (rebuilt, rebuilt_state) = match store.rebuild(region, &kernel) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("REBUILD_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let root_match = rebuilt_state.root() == rebuilt.checkpoint.state_root;
    println!("REBUILT_HEIGHT={}", rebuilt.checkpoint.height);
    println!("REBUILT_ROOT_MATCH={}", root_match);
    let same_as_live = rebuilt_state.root() == state.root();
    println!("REBUILT_EQUALS_LIVE={}", same_as_live);
    println!("GENESIS_RECOVERABLE={}", store.genesis_of(region).is_some());

    let _ = fs::remove_dir_all(&root);

    if !written_all
        || !survived_loss
        || read.corrupt.is_empty()
        || !quorum_refused
        || !repaired
        || !root_match
        || !same_as_live
    {
        eprintln!("DA_CHECK_FAILED");
        return ExitCode::FAILURE;
    }
    println!("DA_OK");
    ExitCode::SUCCESS
}

/// 十六进制解码。行协议里传输固定长度字节用。
fn from_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// 多进程门限签名：领导进程只持有自己那一份，工作进程持有另一份，
/// 通过 TCP 交换部分签名后聚合。验证的是「**份额可以分散持有**」这一条。
///
/// 注意：这是本地模拟。真实部署需要 DKG 或安全的份额分发，
/// 而这里两边用同一个 dealer 种子在本地重建份额——只用于验证协议链路。
fn node(args: &[String]) -> ExitCode {
    use std::io::{BufRead, BufReader, Write};

    let role = args.get(2).map(|s| s.as_str()).unwrap_or("");
    let threshold: u16 = arg_value(args, "--threshold")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let total: u16 = arg_value(args, "--total")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let seed_hex = arg_value(args, "--seed").unwrap_or_else(|| "07".repeat(32));
    let seed = match from_hex(&seed_hex).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(s) => s,
        None => {
            eprintln!("BAD_SEED");
            return ExitCode::FAILURE;
        }
    };

    let setup = match wrp_threshold::setup(threshold, total, seed) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SETUP_FAIL: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let subject = wrp_spec::hash_bytes(b"cluster-checkpoint");

    match role {
        "leader" => {
            use std::net::TcpListener;

            let leader_index: u16 = arg_value(args, "--index")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);

            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("BIND_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => {
                    eprintln!("ADDR_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            // 必须先刷出端口，父进程要靠它拉起 worker。
            println!("PORT={}", port);
            let _ = std::io::stdout().flush();

            let own_share = match setup.share(leader_index) {
                Some(s) => s,
                None => {
                    eprintln!("NO_LOCAL_SHARE");
                    return ExitCode::FAILURE;
                }
            };
            let own_partial = match wrp_threshold::partial_sign(own_share, &subject) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("PARTIAL_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let (stream, _) = match listener.accept() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ACCEPT_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let mut reader = match stream.try_clone() {
                Ok(s) => BufReader::new(s),
                Err(_) => {
                    eprintln!("CLONE_FAIL");
                    return ExitCode::FAILURE;
                }
            };
            let mut writer = stream;

            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                eprintln!("HELLO_FAIL");
                return ExitCode::FAILURE;
            }
            let worker_index: u16 = line
                .trim()
                .strip_prefix("HELLO ")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            println!("WORKER_INDEX={}", worker_index);

            let _ = writeln!(writer, "SIGN {}", hex(&subject));
            let _ = writer.flush();

            line.clear();
            if reader.read_line(&mut line).is_err() {
                eprintln!("PARTIAL_READ_FAIL");
                return ExitCode::FAILURE;
            }
            let fields: Vec<&str> = line.trim().split(' ').collect();
            let remote_bytes = match from_hex(fields.get(2).copied().unwrap_or("")) {
                Some(b) => b,
                None => {
                    eprintln!("PARTIAL_DECODE_FAIL");
                    return ExitCode::FAILURE;
                }
            };
            let remote_sig: [u8; 96] = match remote_bytes.try_into() {
                Ok(s) => s,
                Err(_) => {
                    eprintln!("PARTIAL_LEN_FAIL");
                    return ExitCode::FAILURE;
                }
            };
            let _ = writeln!(writer, "BYE");

            let partials = vec![
                own_partial,
                wrp_threshold::PartialSignature { index: worker_index, bytes: remote_sig },
            ];
            let aggregate = match wrp_threshold::aggregate(&partials, threshold) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("AGGREGATE_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let ok = wrp_threshold::verify(&setup.public_key, &subject, &aggregate);
            println!("PARTICIPANTS={}", partials.len());
            println!("CROSS_PROCESS_OK={}", ok);
            if !ok {
                eprintln!("NODE_CHECK_FAILED");
                return ExitCode::FAILURE;
            }
            println!("NODE_OK");
            ExitCode::SUCCESS
        }
        "worker" => {
            use std::net::TcpStream;

            let port: u16 = match arg_value(args, "--port").and_then(|v| v.parse().ok()) {
                Some(p) => p,
                None => {
                    eprintln!("BAD_PORT");
                    return ExitCode::FAILURE;
                }
            };
            let index: u16 = match arg_value(args, "--index").and_then(|v| v.parse().ok()) {
                Some(i) => i,
                None => {
                    eprintln!("BAD_INDEX");
                    return ExitCode::FAILURE;
                }
            };
            let share = match setup.share(index) {
                Some(s) => s,
                None => {
                    eprintln!("NO_SHARE");
                    return ExitCode::FAILURE;
                }
            };

            let stream = match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("CONNECT_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let mut reader = match stream.try_clone() {
                Ok(s) => BufReader::new(s),
                Err(_) => {
                    eprintln!("CLONE_FAIL");
                    return ExitCode::FAILURE;
                }
            };
            let mut writer = stream;

            let _ = writeln!(writer, "HELLO {}", index);
            let _ = writer.flush();

            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                eprintln!("SIGN_READ_FAIL");
                return ExitCode::FAILURE;
            }
            let subject_bytes = match from_hex(line.trim().strip_prefix("SIGN ").unwrap_or("")) {
                Some(b) => b,
                None => {
                    eprintln!("SUBJECT_DECODE_FAIL");
                    return ExitCode::FAILURE;
                }
            };

            let partial = match wrp_threshold::partial_sign(share, &subject_bytes) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("PARTIAL_FAIL: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let _ = writeln!(writer, "PARTIAL {} {}", index, hex(&partial.bytes));
            let _ = writer.flush();

            let mut bye = String::new();
            let _ = reader.read_line(&mut bye);

            println!("WORKER_INDEX={}", index);
            println!("PARTIAL_SENT=true");
            println!("WORKER_OK");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: wrp-cli node <leader|worker> [--port N] [--index N] [--threshold M] [--total N] [--seed HEX]");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("node") {
        return node(&args);
    }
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
        Some("seq") => seq(),
        Some("world") => world(),
        Some("recover") => recover(),
        Some("root") => root(),
        Some("threshold") => threshold(),
        Some("cluster") => cluster(),
        Some("dkg") => dkg(),
        Some("worldroot") => worldroot(),
        Some("thresholdcp") => thresholdcp(),
        Some("challenge") => challenge(),
        Some("p2p") => p2p(&args),
        Some("watch") => watch(),
        Some("da") => da(),
        Some("flood") => flood(),
        Some("slash") => slash(),
        Some("hotregion") => hotregion(),
        Some("coalesce") => coalesce(),
        Some("delegate") => delegate(),
        Some("refresh") => refresh(),
        Some("metrics") => metrics(),
        Some("bench") => bench(),
        _ => {
            eprintln!(
                "usage: wrp-cli <vector|replay|tamper|wasm|checkpoint|proof|split|net|seq|world|recover|root|threshold|cluster|dkg|worldroot|thresholdcp|challenge|p2p|watch|da|flood|slash|hotregion|coalesce|delegate|refresh|metrics|bench>"
            );
            ExitCode::FAILURE
        }
    }
}
