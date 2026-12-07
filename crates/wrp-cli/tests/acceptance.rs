//! 产品级验收：每条断言都必须能在删光本地状态后独立复核。
//!
//! 禁止为了「让测试通过」而放宽断言或 mock 掉确定性校验。
//! 若某条断言当前实现不了，应保持失败并在文档中记录，而不是删除它。

use std::process::Command;

use wrp_crypto::{InputSigner, InputVerifier, VerifyError};
use wrp_kernel::{InputPayload, ReferenceKernel, RuleKernel, SignedInput, State};
use wrp_log::{CheckpointChainError, EventLog, LogError, ReplayError};
use wrp_spec::{Checkpoint, Event, Fixed64, GenesisSpec, RegionId};

fn cli(arg: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrp-cli"));
    cmd.arg(arg);
    cmd
}

fn run_ok(arg: &str) -> String {
    let out = cli(arg).output().expect("spawn cli");
    assert!(
        out.status.success(),
        "`{}` failed\nstdout: {}\nstderr: {}",
        arg,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

fn field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|s| s.trim().to_string())
}

fn require(text: &str, key: &str) -> String {
    field(text, key).unwrap_or_else(|| panic!("missing key {}", key))
}

// ---------------------------------------------------------------- T-01

#[test]
fn t01_two_processes_emit_identical_vectors() {
    let a = cli("vector").output().expect("spawn a");
    let b = cli("vector").output().expect("spawn b");
    assert!(a.status.success() && b.status.success());
    assert_eq!(a.stdout, b.stdout, "两次独立进程输出必须逐字节一致");

    let text = String::from_utf8(a.stdout).unwrap();
    for key in [
        "GENESIS_ID=",
        "TICK_1=",
        "TICK_2=",
        "TICK_3=",
        "FINAL_STATE=",
        "EVENT_ROOT=",
        "SPEC_ID=",
        "RULES_HASH=",
    ] {
        assert!(text.contains(key), "缺少向量字段 {}", key);
    }
    println!("{}", text);
}

// ---------------------------------------------------------------- T-02

#[test]
fn t02_tamper_is_located_to_exact_tick() {
    let text = run_ok("tamper");
    assert!(
        text.contains("TAMPER_DETECTED tick=2"),
        "篡改必须定位到具体 tick，实际输出: {}",
        text
    );
}

// ---------------------------------------------------------------- T-03

#[test]
fn t03_canonical_vectors_are_pinned() {
    // 2026-12-01 架构升级（链式事件 + Merkle 状态树 + 域分隔）后重新固化。
    // 同日追加 Despawn 规则：只有 RULES_HASH 变化，SPEC_ID/FINAL_STATE/EVENT_ROOT
    // 逐字节不变 —— 这证明新增规则类型没有破坏既有编码兼容性。
    // 2026-12-03 创世编码升 v3（新增 threshold_public_key 锚点）：
    //   SPEC_ID / GENESIS_ID / EVENT_ROOT 变化（事件 ID 含 genesis，属预期），
    //   FINAL_STATE 逐字节不变 —— 状态根与创世无关，说明只动了签名/创世层。
    // 任何编码变更都必须显式更新这里，并重审历史兼容性。
    const SPEC_ID: &str = "de33875fca6f2f2db77e84345d10f74522feaea8544b5f78e7ce9abb8605ea74";
    const FINAL_STATE: &str = "6a61a21e11d5174c3a65af71cd8cdeebba97e70bdfa72771f00c65fc149b8709";
    const EVENT_ROOT: &str = "4957484d85b8543272c7552a8b3d93d1ca78b9f391160bd6b6cd014cc678a1ef";
    const RULES_HASH: &str = "9ebefacd0ec01efe0f063a6fd0c71e6ba42d03e0e780bf12ce82e8a68fd7c21a";

    let text = run_ok("vector");
    assert_eq!(require(&text, "SPEC_ID="), SPEC_ID);
    assert_eq!(require(&text, "GENESIS_ID="), SPEC_ID, "创世 ID 必须由 spec 派生");
    assert_eq!(require(&text, "FINAL_STATE="), FINAL_STATE);
    assert_eq!(require(&text, "EVENT_ROOT="), EVENT_ROOT);
    assert_eq!(require(&text, "RULES_HASH="), RULES_HASH);
}

// ---------------------------------------------------------------- T-04

#[test]
fn t04_fuel_exhaustion_reports_without_panic() {
    use wrp_kernel::KernelError;

    // 参考内核
    let reference = ReferenceKernel::new([1; 32], 1);
    let inputs = vec![SignedInput {
        actor: [2; 32],
        seq_no: 1,
        payload: InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 1,
        },
    }];
    assert!(matches!(
        reference.step(&State::empty(), &inputs, 1),
        Err(KernelError::FuelExhausted { .. })
    ));

    // WASM 内核：燃料不足必须由规则层返回错误码，不得走 trap。
    let wasm = wrp_kernel::wasm_kernel::WasmKernel::new([1; 32], 100).expect("compile");
    let mut seeded = State::empty();
    seeded.entities.insert(
        1,
        wrp_kernel::Entity { id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 10 },
    );
    let move_input = vec![SignedInput {
        actor: [2; 32],
        seq_no: 2,
        payload: InputPayload::Move {
            entity_id: 1,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        },
    }];
    assert!(matches!(
        wasm.step(&seeded, &move_input, 1),
        Err(KernelError::FuelExhausted { .. })
    ));
}

// ---------------------------------------------------------------- T-05

#[test]
fn t05_log_roundtrip_preserves_replay() {
    let (log, state, kernel) = EventLog::demo_scenario();
    let bytes = log.encode();
    let decoded = EventLog::decode(&bytes).expect("日志必须能从磁盘读回");

    assert_eq!(decoded.events.len(), log.events.len());
    assert_eq!(decoded.event_root(), log.event_root());
    let rebuilt = decoded
        .replay(&kernel, &State::empty(), 3)
        .expect("读回后必须可重放");
    assert_eq!(rebuilt.root(), state.root());

    // 截断必须拒绝，而不是静默接受半截日志
    let mut truncated = bytes.clone();
    truncated.pop();
    assert!(EventLog::decode(&truncated).is_none());
}

// ---------------------------------------------------------------- T-06

#[test]
fn t06_checkpoint_roundtrip_and_resume() {
    let text = run_ok("checkpoint");
    assert!(text.contains("CHECKPOINT_OK"), "{}", text);
    let height = require(&text, "CHECKPOINT_HEIGHT=");
    assert_eq!(height, "3");
    assert_eq!(
        require(&text, "RESUMED_ROOT="),
        require(&text, "CHECKPOINT_STATE_ROOT=")
    );

    // 库级：检查点的状态根被篡改时必须拒绝续跑
    let (log, state, kernel) = EventLog::demo_scenario();
    let mut cp = log.checkpoint(&state, [0u8; 32]);
    cp.state_root = [0xee; 32];
    assert_eq!(
        log.replay_from_checkpoint(&kernel, &cp, &state, 3),
        Err(ReplayError::CheckpointMismatch { field: "state_root" })
    );
}

// ---------------------------------------------------------------- T-07

#[test]
fn t07_split_then_merge_restores_same_root() {
    let text = run_ok("split");
    assert!(text.contains("SPLIT_OK"), "{}", text);
    assert_eq!(
        require(&text, "MERGED_ROOT="),
        require(&text, "ORIGINAL_ROOT="),
        "分裂后合并必须还原同一个状态根"
    );
    let mirrored: usize = require(&text, "MIRRORED=").parse().unwrap();
    assert!(mirrored > 0, "边界带必须产生镜像实体");
}

// ---------------------------------------------------------------- T-08

#[test]
fn t08_wasm_and_reference_agree() {
    let text = run_ok("wasm");
    assert!(text.contains("AB_CONSISTENT"), "{}", text);
    assert_eq!(
        require(&text, "REF_ROOT="),
        require(&text, "WASM_ROOT="),
        "两个内核实现同一输入的根必须逐字节一致"
    );
}

// ---------------------------------------------------------------- T-09

#[test]
fn t09_every_entity_has_a_verifiable_proof() {
    let text = run_ok("proof");
    assert!(text.contains("PROOF_OK"), "{}", text);
    let ratio = require(&text, "PROOF_VERIFIED=");
    let (ok, total) = ratio.split_once('/').expect("格式 n/m");
    assert_eq!(ok, total, "所有实体都应能出具证明");
    assert_eq!(require(&text, "FORGED_REJECTED="), "true");
}

// ---------------------------------------------------------------- T-10

#[test]
fn t10_forged_signature_is_rejected() {
    let genesis = GenesisSpec::demo().id();
    let signer = InputSigner::from_passphrase("alice", genesis);
    let verifier = InputVerifier::new(genesis);

    let env = signer.sign(RegionId::from_raw(1),
        1,
        1,
        InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ZERO },
    );
    assert!(verifier.verify(&env).is_ok());

    // 篡改 payload
    let mut tampered = env.clone();
    tampered.payload = InputPayload::Damage { entity_id: 1, amount: 999 };
    assert_eq!(verifier.verify(&tampered), Err(VerifyError::BadSignature));

    // 跨世界重放
    assert_eq!(
        InputVerifier::new([0x99; 32]).verify(&env),
        Err(VerifyError::BadSignature)
    );

    // 跨区域重放
    let mut moved = env.clone();
    moved.region_id = RegionId::from_raw(2);
    assert_eq!(verifier.verify(&moved), Err(VerifyError::BadSignature));
}

// ---------------------------------------------------------------- T-11

#[test]
fn t11_duplicate_seq_no_is_rejected_without_partial_write() {
    let (genesis, batches) = EventLog::demo_inputs();
    let kernel = ReferenceKernel::new(genesis, 1_000_000);
    let mut log = EventLog::new(genesis, RegionId::from_raw(1));
    let mut state = State::empty();

    let (tick1, inputs1) = &batches[0];
    state = log.append_tick(&kernel, &state, inputs1, *tick1).unwrap();
    let events_after_first = log.events.len();

    // 同一批输入再次提交（新 tick）：必须拒绝
    let err = log.append_tick(&kernel, &state, inputs1, *tick1 + 100);
    assert!(
        matches!(err, Err(LogError::DuplicateSeqNo { .. })),
        "重复 seq_no 必须拒绝，实际: {:?}",
        err
    );
    assert_eq!(log.events.len(), events_after_first, "被拒绝的 tick 不得留下事件");
}

// ---------------------------------------------------------------- T-12

#[test]
fn t12_topic_budget_downgrades_instead_of_overflowing() {
    let text = run_ok("net");
    assert!(text.contains("NET_OK"), "{}", text);
    let topics: usize = require(&text, "TOPICS=").parse().unwrap();
    assert!(topics <= 100, "topic 数必须落在预算内，实际 {}", topics);
    assert_eq!(require(&text, "DOWNGRADED="), "true");
    assert_eq!(require(&text, "REGION_100_PLAYERS_KBPS="), "9600");
}

// ---------------------------------------------------------------- T-13

#[test]
fn t13_decoders_reject_trailing_bytes_and_forgery() {
    let payload = InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ZERO };
    let mut bytes = payload.canonical_bytes();
    bytes.push(0);
    assert!(InputPayload::from_bytes(&bytes).is_none(), "尾随字节必须拒绝");

    let mut spec_bytes = GenesisSpec::demo().canonical_bytes();
    spec_bytes.push(0);
    assert!(GenesisSpec::from_bytes(&spec_bytes).is_none());

    let genesis = GenesisSpec::demo().id();
    let event = Event::new(genesis, RegionId::from_raw(1), 1, [3; 32], 1, vec![1, 2, 3], genesis);
    let mut event_bytes = event.canonical_bytes();
    let last = event_bytes.len() - 1;
    event_bytes[last] ^= 0xff;
    assert!(Event::from_bytes(&event_bytes).is_none(), "内容寻址必须拒绝伪造");

    let mut cp_bytes = {
        let (log, state, _) = EventLog::demo_scenario();
        log.checkpoint(&state, [0u8; 32]).canonical_bytes()
    };
    cp_bytes.push(0);
    assert!(Checkpoint::from_bytes(&cp_bytes).is_none());
}

// ---------------------------------------------------------------- T-14

#[test]
fn t14_broken_checkpoint_link_is_detected() {
    let (log, state, _) = EventLog::demo_scenario();
    let cp1 = log.checkpoint(&state, [0u8; 32]);

    let mut cp2 = cp1.clone();
    cp2.height = cp1.height + 1;
    cp2.prev_checkpoint = [0xaa; 32]; // 故意断链

    assert_eq!(
        EventLog::verify_checkpoint_chain(&[cp1.clone(), cp2]),
        Err(CheckpointChainError::BrokenLink { index: 1 })
    );

    // 单点链是合法的
    assert!(EventLog::verify_checkpoint_chain(&[cp1]).is_ok());
    // 空链不合法
    assert_eq!(
        EventLog::verify_checkpoint_chain(&[]),
        Err(CheckpointChainError::Empty)
    );
}

// ---------------------------------------------------------------- T-15

#[test]
fn t15_regions_are_isolated() {
    let text = run_ok("seq");
    assert!(text.contains("SEQ_OK"), "{}", text);
    assert_eq!(require(&text, "ISOLATION_OK="), "true");
    assert_eq!(require(&text, "REGION_A_ENTITIES="), "2");
    assert_eq!(require(&text, "REGION_B_ENTITIES="), "1");
    assert_ne!(
        require(&text, "REGION_A_ROOT="),
        require(&text, "REGION_B_ROOT="),
        "两个区域的状态根必须不同"
    );
}

// ---------------------------------------------------------------- T-16

#[test]
fn t16_conflicting_writes_resolve_identically_regardless_of_arrival_order() {
    let genesis = [0x33u8; 32];
    let spawn = SignedInput {
        actor: [1; 32],
        seq_no: 1,
        payload: InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 100,
        },
    };
    // 同一实体、同一 tick、两个不同 actor：真实冲突
    let a = SignedInput {
        actor: [0xaa; 32],
        seq_no: 10,
        payload: InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ZERO },
    };
    let b = SignedInput {
        actor: [0xbb; 32],
        seq_no: 11,
        payload: InputPayload::Move {
            entity_id: 1,
            dx: Fixed64(2i64 << 32),
            dy: Fixed64::ZERO,
        },
    };

    let run = |order: [&SignedInput; 2]| -> wrp_spec::Hash32 {
        let kernel = ReferenceKernel::new(genesis, 1_000_000);
        let mut log = EventLog::new(genesis, RegionId::from_raw(1));
        let s1 = log
            .append_tick(&kernel, &State::empty(), std::slice::from_ref(&spawn), 1)
            .unwrap();
        let s2 = log
            .append_tick(&kernel, &s1, &[(*order[0]).clone(), (*order[1]).clone()], 2)
            .unwrap();
        s2.root()
    };

    assert_eq!(
        run([&a, &b]),
        run([&b, &a]),
        "到达顺序不得影响冲突结果（全序排序必须吸收顺序）"
    );
}

// ---------------------------------------------------------------- T-17

#[test]
fn t17_checkpoint_signature_is_verified_not_assumed() {
    let text = run_ok("seq");
    assert_eq!(require(&text, "SIGNATURE_OK="), "true");
    assert_eq!(require(&text, "FORGED_REJECTED="), "true");
    assert_eq!(
        require(&text, "CHECKPOINT_SIGNERS="),
        "1",
        "单签阶段必须恰好一个签名者"
    );
    let height: u64 = require(&text, "CHECKPOINT_HEIGHT=").parse().unwrap();
    assert!(height >= 4, "检查点高度应随推进增长");
}

// ---------------------------------------------------------------- T-18

#[test]
fn t18_world_lifecycle_migration_and_archival() {
    let text = run_ok("world");
    assert!(text.contains("WORLD_OK"), "{}", text);

    assert_eq!(require(&text, "SEPARATE_REGIONS="), "true", "两个玩家应落在不同区域");
    assert_eq!(require(&text, "MIGRATED="), "true");
    assert_eq!(require(&text, "SESSION_MOVED="), "true", "会话必须跟随迁移");
    assert_eq!(require(&text, "ACTIVE_REGIONS="), "1", "源区域应因无人而归档");
    assert_eq!(require(&text, "ARCHIVED_REGIONS="), "1");
    assert_eq!(require(&text, "CHECKPOINT_SIGNED="), "true");

    let from = require(&text, "MIGRATION_FROM=");
    let to = require(&text, "MIGRATION_TO=");
    assert_ne!(from, to, "迁移必须真的换了区域");

    // 两阶段迁移：中间态必须可观测，回滚必须干净
    assert_eq!(
        require(&text, "BEGIN_DUPLICATES="),
        "1",
        "begin 之后必须能观测到双份（这是可恢复性的前提）"
    );
    assert_eq!(require(&text, "AFTER_ABORT_DUPLICATES="), "0", "abort 后不得残留双份");
    assert_eq!(require(&text, "ABORT_KEPT_SOURCE="), "true", "回滚必须保留源区");
    assert_eq!(require(&text, "TICKET_OPEN="), "1");
}

// ---------------------------------------------------------------- T-19

#[test]
fn t19_despawn_replays_identically() {
    let genesis = [0x44u8; 32];
    let kernel = ReferenceKernel::new(genesis, 1_000_000);
    let mut log = EventLog::new(genesis, RegionId::from_raw(1));

    let s1 = log
        .append_tick(
            &kernel,
            &State::empty(),
            &[SignedInput {
                actor: [1; 32],
                seq_no: 1,
                payload: InputPayload::Spawn {
                    entity_id: 7,
                    x: Fixed64(3i64 << 32),
                    y: Fixed64::ZERO,
                    hp: 50,
                },
            }],
            1,
        )
        .unwrap();
    assert_eq!(s1.len(), 1);

    let s2 = log
        .append_tick(
            &kernel,
            &s1,
            &[SignedInput {
                actor: [1; 32],
                seq_no: 2,
                payload: InputPayload::Despawn { entity_id: 7 },
            }],
            2,
        )
        .unwrap();
    assert_eq!(s2.len(), 0, "删除后状态应为空");

    let rebuilt = log.replay(&kernel, &State::empty(), 2).unwrap();
    assert_eq!(rebuilt.root(), s2.root());
    assert_eq!(rebuilt.len(), 0);
}

// ---------------------------------------------------------------- T-20

#[test]
fn t20_snapshot_restore_continues_identically() {
    let text = run_ok("recover");
    assert!(text.contains("RECOVER_OK"), "{}", text);

    assert_eq!(require(&text, "ROOT_MATCH="), "true", "恢复后的状态根必须一致");
    assert_eq!(
        require(&text, "CONTINUE_MATCH="),
        "true",
        "恢复后继续推进必须与未中断的世界一致"
    );
    assert_eq!(require(&text, "TICK_SYNC="), "true");
    assert_eq!(require(&text, "RESTORED_PLAYERS="), "1");

    // 快照是可落盘的字节，不是内存句柄
    let bytes: usize = require(&text, "SNAPSHOT_BYTES=").parse().unwrap();
    assert!(bytes > 256, "快照应包含日志与状态，实际 {} 字节", bytes);
}

// ---------------------------------------------------------------- T-21

#[test]
fn t21_root_lease_takeover_and_double_sign_proof() {
    let text = run_ok("root");
    assert!(text.contains("ROOT_OK"), "{}", text);

    // 租约到期后进入只读，不自动接管
    assert_eq!(require(&text, "EXPIRED_AT="), "100");
    assert_eq!(require(&text, "HOLDER_NONE="), "true");
    assert_eq!(require(&text, "READ_ONLY="), "true");

    // 接管成功且世代 +1
    assert_eq!(require(&text, "GENERATION="), "1");
    assert_ne!(
        require(&text, "ROOT_HOLDER="),
        require(&text, "TAKEOVER_TO="),
        "接管必须换人"
    );

    // 旧持有者签的检查点被拒
    assert_eq!(require(&text, "OLD_SIGNER_REJECTED="), "true");

    // 双签可检测且证据可验证
    assert_eq!(require(&text, "DOUBLE_SIGN_DETECTED="), "true");
    assert_eq!(require(&text, "PROOF_VALID="), "true");
}

// ---------------------------------------------------------------- T-22

#[test]
fn t22_threshold_signature_recovers_identical_signature() {
    let text = run_ok("threshold");
    assert!(text.contains("THRESHOLD_OK"), "{}", text);

    assert_eq!(require(&text, "THRESHOLD="), "2-of-3");

    // 任意两组都能验证
    for key in ["PAIR_12_OK=", "PAIR_23_OK=", "PAIR_13_OK="] {
        assert_eq!(require(&text, key), "true", "{} 必须通过", key);
    }

    // 门限的核心性质：不同子集恢复出**同一个**签名
    assert_eq!(
        require(&text, "SAME_SIGNATURE="),
        "true",
        "不同参与者子集必须恢复同一签名"
    );

    // 不足门限必须拒绝
    assert_eq!(require(&text, "SINGLE_REJECTED="), "true");
    // 换消息必须拒绝
    assert_eq!(require(&text, "WRONG_MESSAGE_REJECTED="), "true");

    // 对检查点哈希的门限证明可验证
    assert_eq!(require(&text, "ATTESTATION_OK="), "true");
    assert_eq!(require(&text, "PARTICIPANTS="), "2");
}

// ---------------------------------------------------------------- T-23

#[test]
fn t23_threshold_root_binds_lease_to_cosigning() {
    let text = run_ok("cluster");
    assert!(text.contains("CLUSTER_OK"), "{}", text);

    assert_eq!(require(&text, "CLUSTER="), "2-of-3");
    assert_eq!(require(&text, "ATTEST_OK="), "true", "持有者+协签者必须能出块");

    // 绕过持有者的私下合签必须被拒——这是「活性由租约保证」的关键
    assert_eq!(
        require(&text, "BYPASS_REJECTED="),
        "true",
        "缺持有者的合签必须拒绝"
    );
    // 只有持有者一份达不到门限
    assert_eq!(require(&text, "SOLO_REJECTED="), "true");
    // 租约到期后任何人都不能签
    assert_eq!(require(&text, "EXPIRED_REJECTED="), "true");
    // 接管后由新持有者发起
    assert_eq!(require(&text, "TAKEOVER_OK="), "true");
    assert_eq!(require(&text, "GENERATION="), "1");
}

// ---------------------------------------------------------------- T-24

#[test]
fn t24_threshold_signing_across_processes() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    let seed = "07".repeat(32);

    let mut leader = Command::new(env!("CARGO_BIN_EXE_wrp-cli"))
        .args([
            "node", "leader", "--threshold", "2", "--total", "3", "--seed", &seed, "--index", "1",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn leader");

    // leader 先打印端口，再阻塞等待 worker
    let stdout = leader.stdout.take().expect("leader stdout");
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    reader.read_line(&mut first).expect("read port line");
    let port = first
        .trim()
        .strip_prefix("PORT=")
        .unwrap_or_else(|| panic!("unexpected leader output: {:?}", first))
        .to_string();

    // worker 独立进程，持有自己的份额
    let worker = Command::new(env!("CARGO_BIN_EXE_wrp-cli"))
        .args([
            "node", "worker", "--port", &port, "--index", "2", "--threshold", "2", "--total", "3",
            "--seed", &seed,
        ])
        .output()
        .expect("run worker");
    assert!(
        worker.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&worker.stderr)
    );

    let mut rest = String::new();
    reader.read_to_string(&mut rest).expect("read leader tail");
    let status = leader.wait().expect("wait leader");
    assert!(status.success(), "leader failed: {}", rest);

    let text = format!("{}{}", first, rest);
    assert!(
        text.contains("CROSS_PROCESS_OK=true"),
        "两个独立进程的份额必须能合成有效签名\n{}",
        text
    );
    assert!(text.contains("PARTICIPANTS=2"), "{}", text);
    assert!(text.contains("NODE_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-25

#[test]
fn t25_dkg_produces_a_joint_key_without_a_dealer() {
    let text = run_ok("dkg");

    // 三方各自算出的联合公钥一致 —— 没有 dealer 也能对齐，这是 DKG 的核心
    assert_eq!(require(&text, "JOINT_KEY_AGREEMENT="), "true", "{}", text);
    // 每人只持有一份，且互不相同：没有任何一方掌握全量
    assert_eq!(require(&text, "SHARE_UNIQUE="), "true", "{}", text);
    // 任意两份聚合可验证；单份不够
    assert_eq!(require(&text, "SUBSET_SIGN_OK="), "true", "{}", text);
    assert_eq!(require(&text, "SOLO_REJECTED="), "true", "{}", text);
    // 承诺与份额不一致的发送方被接收方当场发现
    assert_eq!(require(&text, "CHEAT_DETECTED="), "true", "{}", text);
    // DKG 派生的密钥能直接驱动根集群出块
    assert_eq!(require(&text, "CLUSTER_FROM_DKG_SIGNED="), "true", "{}", text);
    assert!(text.contains("DKG_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-26

#[test]
fn t26_world_root_covers_every_region_and_proves_membership() {
    let text = run_ok("worldroot");

    // 一个 32 字节的世界根覆盖全部区域
    let regions: usize = require(&text, "REGIONS_IN_DIRECTORY=").parse().unwrap();
    assert_eq!(regions, 2, "两个区域都必须进目录\n{}", text);
    let root = require(&text, "DIRECTORY_ROOT=");
    assert_eq!(root.len(), 64, "目录根应是 32 字节 hex，实际 {:?}", root);

    // 每个区域都能出具可验证的成员证明
    assert_eq!(require(&text, "REGION_A_PROOF_OK="), "true", "{}", text);
    assert_eq!(require(&text, "REGION_B_PROOF_OK="), "true", "{}", text);

    // 改掉证明里的区域号必须失效（叶哈希含 region）
    assert_eq!(require(&text, "TAMPERED_PROOF_REJECTED="), "true", "{}", text);

    // 世界检查点由根集群门限签名：持有者 + 一个候选
    assert_eq!(require(&text, "WORLD_ATTESTED="), "true", "{}", text);
    assert_eq!(require(&text, "ATTEST_PARTICIPANTS="), "2", "{}", text);

    // 世界检查点成链；旧证明不能在新根下成立（否则等于允许回滚）
    assert_eq!(require(&text, "WORLD_CHAINED="), "true", "{}", text);
    assert_eq!(require(&text, "ROLLBACK_REJECTED="), "true", "{}", text);
    assert!(text.contains("WORLDROOT_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-27

#[test]
fn t27_checkpoint_embeds_a_threshold_proof() {
    let text = run_ok("thresholdcp");

    // 创世锚定门限公钥：这是「第三方能验证」的前提
    assert_eq!(
        require(&text, "GENESIS_ANCHORS_THRESHOLD_KEY="),
        "true",
        "{}",
        text
    );
    // 出块前是未签名，合签后标签变成 BLS(2)
    assert_eq!(require(&text, "CHECKPOINT_TAG="), "0", "{}", text);
    assert_eq!(require(&text, "UNSIGNED_BEFORE="), "true", "{}", text);
    assert_eq!(require(&text, "CHECKPOINT_TAG_AFTER="), "2", "{}", text);
    assert_eq!(require(&text, "PROOF_PARTICIPANTS="), "2", "{}", text);

    // 只凭「检查点 + 创世」验证，不需要旁挂证明结构
    assert_eq!(require(&text, "STANDALONE_VERIFY="), "true", "{}", text);

    // 三条必须失败的路径：篡改体、自带密钥、份额不足
    assert_eq!(require(&text, "TAMPERED_BODY_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "FOREIGN_KEY_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "SUBFLOOR_REJECTED="), "true", "{}", text);

    // 编解码往返后仍然可验证
    assert_eq!(require(&text, "ROUNDTRIP_OK="), "true", "{}", text);
    assert!(text.contains("THRESHOLDCP_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-28

#[test]
fn t28_audit_detects_a_lying_checkpoint_and_selects_a_rollback_point() {
    let text = run_ok("challenge");

    // 诚实检查点通过；伪造状态根被判为 lies，且报出真实根
    assert_eq!(require(&text, "HONEST_VERDICT="), "valid", "{}", text);
    assert_eq!(require(&text, "LIAR_VERDICT="), "lies", "{}", text);
    let computed = require(&text, "LIAR_COMPUTED_ROOT=");
    assert_eq!(computed.len(), 64, "必须报出复算后的真实根\n{}", text);
    assert!(
        !computed.starts_with("aaaa"),
        "报出的根不能等于伪造值\n{}",
        text
    );

    // 拿另一段历史来指控：只能判「证据不成立」，不得定罪
    assert_eq!(
        require(&text, "MISMATCH_VERDICT="),
        "evidence-mismatch",
        "{}",
        text
    );

    // 篡改日志：判为 unsound 并定位到具体 tick
    assert_eq!(require(&text, "TAMPERED_VERDICT="), "unsound", "{}", text);
    assert_eq!(require(&text, "TAMPERED_TICK="), "1", "{}", text);

    // 回滚：坏点在 3，最后一个可信高度是 2
    assert_eq!(require(&text, "ROLLBACK_TRUSTED="), "2", "{}", text);
    assert_eq!(require(&text, "ROLLBACK_REJECTED="), "3", "{}", text);

    // 证据自包含：编码→解码→独立复核仍能判出欺诈
    assert_eq!(
        require(&text, "EVIDENCE_SELF_CONTAINED="),
        "true",
        "{}",
        text
    );

    // 挑战窗口：窗口内可发起，超窗关闭
    assert_eq!(require(&text, "WINDOW_OPEN_AT_700="), "true", "{}", text);
    assert_eq!(require(&text, "WINDOW_CLOSED_AT_701="), "true", "{}", text);
    assert!(text.contains("CHALLENGE_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-30

#[test]
fn t30_checkpoint_and_challenge_travel_between_two_processes() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    // 监听进程：起真实 libp2p 节点，打印完整 multiaddr 后等消息
    let mut listener = Command::new(env!("CARGO_BIN_EXE_wrp-cli"))
        .args(["p2p", "listen", "--port", "0"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn listener");

    let stdout = listener.stdout.take().expect("listener stdout");
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    reader.read_line(&mut first).expect("read listen line");
    let addr = first
        .trim()
        .strip_prefix("LISTEN=")
        .unwrap_or_else(|| panic!("unexpected listener output: {:?}", first))
        .to_string();
    assert!(
        addr.starts_with("/ip4/127.0.0.1/tcp/") && addr.contains("/p2p/"),
        "监听地址必须带 peer id，实际 {:?}",
        addr
    );

    // 发送进程：另一个 PeerId，拨号后广播检查点 + 挑战
    let sender = Command::new(env!("CARGO_BIN_EXE_wrp-cli"))
        .args(["p2p", "send", "--addr", &addr])
        .output()
        .expect("run sender");
    let sent = String::from_utf8_lossy(&sender.stdout).to_string();
    assert!(
        sender.status.success(),
        "sender failed\nstdout: {}\nstderr: {}",
        sent,
        String::from_utf8_lossy(&sender.stderr)
    );
    let sent_cp = sent
        .lines()
        .find_map(|l| l.strip_prefix("SENT_CHECKPOINT="))
        .expect("sender did not report the checkpoint")
        .to_string();
    let sent_ch = sent
        .lines()
        .find_map(|l| l.strip_prefix("SENT_CHALLENGE="))
        .expect("sender did not report the challenge")
        .to_string();

    let mut rest = String::new();
    reader.read_to_string(&mut rest).expect("read listener tail");
    let status = listener.wait().expect("wait listener");
    assert!(status.success(), "listener failed: {}", rest);

    let text = format!("{}{}", first, rest);
    // 两个独立进程之间真的收到了同一条检查点与同一条证据
    assert_eq!(
        require(&text, "RECEIVED_CHECKPOINT="),
        sent_cp,
        "收到的检查点哈希必须与发送方一致\n{}",
        text
    );
    assert_eq!(
        require(&text, "RECEIVED_CHALLENGE="),
        sent_ch,
        "收到的挑战必须与发送方一致\n{}",
        text
    );
    assert!(text.contains("P2P_RECEIVE_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-34

#[test]
fn t34_observer_catches_a_lie_and_rebroadcasts_evidence() {
    let text = run_ok("watch");

    // 先建立可信基线，再抓造假：没有基线就谈不上「回滚到哪」
    assert_eq!(require(&text, "OBSERVER_TRUSTED_BEFORE="), "none", "{}", text);
    assert_eq!(require(&text, "OBSERVER_ACCEPTED="), "1", "{}", text);

    // 伪造状态根的检查点被审计抓住
    assert_eq!(require(&text, "OBSERVER_FRAUD_HEIGHT="), "3", "{}", text);
    assert_eq!(require(&text, "OBSERVER_ROLLBACK_TO="), "1", "{}", text);
    assert_eq!(require(&text, "OBSERVER_VERDICT="), "fraud", "{}", text);

    // 证据要广播出去，且接收方不信任提交者、独立复核
    assert_eq!(require(&text, "EVIDENCE_BROADCAST="), "true", "{}", text);
    assert_eq!(require(&text, "EVIDENCE_REVERIFIED="), "true", "{}", text);

    // 可信高度没有被假检查点推进
    assert_eq!(require(&text, "ROLLBACK_TRUSTED="), "1", "{}", text);
    assert!(text.contains("WATCH_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-31

#[test]
fn t31_data_survives_replica_loss_and_refuses_below_quorum() {
    let text = run_ok("da");

    assert_eq!(require(&text, "REPLICAS="), "3", "{}", text);
    assert_eq!(require(&text, "REQUIRED="), "2", "{}", text);
    assert_eq!(require(&text, "PUT_ALL_REPLICAS="), "true", "{}", text);

    // 丢一份副本仍可读：3 份里剩 2 份，刚好达到法定份数
    assert_eq!(require(&text, "SURVIVES_ONE_LOSS="), "true", "{}", text);

    // 坏副本必须被发现并跳过，不能冒充好副本
    assert_eq!(require(&text, "CORRUPT_REPLICA_STATE="), "Corrupt", "{}", text);
    assert_eq!(require(&text, "CORRUPT_DETECTED="), "true", "{}", text);
    assert_eq!(require(&text, "HEALTHY_AFTER_CORRUPTION="), "2", "{}", text);

    // 健康副本降到 1 < required：明确拒绝，而不是返回可能不完整的数据
    assert_eq!(require(&text, "QUORUM_REFUSED="), "true", "{}", text);

    // 从幸存副本重建：状态根与检查点一致，且与实时状态相同
    assert_eq!(require(&text, "REBUILT_HEIGHT="), "3", "{}", text);
    assert_eq!(require(&text, "REBUILT_ROOT_MATCH="), "true", "{}", text);
    assert_eq!(require(&text, "REBUILT_EQUALS_LIVE="), "true", "{}", text);
    assert_eq!(require(&text, "GENESIS_RECOVERABLE="), "true", "{}", text);

    assert!(text.contains("DA_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-32

#[test]
fn t32_a_flood_is_capped_but_never_takes_out_honest_peers() {
    let text = run_ok("flood");

    // 40 条狂发，单窗口内只放行配额值 4 条
    assert_eq!(require(&text, "FLOOD_PUBLISHED="), "40", "{}", text);
    assert_eq!(
        require(&text, "VICTIM_DELIVERED="),
        "4",
        "单窗口放行数必须等于配额，多一条都算没限住：{}",
        text
    );

    // 超配额的部分必须被显式上报，而不是静默吞掉。
    // 注意：这里**不能**断言确切条数——第二阶段一旦断连，剩余消息不再到达，
    // 计数随时序在 32~34 之间浮动。写死数字等于给自己埋一条偶发失败。
    let flooded: usize = require(&text, "VICTIM_FLOODED=").parse().expect("number");
    assert!(flooded >= 10, "必须产生足量 Flood 事件，否则等于没有观测点：{}", text);
    let dropped: usize = require(&text, "VICTIM_DROPPED_TOTAL=").parse().expect("number");
    assert!(
        dropped >= flooded,
        "累计丢弃数不能少于收到的 Flood 事件数：{} 丢弃 vs {} 事件\n{}",
        dropped,
        flooded,
        text
    );

    // 单次突发只丢不断连：惩罚的是持续速率，不是瞬时总量
    assert_eq!(
        require(&text, "VICTIM_DISCONNECTED_IN_BURST="),
        "false",
        "一次合法突发的后果只能是丢包，不能是断连：{}",
        text
    );

    // 持续超限才升级为断连
    assert_eq!(
        require(&text, "VICTIM_DISCONNECTED_UNDER_SUSTAINED="),
        "true",
        "持续刷屏必须被断连，否则只能一直消耗：{}",
        text
    );

    // 最容易被写错的一条：限流把正常人也挡了
    assert_eq!(
        require(&text, "HONEST_DELIVERED_AFTER_FLOOD="),
        "true",
        "刷屏之后新接入的正常节点必须照常送达：{}",
        text
    );

    assert_eq!(require(&text, "CAP_ENFORCED="), "true", "{}", text);
    assert_eq!(require(&text, "FLOOD_REPORTED="), "true", "{}", text);
    assert!(text.contains("FLOOD_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-35

#[test]
fn t35_slashing_punishes_the_liar_and_never_the_accuser() {
    let text = run_ok("slash");

    // 诚实检查点：判定通过，谁都不罚
    assert_eq!(require(&text, "HONEST_VERDICT="), "valid", "{}", text);
    assert_eq!(require(&text, "HONEST_ATTRIBUTION="), "none", "{}", text);
    assert_eq!(require(&text, "HONEST_BALANCE_AFTER="), "1000", "{}", text);

    // 签名过的假检查点：罚签名者，不罚举报者
    assert_eq!(require(&text, "ROGUE_VERDICT="), "checkpoint-lies", "{}", text);
    assert_eq!(require(&text, "ROGUE_ATTRIBUTION_IS_FRAUD="), "true", "{}", text);
    assert_eq!(require(&text, "ROGUE_SLASHED="), "500", "{}", text);
    assert_eq!(require(&text, "ROGUE_BALANCE_AFTER="), "500", "{}", text);
    assert_eq!(require(&text, "HONEST_BALANCE_UNTOUCHED="), "true", "{}", text);

    // 同一份证据重复提交不能二次扣款
    assert_eq!(require(&text, "DOUBLE_SUBMIT_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "ROGUE_BALANCE_AFTER_DOUBLE="), "500", "{}", text);

    // 诬告：拿另一段历史举证，只能判证据不符，不能扣钱
    assert_eq!(require(&text, "FRAMING_VERDICT="), "evidence-mismatch", "{}", text);
    assert_eq!(require(&text, "FRAMING_NO_SLASH="), "true", "{}", text);
    assert_eq!(require(&text, "HONEST_BALANCE_AFTER_FRAMING="), "1000", "{}", text);

    // 未签名：没有责任人，不能罚
    assert_eq!(require(&text, "UNSIGNED_ATTRIBUTION="), "true", "{}", text);
    assert_eq!(require(&text, "UNSIGNED_NO_SLASH="), "true", "{}", text);

    // 双签：同一人在同一高度签两个结果，可归责并扣款（第二笔独立罪行）
    assert_eq!(require(&text, "DOUBLE_SIGN_ATTRIBUTION="), "fraud", "{}", text);
    assert_eq!(require(&text, "DOUBLE_SIGN_SLASHED="), "250", "{}", text);
    assert_eq!(require(&text, "ROGUE_BALANCE_AFTER_DOUBLE_SIGN="), "250", "{}", text);

    // 总罚没额 = 500 + 250，重复提交没有计入
    assert_eq!(require(&text, "TOTAL_SLASHED="), "750", "{}", text);
    assert!(text.contains("SLASH_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-36

#[test]
fn t36_ledger_survives_restart_and_still_rejects_duplicates() {
    let text = run_ok("slash");

    // 落盘再读回：余额、总额、已结算记录都必须一致
    assert_eq!(require(&text, "LEDGER_RELOADED_ROGUE="), "250", "{}", text);
    assert_eq!(require(&text, "LEDGER_RELOADED_HONEST="), "1000", "{}", text);
    assert_eq!(require(&text, "LEDGER_RELOADED_TOTAL="), "750", "{}", text);
    assert_eq!(
        require(&text, "LEDGER_RELOADED_SETTLED="),
        "2",
        "两笔罪行（说谎 + 双签）都要落盘：{}",
        text
    );

    // 关键：去重表必须跟着账本一起持久化，否则重启后同一份证据会再扣一次
    assert_eq!(require(&text, "RELOADED_DOUBLE_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "RELOADED_ROGUE_AFTER_REPLAY="), "250", "{}", text);
}

// ---------------------------------------------------------------- T-37

#[test]
fn t37_a_hot_region_splits_into_two_auditable_halves() {
    let text = run_ok("hotregion");

    // 前提：分裂前两个实体在同一个区域
    assert_eq!(require(&text, "ENTITIES_BEFORE="), "2", "{}", text);
    assert_eq!(require(&text, "CHILD_IS_CHILD_KIND="), "true", "{}", text);

    // 归属唯一：切完是 1 + 1，不复制也不丢失
    assert_eq!(require(&text, "PARENT_ENTITIES="), "1", "{}", text);
    assert_eq!(require(&text, "CHILD_ENTITIES="), "1", "{}", text);
    assert_eq!(require(&text, "MOVED_PLAYERS="), "1", "{}", text);

    // 最关键：两半都能只凭自己的日志重建状态根。
    // 子区域若只是继承内存状态而没有对应事件，这一条会失败——
    // 而失败的表现是「它自己的诚实检查点被审计判成造假」。
    assert_eq!(require(&text, "BOTH_HALVES_AUDITABLE="), "true", "{}", text);

    // 路由：新玩家在高半边必须落到子区域，而不是回到不完整的父区域
    assert_eq!(require(&text, "NEW_PLAYER_IN_CHILD="), "true", "{}", text);

    assert!(text.contains("HOTREGION_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-38

#[test]
fn t38_split_then_merge_is_an_identity_and_stays_auditable() {
    let text = run_ok("coalesce");

    // 分裂确实发生：子区域拿到 1 个实体
    assert_eq!(require(&text, "SPLIT_ENTITIES="), "1", "{}", text);

    // 合并：1 个实体折回父区域，补发 1 条事件
    assert_eq!(require(&text, "MERGED_ENTITIES="), "2", "{}", text);
    assert_eq!(require(&text, "REPLAYED_EVENTS="), "1", "{}", text);

    // 分裂 + 合并 = 恒等：状态根逐字节回到原样
    assert_eq!(
        require(&text, "ROOT_BEFORE="),
        require(&text, "ROOT_AFTER="),
        "分裂再合并必须回到同一个状态根：{}",
        text
    );
    assert_eq!(require(&text, "ROOT_RESTORED="), "true", "{}", text);

    // 合并后的父区域仍只凭自己的日志可重建状态
    assert_eq!(
        require(&text, "PARENT_AUDITABLE_AFTER_MERGE="),
        "true",
        "合并不能把父区域的历史变成不可审计：{}",
        text
    );

    // 子区域历史保留、路由撤销、玩家回到父区域
    assert_eq!(require(&text, "CHILD_ARCHIVED="), "true", "{}", text);
    assert_eq!(require(&text, "ROUTE_REMOVED="), "true", "{}", text);
    assert_eq!(require(&text, "BOB_REGION_IS_PARENT="), "true", "{}", text);

    assert!(text.contains("COALESCE_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-39

#[test]
fn t39_topic_budget_actually_changes_transport_subscriptions() {
    let text = run_ok("net");

    // 900 个区域、预算 100：必须降级
    assert_eq!(require(&text, "REGIONS="), "900", "{}", text);
    assert_eq!(require(&text, "TOPIC_LEVEL="), "super_region", "{}", text);
    assert_eq!(require(&text, "DOWNGRADED="), "true", "{}", text);
    assert!(
        require(&text, "TOPICS=").parse::<usize>().expect("n") <= 100,
        "降级后必须落回预算内：{}",
        text
    );

    // 规划结论必须原样传到传输层——否则规划只是一张报表
    assert_eq!(
        require(&text, "TRANSPORT_GRANULARITY="),
        "super_region",
        "传输层必须采用决策层的结论：{}",
        text
    );
    assert!(text.contains("NET_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-40

#[test]
fn t40_delegation_authorises_a_group_root_and_nothing_more() {
    let text = run_ok("delegate");

    // 世界根 2-of-3 签发的委派书，覆盖 2 个区域、窗口 [10,100]
    assert_eq!(require(&text, "DELEGATED_REGIONS="), "2", "{}", text);
    assert_eq!(require(&text, "WINDOW="), "10..100", "{}", text);
    assert_eq!(require(&text, "ISSUERS="), "2", "{}", text);

    // 授权范围内：组根签的检查点通过
    assert_eq!(require(&text, "DELEGATED_CP_ACCEPTED="), "true", "{}", text);

    // 四条越权路径必须全部被拒
    assert_eq!(require(&text, "UNDELEGATED_REGION_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "EXPIRED_WINDOW_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "FOREIGN_GROUP_REJECTED="), "true", "{}", text);
    assert_eq!(require(&text, "TAMPERED_BODY_REJECTED="), "true", "{}", text);

    assert!(text.contains("DELEGATE_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-41

#[test]
fn t41_refresh_rotates_shares_without_moving_the_world_key() {
    let text = run_ok("refresh");

    // 公钥逐字节不变：验证方不需要更新任何锚点
    assert_eq!(
        require(&text, "PUBLIC_KEY_BEFORE="),
        require(&text, "PUBLIC_KEY_AFTER="),
        "刷新改了公钥，等于让所有已锚定的检查点与委派书一起失效：{}",
        text
    );
    assert_eq!(require(&text, "PUBLIC_KEY_UNCHANGED="), "true", "{}", text);

    // 每一份份额都真的换了
    assert_eq!(require(&text, "ALL_SHARES_CHANGED="), "true", "{}", text);

    // 新份额用旧公钥验证通过
    assert_eq!(
        require(&text, "NEW_SHARES_VERIFY_UNDER_OLD_KEY="),
        "true",
        "{}",
        text
    );

    // 刷新真正的安全性质：跨轮份额不能混用
    assert_eq!(
        require(&text, "MIXED_SHARES_REJECTED="),
        "true",
        "新旧份额能混用，等于刷新挡不住跨轮攒份额：{}",
        text
    );

    // 诚实边界：刷新**不是**撤销，旧份额仍然有效。
    // 这条断言是故意写的——把它当成撤销会高估安全性。
    assert_eq!(
        require(&text, "OLD_SHARES_STILL_VALID="),
        "true",
        "旧份额若失效，说明主秘密变了（那是换钥匙，不是刷新）：{}",
        text
    );

    // 集群层：旧的部分签名被拒收，租约不动
    assert_eq!(
        require(&text, "CLUSTER_STALE_PARTIALS_REJECTED="),
        "true",
        "{}",
        text
    );
    assert_eq!(require(&text, "CLUSTER_HOLDER_UNCHANGED="), "true", "{}", text);

    assert!(text.contains("REFRESH_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-42

/// 从导出文本里取一个指标值。缺失即失败——「指标不存在」与「指标是 0」是两件事。
fn metric(text: &str, name: &str) -> i64 {
    text.lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() == Some(name) {
                parts.next()?.parse().ok()
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("指标 {} 不存在：\n{}", name, text))
}

#[test]
fn t42_every_subsystem_really_counts() {
    let text = run_ok("metrics");

    // 四个子系统各自的关键计数必须都 > 0。
    // 这条防的是「加了指标接口但没有打点」——空钩子会让这里全红。
    assert!(metric(&text, "world.splits") >= 1, "世界分裂没计数：{}", text);
    assert!(metric(&text, "world.merges") >= 1, "世界合并没计数：{}", text);
    assert!(
        metric(&text, "verify.verdict.valid") >= 1,
        "审计的有效判定没计数：{}",
        text
    );
    assert!(
        metric(&text, "verify.verdict.checkpoint_lies") >= 1,
        "审计判出的造假没计数：{}",
        text
    );
    assert!(
        metric(&text, "settle.slash.applied") >= 1,
        "罚没的实际扣款没计数：{}",
        text
    );
    assert!(
        metric(&text, "p2p.flood.dropped") >= 1,
        "入站配额丢弃没计数：{}",
        text
    );

    // 计数必须与事实相符，不只是「大于 0」
    assert_eq!(metric(&text, "settle.slash.total_taken"), 500, "{}", text);
    assert_eq!(
        metric(&text, "p2p.messages.accepted"),
        2,
        "单窗口放行数必须等于配额：{}",
        text
    );

    // 指标之间不能自相矛盾：归档瞬时值 1，累计值也必须 1
    assert_eq!(
        metric(&text, "world.regions.archived"),
        metric(&text, "world.regions.archived_total"),
        "瞬时值与累计值互相矛盾，看板比没有还糟：{}",
        text
    );

    // 导出必须按名字排序，否则 diff 出来的都是噪声
    let block: Vec<&str> = text
        .lines()
        .take_while(|line| !line.starts_with("METRIC_COUNT="))
        .filter(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.len() == 2 && parts[1].parse::<i64>().is_ok()
        })
        .collect();
    assert!(block.len() >= 10, "导出内容太少，疑似大部分指标没注册：{}", text);
    let mut sorted = block.clone();
    sorted.sort();
    assert_eq!(block, sorted, "导出必须按名字排序：{}", text);

    assert_eq!(
        require(&text, "METRIC_COUNT=").parse::<usize>().expect("number"),
        block.len(),
        "声明的指标数与实际导出行数不符：{}",
        text
    );

    assert!(text.contains("METRICS_OK"), "{}", text);
}

// ---------------------------------------------------------------- T-43

#[test]
fn t43_latency_histograms_are_observed_and_exported_consistently() {
    let text = run_ok("metrics");

    // 两次审计（一次诚实、一次说谎）都必须被计时
    assert_eq!(
        require(&text, "AUDIT_LATENCY_COUNT="),
        "2",
        "计时必须覆盖每一次审计：{}",
        text
    );
    assert!(
        require(&text, "AUDIT_LATENCY_MAX_US=").parse::<u64>().expect("n") >= 1,
        "亚微秒也要记成 1µs，不能是 0：{}",
        text
    );

    // 分位数只能给到桶上界，且必须落在某个真实存在的桶上（或等于最大值）
    let p99: u64 = require(&text, "AUDIT_LATENCY_P99_UB_US=")
        .parse()
        .expect("n");
    assert!(p99 >= 1, "{}", text);
    let max: u64 = require(&text, "AUDIT_LATENCY_MAX_US=").parse().expect("n");
    assert!(
        p99 >= max.min(p99) && (p99 == max || wrp_obs::LATENCY_BUCKETS_US.contains(&p99)),
        "p99 必须是一个真实的桶上界或等于最大值，实际 {} / max {}：{}",
        p99,
        max,
        text
    );

    // 世界推进也必须在计时
    assert!(
        require(&text, "WORLD_ADVANCE_LATENCY_COUNT=")
            .parse::<u64>()
            .expect("n")
            >= 1,
        "advance 没被计时：{}",
        text
    );

    // 导出里必须是**累计**语义：le 单调不减，le_inf 等于 count
    let mut previous = 0i64;
    for bound in wrp_obs::LATENCY_BUCKETS_US {
        let name = format!("verify.audit.duration_us.le{}", bound);
        let value = metric(&text, &name);
        assert!(value >= previous, "{} 的累计计数下降了：{}", name, text);
        previous = value;
    }
    assert_eq!(
        metric(&text, "verify.audit.duration_us.le_inf"),
        metric(&text, "verify.audit.duration_us.count"),
        "le_inf 必须等于总观测数：{}",
        text
    );

    // max 不可能超过 sum（只有一个观测时相等）
    assert!(
        metric(&text, "verify.audit.duration_us.max_us")
            <= metric(&text, "verify.audit.duration_us.sum_us"),
        "max 超过 sum 说明聚合写错了：{}",
        text
    );

    assert!(text.contains("METRICS_OK"), "{}", text);
}
