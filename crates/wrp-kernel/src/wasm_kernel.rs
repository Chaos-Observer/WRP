//! WASM 规则内核：规则在 wasmtime 沙箱中以 fuel 计量执行。
//!
//! 架构约束（ADR-008）：**只用 fuel 做确定性裁决**。fuel 是指令计数，跨机器一致；
//! epoch 中断由墙钟驱动，只允许作为宿主防挂死的兜底，其结果不得进入状态哈希。
//!
//! 该内核不含任何宿主调用（无时钟、无随机数、无文件系统），因此执行轨迹只由
//! `(state, inputs)` 决定。`ReferenceKernel` 与 `WasmKernel` 对同一输入必须给出
//! 同一 `state_root`——这是「规则可移植」的唯一硬证据。

use crate::{compute_input_root, Entity, KernelError, RuleKernel, SignedInput, State, StepReceipt};
use std::sync::Mutex;
use wasmtime::{Caller, Engine, Linker, Memory, Module, Store, TypedFunc};
use wrp_spec::{Fixed64, GenesisId};

/// 内置规则模块。改规则必须改 `rule_wasm_hash` 并重新固化验收向量。
pub const RULES_WAT: &str = include_str!("../rules/entity_rules.wat");

/// 行尾归一化后的规则文本。
///
/// 规则身份是**这些字节的哈希**，所以它能被 Git 的行尾转换悄悄改掉：
/// 同一份仓库，LF 检出算出一个哈希、CRLF 检出算出另一个，
/// 而「同一个世界」在两边就对不上了。实测过：干净克隆里 `RULES_HASH`
/// 与固化的向量不同，而在原工作区里相同——差别只有行尾。
///
/// 所以哈希与执行都用归一化后的文本：CRLF → LF，其余字节不动。
/// 这只抹掉「平台差异」，不抹任何语义——如果规则真的改了，哈希照变。
pub fn normalized_rules(wat: &str) -> std::borrow::Cow<'_, str> {
    if wat.contains('\r') {
        std::borrow::Cow::Owned(wat.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(wat)
    }
}

/// 状态区起始偏移。
const STATE_PTR: usize = 0;
/// 状态区容量（2 MiB，约 65k 实体）。
const STATE_CAP: usize = 2 * 1024 * 1024;
/// 输入区起始偏移，与状态区严格隔离。
const INPUT_PTR: usize = 2 * 1024 * 1024;
/// 单个 tick 的输入条数上界，防御输入区越界。
const MAX_INPUTS: usize = 4096;
/// 空闲执行单元上限。无上限会让多线程调用下池无限增长。
const MAX_POOL: usize = 4;

/// 可复用的执行单元。
///
/// `Store` 与 `Instance` 的创建是整个 WASM 路径里最大的固定开销（实测约 80µs），
/// 与实体数量无关。池化后这部分被摊薄，5000 实体场景不再是瓶颈。
struct Worker {
    store: Store<()>,
    memory: Memory,
    step: TypedFunc<(i32, i32, i32, i32, i32), i32>,
}

pub struct WasmKernel {
    engine: Engine,
    module: Module,
    genesis_id: GenesisId,
    fuel_limit: u64,
    /// 空闲执行单元池。锁竞争只在取/还时发生，执行期间不持锁。
    pool: Mutex<Vec<Worker>>,
}

impl WasmKernel {
    /// 用内置规则构建。
    pub fn new(genesis_id: GenesisId, fuel_limit: u64) -> Result<Self, String> {
        Self::from_wat(genesis_id, fuel_limit, &normalized_rules(RULES_WAT))
    }

    /// 用自定义 WAT 构建，便于规则迭代与回归对比。
    pub fn from_wat(
        genesis_id: GenesisId,
        fuel_limit: u64,
        wat: &str,
    ) -> Result<Self, String> {
        let mut config = wasmtime::Config::new();
        // 确定性裁决：开 fuel 计量；不开 epoch 中断（墙钟不可进裁决）。
        config.consume_fuel(true);
        config.wasm_threads(false);
        config.wasm_simd(false);
        // wasmtime 默认启用 relaxed-simd；禁用 simd 时必须同时禁用，否则引擎构建报冲突。
        config.wasm_relaxed_simd(false);
        config.wasm_reference_types(false);
        let engine = Engine::new(&config).map_err(|e| format!("engine: {e}"))?;
        let module = Module::new(&engine, wat).map_err(|e| format!("module: {e}"))?;
        Ok(Self {
            engine,
            module,
            genesis_id,
            fuel_limit,
            pool: Mutex::new(Vec::new()),
        })
    }

    /// 建一个新的执行单元。只在池空时调用。
    fn new_worker(&self) -> Result<Worker, KernelError> {
        let mut store = Store::new(&self.engine, ());
        let mut linker = Linker::new(&self.engine);
        // 只暴露一个纯读宿主函数：当前剩余燃料。确定性来自指令计数，无状态。
        linker
            .func_wrap("env", "fuel_left", |caller: Caller<'_, ()>| -> i64 {
                caller.get_fuel().unwrap_or(0) as i64
            })
            .map_err(|_| KernelError::InvalidPayload)?;
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|_| KernelError::InvalidPayload)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(KernelError::InvalidPayload)?;
        let step = instance
            .get_typed_func(&mut store, "step")
            .map_err(|_| KernelError::InvalidPayload)?;
        Ok(Worker { store, memory, step })
    }

    pub fn fuel_limit(&self) -> u64 {
        self.fuel_limit
    }

    /// 规则模块的字节码哈希，供 `GenesisSpec.rule_wasm_hash` 引用。
    pub fn rules_hash(&self) -> wrp_spec::Hash32 {
        wrp_spec::hash_bytes(normalized_rules(RULES_WAT).as_bytes())
    }

    fn encode_state(state: &State) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + state.len() * 32);
        out.extend_from_slice(&(state.len() as u32).to_le_bytes());
        for entity in state.entities.values() {
            out.extend_from_slice(&entity.id.to_le_bytes());
            out.extend_from_slice(&entity.x.0.to_le_bytes());
            out.extend_from_slice(&entity.y.0.to_le_bytes());
            out.extend_from_slice(&entity.hp.to_le_bytes());
        }
        out
    }

    fn decode_state(bytes: &[u8]) -> Option<State> {
        if bytes.len() < 4 {
            return None;
        }
        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if bytes.len() != 4 + count * 32 {
            return None;
        }
        let mut state = State::empty();
        for i in 0..count {
            let base = 4 + i * 32;
            let read = |offset: usize| -> i64 {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&bytes[base + offset..base + offset + 8]);
                i64::from_le_bytes(buf)
            };
            let id = read(0) as u64;
            let entity = Entity {
                id,
                x: Fixed64(read(8)),
                y: Fixed64(read(16)),
                hp: read(24),
            };
            // 重复 id 说明规则模块出错；拒绝而非静默覆盖。
            if state.entities.insert(id, entity).is_some() {
                return None;
            }
        }
        Some(state)
    }

    fn encode_inputs(inputs: &[SignedInput]) -> Option<Vec<u8>> {
        if inputs.len() > MAX_INPUTS {
            return None;
        }
        let mut out = Vec::with_capacity(4 + inputs.len() * 33);
        out.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
        for input in inputs {
            out.push(input.payload.tag());
            let (a, b, c, d) = match &input.payload {
                crate::InputPayload::Spawn { entity_id, x, y, hp } => {
                    (*entity_id as i64, x.0, y.0, *hp)
                }
                crate::InputPayload::Move { entity_id, dx, dy } => {
                    (*entity_id as i64, dx.0, dy.0, 0)
                }
                crate::InputPayload::Damage { entity_id, amount } => {
                    (*entity_id as i64, *amount, 0, 0)
                }
                crate::InputPayload::Despawn { entity_id } => (*entity_id as i64, 0, 0, 0),
            };
            out.extend_from_slice(&a.to_le_bytes());
            out.extend_from_slice(&b.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&d.to_le_bytes());
        }
        Some(out)
    }

    fn map_code(code: i32) -> KernelError {
        match code {
            -2 => KernelError::UnknownEntity { id: 0 },
            -3 => KernelError::ArithmeticOverflow,
            -4 => KernelError::EntityAlreadyExists { id: 0 },
            -5 => KernelError::InvalidPayload,
            _ => KernelError::InvalidPayload,
        }
    }
}

impl RuleKernel for WasmKernel {
    fn genesis_id(&self) -> GenesisId {
        self.genesis_id
    }

    fn step(
        &self,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<(State, StepReceipt), KernelError> {
        let mut sorted: Vec<SignedInput> = inputs.to_vec();
        sorted.sort_by_key(|x| x.sort_key());

        let state_bytes = Self::encode_state(state);
        if state_bytes.len() > STATE_CAP {
            return Err(KernelError::InvalidPayload);
        }
        let input_bytes = Self::encode_inputs(&sorted).ok_or(KernelError::InvalidPayload)?;

        // 取一个可复用的执行单元。池空时才新建——Store/Instance 的创建是固定开销大头。
        let mut worker = match self.pool.lock().map(|mut p| p.pop()).unwrap_or(None) {
            Some(worker) => worker,
            None => self.new_worker()?,
        };

        let outcome = (|| -> Result<(State, StepReceipt), KernelError> {
            worker
                .store
                .set_fuel(self.fuel_limit)
                .map_err(|_| KernelError::InvalidPayload)?;
            worker
                .memory
                .write(&mut worker.store, STATE_PTR, &state_bytes)
                .map_err(|_| KernelError::InvalidPayload)?;
            worker
                .memory
                .write(&mut worker.store, INPUT_PTR, &input_bytes)
                .map_err(|_| KernelError::InvalidPayload)?;

            let call = worker.step.call(
                &mut worker.store,
                (
                    STATE_PTR as i32,
                    STATE_CAP as i32,
                    state_bytes.len() as i32,
                    INPUT_PTR as i32,
                    input_bytes.len() as i32,
                ),
            );

            let code = match call {
                Ok(v) => v,
                Err(err) => {
                    // 用 trap 类型判定，而不是只看剩余燃料：trap 发生时的剩余值不可靠。
                    let out_of_fuel = err
                        .downcast_ref::<wasmtime::Trap>()
                        .map(|t| *t == wasmtime::Trap::OutOfFuel)
                        .unwrap_or(false)
                        || worker.store.get_fuel().map(|f| f == 0).unwrap_or(false);
                    return Err(if out_of_fuel {
                        KernelError::FuelExhausted {
                            limit: self.fuel_limit,
                            needed: self.fuel_limit,
                        }
                    } else {
                        KernelError::InvalidPayload
                    });
                }
            };

            // 规则层燃料自检失败的返回值（见 WAT 错误码约定）。
            if code == -7 {
                return Err(KernelError::FuelExhausted {
                    limit: self.fuel_limit,
                    needed: self.fuel_limit,
                });
            }
            if code < 0 {
                return Err(Self::map_code(code));
            }

            let mut out = vec![0u8; code as usize];
            worker
                .memory
                .read(&mut worker.store, STATE_PTR, &mut out)
                .map_err(|_| KernelError::InvalidPayload)?;
            let next = Self::decode_state(&out).ok_or(KernelError::InvalidPayload)?;

            let remaining = worker.store.get_fuel().unwrap_or(0);
            let state_root = next.root();
            Ok((
                next,
                StepReceipt {
                    tick,
                    input_root: compute_input_root(&sorted),
                    fuel_used: self.fuel_limit.saturating_sub(remaining),
                    state_root,
                },
            ))
        })();

        // 无论成败都归还：一次 trap 只让这次调用失败，Store 本身仍然可用。
        // 超过上限就丢弃，避免并发调用把池撑大。
        if let Ok(mut pool) = self.pool.lock() {
            if pool.len() < MAX_POOL {
                pool.push(worker);
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InputPayload, ReferenceKernel};
    use wrp_spec::Hash32;

    const GENESIS: Hash32 = [0x7a; 32];

    fn wasm() -> WasmKernel {
        WasmKernel::new(GENESIS, 50_000_000).expect("compile rules")
    }

    fn seed_state() -> State {
        let mut state = State::empty();
        for id in 1..=5u64 {
            state.entities.insert(id, Entity {
                id,
                x: Fixed64((id as i64) << 32),
                y: Fixed64::ZERO,
                hp: 100,
            });
        }
        state
    }

    fn input(seq: u64, payload: InputPayload) -> SignedInput {
        SignedInput { actor: [1; 32], seq_no: seq, payload }
    }

    #[test]
    fn rules_module_compiles() {
        let k = wasm();
        assert_eq!(k.fuel_limit(), 50_000_000);
        assert_eq!(k.genesis_id(), GENESIS);
        assert_ne!(k.rules_hash(), [0u8; 32]);
    }

    #[test]
    fn wasm_and_reference_agree_on_move_and_damage() {
        let state = seed_state();
        let inputs = vec![
            input(1, InputPayload::Move {
                entity_id: 2,
                dx: Fixed64::ONE,
                dy: Fixed64(2i64 << 32),
            }),
            input(2, InputPayload::Damage { entity_id: 2, amount: -30 }),
            input(3, InputPayload::Move {
                entity_id: 5,
                dx: Fixed64(-3i64 << 32),
                dy: Fixed64::ZERO,
            }),
        ];

        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        let (rs, rr) = reference.step(&state, &inputs, 1).unwrap();
        let (ws, wr) = wasm().step(&state, &inputs, 1).unwrap();

        assert_eq!(ws, rs, "state contents must be identical");
        assert_eq!(wr.state_root, rr.state_root, "state root must be identical");
        assert_eq!(wr.input_root, rr.input_root, "input root must be identical");
    }

    #[test]
    fn wasm_and_reference_agree_on_spawn() {
        let state = seed_state();
        let inputs = vec![
            input(1, InputPayload::Spawn {
                entity_id: 42,
                x: Fixed64(7i64 << 32),
                y: Fixed64(8i64 << 32),
                hp: 55,
            }),
            input(2, InputPayload::Spawn {
                entity_id: 7,
                x: Fixed64::ZERO,
                y: Fixed64::ZERO,
                hp: 1,
            }),
        ];

        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        let (rs, rr) = reference.step(&state, &inputs, 1).unwrap();
        let (ws, wr) = wasm().step(&state, &inputs, 1).unwrap();

        assert_eq!(ws.len(), 7);
        assert_eq!(ws, rs);
        assert_eq!(wr.state_root, rr.state_root);
    }

    #[test]
    fn wasm_and_reference_agree_on_overflow_rejection() {
        let mut state = seed_state();
        state.entities.get_mut(&1).unwrap().hp = i64::MAX;
        let inputs = vec![input(1, InputPayload::Damage { entity_id: 1, amount: 1 })];

        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        assert_eq!(
            reference.step(&state, &inputs, 1),
            Err(KernelError::ArithmeticOverflow)
        );
        assert_eq!(wasm().step(&state, &inputs, 1), Err(KernelError::ArithmeticOverflow));
    }

    #[test]
    fn wasm_and_reference_agree_on_unknown_entity() {
        let state = seed_state();
        let inputs = vec![input(1, InputPayload::Move {
            entity_id: 999,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        })];
        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        assert!(matches!(
            reference.step(&state, &inputs, 1),
            Err(KernelError::UnknownEntity { .. })
        ));
        assert!(matches!(
            wasm().step(&state, &inputs, 1),
            Err(KernelError::UnknownEntity { .. })
        ));
    }

    #[test]
    fn wasm_and_reference_agree_on_duplicate_spawn() {
        let state = seed_state();
        let inputs = vec![input(1, InputPayload::Spawn {
            entity_id: 1,
            x: Fixed64::ZERO,
            y: Fixed64::ZERO,
            hp: 1,
        })];
        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        assert!(matches!(
            reference.step(&state, &inputs, 1),
            Err(KernelError::EntityAlreadyExists { .. })
        ));
        assert!(matches!(
            wasm().step(&state, &inputs, 1),
            Err(KernelError::EntityAlreadyExists { .. })
        ));
    }

    #[test]
    fn wasm_and_reference_agree_on_despawn() {
        let state = seed_state();
        let inputs = vec![
            input(1, InputPayload::Despawn { entity_id: 2 }),
            input(2, InputPayload::Despawn { entity_id: 4 }),
        ];

        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        let (rs, rr) = reference.step(&state, &inputs, 1).unwrap();
        let (ws, wr) = wasm().step(&state, &inputs, 1).unwrap();

        assert_eq!(ws, rs, "删除后的状态必须一致（含尾部填补）");
        assert_eq!(ws.len(), 3);
        assert!(!ws.entities.contains_key(&2) && !ws.entities.contains_key(&4));
        assert_eq!(wr.state_root, rr.state_root);
    }

    #[test]
    fn despawn_unknown_entity_is_rejected_by_both() {
        let state = seed_state();
        let inputs = vec![input(1, InputPayload::Despawn { entity_id: 999 })];
        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        assert!(matches!(
            reference.step(&state, &inputs, 1),
            Err(KernelError::UnknownEntity { .. })
        ));
        assert!(matches!(
            wasm().step(&state, &inputs, 1),
            Err(KernelError::UnknownEntity { .. })
        ));
    }

    #[test]
    fn despawn_then_respawn_same_id_is_allowed() {
        let state = seed_state();
        let inputs = vec![
            input(1, InputPayload::Despawn { entity_id: 3 }),
            input(2, InputPayload::Spawn {
                entity_id: 3,
                x: Fixed64(9i64 << 32),
                y: Fixed64::ZERO,
                hp: 1,
            }),
        ];
        let reference = ReferenceKernel::new(GENESIS, 1_000_000);
        let (rs, rr) = reference.step(&state, &inputs, 1).unwrap();
        let (ws, wr) = wasm().step(&state, &inputs, 1).unwrap();
        assert_eq!(ws, rs);
        assert_eq!(ws.len(), 5);
        assert_eq!(ws.entities[&3].hp, 1);
        assert_eq!(wr.state_root, rr.state_root);
    }

    #[test]
    fn fuel_exhaustion_is_reported_not_panicked() {
        // 实测单个 Move 耗 156 fuel；给 100 必然在执行完成前耗尽。
        let k = WasmKernel::new(GENESIS, 100).expect("compile");
        let state = seed_state();
        let inputs = vec![input(1, InputPayload::Move {
            entity_id: 1,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        })];
        assert!(matches!(
            k.step(&state, &inputs, 1),
            Err(KernelError::FuelExhausted { .. })
        ));
    }

    #[test]
    fn fuel_consumption_is_deterministic() {
        let k = wasm();
        let state = seed_state();
        let inputs = vec![
            input(1, InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ONE }),
            input(2, InputPayload::Damage { entity_id: 2, amount: -5 }),
        ];
        let (_, a) = k.step(&state, &inputs, 1).unwrap();
        let (_, b) = k.step(&state, &inputs, 1).unwrap();
        assert_eq!(a.fuel_used, b.fuel_used, "fuel is instruction count, must be stable");
        assert!(a.fuel_used > 0);
    }

    #[test]
    fn input_order_does_not_change_result() {
        let k = wasm();
        let state = seed_state();
        let a = input(1, InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ZERO });
        let b = input(2, InputPayload::Damage { entity_id: 1, amount: -1 });
        let (s1, r1) = k.step(&state, &[a.clone(), b.clone()], 1).unwrap();
        let (s2, r2) = k.step(&state, &[b, a], 1).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(r1.state_root, r2.state_root);
    }

    #[test]
    fn the_rules_hash_survives_line_ending_conversion() {
        // 规则身份是字节哈希，而检出会改行尾。实测：同一份仓库在 LF 检出下
        // 算出 9ebefacd…，在 CRLF 检出下算出 b8935995…——「同一个世界」两边对不上。
        let lf = RULES_WAT;
        let crlf = lf.replace('\n', "\r\n");
        let lf_hash = wrp_spec::hash_bytes(normalized_rules(lf).as_bytes());
        let crlf_hash = wrp_spec::hash_bytes(normalized_rules(&crlf).as_bytes());
        assert_eq!(lf_hash, crlf_hash, "行尾转换不该改变规则身份");

        // 但真正的改动必须改变哈希，否则归一化就成了掩盖修改的工具。
        let edited = format!("{lf}\n;; edited");
        assert_ne!(lf_hash, wrp_spec::hash_bytes(normalized_rules(&edited).as_bytes()));
    }
}
