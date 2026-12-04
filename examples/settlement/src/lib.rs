//! 聚落世界 —— 一个**只依赖 `wrp-sdk`** 的外部世界。
//!
//! 它存在的目的不是好玩，而是当 T-33 的证据：如果接入新世界还需要改框架代码，
//! 这个 crate 就编不过、或者必须多出一个依赖。现在它的 `Cargo.toml` 只有一行依赖。
//!
//! ## 规则（与参考内核刻意不同）
//!
//! 状态里每个实体是一个聚落：坐标 `(x, y)`，`hp` 是人口。
//!
//! 1. **输入阶段**（按 canonical 顺序）
//!    - `Spawn`：新建聚落，人口钳制到 `[1, POP_MAX]`；已存在则拒绝。
//!    - `Move`：迁移坐标，**代价 1 人口**；人口归零则聚落消失。
//!    - `Damage`：饥荒/灾害，扣人口；归零则消失。
//!    - `Despawn`：弃置。
//! 2. **生长阶段**：周围（切比雪夫距离 ≤ 1）没有别的聚落时，人口 +1，上限 `POP_MAX`。
//!    拥挤则不长——这是参考内核没有的自发演化。
//! 3. **竞争阶段**：距离 ≤ 1 的每一对聚落**各扣 1 人口**，扣到 0 就消失。
//!    这是实体之间的相互作用，也是「规则不是逐实体独立」的最小例子。
//!
//! ## 确定性靠什么保证
//!
//! - 状态是 `BTreeMap`，遍历顺序稳定；
//! - 生长与竞争都基于**阶段开始时的快照**同时计算，结果收集完再统一写入，
//!   避免「先处理的占便宜」这种依赖顺序的语义；
//! - 所有算术走 checked / saturating，溢出返回错误而不是回绕。

use wrp_sdk::{
    hash_bytes, Entity, Fixed64, GenesisId, GenesisSpec, Hash32, InputPayload, KernelError,
    RuleKernel, RulesIdentity, SignedInput, State, StepReceipt, WorldDefinition,
};

/// 人口上限。
pub const POP_MAX: i64 = 100;
/// 竞争与拥挤半径（切比雪夫距离）。
pub const NEIGHBOR_RANGE: i64 = 1;

const FUEL_PER_INPUT: u64 = 10;
const FUEL_PER_ENTITY: u64 = 1;

/// 世界定义。常量会被哈希进创世——**改任何一条规则参数，都是一个新世界**。
pub fn definition() -> WorldDefinition {
    WorldDefinition::new(
        "settlement",
        RulesIdentity::Native {
            name: "settlement".to_string(),
            version: 1,
        },
    )
    .with_seed(0x5742_505F_5345_5454) // "WRP_SETT"
    .with_tick_rate(10)
    .with_challenge_window(600)
    .with_constants(
        format!(
            "settlement/v1;pop_max={};neighbor_range={};growth=+1;rivalry=-1",
            POP_MAX, NEIGHBOR_RANGE
        )
        .as_bytes(),
    )
    // 三个根、2-of-3：SDK v1 不接 DKG，这里的根只用于创世承诺。
    .with_roots(vec![[0x71; 32], [0x72; 32], [0x73; 32]], 2, 3)
}

/// 聚落规则内核。
pub struct SettlementKernel {
    genesis: GenesisId,
    fuel_limit: u64,
}

impl SettlementKernel {
    pub fn new(genesis: GenesisId, fuel_limit: u64) -> Self {
        Self { genesis, fuel_limit }
    }

    /// 供 `conformance` 使用的工厂：每次调用都是**独立实例**，
    /// 这样内核若偷偷持有可变状态就会暴露。
    pub fn factory(genesis: &GenesisSpec) -> std::sync::Arc<dyn RuleKernel> {
        std::sync::Arc::new(Self::new(genesis.id(), 1_000_000))
    }
}

fn chebyshev(a: &Entity, b: &Entity) -> i128 {
    let dx = (a.x.0 as i128) - (b.x.0 as i128);
    let dy = (a.y.0 as i128) - (b.y.0 as i128);
    dx.abs().max(dy.abs())
}

fn within_range(a: &Entity, b: &Entity) -> bool {
    // 半径以「整格」为单位：1 格 = 1.0，在定点里是 1 << 32。
    chebyshev(a, b) <= (NEIGHBOR_RANGE as i128) << 32
}

impl RuleKernel for SettlementKernel {
    fn genesis_id(&self) -> GenesisId {
        self.genesis
    }

    fn step(
        &self,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<(State, StepReceipt), KernelError> {
        // 排序是硬要求：不排序就等于让网络到达顺序决定裁决结果。
        let mut ordered: Vec<SignedInput> = inputs.to_vec();
        ordered.sort_by_key(|x| x.sort_key());

        let entity_cost = state.len() as u64 * FUEL_PER_ENTITY;
        let needed = entity_cost
            .checked_add(ordered.len() as u64 * FUEL_PER_INPUT)
            .ok_or(KernelError::ArithmeticOverflow)?;
        if needed > self.fuel_limit {
            return Err(KernelError::FuelExhausted {
                limit: self.fuel_limit,
                needed,
            });
        }

        let mut next = state.clone();

        // ---- 阶段 1：输入 ------------------------------------------------
        for input in &ordered {
            match &input.payload {
                InputPayload::Spawn { entity_id, x, y, hp } => {
                    if next.entities.contains_key(entity_id) {
                        return Err(KernelError::EntityAlreadyExists { id: *entity_id });
                    }
                    next.entities.insert(
                        *entity_id,
                        Entity { id: *entity_id, x: *x, y: *y, hp: (*hp).clamp(1, POP_MAX) },
                    );
                }
                InputPayload::Move { entity_id, dx, dy } => {
                    let current = next
                        .entities
                        .get(entity_id)
                        .cloned()
                        .ok_or(KernelError::UnknownEntity { id: *entity_id })?;
                    // 迁移要付 1 人口；付不起就消失（不是「原地不动」——
                    // 那会让贫穷的聚落变成不可摧毁的障碍）。
                    let after = current.hp - 1;
                    if after <= 0 {
                        next.entities.remove(entity_id);
                        continue;
                    }
                    let x = Fixed64(
                        current
                            .x
                            .0
                            .checked_add(dx.0)
                            .ok_or(KernelError::ArithmeticOverflow)?,
                    );
                    let y = Fixed64(
                        current
                            .y
                            .0
                            .checked_add(dy.0)
                            .ok_or(KernelError::ArithmeticOverflow)?,
                    );
                    next.entities.insert(
                        *entity_id,
                        Entity { id: *entity_id, x, y, hp: after },
                    );
                }
                InputPayload::Damage { entity_id, amount } => {
                    let current = next
                        .entities
                        .get(entity_id)
                        .cloned()
                        .ok_or(KernelError::UnknownEntity { id: *entity_id })?;
                    let after = current.hp.saturating_sub(*amount);
                    if after <= 0 {
                        next.entities.remove(entity_id);
                    } else {
                        next.entities.insert(*entity_id, Entity { hp: after, ..current });
                    }
                }
                InputPayload::Despawn { entity_id } => {
                    if next.entities.remove(entity_id).is_none() {
                        return Err(KernelError::UnknownEntity { id: *entity_id });
                    }
                }
            }
        }

        // ---- 阶段 2 & 3：生长与竞争 ---------------------------------------
        // 两者都基于**输入阶段结束后**的快照同时求值，结果排序后再写回。
        // 这样「谁先被遍历到」不会影响结果。
        let snapshot: Vec<Entity> = next.entities.values().cloned().collect();

        let mut crowded = vec![false; snapshot.len()];
        for i in 0..snapshot.len() {
            for j in (i + 1)..snapshot.len() {
                if within_range(&snapshot[i], &snapshot[j]) {
                    crowded[i] = true;
                    crowded[j] = true;
                }
            }
        }

        let mut deltas: Vec<(u64, i64)> = Vec::with_capacity(snapshot.len());
        for (i, e) in snapshot.iter().enumerate() {
            let mut delta = 0i64;
            if !crowded[i] {
                delta += 1;
            }
            if crowded[i] {
                // 每有一个邻居扣 1：竞争强度随邻居数线性增长。
                let neighbors = snapshot
                    .iter()
                    .enumerate()
                    .filter(|(j, other)| *j != i && within_range(e, other))
                    .count() as i64;
                delta -= neighbors;
            }
            deltas.push((e.id, delta));
        }

        for (id, delta) in deltas {
            if delta == 0 {
                continue;
            }
            let Some(current) = next.entities.get(&id).cloned() else {
                continue;
            };
            let hp = current.hp.saturating_add(delta).min(POP_MAX);
            if hp <= 0 {
                next.entities.remove(&id);
            } else {
                next.entities.insert(id, Entity { hp, ..current });
            }
        }

        Ok((
            next.clone(),
            StepReceipt {
                tick,
                // 回执里的输入根由框架的 `compute_input_root` 语义定义；
                // 这里用同一份排序后的输入算，避免两处各算一遍。
                input_root: wrp_sdk::compute_input_root(&ordered),
                fuel_used: needed,
                state_root: next.root(),
            },
        ))
    }
}

/// 脚本：先建两个相邻聚落（必然互相竞争），再建一个远处的（必然生长），
/// 最后迁走一个、打死一个。四轮里把四个阶段全覆盖。
pub fn script() -> wrp_sdk::Script {
    let alice = [0xa1; 32];
    let bob = [0xb2; 32];
    wrp_sdk::Script::new()
        .tick(vec![
            wrp_sdk::ScriptedInput::spawn(alice, 1, 1, 0, 0, 10),
            wrp_sdk::ScriptedInput::spawn(bob, 1, 2, 1 << 32, 0, 10),
            wrp_sdk::ScriptedInput::spawn(alice, 2, 3, 10 << 32, 10 << 32, 5),
        ])
        .tick(vec![
            // 迁走 1 号，解除拥挤；2 号留在原地
            wrp_sdk::ScriptedInput::move_to(alice, 3, 1, 5 << 32, 0),
        ])
        .tick(vec![wrp_sdk::ScriptedInput::damage(bob, 2, 2, 3)])
        .tick(vec![wrp_sdk::ScriptedInput::damage(bob, 3, 3, 100)])
}

/// 世界的常量摘要，供报告展示「这个世界的规则是什么」。
pub fn constants_digest() -> Hash32 {
    hash_bytes(b"settlement/v1;pop_max=100;neighbor_range=1;growth=+1;rivalry=-1")
}
