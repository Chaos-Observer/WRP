//! wrp-kernel — 确定性 step 与 Merkle 状态。
//!
//! 状态不是「整体序列化后哈希」，而是**按实体键排序的 Merkle 树**。这样做的原因：
//! 1. 轻客户端可以验证「某实体在某状态根下存在」而不必拿到全量状态；
//! 2. 区域分裂时只需交换边界实体的证明，不必比对整个状态；
//! 3. 挑战者可以只针对受影响实体取证，降低 L1 成本。
//!
//! 叶哈希绑定实体 ID（`leaf_hash(id, value)`），因此把 A 的状态搬到 B 的槽位
//! 会产生不同叶哈希，无法伪造。

use std::collections::BTreeMap;
use wrp_spec::{
    leaf_hash, merkle_proof, merkle_root, verify_merkle_proof, Canon, Fixed64, GenesisId, Hash32,
    MerkleProof, PubKey, Reader, SeqNo, MAX_PAYLOAD_BYTES,
};

#[cfg(feature = "wasm")]
pub mod wasm_kernel;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    pub id: u64,
    pub x: Fixed64,
    pub y: Fixed64,
    pub hp: i64,
}

/// 实体体编码：不含 `id`（`id` 作为叶键单独参与哈希，避免重复）。
#[cfg(test)]
fn entity_body(e: &Entity) -> Vec<u8> {
    let mut c = Canon::new();
    c.i64(e.x.0).i64(e.y.0).i64(e.hp);
    c.finish()
}

/// 实体叶哈希。验证方与生成方必须调用同一函数。
///
/// 快路径：把 canonical 的实体体（`x | y | hp`，各 8 字节小端）直接写在栈上，
/// 省掉每个叶一次 `Vec` 分配。**格式一个字节都不变**，并有测试与
/// [`entity_body`] 的编码逐字节对拍。
pub fn entity_leaf(e: &Entity) -> Hash32 {
    let mut body = [0u8; 24];
    body[0..8].copy_from_slice(&e.x.0.to_le_bytes());
    body[8..16].copy_from_slice(&e.y.0.to_le_bytes());
    body[16..24].copy_from_slice(&e.hp.to_le_bytes());
    leaf_hash(e.id, &body)
}

/// 状态用 BTreeMap：遍历顺序稳定，禁止 HashMap（桶顺序随实现变化）。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct State {
    pub entities: BTreeMap<u64, Entity>,
}

impl State {
    pub fn empty() -> Self {
        Self::default()
    }

    /// 叶列表，按实体 ID 升序（BTreeMap 迭代顺序即升序）。
    pub fn leaves(&self) -> Vec<Hash32> {
        self.entities.values().map(entity_leaf).collect()
    }

    /// 状态根。
    pub fn root(&self) -> Hash32 {
        merkle_root(&self.leaves())
    }

    /// 兼容旧调用名；语义等同 `root()`。
    pub fn hash(&self) -> Hash32 {
        self.root()
    }

    /// 生成某实体的包含证明。返回 (实体, 证明)。
    pub fn prove(&self, id: u64) -> Option<EntityProof> {
        let entity = self.entities.get(&id)?.clone();
        let leaves = self.leaves();
        let index = self.entities.keys().position(|k| *k == id)?;
        let proof = merkle_proof(&leaves, index)?;
        Some(EntityProof { entity, proof })
    }

    /// 实体数。
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// 状态快照编码。只接受按 ID 严格递增的 canonical 形式，
    /// 因此「同一状态」只有一种合法字节表示。
    pub fn encode(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u32(self.entities.len() as u32);
        for entity in self.entities.values() {
            c.u64(entity.id)
                .i64(entity.x.0)
                .i64(entity.y.0)
                .i64(entity.hp);
        }
        c.finish()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        const MAX_ENTITIES: usize = 1_000_000;
        let mut r = Reader::new(bytes);
        let count = r.u32()? as usize;
        if count > MAX_ENTITIES {
            return None;
        }
        let mut entities = BTreeMap::new();
        let mut last_id: Option<u64> = None;
        for _ in 0..count {
            let id = r.u64()?;
            // 非严格递增说明不是 canonical 编码，拒绝而不是静默重排。
            if let Some(prev) = last_id {
                if id <= prev {
                    return None;
                }
            }
            last_id = Some(id);
            let x = Fixed64(r.i64()?);
            let y = Fixed64(r.i64()?);
            let hp = r.i64()?;
            entities.insert(id, Entity { id, x, y, hp });
        }
        r.finish()?;
        Some(Self { entities })
    }
}

/// 实体包含证明。验证只需要根，不需要全量状态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityProof {
    pub entity: Entity,
    pub proof: MerkleProof,
}

impl EntityProof {
    pub fn verify(&self, root: Hash32) -> bool {
        let leaf = entity_leaf(&self.entity);
        verify_merkle_proof(leaf, &self.proof, root)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u64(self.entity.id)
            .i64(self.entity.x.0)
            .i64(self.entity.y.0)
            .i64(self.entity.hp)
            .blob(&self.proof.canonical_bytes());
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let entity = Entity {
            id: r.u64()?,
            x: Fixed64(r.i64()?),
            y: Fixed64(r.i64()?),
            hp: r.i64()?,
        };
        let proof = MerkleProof::from_bytes(r.blob(64 * 40)?)?;
        r.finish()?;
        Some(Self { entity, proof })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputPayload {
    Spawn { entity_id: u64, x: Fixed64, y: Fixed64, hp: i64 },
    Move { entity_id: u64, dx: Fixed64, dy: Fixed64 },
    Damage { entity_id: u64, amount: i64 },
    /// 移除实体。跨区域迁移用它表达「离开源区域」。
    Despawn { entity_id: u64 },
}

impl InputPayload {
    pub fn tag(&self) -> u8 {
        match self {
            Self::Spawn { .. } => 1,
            Self::Move { .. } => 2,
            Self::Damage { .. } => 3,
            Self::Despawn { .. } => 4,
        }
    }

    /// 该输入作用的实体。用于定序层做冲突检测。
    pub fn entity_id(&self) -> u64 {
        match self {
            Self::Spawn { entity_id, .. }
            | Self::Move { entity_id, .. }
            | Self::Damage { entity_id, .. }
            | Self::Despawn { entity_id } => *entity_id,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u8(self.tag());
        match self {
            Self::Spawn { entity_id, x, y, hp } => {
                c.u64(*entity_id).i64(x.0).i64(y.0).i64(*hp);
            }
            Self::Move { entity_id, dx, dy } => {
                c.u64(*entity_id).i64(dx.0).i64(dy.0);
            }
            Self::Damage { entity_id, amount } => {
                c.u64(*entity_id).i64(*amount);
            }
            Self::Despawn { entity_id } => {
                c.u64(*entity_id);
            }
        }
        c.finish()
    }

    /// 严格解码：尾随字节视为非法。
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return None;
        }
        let mut r = Reader::new(bytes);
        let tag = r.u8()?;
        let payload = match tag {
            1 => Self::Spawn {
                entity_id: r.u64()?,
                x: Fixed64(r.i64()?),
                y: Fixed64(r.i64()?),
                hp: r.i64()?,
            },
            2 => Self::Move {
                entity_id: r.u64()?,
                dx: Fixed64(r.i64()?),
                dy: Fixed64(r.i64()?),
            },
            3 => Self::Damage {
                entity_id: r.u64()?,
                amount: r.i64()?,
            },
            4 => Self::Despawn { entity_id: r.u64()? },
            _ => return None,
        };
        r.finish()?;
        Some(payload)
    }
}

/// 已完成验签的输入。构造它的唯一合法途径是 `wrp-crypto::InputVerifier::verify`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedInput {
    pub actor: PubKey,
    pub seq_no: SeqNo,
    pub payload: InputPayload,
}

impl SignedInput {
    /// 全序排序键：seq_no → actor → payload。禁止指针/哈希桶顺序参与。
    pub fn sort_key(&self) -> (SeqNo, PubKey, Vec<u8>) {
        (self.seq_no, self.actor, self.payload.canonical_bytes())
    }
}

/// 输入集合的 Merkle 根。所有内核实现必须共用此函数，否则 A/B 对比无意义。
pub fn compute_input_root(inputs: &[SignedInput]) -> Hash32 {
    let mut sorted: Vec<&SignedInput> = inputs.iter().collect();
    sorted.sort_by_key(|x| x.sort_key());
    let hashes: Vec<Hash32> = sorted
        .iter()
        .map(|i| leaf_hash(i.seq_no, &i.payload.canonical_bytes()))
        .collect();
    merkle_root(&hashes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReceipt {
    pub tick: u64,
    /// 本 tick 输入集合的 Merkle 根（对 payload 哈希排序后构造）。
    pub input_root: Hash32,
    pub fuel_used: u64,
    pub state_root: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelError {
    FuelExhausted { limit: u64, needed: u64 },
    ArithmeticOverflow,
    UnknownEntity { id: u64 },
    EntityAlreadyExists { id: u64 },
    InvalidPayload,
}

pub trait RuleKernel: Send + Sync {
    fn genesis_id(&self) -> GenesisId;
    fn step(
        &self,
        state: &State,
        inputs: &[SignedInput],
        tick: u64,
    ) -> Result<(State, StepReceipt), KernelError>;
}

/// 每单位操作的 fuel 成本。裁决路径必须显式计数。
const FUEL_PER_INPUT: u64 = 10;
const FUEL_PER_ENTITY: u64 = 1;

pub struct ReferenceKernel {
    genesis_id: GenesisId,
    fuel_limit: u64,
}

impl ReferenceKernel {
    pub fn new(genesis_id: GenesisId, fuel_limit: u64) -> Self {
        Self { genesis_id, fuel_limit }
    }

    pub fn fuel_limit(&self) -> u64 {
        self.fuel_limit
    }
}

impl RuleKernel for ReferenceKernel {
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

        let entity_cost = state.len() as u64 * FUEL_PER_ENTITY;
        let needed = entity_cost
            .checked_add(sorted.len() as u64 * FUEL_PER_INPUT)
            .ok_or(KernelError::ArithmeticOverflow)?;
        if needed > self.fuel_limit {
            return Err(KernelError::FuelExhausted {
                limit: self.fuel_limit,
                needed,
            });
        }

        let mut next = state.clone();
        for input in &sorted {
            match &input.payload {
                InputPayload::Spawn { entity_id, x, y, hp } => {
                    if next.entities.contains_key(entity_id) {
                        return Err(KernelError::EntityAlreadyExists { id: *entity_id });
                    }
                    next.entities.insert(
                        *entity_id,
                        Entity { id: *entity_id, x: *x, y: *y, hp: *hp },
                    );
                }
                InputPayload::Move { entity_id, dx, dy } => {
                    let e = next
                        .entities
                        .get_mut(entity_id)
                        .ok_or(KernelError::UnknownEntity { id: *entity_id })?;
                    e.x = e.x.checked_add(*dx).ok_or(KernelError::ArithmeticOverflow)?;
                    e.y = e.y.checked_add(*dy).ok_or(KernelError::ArithmeticOverflow)?;
                }
                InputPayload::Damage { entity_id, amount } => {
                    let e = next
                        .entities
                        .get_mut(entity_id)
                        .ok_or(KernelError::UnknownEntity { id: *entity_id })?;
                    e.hp = e.hp.checked_add(*amount).ok_or(KernelError::ArithmeticOverflow)?;
                }
                InputPayload::Despawn { entity_id } => {
                    if next.entities.remove(entity_id).is_none() {
                        return Err(KernelError::UnknownEntity { id: *entity_id });
                    }
                }
            }
        }

        let receipt = StepReceipt {
            tick,
            input_root: compute_input_root(&sorted),
            fuel_used: needed,
            state_root: next.root(),
        };
        Ok((next, receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel() -> ReferenceKernel {
        ReferenceKernel::new([7; 32], 1_000_000)
    }

    fn input(seq: u64, payload: InputPayload) -> SignedInput {
        SignedInput { actor: [1; 32], seq_no: seq, payload }
    }

    #[test]
    fn step_is_pure_and_deterministic() {
        let k = kernel();
        let state = State::empty();
        let inputs = vec![
            input(1, InputPayload::Spawn { entity_id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 100 }),
            input(2, InputPayload::Move { entity_id: 1, dx: Fixed64::ONE, dy: Fixed64::ZERO }),
        ];
        let (s1, r1) = k.step(&state, &inputs, 1).unwrap();
        let (s2, r2) = k.step(&state, &inputs, 1).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(r1, r2);
        assert_eq!(s1.entities.len(), 1);
        assert_eq!(s1.entities[&1].x, Fixed64::ONE);
    }

    #[test]
    fn input_order_does_not_affect_result() {
        let k = kernel();
        let state = State::empty();
        let a = input(1, InputPayload::Spawn { entity_id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 100 });
        let b = input(2, InputPayload::Spawn { entity_id: 2, x: Fixed64::ONE, y: Fixed64::ZERO, hp: 50 });
        let (s1, r1) = k.step(&state, &[a.clone(), b.clone()], 3).unwrap();
        let (s2, r2) = k.step(&state, &[b, a], 3).unwrap();
        assert_eq!(s1, s2, "sorting must make input order irrelevant");
        assert_eq!(r1.state_root, r2.state_root);
        assert_eq!(r1.input_root, r2.input_root);
    }

    #[test]
    fn fuel_exhaustion_is_reported_not_panicked() {
        let k = ReferenceKernel::new([7; 32], 1);
        let state = State::empty();
        let inputs = vec![input(1, InputPayload::Spawn { entity_id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 1 })];
        match k.step(&state, &inputs, 1) {
            Err(KernelError::FuelExhausted { limit, needed }) => {
                assert_eq!(limit, 1);
                assert!(needed > limit);
            }
            other => panic!("expected FuelExhausted, got {:?}", other),
        }
    }

    #[test]
    fn overflow_is_checked() {
        assert!(Fixed64(i64::MAX).checked_add(Fixed64::ONE).is_none());
        let k = kernel();
        let mut state = State::empty();
        state.entities.insert(1, Entity { id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: i64::MAX });
        let inputs = vec![input(1, InputPayload::Damage { entity_id: 1, amount: 1 })];
        assert_eq!(k.step(&state, &inputs, 1), Err(KernelError::ArithmeticOverflow));
    }

    #[test]
    fn payload_roundtrip_and_strictness() {
        let p = InputPayload::Move { entity_id: 9, dx: Fixed64::ONE, dy: Fixed64::ZERO };
        let bytes = p.canonical_bytes();
        assert_eq!(InputPayload::from_bytes(&bytes), Some(p));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(InputPayload::from_bytes(&trailing), None, "trailing byte must reject");
        assert_eq!(InputPayload::from_bytes(&[]), None);
    }

    #[test]
    fn state_root_changes_only_when_state_changes() {
        let mut a = State::empty();
        a.entities.insert(1, Entity { id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 10 });
        let root_a = a.root();
        assert_eq!(root_a, a.clone().root());

        let mut b = a.clone();
        b.entities.insert(2, Entity { id: 2, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 10 });
        assert_ne!(root_a, b.root());

        let mut c = a.clone();
        c.entities.get_mut(&1).unwrap().hp = 11;
        assert_ne!(root_a, c.root());
    }

    #[test]
    fn entity_proof_verifies_and_rejects_forgery() {
        let mut state = State::empty();
        for id in 1..=17u64 {
            state.entities.insert(id, Entity {
                id,
                x: Fixed64(id as i64),
                y: Fixed64::ZERO,
                hp: 100,
            });
        }
        let root = state.root();
        let proof = state.prove(9).expect("proof");
        assert!(proof.verify(root));

        // 篡改实体值：必须失败
        let mut forged = proof.clone();
        forged.entity.hp = 1;
        assert!(!forged.verify(root));

        // 实体搬迁：把 id=9 的体搬到 id=10，必须失败（叶键绑定 ID）
        let mut moved = proof.clone();
        moved.entity.id = 10;
        assert!(!moved.verify(root));

        // 不存在的实体
        assert!(state.prove(999).is_none());
    }

    #[test]
    fn entity_proof_roundtrips() {
        let mut state = State::empty();
        state.entities.insert(3, Entity { id: 3, x: Fixed64::ONE, y: Fixed64::ONE, hp: 7 });
        let proof = state.prove(3).unwrap();
        let decoded = EntityProof::from_bytes(&proof.canonical_bytes()).expect("decode");
        assert_eq!(proof, decoded);
        assert!(decoded.verify(state.root()));
    }

    #[test]
    fn state_snapshot_roundtrips_and_preserves_root() {
        let mut state = State::empty();
        for id in [5u64, 1, 9, 3] {
            state.entities.insert(id, Entity {
                id,
                x: Fixed64((id as i64) << 32),
                y: Fixed64::ZERO,
                hp: id as i64 * 10,
            });
        }
        let bytes = state.encode();
        let decoded = State::decode(&bytes).expect("decode");
        assert_eq!(decoded, state);
        assert_eq!(decoded.root(), state.root(), "快照必须无损还原状态根");
        assert_eq!(decoded.encode(), bytes, "编码必须字节稳定");
    }

    #[test]
    fn state_snapshot_rejects_non_canonical_and_truncated() {
        let mut state = State::empty();
        state.entities.insert(1, Entity { id: 1, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 1 });
        state.entities.insert(2, Entity { id: 2, x: Fixed64::ZERO, y: Fixed64::ZERO, hp: 2 });
        let good = state.encode();

        let mut truncated = good.clone();
        truncated.pop();
        assert!(State::decode(&truncated).is_none());

        // 手工构造 ID 降序的编码：必须拒绝
        let mut bad = Vec::new();
        bad.extend_from_slice(&2u32.to_le_bytes());
        for id in [2u64, 1] {
            bad.extend_from_slice(&id.to_le_bytes());
            bad.extend_from_slice(&0i64.to_le_bytes());
            bad.extend_from_slice(&0i64.to_le_bytes());
            bad.extend_from_slice(&0i64.to_le_bytes());
        }
        assert!(State::decode(&bad).is_none(), "非递增 ID 必须拒绝");

        // 空状态是合法的
        assert_eq!(State::decode(&State::empty().encode()), Some(State::empty()));
    }

    #[test]
    fn the_stack_entity_leaf_matches_the_canonical_body() {
        // 快路径手写了 `x | y | hp` 的字节序列。它与 `entity_body` 分叉的话，
        // 状态根会变，而那种错只在跨版本比对时才暴露——所以直接对拍。
        let samples = [
            Entity { id: 0, x: Fixed64(0), y: Fixed64(0), hp: 0 },
            Entity { id: 1, x: Fixed64(1), y: Fixed64(-2), hp: 3 },
            Entity { id: u64::MAX, x: Fixed64(i64::MAX), y: Fixed64(i64::MIN), hp: -1 },
            Entity { id: 42, x: Fixed64(1 << 32), y: Fixed64(-(1 << 32)), hp: i64::MIN },
        ];
        for entity in samples {
            assert_eq!(
                entity_leaf(&entity),
                leaf_hash(entity.id, &entity_body(&entity)),
                "实体 {:?} 的快路径与 canonical 编码分叉",
                entity
            );
        }
    }
}
