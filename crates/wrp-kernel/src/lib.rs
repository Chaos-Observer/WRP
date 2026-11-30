//! wrp-kernel — 确定性 step 参考实现。
//! Phase 0 用 ReferenceKernel 验证「编码 → 事件 → 回放 → 哈希」闭环；
//! WASM 规则内核作为后续替换实现，必须满足同一 trait 与同一哈希结果。

use std::collections::BTreeMap;
use wrp_spec::{hash_bytes, Canon, Fixed64, GenesisId, Hash32, PubKey, SeqNo};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    pub id: u64,
    pub x: Fixed64,
    pub y: Fixed64,
    pub hp: i64,
}

/// 状态用 BTreeMap：遍历顺序稳定，禁止 HashMap（哈希桶顺序随实现变化）。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct State {
    pub entities: BTreeMap<u64, Entity>,
}

impl State {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u32(self.entities.len() as u32);
        for (id, e) in &self.entities {
            c.u64(*id).u64(e.id).i64(e.x.0).i64(e.y.0).i64(e.hp);
        }
        c.finish()
    }

    pub fn hash(&self) -> Hash32 {
        hash_bytes(&self.canonical_bytes())
    }

    pub fn empty() -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputPayload {
    Spawn { entity_id: u64, x: Fixed64, y: Fixed64, hp: i64 },
    Move { entity_id: u64, dx: Fixed64, dy: Fixed64 },
    Damage { entity_id: u64, amount: i64 },
}

impl InputPayload {
    pub fn tag(&self) -> u8 {
        match self {
            Self::Spawn { .. } => 1,
            Self::Move { .. } => 2,
            Self::Damage { .. } => 3,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u32(self.tag() as u32);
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
        }
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut c = Reader::new(bytes);
        let tag = c.u32()?;
        match tag {
            1 => Some(Self::Spawn {
                entity_id: c.u64()?,
                x: Fixed64(c.i64()?),
                y: Fixed64(c.i64()?),
                hp: c.i64()?,
            }),
            2 => Some(Self::Move {
                entity_id: c.u64()?,
                dx: Fixed64(c.i64()?),
                dy: Fixed64(c.i64()?),
            }),
            3 => Some(Self::Damage {
                entity_id: c.u64()?,
                amount: c.i64()?,
            }),
            _ => None,
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReceipt {
    pub tick: u64,
    pub input_root: Hash32,
    pub fuel_used: u64,
    pub state_hash: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelError {
    FuelExhausted { limit: u64, needed: u64 },
    ArithmeticOverflow,
    UnknownEntity { id: u64 },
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
        sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let entity_cost = state.entities.len() as u64 * FUEL_PER_ENTITY;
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
        let mut input_hashes = Vec::with_capacity(sorted.len());
        for input in &sorted {
            let bytes = input.payload.canonical_bytes();
            input_hashes.push(hash_bytes(&bytes));
            match &input.payload {
                InputPayload::Spawn { entity_id, x, y, hp } => {
                    if next.entities.contains_key(entity_id) {
                        return Err(KernelError::InvalidPayload);
                    }
                    next.entities.insert(
                        *entity_id,
                        Entity {
                            id: *entity_id,
                            x: *x,
                            y: *y,
                            hp: *hp,
                        },
                    );
                }
                InputPayload::Move { entity_id, dx, dy } => {
                    let e = next.entities.get_mut(entity_id).ok_or(KernelError::UnknownEntity {
                        id: *entity_id,
                    })?;
                    e.x = e.x.checked_add(*dx).ok_or(KernelError::ArithmeticOverflow)?;
                    e.y = e.y.checked_add(*dy).ok_or(KernelError::ArithmeticOverflow)?;
                }
                InputPayload::Damage { entity_id, amount } => {
                    let e = next.entities.get_mut(entity_id).ok_or(KernelError::UnknownEntity {
                        id: *entity_id,
                    })?;
                    e.hp = e.hp.checked_add(*amount).ok_or(KernelError::ArithmeticOverflow)?;
                }
            }
        }

        let receipt = StepReceipt {
            tick,
            input_root: wrp_spec::merkle_root(&input_hashes),
            fuel_used: needed,
            state_hash: next.hash(),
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
        assert_eq!(r1.state_hash, r2.state_hash);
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
    fn payload_roundtrip() {
        let p = InputPayload::Move { entity_id: 9, dx: Fixed64::ONE, dy: Fixed64::ZERO };
        let decoded = InputPayload::from_bytes(&p.canonical_bytes()).unwrap();
        assert_eq!(p, decoded);
    }
}
