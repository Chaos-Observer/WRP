//! wrp-spec — 确定性类型、canonical 编码与哈希。
//! 本 crate 是整个裁决路径的字节级地基：任何参与哈希的结构只有唯一的 canonical 表示。

use blake3::Hasher;

pub type Hash32 = [u8; 32];
pub type GenesisId = Hash32;
pub type RegionId = u64;
pub type SeqNo = u64;
pub type PubKey = Hash32;

/// Q32.32 定点数。禁止 f32/f64 进入裁决路径。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Fixed64(pub i64);

impl Fixed64 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1i64 << 32);

    /// 从整数构造；超出 i32 范围时返回 None。
    pub fn from_int(v: i64) -> Option<Self> {
        v.checked_mul(1i64 << 32).map(Self)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    /// Q32.32 乘法：用 i128 中间值避免溢出，结果仍以 Q32.32 表示。
    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let prod = (self.0 as i128) * (rhs.0 as i128);
        let scaled = prod / (1i128 << 32);
        i64::try_from(scaled).ok().map(Self)
    }

    /// 仅用于表现层与日志，不参与哈希。
    pub fn to_f64(self) -> f64 {
        self.0 as f64 / (1u64 << 32) as f64
    }
}

pub fn hash_bytes(data: &[u8]) -> Hash32 {
    let mut h = Hasher::new();
    h.update(data);
    *h.finalize().as_bytes()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// canonical 编码器：小端、定长、长度前缀 u32。无 serde，字节布局完全受控。
#[derive(Default)]
pub struct Canon {
    buf: Vec<u8>,
}

impl Canon {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn hash(&mut self, v: &Hash32) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// 变长字节：u32 长度前缀 + 原始字节。
    pub fn blob(&mut self, v: &[u8]) -> &mut Self {
        let len = u32::try_from(v.len()).expect("blob too large");
        self.u32(len);
        self.buf.extend_from_slice(v);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// 世界创世规范。修改任何字段语义必须提升 version 并新增 ADR。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisSpec {
    pub version: u16,
    pub world_seed: u64,
    pub rule_wasm_hash: Hash32,
    pub tick_rate: u32,
    pub dt: Fixed64,
    pub constants_hash: Hash32,
    pub initial_root_set: Vec<PubKey>,
    pub threshold_m: u16,
    pub threshold_n: u16,
    pub challenge_window_ticks: u64,
}

impl GenesisSpec {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version)
            .u64(self.world_seed)
            .hash(&self.rule_wasm_hash)
            .u32(self.tick_rate)
            .i64(self.dt.0)
            .hash(&self.constants_hash);
        c.u32(self.initial_root_set.len() as u32);
        for key in &self.initial_root_set {
            c.hash(key);
        }
        c.u16(self.threshold_m)
            .u16(self.threshold_n)
            .u64(self.challenge_window_ticks);
        c.finish()
    }

    pub fn id(&self) -> GenesisId {
        hash_bytes(&self.canonical_bytes())
    }

    /// 固定测试向量用；不是生产配置。
    pub fn demo() -> Self {
        Self {
            version: 1,
            world_seed: 0x5742505f56455231,
            rule_wasm_hash: [0x11; 32],
            tick_rate: 10,
            dt: Fixed64(1i64 << 32),
            constants_hash: [0x22; 32],
            initial_root_set: vec![[0x33; 32], [0x44; 32], [0x55; 32]],
            threshold_m: 2,
            threshold_n: 3,
            challenge_window_ticks: 600,
        }
    }
}

/// 单条事件。event_id 必须对 canonical bytes 计算，不额外注入随机性。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub event_id: Hash32,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub tick: u64,
    pub actor: PubKey,
    pub seq_no: SeqNo,
    pub payload: Vec<u8>,
    pub prev_event_root: Hash32,
}

impl Event {
    pub fn new(
        genesis_id: GenesisId,
        region_id: RegionId,
        tick: u64,
        actor: PubKey,
        seq_no: SeqNo,
        payload: Vec<u8>,
        prev_event_root: Hash32,
    ) -> Self {
        let mut e = Self {
            event_id: [0; 32],
            genesis_id,
            region_id,
            tick,
            actor,
            seq_no,
            payload,
            prev_event_root,
        };
        e.event_id = hash_bytes(&e.canonical_bytes());
        e
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(&self.event_id)
            .hash(&self.genesis_id)
            .u64(self.region_id)
            .u64(self.tick)
            .hash(&self.actor)
            .u64(self.seq_no)
            .blob(&self.payload)
            .hash(&self.prev_event_root);
        c.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub genesis_id: GenesisId,
    pub event_root: Hash32,
    pub state_root: Hash32,
    pub region_directory_root: Hash32,
    pub prev_checkpoint: Hash32,
    pub signers: Vec<PubKey>,
    pub aggregate_sig: Vec<u8>,
}

impl Checkpoint {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u64(self.height)
            .hash(&self.genesis_id)
            .hash(&self.event_root)
            .hash(&self.state_root)
            .hash(&self.region_directory_root)
            .hash(&self.prev_checkpoint);
        c.u32(self.signers.len() as u32);
        for s in &self.signers {
            c.hash(s);
        }
        c.blob(&self.aggregate_sig);
        c.finish()
    }
}

/// 对事件哈希列表构造 Merkle 根。空集返回全零，便于创世状态引用。
/// 输入会被排序，保证与插入顺序无关。
pub fn merkle_root(hashes: &[Hash32]) -> Hash32 {
    if hashes.is_empty() {
        return [0; 32];
    }
    let mut layer: Vec<Hash32> = hashes.to_vec();
    layer.sort_unstable();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity((layer.len() + 1) / 2);
        for pair in layer.chunks(2) {
            let left = pair[0];
            let right = *pair.get(1).unwrap_or(&left);
            let mut c = Canon::new();
            c.hash(&left).hash(&right);
            next.push(hash_bytes(&c.finish()));
        }
        layer = next;
    }
    layer[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_is_byte_stable() {
        let g = GenesisSpec::demo();
        let a = g.canonical_bytes();
        let b = GenesisSpec::demo().canonical_bytes();
        assert_eq!(a, b, "canonical encoding must be byte-identical");
        assert_eq!(a.len() % 1, 0);
    }

    #[test]
    fn fixed64_arithmetic_is_checked() {
        let a = Fixed64::from_int(10).unwrap();
        let b = Fixed64::from_int(3).unwrap();
        assert_eq!(a.checked_add(b).unwrap().to_f64(), 13.0);
        assert_eq!(a.checked_sub(b).unwrap().to_f64(), 7.0);
        assert_eq!(a.checked_mul(b).unwrap().to_f64(), 30.0);
        assert!(Fixed64(i64::MAX).checked_add(Fixed64(1)).is_none());
    }

    #[test]
    fn event_id_is_content_addressed() {
        let g = GenesisSpec::demo();
        let e1 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], [0; 32]);
        let e2 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], [0; 32]);
        assert_eq!(e1.event_id, e2.event_id);
        let e3 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 4], [0; 32]);
        assert_ne!(e1.event_id, e3.event_id, "payload change must change id");
    }

    #[test]
    fn merkle_is_order_independent() {
        let a = [0xaa; 32];
        let b = [0xbb; 32];
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_eq!(merkle_root(&[]), [0; 32]);
    }

    #[test]
    fn print_vectors_for_t03() {
        let g = GenesisSpec::demo();
        println!("GENESIS_ID={}", hex(&g.id()));
        let e = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], [0; 32]);
        println!("EVENT_ID={}", hex(&e.event_id));
        println!("MERKLE={}", hex(&merkle_root(&[e.event_id])));
    }
}
