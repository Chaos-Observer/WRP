//! wrp-spec — 确定性类型、canonical 编解码与密码学承诺。
//!
//! 本 crate 是裁决路径的字节级地基，遵守三条不变量：
//! 1. 任何参与哈希的结构只有唯一的 canonical 表示（小端、定长、长度前缀）。
//! 2. 编码与解码必须互为逆运算，且解码校验内容寻址字段（`event_id`）。
//! 3. 不同语义的对象用域分隔字节隔离，禁止跨类型值碰撞。
//!
//! 事件是**链式**的：每个事件的 `prev_event_id` 指向同区域前一个事件的 `event_id`，
//! 首个事件指向 `genesis_id`。这保证 tick 内也有因果顺序，篡改会向上级联。

pub mod directory;
pub mod merkle;

use blake3::Hasher;

pub use merkle::{
    inner_hash, leaf_hash, merkle_proof, merkle_root, tree_height, verify_merkle_proof, MerkleProof,
    ProofNode, INNER_DOMAIN, LEAF_DOMAIN,
};

pub type Hash32 = [u8; 32];
pub type GenesisId = Hash32;
pub type RegionId = u64;
pub type SeqNo = u64;
pub type PubKey = Hash32;

/// 事件 ID 域分隔。
pub const EVENT_DOMAIN: u8 = 0x02;
/// 检查点承诺域分隔。
pub const CHECKPOINT_DOMAIN: u8 = 0x03;
/// 检查点签名对象域分隔（与承诺域不同：签的是体，不是完整承诺）。
pub const CHECKPOINT_SIGN_DOMAIN: u8 = 0x04;
/// 创世规范 ID 域分隔。
pub const GENESIS_DOMAIN: u8 = 0x05;

/// 单个 payload 的硬上界，防御解码期的内存放大。
pub const MAX_PAYLOAD_BYTES: usize = 1 << 20;
/// 根集合 / 签名者集合的元素上界。
pub const MAX_KEY_SET: usize = 1024;

/// Q32.32 定点数。禁止 f32/f64 进入裁决路径。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Fixed64(pub i64);

impl Fixed64 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1i64 << 32);

    /// 从整数构造；溢出返回 None。
    pub fn from_int(v: i64) -> Option<Self> {
        v.checked_mul(1i64 << 32).map(Self)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    /// Q32.32 乘法：i128 中间值，向零截断，结果仍为 Q32.32。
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

/// 域分隔哈希：H(domain || data)。
pub fn domain_hash(domain: u8, data: &[u8]) -> Hash32 {
    let mut h = Hasher::new();
    h.update(&[domain]);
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

// ---------------------------------------------------------------- 编码器

/// canonical 编码器：小端、定长、长度前缀 u32。不依赖 serde，字节布局完全受控。
#[derive(Default)]
pub struct Canon {
    buf: Vec<u8>,
}

impl Canon {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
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
        let len = u32::try_from(v.len()).expect("blob exceeds u32");
        self.u32(len);
        self.buf.extend_from_slice(v);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

// ---------------------------------------------------------------- 解码器

/// 严格解码器：任何越界、超长或尾部残留都返回 None。
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }

    pub fn hash(&mut self) -> Option<Hash32> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Some(out)
    }

    /// 长度前缀字节串，带显式上界。
    pub fn blob(&mut self, max: usize) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return None;
        }
        self.take(len)
    }

    /// 必须恰好读完；尾部残留视为非法编码（阻止扩展攻击）。
    pub fn finish(self) -> Option<()> {
        if self.pos == self.bytes.len() {
            Some(())
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------- 创世规范

/// 世界创世规范。修改任何字段语义必须提升 `version` 并新增 ADR。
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
    /// 当前编码版本。v1 → v2：事件改链式、状态改 Merkle 树、检查点加 region 维度。
    pub const VERSION: u16 = 2;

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

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u16()?;
        let world_seed = r.u64()?;
        let rule_wasm_hash = r.hash()?;
        let tick_rate = r.u32()?;
        let dt = Fixed64(r.i64()?);
        let constants_hash = r.hash()?;
        let n = r.u32()? as usize;
        if n == 0 || n > MAX_KEY_SET {
            return None;
        }
        let mut initial_root_set = Vec::with_capacity(n);
        for _ in 0..n {
            initial_root_set.push(r.hash()?);
        }
        let threshold_m = r.u16()?;
        let threshold_n = r.u16()?;
        let challenge_window_ticks = r.u64()?;
        r.finish()?;

        // 结构性约束在解码期就拒绝，避免非法配置流入运行时。
        if threshold_m == 0 || threshold_m > threshold_n || threshold_n as usize != n {
            return None;
        }
        if tick_rate == 0 {
            return None;
        }
        Some(Self {
            version,
            world_seed,
            rule_wasm_hash,
            tick_rate,
            dt,
            constants_hash,
            initial_root_set,
            threshold_m,
            threshold_n,
            challenge_window_ticks,
        })
    }

    pub fn id(&self) -> GenesisId {
        domain_hash(GENESIS_DOMAIN, &self.canonical_bytes())
    }

    /// 固定测试向量用；不是生产配置。
    pub fn demo() -> Self {
        Self {
            version: Self::VERSION,
            world_seed: 0x5742_505F_5645_5232,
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

// ---------------------------------------------------------------- 事件

/// 单条事件。`event_id` 内容寻址，不参与自身的哈希输入。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub event_id: Hash32,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub tick: u64,
    pub actor: PubKey,
    pub seq_no: SeqNo,
    pub payload: Vec<u8>,
    /// 同区域前一事件的 `event_id`；首事件指向 `genesis_id`。
    pub prev_event_id: Hash32,
}

impl Event {
    pub fn new(
        genesis_id: GenesisId,
        region_id: RegionId,
        tick: u64,
        actor: PubKey,
        seq_no: SeqNo,
        payload: Vec<u8>,
        prev_event_id: Hash32,
    ) -> Self {
        let mut e = Self {
            event_id: [0; 32],
            genesis_id,
            region_id,
            tick,
            actor,
            seq_no,
            payload,
            prev_event_id,
        };
        e.event_id = e.compute_id();
        e
    }

    /// 参与 ID 计算的体，不含 `event_id` 自身。
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(&self.genesis_id)
            .u64(self.region_id)
            .u64(self.tick)
            .hash(&self.actor)
            .u64(self.seq_no)
            .blob(&self.payload)
            .hash(&self.prev_event_id);
        c.finish()
    }

    pub fn compute_id(&self) -> Hash32 {
        domain_hash(EVENT_DOMAIN, &self.body_bytes())
    }

    /// 落盘/传输格式：`event_id || body`。
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = self.body_bytes();
        let mut out = Vec::with_capacity(32 + body.len());
        out.extend_from_slice(&self.event_id);
        out.extend_from_slice(&body);
        out
    }

    /// 解码并校验内容寻址：`event_id` 不匹配即拒绝。
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let event_id = r.hash()?;
        let genesis_id = r.hash()?;
        let region_id = r.u64()?;
        let tick = r.u64()?;
        let actor = r.hash()?;
        let seq_no = r.u64()?;
        let payload = r.blob(MAX_PAYLOAD_BYTES)?.to_vec();
        let prev_event_id = r.hash()?;
        r.finish()?;

        let e = Self {
            event_id,
            genesis_id,
            region_id,
            tick,
            actor,
            seq_no,
            payload,
            prev_event_id,
        };
        if e.event_id != e.compute_id() {
            return None;
        }
        Some(e)
    }
}

// ---------------------------------------------------------------- 检查点

/// 检查点：某个 tick 之后的权威承诺，由根角色门限签名。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u16,
    /// 覆盖到的最高 tick（含）。
    pub height: u64,
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    pub state_root: Hash32,
    pub event_root: Hash32,
    /// **保留位，必须为零**。区域定序器看不到其他区域，无法计算世界目录根；
    /// 世界级承诺由 [`directory::WorldCheckpoint`] 承担。
    /// 校验入口会拒绝非零值（见 `has_world_root`），防止把世界根塞进区域检查点。
    pub region_directory_root: Hash32,
    pub prev_checkpoint: Hash32,
    pub signers: Vec<PubKey>,
    pub aggregate_sig: Vec<u8>,
}

impl Checkpoint {
    pub const VERSION: u16 = 2;

    /// 区域检查点是否携带了世界目录根。
    ///
    /// 区域级检查点**不允许**带世界根，原因不是「还没实现」，而是结构上不该有：
    /// 世界根要求该区域的定序器知道所有其他区域的最新检查点，
    /// 这会让区域失去「可独立运营」的性质。合法的世界级承诺是
    /// [`directory::WorldCheckpoint`]。
    pub fn has_world_root(&self) -> bool {
        self.region_directory_root != [0u8; 32]
    }

    /// 参与签名与哈希的体（不含签名者与签名）。
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version)
            .u64(self.height)
            .hash(&self.genesis_id)
            .u64(self.region_id)
            .hash(&self.state_root)
            .hash(&self.event_root)
            .hash(&self.region_directory_root)
            .hash(&self.prev_checkpoint);
        c.finish()
    }

    /// 门限签名的签名对象。
    pub fn signing_payload(&self) -> Vec<u8> {
        domain_hash(CHECKPOINT_SIGN_DOMAIN, &self.body_bytes()).to_vec()
    }

    /// 检查点自身哈希（`prev_checkpoint` 链的链接值）。
    /// 覆盖体与签名段：签名被替换必须改变哈希，否则双签无法留下证据。
    pub fn hash(&self) -> Hash32 {
        let mut h = Hasher::new();
        h.update(&[CHECKPOINT_DOMAIN]);
        h.update(&self.body_bytes());
        h.update(&(self.signers.len() as u32).to_le_bytes());
        for s in &self.signers {
            h.update(s);
        }
        h.update(&(self.aggregate_sig.len() as u32).to_le_bytes());
        h.update(&self.aggregate_sig);
        *h.finalize().as_bytes()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version)
            .u64(self.height)
            .hash(&self.genesis_id)
            .u64(self.region_id)
            .hash(&self.state_root)
            .hash(&self.event_root)
            .hash(&self.region_directory_root)
            .hash(&self.prev_checkpoint);
        c.u32(self.signers.len() as u32);
        for s in &self.signers {
            c.hash(s);
        }
        c.blob(&self.aggregate_sig);
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u16()?;
        let height = r.u64()?;
        let genesis_id = r.hash()?;
        let region_id = r.u64()?;
        let state_root = r.hash()?;
        let event_root = r.hash()?;
        let region_directory_root = r.hash()?;
        let prev_checkpoint = r.hash()?;
        let n = r.u32()? as usize;
        if n > MAX_KEY_SET {
            return None;
        }
        let mut signers = Vec::with_capacity(n);
        for _ in 0..n {
            signers.push(r.hash()?);
        }
        let aggregate_sig = r.blob(4096)?.to_vec();
        r.finish()?;
        Some(Self {
            version,
            height,
            genesis_id,
            region_id,
            state_root,
            event_root,
            region_directory_root,
            prev_checkpoint,
            signers,
            aggregate_sig,
        })
    }
}

// ---------------------------------------------------------------- 测试

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_is_byte_stable() {
        let a = GenesisSpec::demo().canonical_bytes();
        let b = GenesisSpec::demo().canonical_bytes();
        assert_eq!(a, b, "canonical encoding must be byte-identical");
    }

    #[test]
    fn genesis_roundtrips() {
        let g = GenesisSpec::demo();
        let decoded = GenesisSpec::from_bytes(&g.canonical_bytes()).expect("decode");
        assert_eq!(g, decoded);
        assert_eq!(g.id(), decoded.id());
    }

    #[test]
    fn genesis_rejects_illegal_threshold_and_trailing_bytes() {
        let mut g = GenesisSpec::demo();
        g.threshold_m = 4;
        assert!(GenesisSpec::from_bytes(&g.canonical_bytes()).is_none(), "m > n must reject");

        let mut bytes = GenesisSpec::demo().canonical_bytes();
        bytes.push(0);
        assert!(GenesisSpec::from_bytes(&bytes).is_none(), "trailing byte must reject");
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
    fn event_is_content_addressed_and_chained() {
        let g = GenesisSpec::demo();
        let e1 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], g.id());
        let e2 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], g.id());
        assert_eq!(e1.event_id, e2.event_id);

        let e3 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 4], g.id());
        assert_ne!(e1.event_id, e3.event_id, "payload change must change id");

        let e4 = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], e1.event_id);
        assert_ne!(e1.event_id, e4.event_id, "prev change must change id");
    }

    #[test]
    fn event_roundtrips_and_rejects_forgery() {
        let g = GenesisSpec::demo();
        let e = Event::new(g.id(), 3, 11, [7; 32], 5, vec![9, 9], [1; 32]);
        let decoded = Event::from_bytes(&e.canonical_bytes()).expect("decode");
        assert_eq!(e, decoded);

        // 改动 body 但保留原 event_id：必须被内容寻址校验拒绝。
        let mut raw = e.canonical_bytes();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        assert!(Event::from_bytes(&raw).is_none(), "forged body must be rejected");
    }

    #[test]
    fn checkpoint_roundtrips_and_chain_links() {
        let g = GenesisSpec::demo();
        let cp = Checkpoint {
            version: Checkpoint::VERSION,
            height: 100,
            genesis_id: g.id(),
            region_id: 1,
            state_root: [1; 32],
            event_root: [2; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            signers: vec![[3; 32], [4; 32]],
            aggregate_sig: vec![0xab; 64],
        };
        let decoded = Checkpoint::from_bytes(&cp.canonical_bytes()).expect("decode");
        assert_eq!(cp, decoded);

        // 签名对象只覆盖体：改签名者不改变签名对象。
        let mut other = cp.clone();
        other.signers = vec![[9; 32]];
        assert_eq!(cp.signing_payload(), other.signing_payload());
        // 但检查点哈希必须不同（签名段参与哈希）。
        assert_ne!(cp.hash(), other.hash());
    }

    #[test]
    fn merkle_is_re_exported_and_order_sensitive() {
        let a = [0xaa; 32];
        let b = [0xbb; 32];
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_eq!(merkle_root(&[]), [0; 32]);
    }

    #[test]
    fn print_vectors_for_t03() {
        let g = GenesisSpec::demo();
        println!("GENESIS_ID={}", hex(&g.id()));
        let e = Event::new(g.id(), 1, 7, [9; 32], 42, vec![1, 2, 3], g.id());
        println!("EVENT_ID={}", hex(&e.event_id));
        println!("MERKLE={}", hex(&merkle_root(&[e.event_id])));
    }
}
