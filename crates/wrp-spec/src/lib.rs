//! wrp-spec — 确定性类型、canonical 编解码与密码学承诺。
//!
//! 本 crate 是裁决路径的字节级地基，遵守三条不变量：
//! 1. 任何参与哈希的结构只有唯一的 canonical 表示（小端、定长、长度前缀）。
//! 2. 编码与解码必须互为逆运算，且解码校验内容寻址字段（`event_id`）。
//! 3. 不同语义的对象用域分隔字节隔离，禁止跨类型值碰撞。
//!
//! 事件是**链式**的：每个事件的 `prev_event_id` 指向同区域前一个事件的 `event_id`，
//! 首个事件指向 `genesis_id`。这保证 tick 内也有因果顺序，篡改会向上级联。

pub mod delegation;
pub mod directory;
pub mod merkle;
pub mod topic;

use blake3::Hasher;

pub use merkle::{
    inner_hash, leaf_hash, merkle_proof, merkle_root, tree_height, verify_merkle_proof, MerkleProof,
    ProofNode, INNER_DOMAIN, LEAF_DOMAIN,
};

pub type Hash32 = [u8; 32];
pub type GenesisId = Hash32;
pub type SeqNo = u64;
pub type PubKey = Hash32;

/// 区域的两种来源。
///
/// 区分它们不是为了好看：分裂产生的子区域**不与任何空间网格对应**，
/// 它只能由世界运行时的路由表解析。把它们混成一个裸 `u64`，
/// 子区域的编号迟早会与某个真实 cell 撞上，届时 `region_of` 会把玩家
/// 送进一个状态里根本没有他的区域。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegionKind {
    /// 空间网格里的一个 cell。
    Cell,
    /// 由分裂产生的子区域（逻辑区域，无独立空间）。
    Child,
}

/// 区域标识。
///
/// ## 编码（8 字节，与旧版逐字节兼容）
///
/// `cell(x, y) = (x as u64) << 32 | (y as u32 as u64)`，其中 `0 <= x, y < 65536`。
/// 高 16 位恒为 0，因此高 16 位为 `0xFFFF` 的值可以安全地留给子区域：
///
/// ```text
/// 0x0000_0000_0000_0000 .. 0x0000_FFFF_FFFF_FFFF   cell
/// 0xFFFF_0000_0000_0000 .. 0xFFFF_0000_FFFF_FFFF   child
/// ```
///
/// 为什么把 cell 限制在非负且小于 65536：任何给子区域留位的方案都必然
/// 改变一部分 cell 的编号。选择「非负 + 有界」这一条，可以让**所有既有
/// cell 编号逐字节不变**（因此事件根、检查点、固定向量都不动），
/// 代价是负坐标变成显式错误 `OutOfWorld`，而不是静默地与子区域撞号。
/// 256 米/格时可用面积约 1670 万平方公里。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionId(u64);

/// cell 坐标上限（不含）。
pub const CELL_LIMIT: i32 = 1 << 16;
/// 子区域编号的高 16 位标记。
pub const CHILD_TAG: u64 = 0xFFFF_0000_0000_0000;

impl RegionId {
    /// 直接构造，不做语义校验。只用于解码与测试。
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// 空间网格 cell。越界返回 `None`，**不夹取**：
    /// 夹取会把世界边缘之外的坐标悄悄折叠到边缘 cell 上。
    pub fn cell(x: i32, y: i32) -> Option<Self> {
        if !(0..CELL_LIMIT).contains(&x) || !(0..CELL_LIMIT).contains(&y) {
            return None;
        }
        Some(Self(((x as u64) << 32) | (y as u32 as u64)))
    }

    /// 分裂产生的子区域。`index` 由世界运行时分配，必须唯一。
    pub fn child(index: u32) -> Self {
        Self(CHILD_TAG | (index as u64 & 0xFFFF_FFFF))
    }

    pub fn kind(self) -> RegionKind {
        if self.0 & CHILD_TAG == CHILD_TAG {
            RegionKind::Child
        } else {
            RegionKind::Cell
        }
    }

    pub fn is_child(self) -> bool {
        self.kind() == RegionKind::Child
    }

    /// cell 坐标。子区域没有空间坐标，返回 `None`。
    pub fn cell_coords(self) -> Option<(i32, i32)> {
        match self.kind() {
            RegionKind::Child => None,
            RegionKind::Cell => Some(((self.0 >> 32) as i32, (self.0 & 0xFFFF_FFFF) as i32)),
        }
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for RegionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 用原始数值：topic 名与日志里已经有一批这样的字符串，改成别的格式
        // 会让同一个区域在两条记录里长得不一样。
        write!(f, "{}", self.0)
    }
}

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

    /// 预分配容量。已知编码大小的地方用它，避免 `Vec` 从 0 开始反复扩容。
    pub fn with_capacity(capacity: usize) -> Self {
        Self { buf: Vec::with_capacity(capacity) }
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

    /// 区域 ID：**8 字节**，与旧版裸 u64 逐字节兼容。
    /// 单独给一个方法是为了让「区域怎么编码」只有一处定义。
    pub fn region(&mut self, v: RegionId) -> &mut Self {
        self.u64(v.as_u64())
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

    pub fn region(&mut self) -> Option<RegionId> {
        self.u64().map(RegionId::from_raw)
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
    /// 门限公钥（BLS12-381 G1 压缩点）。
    ///
    /// **必须由创世锚定**，不能只放在检查点里：否则攻击者可以自带一个公钥
    /// 和配套的「门限签名」，验证方无从判断那是谁。`None` 表示这个世界的
    /// 检查点只用 ed25519。
    pub threshold_public_key: Option<[u8; 48]>,
    pub challenge_window_ticks: u64,
}

impl GenesisSpec {
    /// 当前编码版本。v1 → v2：事件改链式、状态改 Merkle 树、检查点加 region 维度。
    /// v2 → v3：创世增加门限公钥锚点（`threshold_public_key`）。
    pub const VERSION: u16 = 3;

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
        match &self.threshold_public_key {
            None => {
                c.u8(0);
            }
            Some(key) => {
                c.u8(1).blob(key);
            }
        }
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
        let threshold_public_key = match r.u8()? {
            0 => None,
            1 => {
                let raw = r.blob(48)?;
                let key: [u8; 48] = raw.try_into().ok()?;
                Some(key)
            }
            _ => return None,
        };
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
            threshold_public_key,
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
            threshold_public_key: None,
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
            .region(self.region_id)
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
        let region_id = r.region()?;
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

/// 检查点的签名方式。**带标签的联合体**，不是「平行数组 + 布尔开关」。
///
/// 为什么必须是一个枚举：以前是 `signers: Vec<[u8;32]>` + `aggregate_sig: Vec<u8>`，
/// 于是「这份检查点到底算不算已确认」要靠调用方猜——签名字段非空不代表门限成立，
/// 而 32 字节的槽位根本放不下 48 字节的 BLS 公钥。把方案写进类型，
/// 验证方只需读标签，非法组合（比如 BLS 标签 + ed25519 签名长度）在解码期就被拒。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointProof {
    /// 未签名。结构内部锚点或草稿，**不具备任何确认语义**。
    Unsigned,
    /// ed25519 单签。多签名者一律拒绝——ed25519 不能聚合，
    /// 接受多签等于假装门限成立（ADR-014）。
    Ed25519 {
        signers: Vec<PubKey>,
        signature: Vec<u8>,
    },
    /// BLS12-381 门限签名。验证只需创世里锚定的 `threshold_public_key`。
    ///
    /// `participants` 是聚合方**声明**的参与者索引，用于审计「谁参与了」；
    /// 密码学保证只有「至少 m 份份额签了这条消息」，不保证名单里每个人都真的签了。
    Bls {
        public_key: [u8; 48],
        participants: Vec<u16>,
        signature: [u8; 96],
    },
}

impl CheckpointProof {
    pub fn tag(&self) -> u8 {
        match self {
            Self::Unsigned => 0,
            Self::Ed25519 { .. } => 1,
            Self::Bls { .. } => 2,
        }
    }

    pub fn is_signed(&self) -> bool {
        !matches!(self, Self::Unsigned)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u8(self.tag());
        match self {
            Self::Unsigned => {}
            Self::Ed25519 { signers, signature } => {
                c.u32(signers.len() as u32);
                for s in signers {
                    c.hash(s);
                }
                c.blob(signature);
            }
            Self::Bls { public_key, participants, signature } => {
                c.blob(public_key);
                c.u32(participants.len() as u32);
                for p in participants {
                    c.u16(*p);
                }
                c.blob(signature);
            }
        }
        c.finish()
    }

    pub fn from_reader(r: &mut Reader) -> Option<Self> {
        match r.u8()? {
            0 => Some(Self::Unsigned),
            1 => {
                let n = r.u32()? as usize;
                if n > MAX_KEY_SET {
                    return None;
                }
                let mut signers = Vec::with_capacity(n);
                for _ in 0..n {
                    signers.push(r.hash()?);
                }
                let signature = r.blob(1024)?.to_vec();
                Some(Self::Ed25519 { signers, signature })
            }
            2 => {
                let raw = r.blob(48)?;
                let public_key: [u8; 48] = raw.try_into().ok()?;
                let n = r.u32()? as usize;
                if n > MAX_KEY_SET {
                    return None;
                }
                let mut participants = Vec::with_capacity(n);
                for _ in 0..n {
                    participants.push(r.u16()?);
                }
                let raw_sig = r.blob(96)?;
                let signature: [u8; 96] = raw_sig.try_into().ok()?;
                Some(Self::Bls { public_key, participants, signature })
            }
            _ => None,
        }
    }
}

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
    pub proof: CheckpointProof,
}

impl Checkpoint {
    /// v2 → v3：签名段由「平行数组」改为 [`CheckpointProof`] 联合体。
    /// 旧编码不再接受（Phase 0 无部署数据，选择直接升版本而不是写兼容迁移）。
    pub const VERSION: u16 = 3;

    /// ed25519 签名者。BLS 检查点返回空切片——BLS 的「签名者」是索引而不是公钥。
    pub fn signers(&self) -> &[PubKey] {
        match &self.proof {
            CheckpointProof::Ed25519 { signers, .. } => signers,
            _ => &[],
        }
    }

    /// 是否带任何形式的签名。**不代表门限成立**，那要看 `proof` 的标签与创世参数。
    pub fn is_signed(&self) -> bool {
        self.proof.is_signed()
    }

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
            .region(self.region_id)
            .hash(&self.state_root)
            .hash(&self.event_root)
            .hash(&self.region_directory_root)
            .hash(&self.prev_checkpoint);
        c.finish()
    }

    /// 签名对象（32 字节）。**只覆盖体，不覆盖 proof 段**。
    ///
    /// 这是全系统唯一的「检查点签名对象」定义：ed25519 签它，BLS 份额也签它。
    /// 以前两条路各算一次（一条用 `hash()`、一条用 `signing_payload()`），
    /// 聚合签名因此永远验不过——这类错误不会被编译器发现，只能靠逐份校验。
    pub fn signing_subject(&self) -> Hash32 {
        domain_hash(CHECKPOINT_SIGN_DOMAIN, &self.body_bytes())
    }

    /// 门限签名的签名对象（字节形式，供 `partial_sign` 使用）。
    pub fn signing_payload(&self) -> Vec<u8> {
        self.signing_subject().to_vec()
    }

    /// 检查点自身哈希（`prev_checkpoint` 链的链接值）。
    /// 覆盖体与签名段：签名被替换必须改变哈希，否则双签无法留下证据。
    pub fn hash(&self) -> Hash32 {
        let mut h = Hasher::new();
        h.update(&[CHECKPOINT_DOMAIN]);
        h.update(&self.body_bytes());
        h.update(&self.proof.canonical_bytes());
        *h.finalize().as_bytes()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version)
            .u64(self.height)
            .hash(&self.genesis_id)
            .region(self.region_id)
            .hash(&self.state_root)
            .hash(&self.event_root)
            .hash(&self.region_directory_root)
            .hash(&self.prev_checkpoint)
            .blob(&self.proof.canonical_bytes());
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u16()?;
        let height = r.u64()?;
        let genesis_id = r.hash()?;
        let region_id = r.region()?;
        let state_root = r.hash()?;
        let event_root = r.hash()?;
        let region_directory_root = r.hash()?;
        let prev_checkpoint = r.hash()?;
        let proof_bytes = r.blob(8192)?;
        let mut pr = Reader::new(proof_bytes);
        let proof = CheckpointProof::from_reader(&mut pr)?;
        pr.finish()?;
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
            proof,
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
        let e1 = Event::new(g.id(), RegionId::from_raw(1), 7, [9; 32], 42, vec![1, 2, 3], g.id());
        let e2 = Event::new(g.id(), RegionId::from_raw(1), 7, [9; 32], 42, vec![1, 2, 3], g.id());
        assert_eq!(e1.event_id, e2.event_id);

        let e3 = Event::new(g.id(), RegionId::from_raw(1), 7, [9; 32], 42, vec![1, 2, 4], g.id());
        assert_ne!(e1.event_id, e3.event_id, "payload change must change id");

        let e4 = Event::new(g.id(), RegionId::from_raw(1), 7, [9; 32], 42, vec![1, 2, 3], e1.event_id);
        assert_ne!(e1.event_id, e4.event_id, "prev change must change id");
    }

    #[test]
    fn event_roundtrips_and_rejects_forgery() {
        let g = GenesisSpec::demo();
        let e = Event::new(g.id(), RegionId::from_raw(3), 11, [7; 32], 5, vec![9, 9], [1; 32]);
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
            region_id: RegionId::from_raw(1),
            state_root: [1; 32],
            event_root: [2; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: CheckpointProof::Ed25519 {
                signers: vec![[3; 32], [4; 32]],
                signature: vec![0xab; 64],
            },
        };
        let decoded = Checkpoint::from_bytes(&cp.canonical_bytes()).expect("decode");
        assert_eq!(cp, decoded);

        // 签名对象只覆盖体：改签名者不改变签名对象。
        let mut other = cp.clone();
        other.proof = CheckpointProof::Ed25519 {
            signers: vec![[9; 32]],
            signature: vec![0xab; 64],
        };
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
        let e = Event::new(g.id(), RegionId::from_raw(1), 7, [9; 32], 42, vec![1, 2, 3], g.id());
        println!("EVENT_ID={}", hex(&e.event_id));
        println!("MERKLE={}", hex(&merkle_root(&[e.event_id])));
    }

    // ------------------------------------------------------------ RegionId

    #[test]
    fn cell_ids_keep_the_historical_encoding() {
        // 兼容性契约：非负 cell 的编号与旧版裸 u64 完全一致。
        // 这条一破，事件根、检查点、固定向量全部要重固化。
        assert_eq!(RegionId::cell(0, 0).unwrap().as_u64(), 0);
        assert_eq!(RegionId::cell(0, 1).unwrap().as_u64(), 1);
        assert_eq!(RegionId::cell(1, 0).unwrap().as_u64(), 1u64 << 32);
        assert_eq!(
            RegionId::cell(3, 7).unwrap().as_u64(),
            (3u64 << 32) | 7
        );
    }

    #[test]
    fn cell_roundtrips_and_rejects_out_of_world() {
        for cell in [(0, 0), (1, 1), (65535, 65535)] {
            let id = RegionId::cell(cell.0, cell.1).expect("in range");
            assert_eq!(id.cell_coords(), Some(cell));
            assert_eq!(id.kind(), RegionKind::Cell);
        }
        assert!(RegionId::cell(-1, 0).is_none(), "负坐标越界");
        assert!(RegionId::cell(0, -1).is_none());
        assert!(RegionId::cell(65536, 0).is_none());
    }

    #[test]
    fn child_ids_never_collide_with_any_cell() {
        // 这是整个 kind 设计的目的：子区域编号必须与任何合法 cell 不相交。
        let mut seen = std::collections::BTreeSet::new();
        for x in (0..65536).step_by(997) {
            for y in (0..65536).step_by(1013) {
                seen.insert(RegionId::cell(x, y).unwrap().as_u64());
            }
        }
        for index in 0..1000u32 {
            let child = RegionId::child(index);
            assert_eq!(child.kind(), RegionKind::Child);
            assert!(child.is_child());
            assert_eq!(child.cell_coords(), None, "子区域没有空间坐标");
            assert!(!seen.contains(&child.as_u64()), "子区域与 cell 撞号");
        }
        // 边界：最大 cell 仍在 cell 空间内
        let max_cell = RegionId::cell(65535, 65535).unwrap();
        assert!(!max_cell.is_child());
        assert!(max_cell.as_u64() < CHILD_TAG);
    }

    #[test]
    fn region_encoding_is_still_eight_bytes() {
        let mut c = Canon::new();
        c.region(RegionId::cell(3, 7).unwrap());
        assert_eq!(c.finish().len(), 8, "区域编码必须保持 8 字节，否则全部向量要重固化");
    }

    #[test]
    fn region_display_stays_decimal() {
        // topic 名里已经有一批十进制区域号，Display 改了会让同一区域出现两种写法。
        assert_eq!(format!("{}", RegionId::cell(0, 1).unwrap()), "1");
        assert_eq!(
            format!("{}", RegionId::child(5)),
            format!("{}", CHILD_TAG | 5)
        );
    }
}
