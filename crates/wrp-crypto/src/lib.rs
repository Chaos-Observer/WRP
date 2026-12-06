//! wrp-crypto — 输入签名与验签边界。
//!
//! 架构约束：**验签发生在输入进入事件日志之前**。`SignedInput` 只能由
//! [`InputVerifier::verify`] 产出，因此裁决内核在类型层面就不可能看到未验证的输入。
//! 签名本身不参与状态哈希：同一份已验证输入在不同实现下产生同一状态根。
//!
//! 签名对象绑定 `genesis_id || actor || region_id || tick || seq_no || payload`，
//! 分别封堵跨世界、跨身份、跨区域、跨 tick、跨序号五类重放。

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use wrp_kernel::{InputPayload, SignedInput};
use wrp_spec::{
    domain_hash, Canon, Checkpoint, CheckpointProof, GenesisId, GenesisSpec, PubKey, Reader,
    RegionId, SeqNo,
};

/// 输入签名域分隔。
pub const INPUT_DOMAIN: u8 = 0x10;

/// 信封编码上界：payload 已限制 1 MiB，这里只做溢出保护。
const MAX_ENVELOPE: usize = (1 << 20) + 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// 公钥字节不是合法的 ed25519 压缩点。
    MalformedActor,
    /// 签名长度或格式非法。
    MalformedSignature,
    /// 签名与对象不匹配（含被篡改或身份不符）。
    BadSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedActor => write!(f, "malformed actor public key"),
            Self::MalformedSignature => write!(f, "malformed signature"),
            Self::BadSignature => write!(f, "signature verification failed"),
        }
    }
}

/// 客户端提交的原始信封。未验证前不得进入裁决路径。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputEnvelope {
    pub actor: PubKey,
    pub region_id: RegionId,
    pub tick: u64,
    pub seq_no: SeqNo,
    pub payload: InputPayload,
    pub signature: [u8; 64],
}

impl InputEnvelope {
    /// 签名对象：域分隔 + 世界 + 身份 + 区域 + tick + 序号 + payload。
    pub fn signing_payload(
        genesis_id: &GenesisId,
        actor: &PubKey,
        region_id: RegionId,
        tick: u64,
        seq_no: SeqNo,
        payload: &InputPayload,
    ) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(genesis_id)
            .hash(actor)
            .region(region_id)
            .u64(tick)
            .u64(seq_no)
            .blob(&payload.canonical_bytes());
        domain_hash(INPUT_DOMAIN, &c.finish()).to_vec()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(&self.actor)
            .region(self.region_id)
            .u64(self.tick)
            .u64(self.seq_no)
            .blob(&self.payload.canonical_bytes());
        c.finish().into_iter().chain(self.signature).collect()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return None;
        }
        let mut r = Reader::new(bytes);
        let actor = r.hash()?;
        let region_id = r.region()?;
        let tick = r.u64()?;
        let seq_no = r.u64()?;
        let payload_bytes = r.blob(wrp_spec::MAX_PAYLOAD_BYTES)?;
        let payload = InputPayload::from_bytes(payload_bytes)?;
        let sig_slice = r.take(64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig_slice);
        r.finish()?;
        Some(Self {
            actor,
            region_id,
            tick,
            seq_no,
            payload,
            signature,
        })
    }
}

/// 客户端侧签名器。持私钥，只在本机内存。
pub struct InputSigner {
    key: SigningKey,
    genesis_id: GenesisId,
}

impl InputSigner {
    /// 由 32 字节种子构造。生产环境种子必须来自安全随机源。
    pub fn from_seed(seed: [u8; 32], genesis_id: GenesisId) -> Self {
        Self { key: SigningKey::from_bytes(&seed), genesis_id }
    }

    /// 由可读口令派生**测试用**种子；禁止用于生产。
    pub fn from_passphrase(passphrase: &str, genesis_id: GenesisId) -> Self {
        let seed = domain_hash(0x7f, passphrase.as_bytes());
        Self::from_seed(seed, genesis_id)
    }

    pub fn public_key(&self) -> PubKey {
        self.key.verifying_key().to_bytes()
    }

    pub fn sign(
        &self,
        region_id: RegionId,
        tick: u64,
        seq_no: SeqNo,
        payload: InputPayload,
    ) -> InputEnvelope {
        let actor = self.public_key();
        let msg = InputEnvelope::signing_payload(
            &self.genesis_id,
            &actor,
            region_id,
            tick,
            seq_no,
            &payload,
        );
        let sig = self.key.sign(&msg);
        InputEnvelope {
            actor,
            region_id,
            tick,
            seq_no,
            payload,
            signature: sig.to_bytes(),
        }
    }
}

/// 服务端侧验签器。只认一个创世世界。
pub struct InputVerifier {
    genesis_id: GenesisId,
}

impl InputVerifier {
    pub fn new(genesis_id: GenesisId) -> Self {
        Self { genesis_id }
    }

    /// 唯一合法入口：验签通过才产出 `SignedInput`。
    pub fn verify(&self, env: &InputEnvelope) -> Result<SignedInput, VerifyError> {
        let vk = VerifyingKey::from_bytes(&env.actor).map_err(|_| VerifyError::MalformedActor)?;
        let sig = Signature::from_bytes(&env.signature);
        let msg = InputEnvelope::signing_payload(
            &self.genesis_id,
            &env.actor,
            env.region_id,
            env.tick,
            env.seq_no,
            &env.payload,
        );
        vk.verify(&msg, &sig).map_err(|_| VerifyError::BadSignature)?;
        Ok(SignedInput {
            actor: env.actor,
            seq_no: env.seq_no,
            payload: env.payload.clone(),
        })
    }

    /// 批量验签，返回 (通过, 拒绝) 两组，拒绝项附带原因。
    /// 顺序保持输入顺序，便于上层生成「哪些输入被丢弃」的审计记录。
    pub fn verify_batch(
        &self,
        batch: &[InputEnvelope],
    ) -> (Vec<SignedInput>, Vec<(usize, VerifyError)>) {
        let mut ok = Vec::with_capacity(batch.len());
        let mut rejected = Vec::new();
        for (i, env) in batch.iter().enumerate() {
            match self.verify(env) {
                Ok(s) => ok.push(s),
                Err(e) => rejected.push((i, e)),
            }
        }
        (ok, rejected)
    }
}

// ---------------------------------------------------------------- 检查点签名

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointVerifyError {
    GenesisMismatch,
    NoSigners,
    UnknownSigner { index: usize },
    MalformedSignature,
    /// ed25519 无法聚合签名。多签名者一律拒绝，防止「塞多个公钥冒充门限」。
    UnsupportedAggregation { signers: usize },
    BadSignature,
    /// 区域检查点携带了非零的世界目录根。世界级承诺必须用 `WorldCheckpoint`。
    WorldRootOnRegion,
    /// BLS 检查点，但创世没有锚定门限公钥。
    NoThresholdKey,
    /// 检查点里的门限公钥与创世锚定的那个不一致。
    ThresholdKeyMismatch,
    /// 参与者索引重复、为零或越界。
    MalformedThresholdProof,
    InsufficientParticipants { got: usize, need: u16 },
}

impl std::fmt::Display for CheckpointVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GenesisMismatch => write!(f, "checkpoint genesis mismatch"),
            Self::NoSigners => write!(f, "checkpoint has no signer"),
            Self::UnknownSigner { index } => write!(f, "signer {} not in root set", index),
            Self::MalformedSignature => write!(f, "malformed checkpoint signature"),
            Self::UnsupportedAggregation { signers } => {
                write!(f, "ed25519 cannot aggregate {} signatures", signers)
            }
            Self::BadSignature => write!(f, "checkpoint signature verification failed"),
            Self::WorldRootOnRegion => {
                write!(f, "region checkpoint carries a world directory root")
            }
            Self::NoThresholdKey => write!(f, "genesis has no threshold public key"),
            Self::ThresholdKeyMismatch => {
                write!(f, "checkpoint threshold key does not match genesis")
            }
            Self::MalformedThresholdProof => write!(f, "malformed threshold proof"),
            Self::InsufficientParticipants { got, need } => {
                write!(f, "threshold proof has {} participants, need {}", got, need)
            }
        }
    }
}

/// 根角色签名器 —— **单签阶段**实现。
///
/// 边界必须说清：`threshold_m > 1` 的世界在当前实现下产不出满足门限的检查点。
/// 多签需要 BLS 聚合（未实装）。`sign_checkpoint` 只会写入一个签名者。
#[derive(Clone)]
pub struct RootSigner {
    key: SigningKey,
    genesis_id: GenesisId,
}

impl RootSigner {
    pub fn from_seed(seed: [u8; 32], genesis_id: GenesisId) -> Self {
        Self { key: SigningKey::from_bytes(&seed), genesis_id }
    }

    /// 测试用口令派生；生产环境禁用。
    pub fn from_passphrase(passphrase: &str, genesis_id: GenesisId) -> Self {
        Self::from_seed(domain_hash(0x7e, passphrase.as_bytes()), genesis_id)
    }

    pub fn public_key(&self) -> PubKey {
        self.key.verifying_key().to_bytes()
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.genesis_id
    }

    /// 就地对检查点签名：写入 `CheckpointProof::Ed25519`。
    /// 签名对象是 `Checkpoint::signing_payload()`，只覆盖体，不覆盖签名字段。
    pub fn sign_checkpoint(&self, cp: &mut Checkpoint) {
        let msg = cp.signing_payload();
        let sig = self.key.sign(&msg);
        cp.proof = CheckpointProof::Ed25519 {
            signers: vec![self.public_key()],
            signature: sig.to_bytes().to_vec(),
        };
    }
}

/// 验证检查点签名。按 `proof` 的标签分派，**两种方案互斥**。
///
/// - `Unsigned`：直接拒绝。未签名不代表「暂时没有」，而代表没有任何确认语义。
/// - `Ed25519`：只接受恰好一个签名者且在创世 root set 内。ed25519 不能聚合，
///   接受多签等于假装门限成立（ADR-014）。
/// - `Bls`：公钥必须**逐字节等于创世锚定的门限公钥**，参与者数达到阈值。
///   否则攻击者可以自带公钥与配套签名，验证方无从判断那是谁。
pub fn verify_checkpoint_signature(
    cp: &Checkpoint,
    spec: &GenesisSpec,
) -> Result<(), CheckpointVerifyError> {
    if cp.genesis_id != spec.id() {
        return Err(CheckpointVerifyError::GenesisMismatch);
    }
    // 区域检查点不得携带世界根：非零值只可能是伪造或结构串用。
    if cp.has_world_root() {
        return Err(CheckpointVerifyError::WorldRootOnRegion);
    }

    match &cp.proof {
        CheckpointProof::Unsigned => Err(CheckpointVerifyError::NoSigners),
        CheckpointProof::Ed25519 { signers, signature } => {
            verify_ed25519_proof(signers, signature, cp, spec)
        }
        CheckpointProof::Bls { public_key, participants, signature } => {
            verify_bls_proof(public_key, participants, signature, cp, spec)
        }
    }
}

/// 用**指定**的门限公钥验证一份检查点（区域组委派场景）。
///
/// 与 [`verify_checkpoint_signature`] 的差别只有「用哪把钥匙」：
/// 后者固定用创世锚定的世界根公钥，前者用委派书里声明的组根公钥。
/// 其余检查（创世、保留位、索引、参与人数、签名）完全一致。
pub fn verify_checkpoint_with_key(
    cp: &Checkpoint,
    spec: &GenesisSpec,
    expected_key: [u8; 48],
    threshold_m: u16,
    threshold_n: u16,
) -> Result<(), CheckpointVerifyError> {
    if cp.genesis_id != spec.id() {
        return Err(CheckpointVerifyError::GenesisMismatch);
    }
    if cp.has_world_root() {
        return Err(CheckpointVerifyError::WorldRootOnRegion);
    }
    match &cp.proof {
        CheckpointProof::Unsigned => Err(CheckpointVerifyError::NoSigners),
        // 委派出去的区域组必须用门限签名：单签无法表达「一个组」，
        // 也无法在成员变动时保持同一个公钥。
        CheckpointProof::Ed25519 { .. } => Err(CheckpointVerifyError::ThresholdKeyMismatch),
        CheckpointProof::Bls { public_key, participants, signature } => verify_bls_against(
            public_key,
            participants,
            signature,
            cp,
            &expected_key,
            threshold_m,
            threshold_n,
        ),
    }
}

fn verify_ed25519_proof(
    signers: &[PubKey],
    signature: &[u8],
    cp: &Checkpoint,
    spec: &GenesisSpec,
) -> Result<(), CheckpointVerifyError> {
    if signers.is_empty() {
        return Err(CheckpointVerifyError::NoSigners);
    }
    if signers.len() != 1 {
        return Err(CheckpointVerifyError::UnsupportedAggregation { signers: signers.len() });
    }
    for (index, signer) in signers.iter().enumerate() {
        if !spec.initial_root_set.contains(signer) {
            return Err(CheckpointVerifyError::UnknownSigner { index });
        }
    }
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| CheckpointVerifyError::MalformedSignature)?;
    let vk = VerifyingKey::from_bytes(&signers[0])
        .map_err(|_| CheckpointVerifyError::MalformedSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&cp.signing_payload(), &sig)
        .map_err(|_| CheckpointVerifyError::BadSignature)?;
    Ok(())
}

fn verify_bls_proof(
    public_key: &[u8; 48],
    participants: &[u16],
    signature: &[u8; 96],
    cp: &Checkpoint,
    spec: &GenesisSpec,
) -> Result<(), CheckpointVerifyError> {
    let anchored = spec
        .threshold_public_key
        .ok_or(CheckpointVerifyError::NoThresholdKey)?;
    verify_bls_against(public_key, participants, signature, cp, &anchored, spec.threshold_m, spec.threshold_n)
}

/// 用**指定**的门限公钥验证 BLS 证明。
///
/// 分裂出去的区域组有自己的门限密钥（ADR-040），验证方不能只认创世锚点。
/// 但除了「用哪把钥匙」之外，其余检查一条都不放松：索引唯一非零不越界、
/// 参与者数达标、聚合签名有效。
pub fn verify_bls_against(
    public_key: &[u8; 48],
    participants: &[u16],
    signature: &[u8; 96],
    cp: &Checkpoint,
    expected_key: &[u8; 48],
    threshold_m: u16,
    threshold_n: u16,
) -> Result<(), CheckpointVerifyError> {
    if expected_key != public_key {
        return Err(CheckpointVerifyError::ThresholdKeyMismatch);
    }

    // 参与者索引必须唯一、非零、不越界。索引是审计信息，
    // 但一份「索引重复/为零」的证明说明聚合方本身有问题，不能放过。
    let mut seen = std::collections::BTreeSet::new();
    for index in participants {
        if *index == 0 || *index > threshold_n || !seen.insert(*index) {
            return Err(CheckpointVerifyError::MalformedThresholdProof);
        }
    }
    if participants.len() < threshold_m as usize {
        return Err(CheckpointVerifyError::InsufficientParticipants {
            got: participants.len(),
            need: threshold_m,
        });
    }

    let ok = wrp_threshold::verify(
        &wrp_threshold::ThresholdPublicKey(*public_key),
        &cp.signing_payload(),
        &wrp_threshold::AggregateSignature(*signature),
    );
    if !ok {
        return Err(CheckpointVerifyError::BadSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_spec::Fixed64;

    fn genesis() -> GenesisId {
        [0x5a; 32]
    }

    fn payload() -> InputPayload {
        InputPayload::Move {
            entity_id: 7,
            dx: Fixed64::ONE,
            dy: Fixed64::ZERO,
        }
    }

    #[test]
    fn sign_then_verify_yields_signed_input() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(RegionId::from_raw(1), 42, 100, payload());
        let verifier = InputVerifier::new(genesis());
        let signed = verifier.verify(&env).expect("must verify");
        assert_eq!(signed.actor, signer.public_key());
        assert_eq!(signed.seq_no, 100);
        assert_eq!(signed.payload, payload());
    }

    #[test]
    fn ed25519_is_deterministic() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let a = signer.sign(RegionId::from_raw(1), 42, 100, payload());
        let b = signer.sign(RegionId::from_raw(1), 42, 100, payload());
        assert_eq!(a.signature, b.signature, "same input must produce same signature");
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let mut env = signer.sign(RegionId::from_raw(1), 42, 100, payload());
        env.payload = InputPayload::Damage { entity_id: 7, amount: 999 };
        assert_eq!(
            InputVerifier::new(genesis()).verify(&env),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn wrong_identity_is_rejected() {
        let alice = InputSigner::from_passphrase("alice", genesis());
        let mallory = InputSigner::from_passphrase("mallory", genesis());
        let mut env = alice.sign(RegionId::from_raw(1), 42, 100, payload());
        env.actor = mallory.public_key();
        assert_eq!(
            InputVerifier::new(genesis()).verify(&env),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn cross_world_region_and_tick_replay_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(RegionId::from_raw(1), 42, 100, payload());

        // 换世界
        assert_eq!(
            InputVerifier::new([0x99; 32]).verify(&env),
            Err(VerifyError::BadSignature)
        );

        // 换区域
        let mut moved = env.clone();
        moved.region_id = RegionId::from_raw(2);
        assert_eq!(
            InputVerifier::new(genesis()).verify(&moved),
            Err(VerifyError::BadSignature)
        );

        // 换 tick
        let mut retimed = env.clone();
        retimed.tick = 43;
        assert_eq!(
            InputVerifier::new(genesis()).verify(&retimed),
            Err(VerifyError::BadSignature)
        );

        // 换序号
        let mut reseq = env.clone();
        reseq.seq_no = 101;
        assert_eq!(
            InputVerifier::new(genesis()).verify(&reseq),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn envelope_roundtrips() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(RegionId::from_raw(3), 7, 11, payload());
        let decoded = InputEnvelope::from_bytes(&env.canonical_bytes()).expect("decode");
        assert_eq!(env, decoded);
        assert!(InputVerifier::new(genesis()).verify(&decoded).is_ok());
    }

    #[test]
    fn truncated_envelope_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(RegionId::from_raw(3), 7, 11, payload());
        let mut bytes = env.canonical_bytes();
        bytes.pop();
        assert!(InputEnvelope::from_bytes(&bytes).is_none());
    }

    #[test]
    fn batch_verify_reports_rejected_indices() {
        let alice = InputSigner::from_passphrase("alice", genesis());
        let mut bad = alice.sign(RegionId::from_raw(1), 1, 1, payload());
        bad.payload = InputPayload::Damage { entity_id: 1, amount: 1 };
        let batch = vec![
            alice.sign(RegionId::from_raw(1), 1, 1, payload()),
            bad,
            alice.sign(RegionId::from_raw(1), 1, 2, payload()),
        ];
        let (ok, rejected) = InputVerifier::new(genesis()).verify_batch(&batch);
        assert_eq!(ok.len(), 2);
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].0, 1);
        assert_eq!(rejected[0].1, VerifyError::BadSignature);
    }

    // ---------------------------------------------------------- 检查点签名

    /// 构造一个 root set 恰好包含该种子的 spec，保证 genesis_id 与公钥自洽。
    fn spec_with_signer(seed: [u8; 32]) -> (GenesisSpec, RootSigner) {
        let probe = SigningKey::from_bytes(&seed);
        let pubkey = probe.verifying_key().to_bytes();
        let mut spec = GenesisSpec::demo();
        spec.initial_root_set = vec![pubkey];
        spec.threshold_m = 1;
        spec.threshold_n = 1;
        let signer = RootSigner::from_seed(seed, spec.id());
        (spec, signer)
    }

    fn sample_checkpoint(genesis: GenesisId) -> Checkpoint {
        Checkpoint {
            version: Checkpoint::VERSION,
            height: 42,
            genesis_id: genesis,
            region_id: RegionId::from_raw(1),
            state_root: [0x11; 32],
            event_root: [0x22; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    #[test]
    fn checkpoint_signature_roundtrip() {
        let (spec, signer) = spec_with_signer([7u8; 32]);
        let mut cp = sample_checkpoint(spec.id());
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::NoSigners),
            "未签名检查点必须被拒绝"
        );

        let hash_before = cp.hash();
        signer.sign_checkpoint(&mut cp);
        assert_eq!(cp.signers().len(), 1);
        assert!(cp.proof.canonical_bytes().len() > 64);
        assert_eq!(verify_checkpoint_signature(&cp, &spec), Ok(()));
        assert_ne!(cp.hash(), hash_before, "签名必须改变检查点哈希");
    }

    #[test]
    fn tampered_checkpoint_body_fails_verification() {
        let (spec, signer) = spec_with_signer([7u8; 32]);
        let mut cp = sample_checkpoint(spec.id());
        signer.sign_checkpoint(&mut cp);

        cp.state_root = [0xee; 32];
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::BadSignature)
        );

        // 改高度同样必须失败
        let mut cp2 = sample_checkpoint(spec.id());
        signer.sign_checkpoint(&mut cp2);
        cp2.height += 1;
        assert_eq!(
            verify_checkpoint_signature(&cp2, &spec),
            Err(CheckpointVerifyError::BadSignature)
        );
    }

    #[test]
    fn signer_outside_root_set_is_rejected() {
        let (spec, _) = spec_with_signer([7u8; 32]);
        // 用另一个密钥签名，其公钥不在 root set 内
        let intruder = RootSigner::from_seed([9u8; 32], spec.id());
        let mut cp = sample_checkpoint(spec.id());
        intruder.sign_checkpoint(&mut cp);
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::UnknownSigner { index: 0 })
        );
    }

    #[test]
    fn multi_signer_cannot_fake_a_threshold() {
        let (spec, signer) = spec_with_signer([7u8; 32]);
        let mut cp = sample_checkpoint(spec.id());
        signer.sign_checkpoint(&mut cp);

        // 塞入两个签名者：ed25519 无法聚合，必须显式拒绝而不是「看起来过了」。
        cp.proof = CheckpointProof::Ed25519 {
            signers: vec![signer.public_key(), signer.public_key()],
            signature: vec![0u8; 64],
        };
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::UnsupportedAggregation { signers: 2 })
        );
    }

    #[test]
    fn cross_genesis_checkpoint_is_rejected() {
        let (spec, signer) = spec_with_signer([7u8; 32]);
        let mut cp = sample_checkpoint(spec.id());
        signer.sign_checkpoint(&mut cp);

        let mut other = spec.clone();
        other.world_seed ^= 0xffff;
        assert_eq!(
            verify_checkpoint_signature(&cp, &other),
            Err(CheckpointVerifyError::GenesisMismatch)
        );
    }

    // ------------------------------------------------ BLS 门限检查点

    /// 2-of-3 世界：创世锚定联合公钥。
    fn bls_world() -> (GenesisSpec, wrp_threshold::ThresholdSetup) {
        let setup = wrp_threshold::setup(2, 3, [9u8; 32]).expect("setup");
        let mut spec = GenesisSpec::demo();
        spec.threshold_m = 2;
        spec.threshold_n = 3;
        spec.threshold_public_key = Some(setup.public_key.0);
        (spec, setup)
    }

    fn sign_bls(
        cp: &mut Checkpoint,
        setup: &wrp_threshold::ThresholdSetup,
        indices: &[u16],
    ) -> wrp_threshold::AggregateSignature {
        let payload = cp.signing_payload();
        let partials: Vec<_> = indices
            .iter()
            .map(|i| wrp_threshold::partial_sign(setup.share(*i).unwrap(), &payload).unwrap())
            .collect();
        let sig = wrp_threshold::aggregate(&partials, setup.threshold).unwrap();
        cp.proof = CheckpointProof::Bls {
            public_key: setup.public_key.0,
            participants: indices.to_vec(),
            signature: sig.0,
        };
        sig
    }

    #[test]
    fn bls_checkpoint_verifies_against_the_genesis_anchor() {
        let (spec, setup) = bls_world();
        let mut cp = sample_checkpoint(spec.id());
        sign_bls(&mut cp, &setup, &[1, 3]);

        // 验证方只有创世与这一个检查点，没有旁挂证明结构
        assert_eq!(verify_checkpoint_signature(&cp, &spec), Ok(()));
        assert!(cp.is_signed());
        assert!(cp.signers().is_empty(), "BLS 的签名者不是 ed25519 公钥");
    }

    #[test]
    fn bls_proof_without_a_genesis_anchor_is_rejected() {
        let (mut spec, setup) = bls_world();
        spec.threshold_public_key = None;
        let mut cp = sample_checkpoint(spec.id());
        sign_bls(&mut cp, &setup, &[1, 2]);
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::NoThresholdKey)
        );
    }

    #[test]
    fn bls_proof_with_a_foreign_key_is_rejected() {
        // 攻击者自带一套密钥并签了这条消息：公钥对不上创世锚点
        let (spec, _) = bls_world();
        let attacker = wrp_threshold::setup(2, 3, [0x5a; 32]).unwrap();
        let mut cp = sample_checkpoint(spec.id());
        sign_bls(&mut cp, &attacker, &[1, 2]);
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::ThresholdKeyMismatch)
        );
    }

    #[test]
    fn bls_proof_below_threshold_is_rejected() {
        let (spec, setup) = bls_world();
        let mut cp = sample_checkpoint(spec.id());
        let payload = cp.signing_payload();
        let one = wrp_threshold::partial_sign(setup.share(1).unwrap(), &payload).unwrap();
        cp.proof = CheckpointProof::Bls {
            public_key: setup.public_key.0,
            participants: vec![1],
            signature: one.bytes,
        };
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::InsufficientParticipants { got: 1, need: 2 })
        );
    }

    #[test]
    fn bls_proof_with_duplicate_participants_is_rejected() {
        let (spec, setup) = bls_world();
        let mut cp = sample_checkpoint(spec.id());
        sign_bls(&mut cp, &setup, &[1, 2]);
        // 名单里塞重复索引：聚合本身没变，但声明的参与者不成立
        if let CheckpointProof::Bls { participants, .. } = &mut cp.proof {
            *participants = vec![1, 1];
        }
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::MalformedThresholdProof)
        );
    }

    #[test]
    fn bls_proof_over_a_different_body_is_rejected() {
        let (spec, setup) = bls_world();
        let mut cp = sample_checkpoint(spec.id());
        sign_bls(&mut cp, &setup, &[1, 2]);
        assert_eq!(verify_checkpoint_signature(&cp, &spec), Ok(()));

        // 改状态根：签名对象变了，签名必须失效
        cp.state_root = [0x99; 32];
        assert_eq!(
            verify_checkpoint_signature(&cp, &spec),
            Err(CheckpointVerifyError::BadSignature)
        );
    }

    #[test]
    fn checkpoint_proof_roundtrips_for_every_scheme() {
        let (spec, setup) = bls_world();
        let mut bls = sample_checkpoint(spec.id());
        sign_bls(&mut bls, &setup, &[2, 3]);
        let decoded = Checkpoint::from_bytes(&bls.canonical_bytes()).expect("decode");
        assert_eq!(bls, decoded);

        let unsigned = sample_checkpoint(spec.id());
        let decoded = Checkpoint::from_bytes(&unsigned.canonical_bytes()).expect("decode");
        assert_eq!(unsigned, decoded);

        let (ed_spec, ed_signer) = spec_with_signer([7u8; 32]);
        let mut ed = sample_checkpoint(ed_spec.id());
        ed_signer.sign_checkpoint(&mut ed);
        let decoded = Checkpoint::from_bytes(&ed.canonical_bytes()).expect("decode");
        assert_eq!(ed, decoded);
    }

    #[test]
    fn checkpoint_decoder_rejects_an_unknown_proof_tag() {
        let (spec, _) = bls_world();
        let cp = sample_checkpoint(spec.id());
        let mut bytes = cp.canonical_bytes();
        // 未签名检查点的 proof 段是 [长度=1][tag=0]；把 tag 换成 9
        bytes.pop();
        bytes.push(9);
        assert!(Checkpoint::from_bytes(&bytes).is_none());
    }
}
