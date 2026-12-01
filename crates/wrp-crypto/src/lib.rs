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
use wrp_spec::{domain_hash, Canon, GenesisId, PubKey, Reader, RegionId, SeqNo};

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
            .u64(region_id)
            .u64(tick)
            .u64(seq_no)
            .blob(&payload.canonical_bytes());
        domain_hash(INPUT_DOMAIN, &c.finish()).to_vec()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(&self.actor)
            .u64(self.region_id)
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
        let region_id = r.u64()?;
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
        let env = signer.sign(1, 42, 100, payload());
        let verifier = InputVerifier::new(genesis());
        let signed = verifier.verify(&env).expect("must verify");
        assert_eq!(signed.actor, signer.public_key());
        assert_eq!(signed.seq_no, 100);
        assert_eq!(signed.payload, payload());
    }

    #[test]
    fn ed25519_is_deterministic() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let a = signer.sign(1, 42, 100, payload());
        let b = signer.sign(1, 42, 100, payload());
        assert_eq!(a.signature, b.signature, "same input must produce same signature");
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let mut env = signer.sign(1, 42, 100, payload());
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
        let mut env = alice.sign(1, 42, 100, payload());
        env.actor = mallory.public_key();
        assert_eq!(
            InputVerifier::new(genesis()).verify(&env),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn cross_world_region_and_tick_replay_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(1, 42, 100, payload());

        // 换世界
        assert_eq!(
            InputVerifier::new([0x99; 32]).verify(&env),
            Err(VerifyError::BadSignature)
        );

        // 换区域
        let mut moved = env.clone();
        moved.region_id = 2;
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
        let env = signer.sign(3, 7, 11, payload());
        let decoded = InputEnvelope::from_bytes(&env.canonical_bytes()).expect("decode");
        assert_eq!(env, decoded);
        assert!(InputVerifier::new(genesis()).verify(&decoded).is_ok());
    }

    #[test]
    fn truncated_envelope_is_rejected() {
        let signer = InputSigner::from_passphrase("alice", genesis());
        let env = signer.sign(3, 7, 11, payload());
        let mut bytes = env.canonical_bytes();
        bytes.pop();
        assert!(InputEnvelope::from_bytes(&bytes).is_none());
    }

    #[test]
    fn batch_verify_reports_rejected_indices() {
        let alice = InputSigner::from_passphrase("alice", genesis());
        let mut bad = alice.sign(1, 1, 1, payload());
        bad.payload = InputPayload::Damage { entity_id: 1, amount: 1 };
        let batch = vec![
            alice.sign(1, 1, 1, payload()),
            bad,
            alice.sign(1, 1, 2, payload()),
        ];
        let (ok, rejected) = InputVerifier::new(genesis()).verify_batch(&batch);
        assert_eq!(ok.len(), 2);
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].0, 1);
        assert_eq!(rejected[0].1, VerifyError::BadSignature);
    }
}
