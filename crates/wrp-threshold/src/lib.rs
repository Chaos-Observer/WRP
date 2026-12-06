//! wrp-threshold — BLS12-381 m-of-n 门限签名。
//!
//! 为什么需要它：单签只能支撑单运营者世界。多运营者要的是「m 个根角色共同签一个检查点，
//! 任何人只需持有一个聚合公钥就能验证」，这正是 BLS 的聚合能力。
//!
//! ## 密钥生成
//!
//! 两条路：
//!
//! - [`setup`]：**可信分发**。一个 dealer 生成多项式与份额，分发后销毁。
//!   问题在于「销毁」无法验证——dealer 留一份拷贝就能单独签名。仅用于测试与演示。
//! - [`dkg`]：**Feldman VSS 三轮 DKG**，没有任何一方知道主秘密。
//!   生产部署应走这条。边界（合格集合需链下共识、传输未认证）见该模块文档。
//!
//! ## 份额刷新
//!
//! [`refresh`] 让「成员不变、公钥不变、份额全换」：每轮生成常数项为 0 的多项式，
//! 叠加到现有份额上。跨轮攒份额不再有效（不同轮的多项式不同），
//! 但**旧份额仍然能签**——刷新不是撤销，要作废旧份额只能换钥匙。
//!
//! ## 其他边界
//!
//! - **已接入 `Checkpoint`**：检查点的 `proof` 字段是带标签的联合体，
//!   `CheckpointProof::Bls` 直接承载门限证明，验证方只需检查点 + 创世
//!   （创世锚定 `threshold_public_key`）。不再需要旁挂的 `ThresholdAttestation`。
//!   `ThresholdAttestation` 保留给**任意主体**（例如世界检查点的哈希）。
//!
//! ## 密码学约定
//!
//! - 公钥与份额公钥在 G1，签名在 G2
//! - `DST` 是域分隔标签，换世界必须换 DST，否则签名可跨协议重放
//! - 份额的 x 坐标从 **1** 开始：x=0 会直接泄漏多项式常数项（即主秘密）
//! - 刷新的多项式常数项必须为 **0**，否则主秘密漂移、公钥改变

use std::collections::BTreeSet;

use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};

pub mod dkg;
pub mod refresh;
use bls12_381::{pairing, G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use group::Curve;
use rand_core::{RngCore, SeedableRng};
use sha2::Sha256;

/// 域分隔标签。签名对象是 `DST ‖ message`，换世界必须换 DST。
pub const DST: &[u8] = b"WRP_BLS_SIG_G2_XMD:SHA-256_SSWU_RO_";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThresholdError {
    /// `threshold == 0` 或 `threshold > total`。
    InvalidParams { threshold: u16, total: u16 },
    ShareOutOfRange { index: u16 },
    NotEnoughShares { got: usize, need: u16 },
    DuplicateIndex { index: u16 },
    MalformedPoint,
    /// 拉格朗日插值在某个点无解（理论上只在重复 index 时出现）。
    NonInvertible,
    /// 门限为 1：份额就是主秘密，没有可刷新的结构。
    CannotRefreshSingleShare,
    /// 刷新承诺条数不对：常数项为 0，因此必须恰好 `threshold - 1` 条。
    MalformedCommitments { got: usize, need: u16 },
    /// 刷新增量与承诺不一致：贡献者对不同成员发了互相矛盾的求值。
    RefreshInconsistent { index: u16 },
    /// 份额集合不完整，缺某个成员的份额。
    IncompleteShareSet { missing: u16 },
    /// 没有任何刷新贡献。
    NoRefreshDeals,
    /// 刷新把门限公钥改了——说明多项式常数项不为 0，实现有错。
    RefreshChangedKey,
}

impl std::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams { threshold, total } => {
                write!(f, "invalid threshold {}-of-{}", threshold, total)
            }
            Self::ShareOutOfRange { index } => write!(f, "share index {} out of range", index),
            Self::NotEnoughShares { got, need } => {
                write!(f, "need {} shares, got {}", need, got)
            }
            Self::DuplicateIndex { index } => write!(f, "duplicate share index {}", index),
            Self::MalformedPoint => write!(f, "malformed curve point"),
            Self::NonInvertible => write!(f, "non-invertible lagrange denominator"),
            Self::CannotRefreshSingleShare => {
                write!(f, "1-of-n shares are the secret itself; refresh would change the key")
            }
            Self::MalformedCommitments { got, need } => {
                write!(f, "refresh commitments: need {}, got {}", need, got)
            }
            Self::RefreshInconsistent { index } => {
                write!(f, "refresh delta for member {} contradicts its commitments", index)
            }
            Self::IncompleteShareSet { missing } => {
                write!(f, "share set incomplete: missing index {}", missing)
            }
            Self::NoRefreshDeals => write!(f, "no refresh contributions"),
            Self::RefreshChangedKey => {
                write!(f, "refresh changed the threshold public key (constant term not zero)")
            }
        }
    }
}

/// 私钥份额。`index` 从 1 开始，参与拉格朗日插值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub index: u16,
    pub secret: [u8; 32],
}

impl Share {
    /// 份额对应的公钥（G1）。用于单独验证某一份部分签名。
    pub fn public_key(&self) -> Result<SharePublicKey, ThresholdError> {
        let s = scalar_from_bytes(&self.secret)?;
        Ok(SharePublicKey(
            (G1Projective::generator() * s).to_affine().to_compressed(),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharePublicKey(pub [u8; 48]);

/// 门限公钥：所有份额公钥的「零点插值」，等价于 `g1 * 主秘密`。
/// 验证方只需要它，不需要知道任何份额。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThresholdPublicKey(pub [u8; 48]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartialSignature {
    pub index: u16,
    pub bytes: [u8; 96],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggregateSignature(pub [u8; 96]);

/// 一次性生成的完整密钥材料 —— **可信分发**路径。
///
/// 生产环境应改用 [`dkg`]：这里的 dealer 知道每一个份额，
/// 「分发后销毁」这件事无法被外部验证，因此不能作为安全性依据。
/// 保留它是因为确定性种子对测试与复现很有价值。
#[derive(Clone, Debug)]
pub struct ThresholdSetup {
    pub public_key: ThresholdPublicKey,
    pub shares: Vec<Share>,
    pub threshold: u16,
    pub total: u16,
}

impl ThresholdSetup {
    pub fn share(&self, index: u16) -> Option<&Share> {
        self.shares.iter().find(|s| s.index == index)
    }
}

pub(crate) fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Scalar, ThresholdError> {
    Option::<Scalar>::from(Scalar::from_bytes(bytes)).ok_or(ThresholdError::MalformedPoint)
}

/// 从 64 字节宽随机数归约出标量。bls12_381 0.8 的 `Scalar` 没有 `random`，用宽归约。
pub(crate) fn random_scalar<R: RngCore>(rng: &mut R) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_wide(&wide)
}

/// 用确定性种子生成密钥材料。同一种子必然得到同一组份额——便于测试与复现。
///
/// 生产环境请用 [`setup_with_rng`] 并传入真实熵源。
pub fn setup(threshold: u16, total: u16, seed: [u8; 32]) -> Result<ThresholdSetup, ThresholdError> {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    setup_with_rng(threshold, total, &mut rng)
}

pub fn setup_with_rng<R: RngCore>(
    threshold: u16,
    total: u16,
    rng: &mut R,
) -> Result<ThresholdSetup, ThresholdError> {
    if threshold == 0 || total == 0 || threshold > total {
        return Err(ThresholdError::InvalidParams { threshold, total });
    }

    // f(x) = a0 + a1·x + … + a_{m-1}·x^{m-1}
    let mut coefficients = Vec::with_capacity(threshold as usize);
    for _ in 0..threshold {
        coefficients.push(random_scalar(rng));
    }
    let master = coefficients[0];
    let public_key =
        ThresholdPublicKey((G1Projective::generator() * master).to_affine().to_compressed());

    // 份额的 x 从 1 开始：x=0 会直接暴露常数项。
    let mut shares = Vec::with_capacity(total as usize);
    for index in 1..=total {
        let x = Scalar::from(index as u64);
        let mut y = Scalar::from(0u64);
        let mut power = Scalar::from(1u64);
        for coefficient in &coefficients {
            y += *coefficient * power;
            power *= x;
        }
        shares.push(Share { index, secret: y.to_bytes() });
    }

    Ok(ThresholdSetup { public_key, shares, threshold, total })
}

fn hash_to_g2(message: &[u8]) -> G2Projective {
    // bls12_381 的 HashToCurve 泛型在 trait 上，必须用完全限定语法指定哈希套件。
    <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(DST, message)
}

/// 对消息出一份部分签名：`σ_i = H(m)^{s_i}`。
pub fn partial_sign(share: &Share, message: &[u8]) -> Result<PartialSignature, ThresholdError> {
    if share.index == 0 {
        return Err(ThresholdError::ShareOutOfRange { index: 0 });
    }
    let s = scalar_from_bytes(&share.secret)?;
    let signature = hash_to_g2(message) * s;
    Ok(PartialSignature {
        index: share.index,
        bytes: signature.to_affine().to_compressed(),
    })
}

/// 用份额公钥验证单份签名。用于发现某个成员交上来的份额是坏的。
pub fn verify_partial(
    public_key: &SharePublicKey,
    message: &[u8],
    partial: &PartialSignature,
) -> bool {
    let pk = match Option::<G1Affine>::from(G1Affine::from_compressed(&public_key.0)) {
        Some(pk) => pk,
        None => return false,
    };
    let sig = match Option::<G2Affine>::from(G2Affine::from_compressed(&partial.bytes)) {
        Some(sig) => sig,
        None => return false,
    };
    pairing(&pk, &hash_to_g2(message).to_affine()) == pairing(&G1Affine::generator(), &sig)
}

/// 拉格朗日系数：在 x=0 处插值。
/// `λ_i = Π_{j≠i} x_j / (x_j - x_i)`
pub(crate) fn lagrange_coefficient(indices: &[u16], i: usize) -> Result<Scalar, ThresholdError> {
    let xi = Scalar::from(indices[i] as u64);
    let mut numerator = Scalar::from(1u64);
    let mut denominator = Scalar::from(1u64);
    for (j, &raw) in indices.iter().enumerate() {
        if i == j {
            continue;
        }
        let xj = Scalar::from(raw as u64);
        numerator *= xj;
        denominator *= xj - xi;
    }
    let inverse =
        Option::<Scalar>::from(denominator.invert()).ok_or(ThresholdError::NonInvertible)?;
    Ok(numerator * inverse)
}

/// 把至少 `threshold` 份部分签名聚合成一个签名。
///
/// 提交多于 m 份是允许的——系数按实际参与者集合重算，结果仍等价于主秘密的签名。
pub fn aggregate(
    partials: &[PartialSignature],
    threshold: u16,
) -> Result<AggregateSignature, ThresholdError> {
    if partials.len() < threshold as usize {
        return Err(ThresholdError::NotEnoughShares {
            got: partials.len(),
            need: threshold,
        });
    }

    let mut seen = BTreeSet::new();
    let mut indices = Vec::with_capacity(partials.len());
    for partial in partials {
        if partial.index == 0 {
            return Err(ThresholdError::ShareOutOfRange { index: 0 });
        }
        if !seen.insert(partial.index) {
            return Err(ThresholdError::DuplicateIndex { index: partial.index });
        }
        indices.push(partial.index);
    }

    let mut accumulated = G2Projective::identity();
    for (i, partial) in partials.iter().enumerate() {
        let point = Option::<G2Affine>::from(G2Affine::from_compressed(&partial.bytes))
            .ok_or(ThresholdError::MalformedPoint)?;
        let coefficient = lagrange_coefficient(&indices, i)?;
        accumulated += G2Projective::from(point) * coefficient;
    }
    Ok(AggregateSignature(accumulated.to_affine().to_compressed()))
}

/// 用门限公钥验证聚合签名。
pub fn verify(
    public_key: &ThresholdPublicKey,
    message: &[u8],
    signature: &AggregateSignature,
) -> bool {
    let pk = match Option::<G1Affine>::from(G1Affine::from_compressed(&public_key.0)) {
        Some(pk) => pk,
        None => return false,
    };
    let sig = match Option::<G2Affine>::from(G2Affine::from_compressed(&signature.0)) {
        Some(sig) => sig,
        None => return false,
    };
    pairing(&pk, &hash_to_g2(message).to_affine()) == pairing(&G1Affine::generator(), &sig)
}

/// 门限证明：对某个 32 字节承诺的多签认证。
///
/// 之所以独立于 `Checkpoint`：`Checkpoint.signers` 是 `[u8; 32]`（ed25519 公钥格式），
/// 容不下 48 字节的 BLS 公钥。这里只承诺「我认可这个哈希」，不与检查点的编码耦合。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdAttestation {
    /// 被认证的对象哈希（通常是 `checkpoint.hash()`）。
    pub subject: wrp_spec::Hash32,
    pub public_key: ThresholdPublicKey,
    pub participants: Vec<u16>,
    pub signature: AggregateSignature,
}

impl ThresholdAttestation {
    pub fn verify(&self) -> bool {
        verify(&self.public_key, &self.subject, &self.signature)
    }

    /// 参与者数是否达到门限。**不校验密钥集**——那是世界治理的职责。
    pub fn meets(&self, threshold: u16) -> bool {
        self.participants.len() >= threshold as usize
    }
}

/// 对给定 subject 收集部分签名并产出证明。
pub fn attest(
    setup: &ThresholdSetup,
    subject: wrp_spec::Hash32,
    signers: &[u16],
) -> Result<ThresholdAttestation, ThresholdError> {
    let mut partials = Vec::with_capacity(signers.len());
    for index in signers {
        let share = setup
            .share(*index)
            .ok_or(ThresholdError::ShareOutOfRange { index: *index })?;
        partials.push(partial_sign(share, &subject)?);
    }
    let signature = aggregate(&partials, setup.threshold)?;
    Ok(ThresholdAttestation {
        subject,
        public_key: setup.public_key,
        participants: signers.to_vec(),
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const MSG: &[u8] = b"checkpoint-body";

    fn setup_2_of_3() -> ThresholdSetup {
        setup(2, 3, SEED).expect("setup")
    }

    fn partials(setup: &ThresholdSetup, indices: &[u16], msg: &[u8]) -> Vec<PartialSignature> {
        indices
            .iter()
            .map(|i| partial_sign(setup.share(*i).unwrap(), msg).unwrap())
            .collect()
    }

    #[test]
    fn setup_rejects_invalid_parameters() {
        assert!(matches!(
            setup(0, 3, SEED),
            Err(ThresholdError::InvalidParams { .. })
        ));
        assert!(matches!(
            setup(4, 3, SEED),
            Err(ThresholdError::InvalidParams { .. })
        ));
        assert!(matches!(
            setup(1, 0, SEED),
            Err(ThresholdError::InvalidParams { .. })
        ));
    }

    #[test]
    fn setup_is_deterministic_for_a_given_seed() {
        let a = setup_2_of_3();
        let b = setup_2_of_3();
        assert_eq!(a.public_key, b.public_key);
        assert_eq!(a.shares, b.shares);
        assert_eq!(a.threshold, 2);
        assert_eq!(a.total, 3);
    }

    #[test]
    fn every_pair_of_shares_recovers_the_master_signature() {
        let setup = setup_2_of_3();
        for pair in [[1u16, 2], [2, 3], [1, 3]] {
            let sig = aggregate(&partials(&setup, &pair, MSG), setup.threshold).unwrap();
            assert!(verify(&setup.public_key, MSG, &sig), "组合 {:?} 必须能验证", pair);
        }
    }

    #[test]
    fn all_three_shares_also_aggregate() {
        let setup = setup_2_of_3();
        let sig = aggregate(&partials(&setup, &[1, 2, 3], MSG), setup.threshold).unwrap();
        assert!(verify(&setup.public_key, MSG, &sig));
    }

    #[test]
    fn one_share_is_not_enough() {
        let setup = setup_2_of_3();
        let single = partials(&setup, &[1], MSG);
        assert!(matches!(
            aggregate(&single, setup.threshold),
            Err(ThresholdError::NotEnoughShares { got: 1, need: 2 })
        ));
    }

    #[test]
    fn wrong_message_fails_verification() {
        let setup = setup_2_of_3();
        let sig = aggregate(&partials(&setup, &[1, 2], MSG), setup.threshold).unwrap();
        assert!(!verify(&setup.public_key, b"another-message", &sig));
    }

    #[test]
    fn tampered_aggregate_is_rejected() {
        let setup = setup_2_of_3();
        let sig = aggregate(&partials(&setup, &[1, 2], MSG), setup.threshold).unwrap();

        let mut tampered = sig;
        tampered.0[0] ^= 0xff;
        assert!(!verify(&setup.public_key, MSG, &tampered));
    }

    #[test]
    fn duplicate_indices_are_rejected() {
        let setup = setup_2_of_3();
        let mut p = partials(&setup, &[1, 2], MSG);
        p[1].index = 1;
        assert_eq!(
            aggregate(&p, setup.threshold),
            Err(ThresholdError::DuplicateIndex { index: 1 })
        );
    }

    #[test]
    fn partial_signatures_verify_against_share_public_key() {
        let setup = setup_2_of_3();
        let share = setup.share(2).unwrap();
        let pk = share.public_key().unwrap();
        let sig = partial_sign(share, MSG).unwrap();
        assert!(verify_partial(&pk, MSG, &sig));

        // 用别的份额公钥验证必须失败
        let other = setup.share(3).unwrap().public_key().unwrap();
        assert!(!verify_partial(&other, MSG, &sig));
    }

    #[test]
    fn three_of_five_and_four_of_five_work() {
        for (m, n) in [(3u16, 5u16), (4, 5), (5, 5)] {
            let setup = setup(m, n, [9u8; 32]).unwrap();
            let indices: Vec<u16> = (1..=m).collect();
            let sig = aggregate(&partials(&setup, &indices, MSG), m).unwrap();
            assert!(verify(&setup.public_key, MSG, &sig), "{}-of-{} 失败", m, n);
        }
    }

    #[test]
    fn attestation_wraps_a_subject_and_verifies() {
        let setup = setup_2_of_3();
        let subject = wrp_spec::hash_bytes(b"some-checkpoint");
        let attestation = attest(&setup, subject, &[1, 3]).expect("attest");
        assert_eq!(attestation.participants, vec![1, 3]);
        assert!(attestation.verify());
        assert!(attestation.meets(2));
        assert!(!attestation.meets(3));

        // 换 subject 必须失效
        let forged = ThresholdAttestation {
            subject: wrp_spec::hash_bytes(b"other-checkpoint"),
            ..attestation
        };
        assert!(!forged.verify());
    }

    #[test]
    fn unknown_signer_index_is_rejected() {
        let setup = setup_2_of_3();
        let subject = wrp_spec::hash_bytes(b"x");
        assert_eq!(
            attest(&setup, subject, &[1, 9]),
            Err(ThresholdError::ShareOutOfRange { index: 9 })
        );
    }

    #[test]
    fn different_setups_produce_different_keys() {
        let a = setup(2, 3, [1u8; 32]).unwrap();
        let b = setup(2, 3, [2u8; 32]).unwrap();
        assert_ne!(a.public_key, b.public_key);
    }

    #[test]
    fn different_participant_sets_recover_the_same_signature() {
        // 这是门限签名的核心性质：任意 m 份插值到同一个主秘密，
        // 所以不同子集聚合出的签名**必然逐字节相同**。
        let setup = setup_2_of_3();
        let a = aggregate(&partials(&setup, &[1, 2], MSG), 2).unwrap();
        let b = aggregate(&partials(&setup, &[2, 3], MSG), 2).unwrap();
        let c = aggregate(&partials(&setup, &[1, 3], MSG), 2).unwrap();
        assert_eq!(a, b, "不同子集必须恢复同一签名");
        assert_eq!(b, c);
        assert!(verify(&setup.public_key, MSG, &a));
    }
}
