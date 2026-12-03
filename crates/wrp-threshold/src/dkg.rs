//! 去中心化密钥生成（Feldman VSS，三轮交互）。
//!
//! ## 为什么必须做
//!
//! `setup` 是**可信分发**：一个 dealer 生成多项式与全部份额，分发后销毁。
//! 问题在于「销毁」这件事无法被验证——dealer 只要留一份拷贝，就能单独签名，
//! 门限从此名存实亡。DKG 把「谁生成密钥」这件事拆给所有参与者：
//! **没有任何一方知道主秘密，也没有任何一方持有完整份额集。**
//!
//! ## 三轮
//!
//! 1. **承诺**：参与者 i 随机取 t-1 次多项式 f_i，广播系数承诺 `C_{i,k} = g1·a_{i,k}`。
//! 2. **分发**：i 把 `f_i(j)` 私下发给 j。
//! 3. **校验**：j 验证 `g1·f_i(j) == Σ_k C_{i,k}·j^k`。不成立就投诉 i。
//!
//! 合格集合的份额求和：`s_j = Σ_{i∈Q} f_i(j)`，联合公钥 `PK = Σ_{i∈Q} C_{i,0}`。
//! 因为 `PK = g1·Σ_i f_i(0)`，任何 t 份 `s_j` 都能插值出 `Σ_i f_i(0)` 的签名。
//!
//! ## 诚实边界
//!
//! - **合格集合 Q 必须由链下共识决定**。本模块只做本地检测（`rejected()`），
//!   不做投诉广播、不做集合共识。若两人用了不同的 Q，他们会得到**不同的联合公钥**——
//!   这不是 bug，是没有共识的必然后果。测试 `different_qualified_sets_diverge` 锁住这一点。
//! - **传输未认证**。谁能连上端口谁就能冒充参与者。真实部署需要传输层身份。
//! - 不做**份额刷新**（proactive resharing），因此长期运行后份额不会轮换。
//! - 不做**新成员加入 / 成员剔除**的 resharing。

use std::collections::{BTreeMap, BTreeSet};

use bls12_381::{G1Affine, G1Projective, Scalar};
use group::Curve;
use rand_core::{RngCore, SeedableRng};

use crate::{
    random_scalar, scalar_from_bytes, Share, SharePublicKey, ThresholdError, ThresholdPublicKey,
};

/// DKG 参数。`threshold` 同时是多项式次数 + 1。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DkgConfig {
    pub threshold: u16,
    pub total: u16,
}

impl DkgConfig {
    pub fn new(threshold: u16, total: u16) -> Result<Self, DkgError> {
        if threshold == 0 || total == 0 || threshold > total {
            return Err(DkgError::Threshold(ThresholdError::InvalidParams {
                threshold,
                total,
            }));
        }
        Ok(Self { threshold, total })
    }

    fn x(&self, index: u16) -> Result<Scalar, DkgError> {
        if index == 0 || index > self.total {
            return Err(DkgError::IndexOutOfRange { index });
        }
        Ok(Scalar::from(index as u64))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DkgError {
    Threshold(ThresholdError),
    IndexOutOfRange { index: u16 },
    /// 参与者不能给自己发承诺。
    SelfCommitment,
    /// 没收到过该参与者的承诺就收到了他的份额。
    ShareBeforeCommitment { from: u16 },
    DuplicateCommitment { from: u16 },
    /// 承诺长度必须等于门限（次数 + 1）。
    WrongDegree { got: usize, expected: u16 },
    /// 承诺里含非法曲线点（含单位元——那意味着退化多项式）。
    MalformedCommitment,
    /// 收到的份额与其承诺不符，说明发送方在作弊。
    ShareMismatch { from: u16 },
    /// 合格集合里的人没有交份额。
    MissingShares { missing: Vec<u16> },
    /// 自己不在合格集合里，没有可用的份额。
    NotQualified { index: u16 },
    /// 合格集合为空。
    EmptyQualified,
    /// 最终份额与公钥不自洽——实现有 bug，不是输入问题。
    InconsistentKey,
}

impl std::fmt::Display for DkgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Threshold(e) => write!(f, "threshold: {}", e),
            Self::IndexOutOfRange { index } => write!(f, "dkg index {} out of range", index),
            Self::SelfCommitment => write!(f, "participant committed to itself"),
            Self::ShareBeforeCommitment { from } => {
                write!(f, "share from {} arrived before its commitment", from)
            }
            Self::DuplicateCommitment { from } => write!(f, "duplicate commitment from {}", from),
            Self::WrongDegree { got, expected } => {
                write!(f, "commitment has {} points, expected {}", got, expected)
            }
            Self::MalformedCommitment => write!(f, "malformed commitment point"),
            Self::ShareMismatch { from } => write!(f, "share from {} does not match commitment", from),
            Self::MissingShares { missing } => write!(f, "missing shares from {:?}", missing),
            Self::NotQualified { index } => write!(f, "participant {} not in qualified set", index),
            Self::EmptyQualified => write!(f, "qualified set is empty"),
            Self::InconsistentKey => write!(f, "share does not match derived public key"),
        }
    }
}

/// 广播出去的多项式承诺。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgCommitment {
    pub from: u16,
    /// `points[k] = g1 · a_k`，压缩 G1 点。
    pub points: Vec<[u8; 48]>,
}

/// 点对点发出的份额。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DkgShare {
    pub from: u16,
    pub to: u16,
    pub secret: [u8; 32],
}

/// 一个参与者的本地状态。**只持有自己的多项式与自己收到的份额**——
/// 这正是 DKG 与可信分发的区别：任何单点都不掌握全量。
#[derive(Clone, Debug)]
pub struct DkgParticipant {
    config: DkgConfig,
    index: u16,
    coefficients: Vec<Scalar>,
    own_points: Vec<G1Projective>,
    peers: BTreeMap<u16, Vec<G1Projective>>,
    shares: BTreeMap<u16, Scalar>,
    rejected: BTreeSet<u16>,
}

impl DkgParticipant {
    pub fn new<R: RngCore>(
        config: DkgConfig,
        index: u16,
        rng: &mut R,
    ) -> Result<Self, DkgError> {
        config.x(index)?;
        let mut coefficients = Vec::with_capacity(config.threshold as usize);
        for _ in 0..config.threshold {
            coefficients.push(random_scalar(rng));
        }
        let own_points = coefficients
            .iter()
            .map(|c| G1Projective::generator() * c)
            .collect();
        Ok(Self {
            config,
            index,
            coefficients,
            own_points,
            peers: BTreeMap::new(),
            shares: BTreeMap::new(),
            rejected: BTreeSet::new(),
        })
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn config(&self) -> DkgConfig {
        self.config
    }

    /// 本地检测到作弊的参与者。合格集合的共识由上层负责，这里只报告证据。
    pub fn rejected(&self) -> &BTreeSet<u16> {
        &self.rejected
    }

    /// 第 1 轮：广播自己的系数承诺。
    pub fn commitment(&self) -> DkgCommitment {
        DkgCommitment {
            from: self.index,
            points: self
                .own_points
                .iter()
                .map(|p| p.to_affine().to_compressed())
                .collect(),
        }
    }

    /// 第 1 轮：收下别人的承诺并校验形状。
    pub fn accept_commitment(&mut self, commitment: &DkgCommitment) -> Result<(), DkgError> {
        if commitment.from == self.index {
            return Err(DkgError::SelfCommitment);
        }
        self.config.x(commitment.from)?;
        if commitment.points.len() != self.config.threshold as usize {
            return Err(DkgError::WrongDegree {
                got: commitment.points.len(),
                expected: self.config.threshold,
            });
        }
        let mut points = Vec::with_capacity(commitment.points.len());
        for raw in &commitment.points {
            let affine = Option::<G1Affine>::from(G1Affine::from_compressed(raw))
                .ok_or(DkgError::MalformedCommitment)?;
            let projective = G1Projective::from(affine);
            // 单位元意味着某个系数为 0。随机多项式几乎不可能命中，
            // 一旦出现就说明对方在用退化多项式换取可预测的份额。
            if bool::from(projective.is_identity()) {
                return Err(DkgError::MalformedCommitment);
            }
            points.push(projective);
        }
        if self.peers.insert(commitment.from, points).is_some() {
            return Err(DkgError::DuplicateCommitment {
                from: commitment.from,
            });
        }
        Ok(())
    }

    /// 第 2 轮：给每个已知参与者算一份份额。
    ///
    /// 收件人集合来自已收到的承诺——没收到承诺的人不给他发份额，
    /// 否则会出现「发了但没人认」的空转。
    pub fn deal_shares(&self) -> Result<Vec<DkgShare>, DkgError> {
        let mut out = Vec::with_capacity(self.peers.len());
        for &to in self.peers.keys() {
            let y = self.eval_own(self.config.x(to)?);
            out.push(DkgShare {
                from: self.index,
                to,
                secret: y.to_bytes(),
            });
        }
        Ok(out)
    }

    /// 第 3 轮：验证收到的份额。不通过就记录投诉并返回错误。
    pub fn accept_share(&mut self, share: &DkgShare) -> Result<(), DkgError> {
        if share.to != self.index {
            return Err(DkgError::IndexOutOfRange { index: share.to });
        }
        let points = self
            .peers
            .get(&share.from)
            .ok_or(DkgError::ShareBeforeCommitment { from: share.from })?
            .clone();

        let secret = scalar_from_bytes(&share.secret).map_err(DkgError::Threshold)?;
        let expected = eval_points(&points, self.config.x(self.index)?);
        if G1Projective::generator() * secret != expected {
            self.rejected.insert(share.from);
            return Err(DkgError::ShareMismatch { from: share.from });
        }
        self.shares.insert(share.from, secret);
        Ok(())
    }

    /// 求和出最终份额。`qualified` 必须与全网一致，否则各方会得到不同的联合公钥。
    pub fn finalize(&self, qualified: &BTreeSet<u16>) -> Result<DkgOutput, DkgError> {
        if qualified.is_empty() {
            return Err(DkgError::EmptyQualified);
        }
        if !qualified.contains(&self.index) {
            return Err(DkgError::NotQualified { index: self.index });
        }

        // 自己那份份额不来自网络，必须自己算——这是「我不需要信任任何人」
        // 在实现上的落点：即使别人全都骗我，我自己这一份是真的。
        let x = self.config.x(self.index)?;

        let missing: Vec<u16> = qualified
            .iter()
            .copied()
            .filter(|from| *from != self.index && !self.shares.contains_key(from))
            .collect();
        if !missing.is_empty() {
            return Err(DkgError::MissingShares { missing });
        }

        let mut secret = self.eval_own(x);
        for from in qualified {
            if *from == self.index {
                continue;
            }
            secret += self.shares[from];
        }

        let mut public_key = G1Projective::identity();
        let mut share_public = G1Projective::identity();
        for from in qualified {
            if *from == self.index {
                continue;
            }
            let points = self
                .peers
                .get(from)
                .ok_or(DkgError::MissingShares { missing: vec![*from] })?;
            public_key += points[0];
            share_public += eval_points(points, x);
        }
        // 自己的多项式也参与联合密钥
        public_key += self.own_points[0];
        share_public += eval_points(&self.own_points, x);

        if G1Projective::generator() * secret != share_public {
            return Err(DkgError::InconsistentKey);
        }

        Ok(DkgOutput {
            index: self.index,
            secret: secret.to_bytes(),
            public_key: ThresholdPublicKey(public_key.to_affine().to_compressed()),
            share_public_key: SharePublicKey(share_public.to_affine().to_compressed()),
            qualified: qualified.iter().copied().collect(),
        })
    }

    fn eval_own(&self, x: Scalar) -> Scalar {
        // Horner：从最高次往低次
        let mut acc = Scalar::from(0u64);
        for coefficient in self.coefficients.iter().rev() {
            acc = acc * x + coefficient;
        }
        acc
    }
}

/// DKG 的产物：一份份额 + 联合公钥。可以直接当 `Share` 用。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgOutput {
    pub index: u16,
    pub secret: [u8; 32],
    pub public_key: ThresholdPublicKey,
    pub share_public_key: SharePublicKey,
    pub qualified: Vec<u16>,
}

impl DkgOutput {
    pub fn into_share(&self) -> Share {
        Share {
            index: self.index,
            secret: self.secret,
        }
    }

    /// 份额公钥是否与私钥自洽。调用方可以用它做一次独立自检。
    pub fn check(&self) -> bool {
        match scalar_from_bytes(&self.secret) {
            Ok(s) => {
                let derived = (G1Projective::generator() * s).to_affine().to_compressed();
                derived == self.share_public_key.0
            }
            Err(_) => false,
        }
    }
}

/// 在**单进程内**跑完三轮，得到全员的产物。
///
/// 这是**演示与测试用的仿真**，不是 DKG 的实现形态：真实部署里三轮各自跨网络，
/// 每个参与者只应持有自己的份额。这里之所以都用得上，是因为它把
/// 「协议是否自洽」与「网络是否可靠」两件事分开了——前者可以离线验证。
pub fn simulate(config: DkgConfig, seed: [u8; 32]) -> Result<Vec<DkgOutput>, DkgError> {
    let mut participants: Vec<DkgParticipant> = (1..=config.total)
        .map(|index| {
            let mut sub = seed;
            sub[0] ^= index as u8;
            let mut rng = rand_chacha::ChaCha20Rng::from_seed(sub);
            DkgParticipant::new(config, index, &mut rng)
        })
        .collect::<Result<_, _>>()?;

    let commitments: Vec<DkgCommitment> = participants.iter().map(|p| p.commitment()).collect();
    for p in participants.iter_mut() {
        for c in &commitments {
            if c.from != p.index() {
                p.accept_commitment(c)?;
            }
        }
    }

    let deliveries: Vec<Vec<DkgShare>> = participants
        .iter()
        .map(|p| p.deal_shares())
        .collect::<Result<_, _>>()?;
    for p in participants.iter_mut() {
        for batch in &deliveries {
            for share in batch {
                if share.to == p.index() {
                    p.accept_share(share)?;
                }
            }
        }
    }

    let qualified: BTreeSet<u16> = (1..=config.total).collect();
    participants.iter().map(|p| p.finalize(&qualified)).collect()
}

/// 在承诺上做 Horner 求值，得到 `g1·f(x)`。
fn eval_points(points: &[G1Projective], x: Scalar) -> G1Projective {
    let mut acc = G1Projective::identity();
    for point in points.iter().rev() {
        acc = acc * x + point;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{aggregate, partial_sign, verify, verify_partial};
    use rand_core::SeedableRng;

    const MSG: &[u8] = b"dkg-checkpoint";

    /// 跑一轮完整的诚实 DKG，返回每个参与者的产物。
    fn run_honest(threshold: u16, total: u16, seed: [u8; 32]) -> Vec<DkgOutput> {
        simulate(DkgConfig::new(threshold, total).unwrap(), seed).unwrap()
    }

    #[test]
    fn config_rejects_bad_parameters() {
        assert!(DkgConfig::new(0, 3).is_err());
        assert!(DkgConfig::new(4, 3).is_err());
        assert!(DkgConfig::new(2, 2).is_ok());
    }

    #[test]
    fn honest_run_agrees_on_one_public_key() {
        let outputs = run_honest(2, 3, [3u8; 32]);
        let first = outputs[0].public_key;
        for out in &outputs {
            assert_eq!(out.public_key, first, "所有参与者必须算出同一联合公钥");
            assert!(out.check(), "份额公钥必须与私钥自洽");
            assert_eq!(out.qualified, vec![1, 2, 3]);
        }
        // 份额本身必须各不相同
        let secrets: BTreeSet<[u8; 32]> = outputs.iter().map(|o| o.secret).collect();
        assert_eq!(secrets.len(), 3);
    }

    #[test]
    fn dkg_shares_can_sign_and_aggregate() {
        let outputs = run_honest(2, 3, [4u8; 32]);
        let pk = outputs[0].public_key;

        for pair in [[0usize, 1], [1, 2], [0, 2]] {
            let partials: Vec<_> = pair
                .iter()
                .map(|&i| partial_sign(&outputs[i].into_share(), MSG).unwrap())
                .collect();
            // 每份部分签名都能被自己的份额公钥验证
            for (slot, p) in partials.iter().enumerate() {
                assert!(
                    verify_partial(&outputs[pair[slot]].share_public_key, MSG, p),
                    "部分签名必须能被份额公钥验证"
                );
            }
            let sig = aggregate(&partials, 2).unwrap();
            assert!(verify(&pk, MSG, &sig), "任意两份必须聚合出可验证签名");
        }
    }

    #[test]
    fn one_share_is_not_enough_after_dkg() {
        let outputs = run_honest(2, 3, [5u8; 32]);
        let single = vec![partial_sign(&outputs[0].into_share(), MSG).unwrap()];
        assert!(aggregate(&single, 2).is_err());
    }

    #[test]
    fn tampered_share_is_detected() {
        let config = DkgConfig::new(2, 3).unwrap();
        let alice = DkgParticipant::new(config, 1, &mut rand_chacha::ChaCha20Rng::from_seed([1u8; 32])).unwrap();
        let mut bob = DkgParticipant::new(config, 2, &mut rand_chacha::ChaCha20Rng::from_seed([2u8; 32])).unwrap();

        bob.accept_commitment(&alice.commitment()).unwrap();

        let shares = alice.deal_shares();
        // 此时 alice 还不知道 bob 的承诺，所以没有份额；手动构造一份并篡改
        let mut forged = DkgShare {
            from: alice.index(),
            to: bob.index(),
            secret: {
                // 用 alice 的真实份额再改一个字节
                let y = alice.eval_own(Scalar::from(bob.index() as u64));
                y.to_bytes()
            },
        };
        forged.secret[0] ^= 0xff;

        assert_eq!(
            bob.accept_share(&forged),
            Err(DkgError::ShareMismatch { from: 1 })
        );
        assert!(bob.rejected().contains(&1));
        assert!(shares.unwrap().is_empty(), "没收到对方承诺时不应发份额");
    }

    #[test]
    fn dealer_with_inconsistent_polynomial_is_caught() {
        // 承诺用 f，份额用另一个 g：验证必然失败
        let config = DkgConfig::new(2, 3).unwrap();
        let mut alice = DkgParticipant::new(config, 1, &mut rand_chacha::ChaCha20Rng::from_seed([7u8; 32])).unwrap();
        let mut bob = DkgParticipant::new(config, 2, &mut rand_chacha::ChaCha20Rng::from_seed([8u8; 32])).unwrap();

        bob.accept_commitment(&alice.commitment()).unwrap();
        alice.accept_commitment(&bob.commitment()).unwrap();

        let mut lie = alice.deal_shares().unwrap();
        for s in lie.iter_mut() {
            if s.to == 2 {
                s.secret[31] ^= 0x01;
            }
        }
        let bad: Vec<_> = lie.into_iter().filter(|s| s.to == 2).collect();
        assert_eq!(bob.accept_share(&bad[0]), Err(DkgError::ShareMismatch { from: 1 }));
    }

    #[test]
    fn excluding_a_cheater_still_yields_a_working_key() {
        // 2-of-3 里排除 2 号，剩下 {1,3} 组成 2-of-2
        let config = DkgConfig::new(2, 3).unwrap();
        let mut ps: Vec<DkgParticipant> = (1..=3)
            .map(|i| {
                DkgParticipant::new(config, i, &mut rand_chacha::ChaCha20Rng::from_seed([i as u8; 32]))
                    .unwrap()
            })
            .collect();
        let commitments: Vec<_> = ps.iter().map(|p| p.commitment()).collect();

        // 1 和 3 互通承诺；2 也收到，但它的份额被判定为坏（模拟：它给出错份额）
        for p in ps.iter_mut() {
            for c in &commitments {
                if c.from != p.index() {
                    p.accept_commitment(c).unwrap();
                }
            }
        }
        let deliveries: Vec<Vec<DkgShare>> = ps.iter().map(|p| p.deal_shares().unwrap()).collect();
        for (i, p) in ps.iter_mut().enumerate() {
            for batch in &deliveries {
                for share in batch {
                    if share.to != p.index() {
                        continue;
                    }
                    // 模拟 2 号作弊：它发给别人的份额全错
                    if share.from == 2 && i != 1 {
                        continue;
                    }
                    p.accept_share(share).unwrap();
                }
            }
        }

        let qualified: BTreeSet<u16> = [1u16, 3].into_iter().collect();
        let o1 = ps[0].finalize(&qualified).unwrap();
        let o3 = ps[2].finalize(&qualified).unwrap();
        assert_eq!(o1.public_key, o3.public_key);

        let partials = vec![
            partial_sign(&o1.into_share(), MSG).unwrap(),
            partial_sign(&o3.into_share(), MSG).unwrap(),
        ];
        let sig = aggregate(&partials, 2).unwrap();
        assert!(verify(&o1.public_key, MSG, &sig), "排除作弊者后 2-of-2 必须可用");
    }

    #[test]
    fn different_qualified_sets_diverge() {
        // 这是 DKG 最危险的失效模式：没有集合共识 → 不同联合公钥。
        let config = DkgConfig::new(2, 3).unwrap();
        let mut ps: Vec<DkgParticipant> = (1..=3)
            .map(|i| {
                DkgParticipant::new(config, i, &mut rand_chacha::ChaCha20Rng::from_seed([i as u8 + 40; 32]))
                    .unwrap()
            })
            .collect();
        let commitments: Vec<_> = ps.iter().map(|p| p.commitment()).collect();
        for p in ps.iter_mut() {
            for c in &commitments {
                if c.from != p.index() {
                    p.accept_commitment(c).unwrap();
                }
            }
        }
        let deliveries: Vec<Vec<DkgShare>> = ps.iter().map(|p| p.deal_shares().unwrap()).collect();
        for p in ps.iter_mut() {
            for batch in &deliveries {
                for share in batch {
                    if share.to == p.index() {
                        p.accept_share(share).unwrap();
                    }
                }
            }
        }

        let full: BTreeSet<u16> = (1..=3).collect();
        let subset: BTreeSet<u16> = [1u16, 2].into_iter().collect();
        let a = ps[0].finalize(&full).unwrap();
        let b = ps[0].finalize(&subset).unwrap();
        assert_ne!(a.public_key, b.public_key, "不同合格集合必然得到不同公钥");
        assert!(a.check() && b.check());
    }

    #[test]
    fn share_before_commitment_is_rejected() {
        let config = DkgConfig::new(2, 3).unwrap();
        let mut bob = DkgParticipant::new(config, 2, &mut rand_chacha::ChaCha20Rng::from_seed([11u8; 32])).unwrap();
        let share = DkgShare { from: 1, to: 2, secret: [1u8; 32] };
        assert_eq!(
            bob.accept_share(&share),
            Err(DkgError::ShareBeforeCommitment { from: 1 })
        );
    }

    #[test]
    fn self_and_duplicate_commitments_are_rejected() {
        let config = DkgConfig::new(2, 3).unwrap();
        let mut alice = DkgParticipant::new(config, 1, &mut rand_chacha::ChaCha20Rng::from_seed([12u8; 32])).unwrap();
        let own = alice.commitment();
        assert_eq!(alice.accept_commitment(&own), Err(DkgError::SelfCommitment));

        let bob = DkgParticipant::new(config, 2, &mut rand_chacha::ChaCha20Rng::from_seed([13u8; 32])).unwrap();
        let c = bob.commitment();
        alice.accept_commitment(&c).unwrap();
        assert_eq!(
            alice.accept_commitment(&c),
            Err(DkgError::DuplicateCommitment { from: 2 })
        );
    }

    #[test]
    fn wrong_degree_and_malformed_points_are_rejected() {
        let config = DkgConfig::new(3, 5).unwrap();
        let mut alice = DkgParticipant::new(config, 1, &mut rand_chacha::ChaCha20Rng::from_seed([14u8; 32])).unwrap();

        let mut short = alice.commitment();
        short.from = 2;
        short.points.truncate(2);
        assert_eq!(
            alice.accept_commitment(&short),
            Err(DkgError::WrongDegree { got: 2, expected: 3 })
        );

        let mut junk = alice.commitment();
        junk.from = 3;
        junk.points[0] = [0xaa; 48];
        assert_eq!(
            alice.accept_commitment(&junk),
            Err(DkgError::MalformedCommitment)
        );
    }

    #[test]
    fn finalize_requires_all_qualified_shares() {
        let config = DkgConfig::new(2, 3).unwrap();
        let alice = DkgParticipant::new(config, 1, &mut rand_chacha::ChaCha20Rng::from_seed([15u8; 32])).unwrap();
        // 只有自己，没有别人的份额
        let qualified: BTreeSet<u16> = (1..=3).collect();
        assert_eq!(
            alice.finalize(&qualified),
            Err(DkgError::MissingShares { missing: vec![2, 3] })
        );
        // 自己不在合格集合里
        let others: BTreeSet<u16> = [2u16, 3].into_iter().collect();
        assert_eq!(
            alice.finalize(&others),
            Err(DkgError::NotQualified { index: 1 })
        );
        assert_eq!(alice.finalize(&BTreeSet::new()), Err(DkgError::EmptyQualified));
    }

    #[test]
    fn dkg_key_differs_from_any_single_dealer_contribution() {
        let outputs = run_honest(2, 3, [16u8; 32]);
        // 联合公钥必须不同于任何一个参与者的常数项承诺
        let config = DkgConfig::new(2, 3).unwrap();
        let mut seed = [16u8; 32];
        seed[0] ^= 1;
        let p = DkgParticipant::new(
            config,
            1,
            &mut rand_chacha::ChaCha20Rng::from_seed(seed),
        )
        .unwrap();
        let c = p.commitment();
        assert_ne!(outputs[0].public_key.0, c.points[0]);
    }
}
