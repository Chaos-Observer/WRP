//! 份额刷新（proactive refresh）：成员集合不变、公钥不变、份额全换。
//!
//! ## 它解决什么
//!
//! 份额是**永久**的时候，攻击者只要攒够一次门限就永远有效：今天偷到 1 号份额、
//! 下个月偷到 2 号份额，凑够 m 份就能签。时间站在攻击者那边。
//!
//! 刷新让每一轮（epoch）的份额都是**独立的随机多项式**，但常数项相同，
//! 所以公钥不变、验证方不需要更新任何锚点。
//!
//! ## 它不解决什么（必须说清）
//!
//! **刷新不是撤销。** 旧份额仍然能签出有效签名——它们编码的是同一个秘密。
//! 这一点很容易被误解成「刷新后旧份额作废」，从而高估安全性。
//! 刷新真正提供的是：
//!
//! - 攻击者必须**在同一轮内**拿到 m 份，跨轮凑数无效（不同轮的多项式不同）；
//! - 旧份额与新份额**不能混用**：混合集合插值出的不是主秘密（有测试锁住）。
//!
//! 如果确实需要让旧份额失效，只能换钥匙（重新 DKG），那时公钥会变，
//! 验证方必须更新锚点——那是另一件事。
//!
//! ## 做法
//!
//! 每个参与刷新的成员生成一个**常数项为 0** 的随机多项式 `f_i`，
//! 把 `f_i(j)` 发给成员 j，并用 Feldman 承诺（`g1·a_k`）让 j 能验证自己收到的是
//! 一个一致的多项式求值，而不是随便一个数。
//!
//! 新份额 `s'_j = s_j + Σ_i f_i(j)`。因为 `Σ_i f_i(0) = 0`，插值结果不变。
//!
//! 常数项为 0 是关键：若常数项非 0，主秘密会漂移，公钥就变了，
//! 所有锚定这个世界公钥的检查点会一起失效。

use std::collections::BTreeSet;

use bls12_381::{G1Affine, G1Projective, Scalar};
use group::Curve;
use rand_core::{RngCore, SeedableRng};

use crate::{
    lagrange_coefficient, random_scalar, scalar_from_bytes, Share, ThresholdError,
    ThresholdPublicKey, ThresholdSetup,
};

/// 一个成员对本次刷新的贡献。
///
/// 只包含**公开**部分：多项式承诺与每个成员应得的增量。
/// 多项式系数本身不出现，因此这个结构可以安全地广播。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshDeal {
    /// 贡献者份额索引。
    pub from: u16,
    /// `f_i(j)`，按 index 升序，必须恰好覆盖 `1..=total`。
    pub deltas: Vec<(u16, [u8; 32])>,
    /// `g1·a_k`，`k = 1..threshold-1`。
    ///
    /// 常数项 `a_0 = 0`，所以没有它的承诺（它恒为单位元）。
    /// 长度必须是 `threshold - 1`，这一点由 `verify_deal` 强制。
    pub commitments: Vec<[u8; 48]>,
}

/// 用确定性种子生成一份刷新贡献。测试与复现用。
pub fn deal(
    from: u16,
    threshold: u16,
    total: u16,
    seed: [u8; 32],
) -> Result<RefreshDeal, ThresholdError> {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    deal_with_rng(from, threshold, total, &mut rng)
}

/// 生产路径：用真实熵源生成刷新贡献。
pub fn deal_with_rng<R: RngCore>(
    from: u16,
    threshold: u16,
    total: u16,
    rng: &mut R,
) -> Result<RefreshDeal, ThresholdError> {
    if threshold == 0 || total == 0 || threshold > total {
        return Err(ThresholdError::InvalidParams { threshold, total });
    }
    // 门限为 1 时「份额」就是主秘密本身，加任何非零多项式都会改主秘密。
    // 这不是实现限制，是语义限制：1-of-n 没有可刷新的结构。
    if threshold == 1 {
        return Err(ThresholdError::CannotRefreshSingleShare);
    }
    if from == 0 || from > total {
        return Err(ThresholdError::ShareOutOfRange { index: from });
    }

    // f(x) = 0 + a_1·x + … + a_{m-1}·x^{m-1}
    let mut coefficients = Vec::with_capacity(threshold as usize);
    coefficients.push(Scalar::from(0u64));
    for _ in 1..threshold {
        coefficients.push(random_scalar(rng));
    }

    let mut commitments = Vec::with_capacity(threshold as usize - 1);
    for coefficient in coefficients.iter().skip(1) {
        commitments.push(
            (G1Projective::generator() * coefficient)
                .to_affine()
                .to_compressed(),
        );
    }

    let mut deltas = Vec::with_capacity(total as usize);
    for index in 1..=total {
        let x = Scalar::from(index as u64);
        let mut y = Scalar::from(0u64);
        let mut power = Scalar::from(1u64);
        for coefficient in &coefficients {
            y += *coefficient * power;
            power *= x;
        }
        deltas.push((index, y.to_bytes()));
    }

    Ok(RefreshDeal { from, commitments, deltas })
}

/// 校验一份贡献：形状正确，且每个增量都与承诺一致。
///
/// 这一步是必要的：没有它，一个恶意成员可以对不同成员发出互不一致的增量，
/// 结果只有拿到坏增量的那些人算出的份额是错的，而错误要到签名失败时才暴露。
pub fn verify_deal(
    deal: &RefreshDeal,
    threshold: u16,
    total: u16,
) -> Result<(), ThresholdError> {
    if threshold == 0 || total == 0 || threshold > total {
        return Err(ThresholdError::InvalidParams { threshold, total });
    }
    if threshold == 1 {
        return Err(ThresholdError::CannotRefreshSingleShare);
    }
    if deal.from == 0 || deal.from > total {
        return Err(ThresholdError::ShareOutOfRange { index: deal.from });
    }
    if deal.commitments.len() + 1 != threshold as usize {
        return Err(ThresholdError::MalformedCommitments {
            got: deal.commitments.len(),
            need: threshold - 1,
        });
    }
    if deal.deltas.len() != total as usize {
        return Err(ThresholdError::IncompleteShareSet { missing: 0 });
    }

    let mut seen = BTreeSet::new();
    for (index, _) in &deal.deltas {
        if *index == 0 || *index > total {
            return Err(ThresholdError::ShareOutOfRange { index: *index });
        }
        if !seen.insert(*index) {
            return Err(ThresholdError::DuplicateIndex { index: *index });
        }
    }

    for (index, delta) in &deal.deltas {
        let y = scalar_from_bytes(delta)?;
        let x = Scalar::from(*index as u64);
        let mut power = x; // x^1：常数项为 0，从一次项开始
        let mut expected = G1Projective::identity();
        for commitment in &deal.commitments {
            let point = Option::<G1Affine>::from(G1Affine::from_compressed(commitment))
                .ok_or(ThresholdError::MalformedPoint)?;
            expected += G1Projective::from(point) * power;
            power *= x;
        }
        let claimed = G1Projective::generator() * y;
        if expected.to_affine().to_compressed() != claimed.to_affine().to_compressed() {
            return Err(ThresholdError::RefreshInconsistent { index: *index });
        }
    }
    Ok(())
}

/// 由份额重算门限公钥（在 x=0 处插值）。
///
/// 用于自检「刷新之后公钥是否真的没变」。验证方拿到的是 `ThresholdPublicKey`，
/// 而份额持有者可以独立算出同一个值——两边不必互相信任。
pub fn public_key_from_shares(
    shares: &[Share],
    threshold: u16,
) -> Result<ThresholdPublicKey, ThresholdError> {
    if threshold == 0 {
        return Err(ThresholdError::InvalidParams { threshold, total: threshold });
    }
    if shares.len() < threshold as usize {
        return Err(ThresholdError::NotEnoughShares {
            got: shares.len(),
            need: threshold,
        });
    }
    let subset = &shares[..threshold as usize];
    let indices: Vec<u16> = subset.iter().map(|s| s.index).collect();
    let mut seen = BTreeSet::new();
    for index in &indices {
        if *index == 0 {
            return Err(ThresholdError::ShareOutOfRange { index: 0 });
        }
        if !seen.insert(*index) {
            return Err(ThresholdError::DuplicateIndex { index: *index });
        }
    }

    let mut accumulated = G1Projective::identity();
    for (i, share) in subset.iter().enumerate() {
        let coefficient = lagrange_coefficient(&indices, i)?;
        let secret = scalar_from_bytes(&share.secret)?;
        accumulated += G1Projective::generator() * (secret * coefficient);
    }
    Ok(ThresholdPublicKey(accumulated.to_affine().to_compressed()))
}

/// 应用一组刷新贡献，得到新份额。
///
/// 每个贡献都会先过 [`verify_deal`]——**接受未校验的增量等于让一个成员
/// 单方面破坏整组份额**。
///
/// 返回完整的新 [`ThresholdSetup`]，其中 `public_key` 是从新份额**重算**的，
/// 而不是从旧设置抄过来的。抄过来的话，「公钥没变」就只是一句声明，
/// 而不是被验证过的事实。
pub fn refresh(
    shares: &[Share],
    deals: &[RefreshDeal],
    threshold: u16,
    total: u16,
) -> Result<ThresholdSetup, ThresholdError> {
    if deals.is_empty() {
        return Err(ThresholdError::NoRefreshDeals);
    }
    if threshold == 0 || total == 0 || threshold > total {
        return Err(ThresholdError::InvalidParams { threshold, total });
    }
    if threshold == 1 {
        return Err(ThresholdError::CannotRefreshSingleShare);
    }

    // 旧份额必须恰好覆盖 1..=total：缺一份就没法算出它自己的新份额。
    let mut old: Vec<Option<Share>> = vec![None; total as usize + 1];
    for share in shares {
        if share.index == 0 || share.index > total {
            return Err(ThresholdError::ShareOutOfRange { index: share.index });
        }
        if old[share.index as usize].is_some() {
            return Err(ThresholdError::DuplicateIndex { index: share.index });
        }
        old[share.index as usize] = Some(*share);
    }
    let old: Vec<Share> = (1..=total)
        .map(|index| {
            old[index as usize].ok_or(ThresholdError::IncompleteShareSet { missing: index })
        })
        .collect::<Result<_, _>>()?;

    let mut contributors = BTreeSet::new();
    for deal in deals {
        if !contributors.insert(deal.from) {
            return Err(ThresholdError::DuplicateIndex { index: deal.from });
        }
        verify_deal(deal, threshold, total)?;
    }

    // 累加增量。没有贡献的成员，其份额也会变——因为别人的多项式在它那里有取值，
    // 而它自己那份多项式不存在，只是少了一项随机化，和式常数项仍为 0。
    let mut delta = vec![Scalar::from(0u64); total as usize + 1];
    for deal in deals {
        for (index, bytes) in &deal.deltas {
            delta[*index as usize] += scalar_from_bytes(bytes)?;
        }
    }

    let mut refreshed = Vec::with_capacity(total as usize);
    for share in &old {
        let mut secret = scalar_from_bytes(&share.secret)?;
        secret += delta[share.index as usize];
        refreshed.push(Share { index: share.index, secret: secret.to_bytes() });
    }

    // 自检：公钥必须逐字节不变。这一步能抓住「常数项不为 0」这类实现错误，
    // 而那种错误的后果是所有已锚定的检查点一起失效。
    let before = public_key_from_shares(&old, threshold)?;
    let after = public_key_from_shares(&refreshed, threshold)?;
    if before.0 != after.0 {
        return Err(ThresholdError::RefreshChangedKey);
    }

    Ok(ThresholdSetup { public_key: after, shares: refreshed, threshold, total })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{aggregate, partial_sign, setup, verify};

    fn base() -> ThresholdSetup {
        setup(2, 3, [0x31; 32]).expect("setup")
    }

    fn deals(threshold: u16, total: u16, seeds: &[[u8; 32]]) -> Vec<RefreshDeal> {
        seeds
            .iter()
            .enumerate()
            .map(|(i, seed)| deal(i as u16 + 1, threshold, total, *seed).expect("deal"))
            .collect()
    }

    #[test]
    fn refresh_keeps_the_public_key_byte_for_byte() {
        let setup = base();
        let before = setup.public_key.0;

        let refreshed = refresh(&setup.shares, &deals(2, 3, &[[0x41; 32], [0x42; 32]]), 2, 3)
            .expect("refresh");

        assert_eq!(
            refreshed.public_key.0, before,
            "公钥一变，所有锚定它的检查点就一起失效"
        );
    }

    #[test]
    fn refreshed_shares_sign_under_the_unchanged_key() {
        let setup = base();
        let refreshed = refresh(&setup.shares, &deals(2, 3, &[[0x41; 32], [0x42; 32]]), 2, 3)
            .expect("refresh");

        let subject = [0x77u8; 32];
        let partials: Vec<_> = [1u16, 3]
            .iter()
            .map(|i| partial_sign(refreshed.share(*i).expect("share"), &subject).expect("sign"))
            .collect();
        let signature = aggregate(&partials, 2).expect("aggregate");

        assert!(
            verify(&setup.public_key, &subject, &signature),
            "新份额必须能用**旧的**公钥验证通过，否则验证方得跟着换锚点"
        );
    }

    #[test]
    fn old_and_new_shares_cannot_be_mixed() {
        // 这是刷新真正的安全性质：不同轮次的多项式不同，混用插值出的不是主秘密。
        // 若这条不成立，攻击者攒「每轮偷一份」就能凑够门限，刷新等于白做。
        let setup = base();
        let refreshed = refresh(&setup.shares, &deals(2, 3, &[[0x41; 32], [0x42; 32]]), 2, 3)
            .expect("refresh");

        let subject = [0x78u8; 32];
        let mixed = vec![
            partial_sign(setup.share(1).expect("old"), &subject).expect("sign"),
            partial_sign(refreshed.share(2).expect("new"), &subject).expect("sign"),
        ];
        let signature = aggregate(&mixed, 2).expect("aggregate");

        assert!(
            !verify(&setup.public_key, &subject, &signature),
            "新旧份额混用必须失败：否则刷新挡不住跨轮攒份额"
        );
    }

    #[test]
    fn old_shares_still_sign_validly_because_refresh_is_not_revocation() {
        // 诚实边界，写成测试而不是只写在文档里：
        // 刷新保留主秘密，所以旧份额仍然有效。要作废旧份额只能换钥匙（重新 DKG），
        // 那时公钥会变，验证方必须更新锚点。
        let setup = base();
        let _refreshed = refresh(&setup.shares, &deals(2, 3, &[[0x41; 32], [0x42; 32]]), 2, 3)
            .expect("refresh");

        let subject = [0x79u8; 32];
        let partials: Vec<_> = [1u16, 2]
            .iter()
            .map(|i| partial_sign(setup.share(*i).expect("old"), &subject).expect("sign"))
            .collect();
        let signature = aggregate(&partials, 2).expect("aggregate");
        assert!(
            verify(&setup.public_key, &subject, &signature),
            "旧份额仍然有效——刷新不是撤销，这一点不能被误读"
        );
    }

    #[test]
    fn every_share_actually_changes() {
        let setup = base();
        let refreshed = refresh(&setup.shares, &deals(2, 3, &[[0x41; 32], [0x42; 32]]), 2, 3)
            .expect("refresh");

        for index in 1..=3u16 {
            let before = setup.share(index).expect("old");
            let after = refreshed.share(index).expect("new");
            assert_ne!(
                before.secret, after.secret,
                "份额 {} 没变，说明它没被刷新到",
                index
            );
            assert_ne!(
                before.public_key().expect("pk").0,
                after.public_key().expect("pk").0,
                "份额公钥必须跟着变，否则旧的份额公钥还能冒充新份额"
            );
        }
    }

    #[test]
    fn a_deal_with_a_tampered_delta_is_rejected() {
        let mut bad = deal(1, 2, 3, [0x51; 32]).expect("deal");
        bad.deltas[1].1[0] ^= 0xff;
        assert!(matches!(
            verify_deal(&bad, 2, 3),
            Err(ThresholdError::RefreshInconsistent { .. })
        ));
    }

    #[test]
    fn a_deal_with_a_tampered_commitment_is_rejected() {
        let mut bad = deal(1, 2, 3, [0x52; 32]).expect("deal");
        bad.commitments[0][0] ^= 0xff;
        assert!(matches!(
            verify_deal(&bad, 2, 3),
            Err(ThresholdError::MalformedPoint) | Err(ThresholdError::RefreshInconsistent { .. })
        ));
    }

    #[test]
    fn a_deal_that_skips_a_member_is_rejected() {
        let mut bad = deal(1, 2, 3, [0x53; 32]).expect("deal");
        bad.deltas.pop();
        assert!(matches!(
            verify_deal(&bad, 2, 3),
            Err(ThresholdError::IncompleteShareSet { .. })
        ));
    }

    #[test]
    fn a_wrong_length_commitment_set_is_rejected() {
        let mut bad = deal(1, 3, 4, [0x54; 32]).expect("deal");
        bad.commitments.pop();
        assert!(matches!(
            verify_deal(&bad, 3, 4),
            Err(ThresholdError::MalformedCommitments { .. })
        ));
    }

    #[test]
    fn refresh_rejects_unverified_deals_in_the_batch() {
        // 批量入口必须自己校验，不能假设调用方校验过——
        // 接受未校验的增量等于让一个成员单方面破坏整组份额。
        let setup = base();
        let mut bad = deal(1, 2, 3, [0x55; 32]).expect("deal");
        bad.deltas[0].1[0] ^= 0xff;
        assert!(matches!(
            refresh(&setup.shares, &[bad], 2, 3),
            Err(ThresholdError::RefreshInconsistent { .. })
        ));
    }

    #[test]
    fn duplicate_contributors_are_rejected() {
        let setup = base();
        let a = deal(1, 2, 3, [0x56; 32]).expect("deal");
        let b = deal(1, 2, 3, [0x57; 32]).expect("deal");
        assert!(matches!(
            refresh(&setup.shares, &[a, b], 2, 3),
            Err(ThresholdError::DuplicateIndex { index: 1 })
        ));
    }

    #[test]
    fn single_share_threshold_cannot_be_refreshed() {
        // 1-of-n 的「份额」就是主秘密，任何非零增量都会改钥匙。
        assert!(matches!(
            deal(1, 1, 1, [0x58; 32]),
            Err(ThresholdError::CannotRefreshSingleShare)
        ));
    }

    #[test]
    fn a_partial_contribution_set_still_refreshes_everyone() {
        // 只有 2 号成员贡献：所有份额仍然改变（因为别人的多项式在它那里有取值），
        // 只是 2 号自己那份少了一项随机化。公钥必须照旧不变。
        let setup = base();
        let only_two = vec![deal(2, 2, 3, [0x59; 32]).expect("deal")];
        let refreshed = refresh(&setup.shares, &only_two, 2, 3).expect("refresh");

        assert_eq!(refreshed.public_key.0, setup.public_key.0);
        for index in 1..=3u16 {
            assert_ne!(
                setup.share(index).expect("old").secret,
                refreshed.share(index).expect("new").secret
            );
        }
    }

    #[test]
    fn two_refreshes_in_a_row_still_preserve_the_key() {
        let setup = base();
        let first = refresh(&setup.shares, &deals(2, 3, &[[0x61; 32]]), 2, 3).expect("r1");
        let second = refresh(&first.shares, &deals(2, 3, &[[0x62; 32]]), 2, 3).expect("r2");
        assert_eq!(second.public_key.0, setup.public_key.0);

        // 跨两轮混用同样必须失败
        let subject = [0x7au8; 32];
        let mixed = vec![
            partial_sign(setup.share(1).expect("s0"), &subject).expect("sign"),
            partial_sign(second.share(2).expect("s2"), &subject).expect("sign"),
        ];
        let signature = aggregate(&mixed, 2).expect("aggregate");
        assert!(!verify(&setup.public_key, &subject, &signature));
    }
}
