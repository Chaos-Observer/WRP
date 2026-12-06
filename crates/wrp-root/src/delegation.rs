//! 委派验证：把「世界根授权」与「区域组签名」串成一条可离线验证的链。
//!
//! 验证方只需要三样东西：创世（含世界根公钥锚点）、委派书、世界根对委派书的门限证明。
//! 不需要联系世界根，也不需要知道区域组内部有谁。
//!
//! 顺序是刻意的，和罚没那层同一个道理：
//! **先验「谁授权」，再验「授了什么」，最后才验检查点本身**。
//! 反过来先验检查点，会让人以为「签名有效」等于「有权签」。

use wrp_crypto::{verify_checkpoint_with_key, CheckpointVerifyError};
use wrp_spec::delegation::{Delegation, DelegationError};
use wrp_spec::{Checkpoint, GenesisSpec};
use wrp_threshold::ThresholdAttestation;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegationInvalid {
    /// 委派书自身不自洽（空区域、窗口倒置、门限非法）。
    Malformed(DelegationError),
    /// 委派书属于另一个世界。
    WrongWorld,
    /// 世界根签的不是这份委派书。
    SubjectMismatch,
    /// 签发者不是创世锚定的世界根公钥。
    WrongIssuer,
    /// 参与合签的世界根成员不足。
    NotEnoughIssuers { got: usize, need: u16 },
    /// 世界根签名本身无效。
    BadIssuerSignature,
    /// 该区域不在委派范围内。
    RegionNotDelegated,
    /// 高度不在生效窗口内。
    OutsideWindow { tick: u64, start: u64, end: u64 },
    /// 区域组的签名有问题。
    Checkpoint(CheckpointVerifyError),
}

impl std::fmt::Display for DelegationInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "malformed delegation: {}", e),
            Self::WrongWorld => write!(f, "delegation belongs to another world"),
            Self::SubjectMismatch => write!(f, "world root signed a different delegation"),
            Self::WrongIssuer => write!(f, "delegation not issued by the genesis root key"),
            Self::NotEnoughIssuers { got, need } => {
                write!(f, "delegation has {} issuers, needs {}", got, need)
            }
            Self::BadIssuerSignature => write!(f, "delegation signature is invalid"),
            Self::RegionNotDelegated => write!(f, "region is not covered by this delegation"),
            Self::OutsideWindow { tick, start, end } => {
                write!(f, "tick {} outside delegation window [{}, {}]", tick, start, end)
            }
            Self::Checkpoint(e) => write!(f, "delegated checkpoint: {:?}", e),
        }
    }
}

/// 验证「世界根确实把这片区域授权给了这把组根公钥」。
pub fn verify_delegation(
    delegation: &Delegation,
    attestation: &ThresholdAttestation,
    spec: &GenesisSpec,
) -> Result<(), DelegationInvalid> {
    delegation.validate().map_err(DelegationInvalid::Malformed)?;
    if delegation.genesis_id != spec.id() {
        return Err(DelegationInvalid::WrongWorld);
    }
    if attestation.subject != delegation.signing_subject() {
        return Err(DelegationInvalid::SubjectMismatch);
    }

    // 世界根公钥必须来自创世锚点。没有这一条，攻击者可以自带一套密钥
    // 签一份「委派书」，验证方无从判断签发者是谁。
    let anchored = spec
        .threshold_public_key
        .ok_or(DelegationInvalid::WrongIssuer)?;
    if attestation.public_key.0 != anchored {
        return Err(DelegationInvalid::WrongIssuer);
    }
    if !attestation.meets(spec.threshold_m) {
        return Err(DelegationInvalid::NotEnoughIssuers {
            got: attestation.participants.len(),
            need: spec.threshold_m,
        });
    }
    if !attestation.verify() {
        return Err(DelegationInvalid::BadIssuerSignature);
    }
    Ok(())
}

/// 验证一份**被委派**的区域检查点。
///
/// `tick` 是验证方认为的当前高度。窗口判断用它，而不是检查点自己的 `height`——
/// 否则一份过期委派可以靠伪造 height 无限续命。
pub fn verify_delegated_checkpoint(
    checkpoint: &Checkpoint,
    delegation: &Delegation,
    attestation: &ThresholdAttestation,
    spec: &GenesisSpec,
    tick: u64,
) -> Result<(), DelegationInvalid> {
    verify_delegation(delegation, attestation, spec)?;

    if !delegation.regions.contains(&checkpoint.region_id) {
        return Err(DelegationInvalid::RegionNotDelegated);
    }
    if tick < delegation.start_tick || tick > delegation.end_tick {
        return Err(DelegationInvalid::OutsideWindow {
            tick,
            start: delegation.start_tick,
            end: delegation.end_tick,
        });
    }

    verify_checkpoint_with_key(
        checkpoint,
        spec,
        delegation.delegate_key,
        delegation.delegate_m,
        delegation.delegate_n,
    )
    .map_err(DelegationInvalid::Checkpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_spec::delegation::Delegation;
    use wrp_spec::{CheckpointProof, GenesisSpec, RegionId};
    use wrp_threshold::{aggregate, partial_sign, setup, AggregateSignature, ThresholdSetup};

    const WORLD_SEED: [u8; 32] = [0x11; 32];
    const GROUP_SEED: [u8; 32] = [0x22; 32];

    fn world_setup() -> ThresholdSetup {
        setup(2, 3, WORLD_SEED).expect("world setup")
    }

    fn group_setup() -> ThresholdSetup {
        setup(2, 3, GROUP_SEED).expect("group setup")
    }

    fn spec(world: &ThresholdSetup) -> GenesisSpec {
        let mut s = GenesisSpec::demo();
        s.threshold_public_key = Some(world.public_key.0);
        s.threshold_m = 2;
        s.threshold_n = 3;
        s
    }

    fn delegation(spec: &GenesisSpec, group: &ThresholdSetup) -> Delegation {
        Delegation::new(
            spec.id(),
            vec![RegionId::from_raw(1), RegionId::from_raw(2)],
            group.public_key.0,
            2,
            3,
            10,
            100,
        )
        .expect("delegation")
    }

    fn world_attestation(d: &Delegation, world: &ThresholdSetup) -> ThresholdAttestation {
        let partials: Vec<_> = [1u16, 2]
            .iter()
            .map(|i| partial_sign(world.share(*i).unwrap(), &d.signing_subject()).unwrap())
            .collect();
        ThresholdAttestation {
            subject: d.signing_subject(),
            public_key: world.public_key,
            participants: vec![1, 2],
            signature: aggregate(&partials, 2).unwrap(),
        }
    }

    fn delegated_checkpoint(d: &Delegation, group: &ThresholdSetup, region: u64, root: [u8; 32]) -> Checkpoint {
        let mut cp = Checkpoint {
            version: Checkpoint::VERSION,
            height: 50,
            genesis_id: d.genesis_id,
            region_id: RegionId::from_raw(region),
            state_root: root,
            event_root: [0; 32],
            region_directory_root: [0; 32],
            prev_checkpoint: [0; 32],
            proof: CheckpointProof::Unsigned,
        };
        let subject = cp.signing_subject();
        let partials: Vec<_> = [1u16, 3]
            .iter()
            .map(|i| partial_sign(group.share(*i).unwrap(), &subject).unwrap())
            .collect();
        let sig = aggregate(&partials, 2).unwrap();
        cp.proof = CheckpointProof::Bls {
            public_key: group.public_key.0,
            participants: vec![1, 3],
            signature: sig.0,
        };
        cp
    }

    #[test]
    fn a_world_root_signed_delegation_verifies() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);
        assert_eq!(verify_delegation(&d, &att, &spec), Ok(()));
    }

    #[test]
    fn a_delegation_signed_by_a_foreign_key_is_rejected() {
        // 自带一套密钥签「委派书」：这正是必须锚定世界根公钥的原因。
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let mut att = world_attestation(&d, &world);
        att.public_key = group.public_key; // 换成组根钥匙
        assert_eq!(verify_delegation(&d, &att, &spec), Err(DelegationInvalid::WrongIssuer));
    }

    #[test]
    fn a_delegation_with_too_few_issuers_is_rejected() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        // 单份份额的签名本身是合法的，但它不构成门限证明。
        // 这里刻意构造「签名字节有效、参与人数不足」的形状，
        // 验证必须按人数先拒，而不是先跑签名验证。
        let partial = partial_sign(world.share(1).unwrap(), &d.signing_subject()).unwrap();
        let att = ThresholdAttestation {
            subject: d.signing_subject(),
            public_key: world.public_key,
            participants: vec![1],
            signature: AggregateSignature(partial.bytes),
        };
        assert!(matches!(
            verify_delegation(&d, &att, &spec),
            Err(DelegationInvalid::NotEnoughIssuers { .. })
        ));
    }

    #[test]
    fn a_checkpoint_outside_the_delegated_regions_is_rejected() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);
        let cp = delegated_checkpoint(&d, &group, 3, [0xaa; 32]); // 3 号未被授权
        assert_eq!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 50),
            Err(DelegationInvalid::RegionNotDelegated)
        );
    }

    #[test]
    fn a_checkpoint_outside_the_window_is_rejected() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);
        let cp = delegated_checkpoint(&d, &group, 1, [0xaa; 32]);
        assert!(matches!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 101),
            Err(DelegationInvalid::OutsideWindow { .. })
        ));
        assert!(matches!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 9),
            Err(DelegationInvalid::OutsideWindow { .. })
        ));
        assert_eq!(verify_delegated_checkpoint(&cp, &d, &att, &spec, 50), Ok(()));
    }

    #[test]
    fn a_checkpoint_signed_by_another_group_is_rejected() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);

        // 另一个组签的检查点：签名本身有效，但不是被委派的那个组
        let other = setup(2, 3, [0x33; 32]).expect("other");
        let cp = delegated_checkpoint(&d, &other, 1, [0xaa; 32]);
        assert!(matches!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 50),
            Err(DelegationInvalid::Checkpoint(CheckpointVerifyError::ThresholdKeyMismatch))
        ));
    }

    #[test]
    fn an_ed25519_checkpoint_cannot_claim_delegation() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);
        let mut cp = delegated_checkpoint(&d, &group, 1, [0xaa; 32]);
        cp.proof = CheckpointProof::Ed25519 { signers: vec![[1; 32]], signature: vec![0; 64] };
        assert!(matches!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 50),
            Err(DelegationInvalid::Checkpoint(CheckpointVerifyError::ThresholdKeyMismatch))
        ));
    }

    #[test]
    fn a_tampered_checkpoint_body_breaks_the_group_signature() {
        let (world, group) = (world_setup(), group_setup());
        let spec = spec(&world);
        let d = delegation(&spec, &group);
        let att = world_attestation(&d, &world);
        let mut cp = delegated_checkpoint(&d, &group, 1, [0xaa; 32]);
        cp.state_root = [0xbb; 32];
        assert!(matches!(
            verify_delegated_checkpoint(&cp, &d, &att, &spec, 50),
            Err(DelegationInvalid::Checkpoint(CheckpointVerifyError::BadSignature))
        ));
    }
}
