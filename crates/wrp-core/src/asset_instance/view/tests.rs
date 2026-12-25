use super::*;
use crate::{
    asset_instance::{AssetAction, AssetIntent},
    vault::VaultCommand,
    OperationId,
};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn object(n: u8) -> AssetInstanceId {
    AssetInstanceId([n; 32])
}
fn apply(state: &mut AssetInstanceState, action: AssetAction) {
    state
        .apply(
            id(1),
            AssetIntent {
                operation: OperationId([state.revision() as u8 + 1; 16]),
                expected_revision: state.revision(),
                action,
            },
        )
        .unwrap();
}
fn setup() -> (AssetInstanceState, VaultIndex, RightsProof, ObjectRef) {
    let mut state = AssetInstanceState::default();
    for n in 1..=2 {
        apply(
            &mut state,
            AssetAction::Mint {
                instance: object(n),
                class: "tool".into(),
                location: AssetLocation::Owned { owner: id(1) },
                metadata_digest: [19; 32],
            },
        );
    }
    apply(
        &mut state,
        AssetAction::ConfigureContainer {
            instance: object(2),
            capacity: 5,
        },
    );
    apply(
        &mut state,
        AssetAction::PutInContainer {
            instance: object(1),
            container: object(2),
        },
    );
    let proof = RightsProof {
        source_domain: DomainId([5; 32]),
        instance: object(1),
        generation: 3,
        beneficiary: id(1),
        receipt_digest: [6; 32],
        source_revision: 4,
        valid_until_unix: 20,
    };
    let mut vault = VaultIndex::default();
    vault
        .apply(
            id(1),
            VaultCommand::Observe {
                operation: OperationId([7; 16]),
                proof: proof.clone(),
            },
        )
        .unwrap();
    let key = ObjectRef {
        domain: proof.source_domain,
        instance: proof.instance,
        generation: 3,
        revision: 1,
    };
    (state, vault, proof, key)
}
fn context<'a>(
    state: &'a AssetInstanceState,
    vault: &'a VaultIndex,
    proof: &'a RightsProof,
) -> Read<'a> {
    Read {
        actor: id(1),
        domain: DomainId([5; 32]),
        now: 10,
        authorized_until: 30,
        policy_epoch: 1,
        source_head: state.revision(),
        source: state,
        vault,
        verified: proof,
        fields: Visibility {
            placement: false,
            metadata: false,
        },
    }
}

#[test]
fn presentation_is_redacted_and_rechecks_source_vault_scope_and_type() {
    let (state, vault, proof, key) = setup();
    let mut read = context(&state, &vault, &proof);
    let snap = fetch_object(&read, key).unwrap();
    assert_eq!(
        snap.present_object(&read, "tool").unwrap(),
        Presentation {
            class: "tool".into(),
            revision: 1,
            placement: None,
            metadata: None
        }
    );
    assert!(snap.present_object(&read, "weapon").is_none());
    read.fields.placement = true;
    assert!(snap.present_object(&read, "tool").is_none());
    let permitted = fetch_object(&read, key).unwrap();
    assert_eq!(
        permitted.present_object(&read, "tool").unwrap().placement,
        Some(Placement::Nested)
    );
    for n in 0..8 {
        let mut r = context(&state, &vault, &proof);
        match n {
            0 => r.actor = id(2),
            1 => r.domain = DomainId([9; 32]),
            2 => r.source_head = 3,
            3 => r.now = 21,
            4 => r.authorized_until = 10,
            5 => r.policy_epoch = 2,
            6 => r.now = 9,
            _ => r.now = 0,
        }
        assert!(snap.present_object(&r, "tool").is_none());
    }
    assert!(fetch_object(&read, ObjectRef { revision: 2, ..key }).is_none());
    assert!(fetch_object(
        &read,
        ObjectRef {
            generation: 4,
            ..key
        }
    )
    .is_none());
    let mut changed = proof.clone();
    changed.receipt_digest = [90; 32];
    assert!(fetch_object(&context(&state, &vault, &changed), key).is_none());
    assert_eq!(state.revision(), 4);
}

#[test]
fn parent_transfer_or_vault_revocation_hides_a_previously_visible_child() {
    let (mut state, mut vault, proof, key) = setup();
    let snapshot = fetch_object(&context(&state, &vault, &proof), key).unwrap();
    let prior = state.clone();
    apply(
        &mut state,
        AssetAction::Transfer {
            instance: object(2),
            to: AssetLocation::Owned { owner: id(2) },
        },
    );
    assert_eq!(state.get(key.instance), prior.get(key.instance));
    let moved = context(&state, &vault, &proof);
    assert!(fetch_object(&moved, key).is_none());
    assert!(snapshot.present_object(&moved, "tool").is_none());
    vault
        .apply(
            id(1),
            VaultCommand::Invalidate {
                operation: OperationId([8; 16]),
                source_domain: key.domain,
                instance: key.instance,
                generation: key.generation,
            },
        )
        .unwrap();
    let revoked = context(&prior, &vault, &proof);
    assert!(snapshot.present_object(&revoked, "tool").is_none());
    assert!(fetch_object(&revoked, key).is_none());
}
