use super::*;

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn domain(n: u8) -> DomainId {
    DomainId([n; 32])
}
fn asset(n: u8) -> AssetInstanceId {
    AssetInstanceId([n; 32])
}
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn proof(generation: u64) -> RightsProof {
    RightsProof {
        source_domain: domain(1),
        instance: asset(2),
        generation,
        beneficiary: id(3),
        receipt_digest: [4; 32],
        source_revision: generation,
        valid_until_unix: 100,
    }
}

#[test]
fn index_is_idempotent_and_never_spend_authority() {
    let mut vault = VaultIndex::default();
    let command = VaultCommand::Observe {
        operation: op(1),
        proof: proof(1),
    };
    assert!(!vault.apply(id(3), command.clone()).unwrap().replayed);
    assert!(vault.apply(id(3), command).unwrap().replayed);
    assert!(vault.usable(domain(1), asset(2), 100).is_some());
    assert!(vault.usable(domain(1), asset(2), 101).is_none());
}

#[test]
fn newer_generation_replaces_old_and_old_cannot_return() {
    let mut vault = VaultIndex::default();
    vault
        .apply(
            id(3),
            VaultCommand::Observe {
                operation: op(1),
                proof: proof(1),
            },
        )
        .unwrap();
    vault
        .apply(
            id(3),
            VaultCommand::Observe {
                operation: op(2),
                proof: proof(2),
            },
        )
        .unwrap();
    assert_eq!(vault.get(domain(1), asset(2)).unwrap().proof.generation, 2);
    assert!(matches!(
        vault.apply(
            id(3),
            VaultCommand::Observe {
                operation: op(3),
                proof: proof(1)
            }
        ),
        Err(VaultError::StaleGeneration)
    ));
}

#[test]
fn revoke_is_terminal_for_same_generation() {
    let mut vault = VaultIndex::default();
    vault
        .apply(
            id(3),
            VaultCommand::Observe {
                operation: op(1),
                proof: proof(1),
            },
        )
        .unwrap();
    vault
        .apply(
            id(3),
            VaultCommand::Invalidate {
                operation: op(2),
                source_domain: domain(1),
                instance: asset(2),
                generation: 1,
            },
        )
        .unwrap();
    assert!(vault.usable(domain(1), asset(2), 10).is_none());
    assert!(matches!(
        vault.apply(
            id(3),
            VaultCommand::Observe {
                operation: op(3),
                proof: proof(1)
            }
        ),
        Err(VaultError::ProofConflict)
    ));
}

#[test]
fn only_the_index_owner_can_observe_replace_or_revoke_and_recovery_checks_history() {
    let mut vault = VaultIndex::default();
    let observe = |beneficiary, source_domain, generation| VaultCommand::Observe {
        operation: op(generation as u8),
        proof: RightsProof {
            beneficiary,
            source_domain,
            ..proof(generation)
        },
    };
    assert_eq!(vault.owner(), None);
    assert_eq!(
        vault.apply(id(0), observe(id(0), domain(1), 1)),
        Err(VaultError::InvalidProof)
    );
    vault.apply(id(3), observe(id(3), domain(1), 1)).unwrap();
    assert_eq!(vault.owner(), Some(id(3)));
    let before = vault.clone();
    for command in [
        observe(id(4), domain(1), 2),
        observe(id(4), domain(9), 3),
        VaultCommand::Invalidate {
            operation: op(2),
            source_domain: domain(1),
            instance: asset(2),
            generation: 1,
        },
    ] {
        assert_eq!(vault.apply(id(4), command), Err(VaultError::InvalidProof));
    }
    let stale = VaultCommand::Observe {
        operation: op(3),
        proof: RightsProof {
            source_revision: 1,
            ..proof(2)
        },
    };
    assert_eq!(vault.apply(id(3), stale), Err(VaultError::StaleGeneration));
    assert_eq!(before, vault);
    vault.apply(id(3), observe(id(3), domain(9), 2)).unwrap();
    assert_eq!(
        vault.usable(domain(9), asset(2), 100).unwrap().generation,
        2
    );
    assert_eq!(
        vault.usable(domain(1), asset(2), 100).unwrap().generation,
        1
    );
    vault.validate().unwrap();
    vault.high_water.clear();
    assert_eq!(vault.validate(), Err(VaultError::InvalidProof));
}
