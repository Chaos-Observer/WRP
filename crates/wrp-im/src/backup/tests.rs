use super::*;
use crate::{AccountId, DeviceId, OperationId};
use serde_json::Value;
use wrp_core::{
    account::{AccountCommand, AccountIntent, AccountState, RecoveryPolicy},
    IdentityId,
};

const PASSPHRASE: &[u8] = b"public synthetic backup passphrase";
const CONTROL: IdentityId = IdentityId([240; 32]);

fn enrolled_key() -> (AccountState, DeviceGrant, DeviceKey) {
    let key = DeviceKey::generate().unwrap();
    let mut state = AccountState::new(
        AccountId([1; 32]),
        [CONTROL].into(),
        RecoveryPolicy {
            threshold: 1,
            members: [IdentityId([241; 32])].into(),
        },
    )
    .unwrap();
    state
        .apply(
            CONTROL,
            AccountIntent {
                expected_epoch: state.control_epoch,
                operation: OperationId([4; 16]),
                command: AccountCommand::AddDevice {
                    device: DeviceId([2; 32]),
                    key: key.verification_key(),
                    capabilities: vec![crate::CAPABILITY.into()],
                    expires_at_unix: 1000,
                },
            },
        )
        .unwrap();
    let grant = DeviceGrant::from_committed(&state, DeviceId([2; 32]), 1).unwrap();
    (state, grant, key)
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn round_trip_keeps_signing_identity_and_can_activate_the_current_grant() {
    let (_, grant, key) = enrolled_key();
    let public = key.verification_key();
    let backup = key.create_backup(grant, PASSPHRASE).unwrap();
    assert_eq!(backup.as_bytes().len(), DeviceKeyBackup::BYTE_LEN);
    let encoded = backup.as_bytes().to_vec();
    drop(key);
    let restored = DeviceKeyBackup::from_bytes(&encoded)
        .unwrap()
        .restore(grant, PASSPHRASE)
        .unwrap();
    assert_eq!(restored.verification_key(), public);
    let mut device = restored.activate(grant).unwrap();
    assert_eq!(device.key_package().unwrap().device, grant.device());
}

#[test]
fn exports_use_fresh_salt_and_nonce_and_debug_omits_the_bytes() {
    let (_, grant, key) = enrolled_key();
    let a = key.create_backup(grant, PASSPHRASE).unwrap();
    let b = key.create_backup(grant, PASSPHRASE).unwrap();
    assert_ne!(a.0[SALT], b.0[SALT]);
    assert_ne!(a.0[NONCE], b.0[NONCE]);
    assert_ne!(a.0[CIPHERTEXT], b.0[CIPHERTEXT]);
    assert_eq!(&a.0[..SALT.start], &b.0[..SALT.start]);
    assert_eq!(
        format!("{a:?}"),
        r#"DeviceKeyBackup { profile: "wrp-im-device-key-backup/1", .. }"#
    );
}

#[test]
fn exact_grant_binding_rejects_changed_account_device_key_epoch_and_enrollment() {
    let (_, grant, key) = enrolled_key();
    let backup = key.create_backup(grant, PASSPHRASE).unwrap();
    let wrong = [
        DeviceGrant {
            account: AccountId([3; 32]),
            ..grant
        },
        DeviceGrant {
            device: DeviceId([3; 32]),
            ..grant
        },
        DeviceGrant {
            verification_key: [3; 32],
            ..grant
        },
        DeviceGrant {
            epoch: grant.epoch + 1,
            ..grant
        },
        DeviceGrant {
            enrollment: OperationId([3; 16]),
            ..grant
        },
    ];
    for other in wrong {
        assert!(matches!(
            backup.restore(other, PASSPHRASE),
            Err(Error::Authorization)
        ));
    }
    assert!(matches!(
        key.create_backup(wrong[2], PASSPHRASE),
        Err(Error::Authorization)
    ));
}

#[test]
fn current_account_admission_rejects_revoked_or_expired_devices() {
    let (mut state, grant, key) = enrolled_key();
    let _backup = key.create_backup(grant, PASSPHRASE).unwrap();
    assert!(DeviceGrant::from_committed(&state, grant.device(), 1000).is_err());
    state
        .apply(
            CONTROL,
            AccountIntent {
                expected_epoch: state.control_epoch,
                operation: OperationId([5; 16]),
                command: AccountCommand::RevokeDevice {
                    device: grant.device(),
                },
            },
        )
        .unwrap();
    assert!(DeviceGrant::from_committed(&state, grant.device(), 2).is_err());
}

#[test]
fn rejects_truncation_trailing_bytes_unknown_version_and_zero_bindings() {
    let mut valid = [1; DeviceKeyBackup::BYTE_LEN];
    valid[..MAGIC.len()].copy_from_slice(MAGIC);
    assert!(DeviceKeyBackup::from_bytes(&valid).is_ok());
    for len in 0..DeviceKeyBackup::BYTE_LEN {
        assert!(DeviceKeyBackup::from_bytes(&valid[..len]).is_err());
    }
    let mut trailing = valid.to_vec();
    trailing.push(0);
    assert!(DeviceKeyBackup::from_bytes(&trailing).is_err());
    let mut version = valid;
    version[7] = b'2';
    assert!(DeviceKeyBackup::from_bytes(&version).is_err());
    for range in [ACCOUNT, DEVICE, ENROLLMENT, VERIFICATION_KEY] {
        let mut zero = valid;
        zero[range].fill(0);
        assert!(DeviceKeyBackup::from_bytes(&zero).is_err());
    }
}

#[test]
fn rejects_wrong_passphrase_changed_salt_nonce_ciphertext_and_tag() {
    let (_, grant, key) = enrolled_key();
    let backup = key.create_backup(grant, PASSPHRASE).unwrap();
    assert!(matches!(
        backup.restore(grant, b"wrong synthetic phrase"),
        Err(Error::InvalidMessage)
    ));
    for index in [
        SALT.start,
        NONCE.start,
        CIPHERTEXT.start,
        CIPHERTEXT.end - 1,
    ] {
        let mut changed = backup.0;
        changed[index] ^= 1;
        let parsed = DeviceKeyBackup::from_bytes(&changed).unwrap();
        assert!(matches!(
            parsed.restore(grant, PASSPHRASE),
            Err(Error::InvalidMessage)
        ));
    }
}

#[test]
fn passphrase_bytes_are_not_trimmed_or_normalized_and_have_a_bounded_size() {
    let (_, grant, key) = enrolled_key();
    for invalid in [&b""[..], &[1; MAX_PASSPHRASE_BYTES + 1][..]] {
        assert!(matches!(
            key.create_backup(grant, invalid),
            Err(Error::Backup)
        ));
    }
    let phrase = "  public 测试\0 phrase  ".as_bytes();
    let backup = key.create_backup(grant, phrase).unwrap();
    assert_eq!(
        backup.restore(grant, phrase).unwrap().verification_key(),
        key.verification_key()
    );
    assert!(backup
        .restore(grant, "public 测试\0 phrase".as_bytes())
        .is_err());
}

#[test]
fn independent_fixture_restores_the_expected_key_and_reencodes_exact_bytes() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../specs/im/device-key-backup-v1-vectors.json"
    ))
    .unwrap();
    assert_eq!(fixture["profile"], DeviceKeyBackup::PROFILE);
    assert_eq!(fixture["parameters"]["memory_kib"], MEMORY_KIB);
    assert_eq!(fixture["parameters"]["passes"], ITERATIONS);
    assert_eq!(fixture["parameters"]["parallelism"], LANES);
    let v = &fixture["vector"];
    let grant = DeviceGrant {
        account: AccountId(bytes(&v["account"]).try_into().unwrap()),
        device: DeviceId(bytes(&v["device"]).try_into().unwrap()),
        epoch: v["control_epoch"].as_str().unwrap().parse().unwrap(),
        enrollment: OperationId(bytes(&v["enrollment"]).try_into().unwrap()),
        verification_key: bytes(&v["verification_key"]).try_into().unwrap(),
    };
    let passphrase = bytes(&v["passphrase_hex"]);
    let original = bytes(&v["backup_hex"]);
    let backup = DeviceKeyBackup::from_bytes(&original).unwrap();
    assert_eq!(backup.as_bytes(), original);
    let restored = backup.restore(grant, &passphrase).unwrap();
    assert_eq!(restored.verification_key(), grant.verification_key);
    assert_eq!(&backup.0[SALT], bytes(&v["salt"]));
    assert_eq!(&backup.0[NONCE], bytes(&v["nonce"]));
}

#[test]
fn authenticated_header_cannot_be_rebound_to_another_approved_account() {
    let (_, grant, key) = enrolled_key();
    let backup = key.create_backup(grant, PASSPHRASE).unwrap();
    let other = DeviceGrant {
        account: AccountId([9; 32]),
        ..grant
    };
    let mut changed = backup.0;
    changed[ACCOUNT].copy_from_slice(&other.account.0);
    let rebound = DeviceKeyBackup::from_bytes(&changed).unwrap();
    assert!(matches!(
        rebound.restore(other, PASSPHRASE),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn authenticated_container_must_contain_the_approved_signing_key() {
    let (_, grant, key) = enrolled_key();
    let backup = key.create_backup(grant, PASSPHRASE).unwrap();
    let wrapping_key = derive_wrapping_key(PASSPHRASE, &backup.0[SALT]).unwrap();
    let cipher = ChaCha20Poly1305::new_from_slice(wrapping_key.as_ref()).unwrap();
    let nonce: [u8; 12] = backup.0[NONCE].try_into().unwrap();
    let unrelated = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &[77; SECRET_LEN],
                aad: &backup.0[..HEADER_LEN],
            },
        )
        .unwrap();
    let mut changed = backup.0;
    changed[CIPHERTEXT].copy_from_slice(&unrelated);
    let parsed = DeviceKeyBackup::from_bytes(&changed).unwrap();
    assert!(matches!(
        parsed.restore(grant, PASSPHRASE),
        Err(Error::InvalidMessage)
    ));
}
