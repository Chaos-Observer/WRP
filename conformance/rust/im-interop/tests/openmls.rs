//! A second independent implementation speaks MLS to a WRP client. Only
//! synthetic identities and volatile provider stores are used.
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use wrp_core::{
    account::{AccountCommand, AccountIntent, AccountState, RecoveryPolicy},
    IdentityId,
};
use wrp_im::{
    AccountId, Body, Channel, Ciphertext, DeviceGrant, DeviceId, DeviceKey, OperationId, Package,
    Profile, Roster, Scope, CAPABILITY,
};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

fn enrollment(n: u8, public: [u8; 32]) -> AccountState {
    let admin = IdentityId([240; 32]);
    let mut account = AccountState::new(
        AccountId([n; 32]),
        [admin].into(),
        RecoveryPolicy {
            threshold: 1,
            members: [IdentityId([241; 32])].into(),
        },
    )
    .unwrap();
    account
        .apply(
            admin,
            AccountIntent {
                operation: OperationId([1; 16]),
                expected_epoch: 0,
                command: AccountCommand::AddDevice {
                    device: DeviceId([n; 32]),
                    key: public,
                    capabilities: vec![CAPABILITY.to_owned()],
                    expires_at_unix: 100,
                },
            },
        )
        .unwrap();
    account
}

#[test]
fn independent_welcome_application_and_epoch_update() {
    let native = DeviceKey::generate().unwrap();
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    let (a, b) = (
        enrollment(1, native.verification_key()),
        enrollment(2, signer.public().try_into().unwrap()),
    );
    let alice = DeviceGrant::from_committed(&a, DeviceId([1; 32]), 1).unwrap();
    let bob = DeviceGrant::from_committed(&b, DeviceId([2; 32]), 1).unwrap();
    let channel = Channel {
        domain: [3; 32],
        room: [4; 16],
        controller: alice.device(),
        scope: Scope::Direct,
    };
    let approved = [(&a, alice.device()), (&b, bob.device())];
    let roster = Roster::from_committed(channel, 1, &approved, 1).unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(bob.credential()).into(),
        signature_key: signer.public().into(),
    };
    let bundle = KeyPackage::builder()
        .build(SUITE, &provider, &signer, credential)
        .unwrap();
    let kp = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    let package = Package {
        profile: Profile::Mls,
        device: bob.device(),
        key_package: Body::from_bytes(kp).unwrap(),
    };
    let mut native = native
        .activate(alice)
        .unwrap()
        .create(&roster, OperationId([11; 16]), &[package])
        .unwrap();
    let change = native.pending_change().unwrap().clone();
    native.install(&roster, &change).unwrap();
    let response = MlsMessageIn::tls_deserialize_exact(change.welcome.unwrap().as_bytes()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = response.extract() else {
        panic!("expected welcome")
    };
    let join = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut independent = StagedWelcome::new_from_welcome(&provider, &join, welcome, None)
        .unwrap()
        .into_group(&provider)
        .unwrap();
    assert_eq!(independent.members().count(), 2);
    assert_eq!(independent.group_id().as_slice(), channel.group_id());
    assert_eq!(independent.epoch().as_u64(), 1);
    let text = b"WRP synthetic observation";
    let packet = native
        .prepare(&roster, OperationId([12; 16]), text)
        .unwrap();
    let incoming = MlsMessageIn::tls_deserialize_exact(packet.message.as_bytes())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let clear = independent.process_message(&provider, incoming).unwrap();
    assert_eq!(clear.aad(), packet.authenticated_data().unwrap());
    let ProcessedMessageContent::ApplicationMessage(clear) = clear.into_content() else {
        panic!("expected application")
    };
    assert_eq!(clear.into_bytes(), text);
    native.confirm(&packet).unwrap();

    let next = Roster::from_committed(channel, 2, &approved, 1).unwrap();
    let update = native.propose(&next, OperationId([13; 16]), &[]).unwrap();
    native.install(&next, &update).unwrap();
    let message = MlsMessageIn::tls_deserialize_exact(update.commit.as_bytes())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = independent.process_message(&provider, message).unwrap();
    assert_eq!(processed.aad(), update.authenticated_data().unwrap());
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected commit")
    };
    independent.merge_staged_commit(&provider, *staged).unwrap();
    assert_eq!(independent.epoch().as_u64(), native.current_epoch());

    let mut reply = Ciphertext {
        profile: Profile::Mls,
        channel,
        epoch: 2,
        sender: bob.device(),
        operation: OperationId([14; 16]),
        message: packet.message,
    };
    independent.set_aad(reply.authenticated_data().unwrap());
    let message = independent
        .create_message(&provider, &signer, b"independent reply")
        .unwrap();
    reply.message = Body::from_bytes(message.tls_serialize_detached().unwrap()).unwrap();
    assert_eq!(
        native.receive(&next, &reply).unwrap().as_slice(),
        b"independent reply"
    );
}
