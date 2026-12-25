#[path = "support/quic.rs"]
mod quic;
use wrp_core::{
    asset_instance::{components::*, AssetAction, AssetInstanceId, AssetLocation, DomainId},
    IdentityId, OperationId,
};
use wrp_replication::{
    self as runtime, application::Application, instances::Instances, things::Things as App,
};

const DOMAIN: DomainId = DomainId([11; 32]);
const A: IdentityId = IdentityId([1; 32]);
const B: IdentityId = IdentityId([2; 32]);
const LAMP: AssetInstanceId = AssetInstanceId([10; 32]);
const CASE: AssetInstanceId = AssetInstanceId([20; 32]);
const RED: [u8; 3] = [200, 20, 10];

fn open() -> Entry {
    Entry::Open(Genesis {
        domain: DOMAIN,
        issuer: A,
    })
}
fn submit(actor: IdentityId, n: u8, expected: u64, action: Action) -> Entry {
    Entry::Submit {
        actor,
        intent: Intent {
            domain: DOMAIN,
            operation: OperationId([n; 16]),
            expected,
            action,
        },
    }
}
fn mint(n: u8, id: AssetInstanceId) -> Entry {
    submit(
        A,
        n,
        u64::from(n) - 1,
        Action::Object(AssetAction::Mint {
            instance: id,
            class: "world.widget".into(),
            location: AssetLocation::Owned { owner: A },
            metadata_digest: [1; 32],
        }),
    )
}
fn patch(n: u8, expected: u64, object: u64, edits: Vec<Edit>) -> Entry {
    submit(
        A,
        n,
        expected,
        Action::UpdateComponents {
            instance: LAMP,
            expected_object_revision: object,
            edits,
        },
    )
}
fn set() -> Entry {
    patch(
        2,
        1,
        0,
        vec![
            Edit::SetLabel("harbour".into()),
            Edit::SetLight(Light::Percent {
                level: 35,
                rgb: RED,
            }),
        ],
    )
}
fn record(s: &mut Objects, e: Entry) {
    let r = App::apply(s, e);
    assert_eq!(
        r,
        Reply::Recorded {
            revision: s.revision(),
            replayed: false
        }
    );
}
fn reject(s: &mut Objects, e: Entry, error: Error) {
    let before = s.clone();
    assert_eq!(App::apply(s, e), Reply::Refused(error));
    assert_eq!(before, *s);
}

#[test]
fn typed_updates_are_atomic_versioned_lossless_and_separate_from_the_legacy_profile() {
    let mut s = Objects::default();
    for e in [open(), mint(1, LAMP), set()] {
        record(&mut s, e);
    }
    assert_eq!(s.controlled(A, LAMP).unwrap().0, 1);
    reject(
        &mut s,
        patch(
            3,
            2,
            1,
            vec![
                Edit::SetLabel("hidden".into()),
                Edit::SetLight(Light::Percent {
                    level: 101,
                    rgb: RED,
                }),
            ],
        ),
        Error::Invalid,
    );
    reject(
        &mut s,
        patch(
            3,
            2,
            1,
            vec![Edit::ClearLabel, Edit::SetLabel("other".into())],
        ),
        Error::Invalid,
    );
    reject(&mut s, patch(3, 2, 0, vec![Edit::ClearLabel]), Error::Stale);
    reject(
        &mut s,
        patch(
            3,
            2,
            1,
            vec![Edit::SetLight(Light::Permille {
                level: 350,
                rgb: RED,
            })],
        ),
        Error::Schema,
    );
    let prefix = s.clone();
    let upgrade = patch(3, 2, 1, vec![Edit::UpgradeLight]);
    record(&mut s, upgrade.clone());
    assert_eq!(
        s.controlled(A, LAMP),
        Some((
            2,
            Components {
                label: Some("harbour".into()),
                light: Some(Light::Permille {
                    level: 350,
                    rgb: RED
                })
            }
        ))
    );
    assert_eq!(
        App::apply(&mut s, upgrade),
        Reply::Recorded {
            revision: 3,
            replayed: true
        }
    );
    reject(
        &mut s,
        patch(3, 3, 2, vec![Edit::SwitchOff]),
        Error::Conflict,
    );
    reject(
        &mut s,
        patch(
            4,
            3,
            2,
            vec![Edit::SetLight(Light::Percent {
                level: 20,
                rgb: RED,
            })],
        ),
        Error::Schema,
    );
    let bytes = App::encode(&s).unwrap();
    assert_eq!(App::decode_validate(&bytes).unwrap(), s);
    assert!(App::extends_history(&s, &prefix));
    assert!(!App::extends_history(&prefix, &s));
    assert!(Instances::decode_validate(&bytes).is_err());
    assert!(App::decode_validate(&Instances::encode(&Default::default()).unwrap()).is_err());
    let mut duplicate = s.history().to_vec();
    duplicate.push(set());
    assert!(
        App::decode_validate(&postcard::to_stdvec(&(App::PROFILE, duplicate)).unwrap()).is_err()
    );
}

#[test]
fn parent_custody_and_burn_fence_stale_component_writers() {
    let mut s = Objects::default();
    for e in [
        open(),
        mint(1, LAMP),
        mint(2, CASE),
        submit(
            A,
            3,
            2,
            Action::Object(AssetAction::ConfigureContainer {
                instance: CASE,
                capacity: 2,
            }),
        ),
        submit(
            A,
            4,
            3,
            Action::Object(AssetAction::PutInContainer {
                instance: LAMP,
                container: CASE,
            }),
        ),
        patch(5, 4, 1, vec![Edit::SetLabel("mark".into())]),
        submit(
            A,
            6,
            5,
            Action::Object(AssetAction::Transfer {
                instance: CASE,
                to: AssetLocation::Owned { owner: B },
            }),
        ),
    ] {
        record(&mut s, e);
    }
    assert!(s.controlled(A, LAMP).is_none());
    assert_eq!(
        s.controlled(B, LAMP).unwrap().1.label.as_deref(),
        Some("mark")
    );
    reject(
        &mut s,
        patch(7, 6, 2, vec![Edit::ClearLabel]),
        Error::Denied,
    );
    record(
        &mut s,
        submit(
            B,
            8,
            6,
            Action::UpdateComponents {
                instance: LAMP,
                expected_object_revision: 2,
                edits: vec![Edit::ClearLabel],
            },
        ),
    );
    record(
        &mut s,
        submit(
            B,
            9,
            7,
            Action::Object(AssetAction::Burn { instance: LAMP }),
        ),
    );
    assert!(s.controlled(B, LAMP).is_none());
    assert_eq!(App::decode_validate(&App::encode(&s).unwrap()).unwrap(), s);
    reject(
        &mut s,
        submit(
            B,
            10,
            8,
            Action::UpdateComponents {
                instance: LAMP,
                expected_object_revision: 3,
                edits: vec![Edit::ClearLabel],
            },
        ),
        Error::Denied,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn concurrent_edits_have_one_winner_and_an_exact_retry_after_replication() {
    let a = patch(3, 2, 1, vec![Edit::UpgradeLight]);
    let b = patch(4, 2, 1, vec![Edit::SwitchOff]);
    let replies = quic::exercise_batches::<App>(vec![
        vec![open()],
        vec![mint(1, LAMP)],
        vec![set()],
        vec![a.clone(), b.clone()],
        vec![a, b],
    ])
    .await;
    assert_eq!(
        replies[3],
        Reply::Recorded {
            revision: 3,
            replayed: false
        }
    );
    assert_eq!(replies[4], Reply::Refused(Error::Stale));
    // Retried commands can commit in either order.
    assert_eq!(replies.len(), 7);
    assert!(replies[5..].contains(&Reply::Recorded {
        revision: 3,
        replayed: true
    }));
    assert!(replies[5..].contains(&Reply::Refused(Error::Stale)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn transfer_and_update_are_replayed_in_one_decision_order() {
    quic::exercise::<App>(vec![
        open(),
        mint(1, LAMP),
        set(),
        submit(
            A,
            3,
            2,
            Action::Object(AssetAction::Transfer {
                instance: LAMP,
                to: AssetLocation::Owned { owner: B },
            }),
        ),
        patch(4, 3, 2, vec![Edit::ClearLabel]),
        set(),
    ])
    .await;
}
