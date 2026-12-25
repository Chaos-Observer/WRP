#[path = "support/quic.rs"]
mod quic;

use wrp_core::{asset_instance::DomainId, compute::JobKey, IdentityId, OperationId};
use wrp_replication::{
    self as runtime, application::Application, compute::package, publication::Publications as App,
};
use wrp_world::{
    pelagos::{Action, Intent},
    publication::*,
};

fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn region() -> Region {
    Region {
        publisher: id(1),
        world: DomainId([5; 32]),
        rules: [8; 32],
        seed: 80,
    }
}
fn proposal(n: u8, at: u64) -> AuthorizedVersion {
    AuthorizedVersion {
        version: Version {
            region: region(),
            generator: Generator::PelagosAtollV1,
            manifest: package(80).unwrap().0.digest().unwrap(),
            job: JobKey {
                domain: DomainId([66; 32]),
                job: op(n),
                decision: [n; 32],
            },
            holders: [id(3), id(4)],
            lease: op(n),
            lease_terms: [n; 32],
            retained_until: 120,
            operation: op(n),
            parent: None,
            activate_at: at,
        },
        approval: [n; 32],
        admitted_at: 10,
    }
}
fn publish(v: AuthorizedVersion) -> Entry {
    Entry::Publish(Box::new(v))
}
fn player() -> Entry {
    Entry::Change(Intent {
        actor: id(7),
        operation: op(1),
        expected_revision: 0,
        seed: 80,
        site: 0,
        action: Action::Sample,
    })
}
fn apply(state: &mut RegionHistory, e: Entry) {
    let pos = state.next_position();
    assert_eq!(
        App::apply(state, e),
        Reply::Recorded {
            position: pos,
            replayed: false
        }
    );
}

#[test]
fn refresh_keeps_changes_and_binds_rules_head_activation_and_custody() {
    let mut state = RegionHistory::default();
    apply(&mut state, Entry::Open(region()));
    apply(&mut state, player());
    let prefix = state.clone();
    for i in 0..11 {
        let mut p = proposal(1, 3);
        match i {
            0 => p.version.region.publisher = id(5),
            1 => p.version.region.seed += 1,
            2 => p.version.region.rules = [9; 32],
            3 => p.version.manifest = package(81).unwrap().0.digest().unwrap(),
            4 => p.version.holders = [id(4), id(4)],
            5 => p.approval = [0; 32],
            6 => p.version.retained_until = 10,
            7 => p.version.activate_at = 2,
            8 => p.version.parent = Some(op(9)),
            9 => p.version.region.world = DomainId([9; 32]),
            _ => p.version.job.decision = [0; 32],
        }
        assert!(matches!(
            App::apply(&mut state, publish(p)),
            Reply::Refused(_)
        ));
        assert_eq!(state, prefix);
    }
    apply(&mut state, publish(proposal(1, 3)));
    let mut later = proposal(2, 4);
    later.version.parent = Some(op(1));
    let mut reuse = later;
    reuse.version.job = proposal(1, 3).version.job;
    assert_eq!(
        App::apply(&mut state, publish(reuse)),
        Reply::Refused(Error::Conflict)
    );
    apply(&mut state, publish(later));
    assert_eq!(
        App::apply(&mut state, player()),
        Reply::Recorded {
            position: 2,
            replayed: true
        }
    );
    let mut delayed = proposal(1, 3);
    delayed.admitted_at = 65;
    assert_eq!(
        App::apply(&mut state, publish(delayed)),
        Reply::Recorded {
            position: 3,
            replayed: true
        }
    );
    delayed.approval = [4; 32];
    assert_eq!(
        App::apply(&mut state, publish(delayed)),
        Reply::Refused(Error::Conflict)
    );
    let bytes = App::encode(&state).unwrap();
    let restored = App::decode_validate(&bytes).unwrap();
    assert_eq!(restored.head(), Some(later));
    assert_eq!(restored.survey(), prefix.survey());
    assert!(App::extends_history(&restored, &prefix));
    assert!(!App::extends_history(&prefix, &restored));
    let mut corrupt = state.history().to_vec();
    corrupt[2] = publish(proposal(1, 4));
    assert!(App::decode_validate(&postcard::to_stdvec(&(App::PROFILE, corrupt)).unwrap()).is_err());
}

#[test]
fn publication_capacity_cannot_consume_the_player_history() {
    let mut state = RegionHistory::default();
    apply(&mut state, Entry::Open(region()));
    for i in 1..=MAX_VERSIONS + 1 {
        let mut v = proposal(i as u8, state.next_position());
        v.version.parent = state.head().map(|p| p.version.operation);
        if i <= MAX_VERSIONS {
            apply(&mut state, publish(v));
        } else {
            assert_eq!(
                App::apply(&mut state, publish(v)),
                Reply::Refused(Error::VersionLimit)
            );
        }
    }
    apply(&mut state, player());
    assert_eq!(
        App::decode_validate(&App::encode(&state).unwrap()).unwrap(),
        state
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn quorum_commits_only_one_publication_at_a_position_and_preserves_play() {
    let results = quic::exercise_batches::<App>(vec![
        vec![Entry::Open(region())],
        vec![player()],
        vec![publish(proposal(1, 3)), publish(proposal(2, 3))],
        vec![player()],
    ])
    .await;
    assert_eq!(
        results[2],
        Reply::Recorded {
            position: 3,
            replayed: false
        }
    );
    assert_eq!(results[3], Reply::Refused(Error::Stale));
    assert_eq!(
        results[4],
        Reply::Recorded {
            position: 2,
            replayed: true
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn quorum_rejects_a_publication_if_a_player_changed_the_activation_position() {
    quic::exercise::<App>(vec![
        Entry::Open(region()),
        player(),
        publish(proposal(1, 2)),
        publish(proposal(1, 3)),
        player(),
    ])
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn concurrent_play_either_fences_publication_or_applies_after_it() {
    let replies = quic::exercise_batches::<App>(vec![
        vec![Entry::Open(region())],
        vec![player(), publish(proposal(2, 2))],
        vec![player()],
    ])
    .await;
    match replies[2] {
        Reply::Refused(Error::Stale) => assert_eq!(
            replies[3],
            Reply::Recorded {
                position: 2,
                replayed: true
            }
        ),
        Reply::Recorded {
            position: 3,
            replayed: false,
        } => assert_eq!(
            replies[3],
            Reply::Recorded {
                position: 3,
                replayed: true
            }
        ),
        _ => panic!("unexpected order {replies:?}"),
    }
}
