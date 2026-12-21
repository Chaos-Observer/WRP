use super::*;
use crate::store::Store;
use openraft::storage::{IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::testing::log::{StoreBuilder, Suite};
use openraft::type_config::TypeConfigExt;
use openraft::vote::RaftLeaderId;
use openraft::{RaftLogReader, RaftSnapshotBuilder};
use tempfile::TempDir;

struct Builder;
impl StoreBuilder<TypeConfig, Store, Store, TempDir> for Builder {
    async fn build(&self) -> Result<(TempDir, Store, Store), openraft::StorageError<TypeConfig>> {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path().join("replica.db")).unwrap();
        Ok((dir, store.clone(), store))
    }
}
#[test]
fn upstream_storage_contracts() {
    TypeConfig::run(async {
        Suite::test_all(Builder).await.unwrap();
    });
}
fn id(index: u64) -> LogId {
    LogId::new(
        openraft::type_config::alias::CommittedLeaderIdOf::<TypeConfig>::new(1, 1),
        index,
    )
}
fn entry(index: u64, request: Request) -> Entry {
    Entry {
        log_id: id(index),
        payload: openraft::EntryPayload::Normal(request),
    }
}
fn admit(actor: u8, operation: u8, command: Command) -> Request {
    Request::Admit {
        actor: IdentityId([actor; 32]),
        operation: OperationId([operation; 16]),
        command,
    }
}
async fn apply(store: &mut Store, entries: Vec<Entry>) {
    store
        .apply(futures_util::stream::iter(
            entries.into_iter().map(|e| Ok((e, None))),
        ))
        .await
        .unwrap();
}
#[tokio::test]
async fn complete_state_survives_snapshot_transfer_and_restart() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("source.db");
    let mut store = Store::open(&path).unwrap();
    store.save_vote(&Vote::new_committed(1, 1)).await.unwrap();
    let entries = vec![
        entry(0, admit(1, 1, Command::Join)),
        entry(1, admit(2, 1, Command::Join)),
        entry(2, Request::TickTo(17)),
        entry(3, admit(1, 2, Command::Move { x: 1, z: 0 })),
        entry(4, admit(2, 2, Command::Move { x: 0, z: 1 })),
    ];
    store
        .append(entries.clone(), IOFlushed::noop())
        .await
        .unwrap();
    apply(&mut store, entries).await;
    let expected = store.local_world().await.unwrap();
    assert_eq!(expected.revision(), 4);
    assert_eq!(expected.tick(), 17);
    assert_eq!(
        expected.player(IdentityId([1; 32])).unwrap().position,
        wrp_world::Point { x: 250, z: 0 }
    );
    let snapshot = store.build_snapshot().await.unwrap();
    store.purge(id(4)).await.unwrap();
    drop(store);
    let mut reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened.read_vote().await.unwrap(),
        Some(Vote::new_committed(1, 1))
    );
    assert_eq!(reopened.local_world().await.unwrap(), expected);
    let retained = reopened.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(retained.snapshot, snapshot.snapshot);
    assert_eq!(retained.meta, snapshot.meta);
    let mut target = Store::open(dir.path().join("target.db")).unwrap();
    target
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(target.local_world().await.unwrap(), expected);
    apply(&mut target, vec![entry(5, admit(1, 1, Command::Join))]).await;
    assert_eq!(target.local_world().await.unwrap(), expected);
    assert_eq!(target.applied_state().await.unwrap().0, Some(id(5)));
    drop(target);
    let mut target = Store::open(dir.path().join("target.db")).unwrap();
    apply(
        &mut target,
        vec![entry(6, admit(1, 1, Command::BuildBeacon))],
    )
    .await;
    assert_eq!(target.local_world().await.unwrap(), expected);
    assert_eq!(target.applied_state().await.unwrap().0, Some(id(6)));
}
#[tokio::test]
async fn snapshot_mismatch_truncation_rollback_and_publication_failure_are_atomic() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("replica.db");
    let mut store = Store::open(&path).unwrap();
    apply(&mut store, vec![entry(0, admit(1, 1, Command::Join))]).await;
    let initial = store.build_snapshot().await.unwrap();
    apply(&mut store, vec![entry(1, Request::TickTo(10))]).await;
    let latest = store.build_snapshot().await.unwrap();
    let expected = store.local_world().await.unwrap();
    assert!(store
        .install_snapshot(&initial.meta, initial.snapshot)
        .await
        .is_err());
    let mut wrong = latest.meta.clone();
    wrong.last_log_id = Some(id(5));
    assert!(store
        .install_snapshot(&wrong, latest.snapshot.clone())
        .await
        .is_err());
    assert!(store
        .install_snapshot(
            &latest.meta,
            latest.snapshot[..latest.snapshot.len() - 1].to_vec()
        )
        .await
        .is_err());
    let mut state: State = decode(&latest.snapshot).unwrap();
    let mut changed = state.validate().unwrap();
    changed.advance_to_tick(11).unwrap();
    state.world = postcard::to_stdvec(&changed).unwrap();
    assert!(store
        .install_snapshot(&latest.meta, encode(&state).unwrap())
        .await
        .is_err());
    store.execute_for_test(|c|c.execute_batch("CREATE TRIGGER fail_snapshot BEFORE UPDATE ON meta WHEN NEW.key='snapshot' BEGIN SELECT RAISE(ABORT,'injected'); END;")).await;
    let mut future: State = decode(&latest.snapshot).unwrap();
    future.last = Some(id(2));
    future.world = postcard::to_stdvec(&changed).unwrap();
    assert!(store
        .install_snapshot(&future.meta(), encode(&future).unwrap())
        .await
        .is_err());
    assert_eq!(store.local_world().await.unwrap(), expected);
    assert_eq!(
        store
            .get_current_snapshot()
            .await
            .unwrap()
            .unwrap()
            .snapshot,
        latest.snapshot
    );
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.local_world().await.unwrap(), expected);
}
#[tokio::test]
async fn gaps_and_failed_flush_leave_original_log_durable() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("replica.db");
    let mut store = Store::open(&path).unwrap();
    store
        .append(vec![entry(0, Request::TickTo(1))], IOFlushed::noop())
        .await
        .unwrap();
    let (tx, rx) = TypeConfig::oneshot();
    assert!(store
        .append(vec![entry(2, Request::TickTo(2))], IOFlushed::signal(tx))
        .await
        .is_err());
    assert!(rx.await.unwrap().is_err());
    assert_eq!(store.try_get_log_entries(..).await.unwrap().len(), 1);
    store
        .append(
            vec![entry(1, Request::TickTo(2)), entry(2, Request::TickTo(3))],
            IOFlushed::noop(),
        )
        .await
        .unwrap();
    store.truncate_after(Some(id(1))).await.unwrap();
    assert_eq!(
        store
            .try_get_log_entries(..)
            .await
            .unwrap()
            .last()
            .unwrap()
            .log_id,
        id(1)
    );
    store.purge(id(0)).await.unwrap();
    drop(store);
    let mut reopened = Store::open(path).unwrap();
    assert_eq!(reopened.try_get_log_entries(..).await.unwrap().len(), 1);
    assert_eq!(
        reopened.get_log_state().await.unwrap().last_purged_log_id,
        Some(id(0))
    );
}
#[tokio::test]
async fn apply_failure_never_publishes_an_advanced_index() {
    let dir = TempDir::new().unwrap();
    let mut store = Store::open(dir.path().join("replica.db")).unwrap();
    apply(&mut store, vec![entry(0, admit(1, 1, Command::Join))]).await;
    let before = store.local_world().await.unwrap();
    store.execute_for_test(|c|c.execute_batch("CREATE TRIGGER fail_apply BEFORE UPDATE ON meta WHEN NEW.key='state' BEGIN SELECT RAISE(ABORT,'injected'); END;")).await;
    assert!(store
        .apply(futures_util::stream::iter(vec![Ok((
            entry(1, Request::TickTo(10)),
            None
        ))]))
        .await
        .is_err());
    assert_eq!(store.applied_state().await.unwrap().0, Some(id(0)));
    assert_eq!(store.local_world().await.unwrap(), before);
}
#[test]
fn corrupt_and_foreign_databases_are_rejected() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("replica.db");
    drop(Store::open(&path).unwrap());
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute("UPDATE meta SET value=x'7b' WHERE key='state'", [])
        .unwrap();
    drop(c);
    assert!(Store::open(&path).is_err());
    let path = dir.path().join("foreign.db");
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("CREATE TABLE precious (data BLOB);")
        .unwrap();
    drop(c);
    assert!(Store::open(&path).is_err());
    let c = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='precious'",
            [],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        1
    );
}

/// Independent expected postcard layout for this explicitly version-bound alpha.
/// Every field, original intent and original decision is specified by the fixture.
fn expected_fixture_world() -> World {
    use std::collections::{BTreeMap, BTreeSet};
    #[derive(Serialize)]
    struct PlayerFixture {
        position: wrp_world::Point,
        materials: u8,
        last_move: Option<u64>,
    }
    #[derive(Serialize)]
    struct WorldFixture {
        revision: u64,
        tick: u64,
        players: BTreeMap<IdentityId, PlayerFixture>,
        harvested: BTreeSet<u8>,
        beacon: bool,
        operations: BTreeMap<(IdentityId, OperationId), (Intent, Decision)>,
    }
    let actor = IdentityId([1; 32]);
    let requests = [
        (1, Command::Join, 0, 1, 0),
        (2, Command::Move { x: 1, z: 0 }, 1, 2, 7),
    ];
    let operations = requests
        .into_iter()
        .map(|(op, command, expected_revision, revision, tick)| {
            let operation = OperationId([op; 16]);
            (
                (actor, operation),
                (
                    Intent {
                        actor,
                        operation,
                        expected_revision,
                        command,
                    },
                    Decision {
                        revision,
                        tick,
                        replayed: false,
                    },
                ),
            )
        })
        .collect();
    let fixture = WorldFixture {
        revision: 2,
        tick: 7,
        players: BTreeMap::from([(
            actor,
            PlayerFixture {
                position: wrp_world::Point { x: 250, z: 0 },
                materials: 0,
                last_move: Some(7),
            },
        )]),
        harvested: BTreeSet::new(),
        beacon: false,
        operations,
    };
    postcard::from_bytes(&postcard::to_stdvec(&fixture).unwrap()).unwrap()
}
impl openraft::testing::log::ApplicationStoreBuilder<TypeConfig, Store, Store, TempDir>
    for Builder
{
    type State = World;
    fn entries(&self) -> Vec<Entry> {
        vec![
            entry(0, admit(1, 1, Command::Join)),
            entry(1, Request::TickTo(7)),
            entry(2, admit(1, 2, Command::Move { x: 1, z: 0 })),
            entry(3, admit(1, 3, Command::Move { x: 1, z: 0 })),
            entry(4, admit(1, 1, Command::Join)),
            entry(5, admit(1, 1, Command::BuildBeacon)),
            entry(6, Request::TickTo(6)),
        ]
    }
    fn expected_responses(&self) -> Vec<Response> {
        vec![
            Response::Applied(Decision {
                revision: 1,
                tick: 0,
                replayed: false,
            }),
            Response::Tick(7),
            Response::Applied(Decision {
                revision: 2,
                tick: 7,
                replayed: false,
            }),
            Response::Rejected(wrp_world::Error::AlreadyMoved),
            Response::Applied(Decision {
                revision: 1,
                tick: 0,
                replayed: true,
            }),
            Response::Rejected(wrp_world::Error::Conflict),
            Response::Rejected(wrp_world::Error::InvariantViolation),
        ]
    }
    fn expected_state(&self) -> World {
        expected_fixture_world()
    }
    async fn read_state(&self, store: &mut Store) -> io::Result<World> {
        store.local_world().await
    }
}
#[test]
fn upstream_application_grouping_contracts_match_complete_world_and_every_response() {
    TypeConfig::run(async {
        openraft::testing::log::ApplicationSuite::test_all(&Builder)
            .await
            .unwrap();
    });
}
#[tokio::test]
async fn rejected_history_is_replicated_without_world_revision_and_apply_gaps_fail() {
    let dir = TempDir::new().unwrap();
    let mut store = Store::open(dir.path().join("replica.db")).unwrap();
    let gap = entry(1, admit(1, 1, Command::Join));
    assert!(store
        .apply(futures_util::stream::iter([Ok((gap, None))]))
        .await
        .is_err());
    assert_eq!(store.applied_state().await.unwrap().0, None);
    let entries = <Builder as openraft::testing::log::ApplicationStoreBuilder<
        TypeConfig,
        Store,
        Store,
        TempDir,
    >>::entries(&Builder);
    apply(&mut store, entries).await;
    assert_eq!(store.local_world().await.unwrap(), expected_fixture_world());
    assert_eq!(store.applied_state().await.unwrap().0, Some(id(6)));
    let gap = entry(8, Request::TickTo(9));
    assert!(store
        .apply(futures_util::stream::iter([Ok((gap, None))]))
        .await
        .is_err());
    assert_eq!(store.local_world().await.unwrap(), expected_fixture_world());
}

#[tokio::test]
async fn durable_context_rejects_foreign_cluster_member_and_unbound_history() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("replica.db");
    let mut store = Store::open(&path).unwrap();
    store.bind_member([1; 32], 1).await.unwrap();
    store.bind_member([1; 32], 1).await.unwrap();
    apply(&mut store, vec![entry(0, admit(1, 1, Command::Join))]).await;
    drop(store);
    let store = Store::open(&path).unwrap();
    assert!(store.bind_member([2; 32], 1).await.is_err());
    assert!(store.bind_member([1; 32], 2).await.is_err());
    store.bind_member([1; 32], 1).await.unwrap();
    assert_eq!(store.local_world().await.unwrap().revision(), 1);
    let mut unbound = Store::open(dir.path().join("unbound.db")).unwrap();
    apply(&mut unbound, vec![entry(0, Request::TickTo(1))]).await;
    assert!(unbound.bind_member([1; 32], 1).await.is_err());
}

#[tokio::test]
async fn semantically_valid_snapshot_must_preserve_every_accepted_operation() {
    let dir = TempDir::new().unwrap();
    let mut store = Store::open(dir.path().join("replica.db")).unwrap();
    apply(&mut store, vec![entry(0, admit(1, 1, Command::Join))]).await;
    let before = store.local_world().await.unwrap();
    let mut fork = World::default();
    fork.admit(IdentityId([1; 32]), OperationId([9; 16]), Command::Join)
        .unwrap();
    fork.advance_to_tick(1).unwrap();
    fork.admit(IdentityId([2; 32]), OperationId([1; 16]), Command::Join)
        .unwrap();
    fork.validate().unwrap();
    let state = State {
        last: Some(id(3)),
        membership: Membership::default(),
        world: postcard::to_stdvec(&fork).unwrap(),
    };
    assert!(store
        .install_snapshot(&state.meta(), encode(&state).unwrap())
        .await
        .is_err());
    assert_eq!(store.local_world().await.unwrap(), before);
}

#[tokio::test]
async fn static_policy_is_durable_immutable_and_requires_a_fresh_bound_member() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policy.db");
    let mut store = Store::open(&path).unwrap();
    assert!(store.bind_policy([8; 32]).await.is_err());
    store.bind_member([7; 32], 1).await.unwrap();
    store.bind_policy([8; 32]).await.unwrap();
    store.bind_policy([8; 32]).await.unwrap();
    assert!(store.bind_policy([9; 32]).await.is_err());
    store.save_vote(&Vote::new_committed(1, 1)).await.unwrap();
    apply(&mut store, vec![entry(0, admit(1, 1, Command::Join))]).await;
    drop(store);
    let store = Store::open(&path).unwrap();
    store.bind_member([7; 32], 1).await.unwrap();
    store.bind_policy([8; 32]).await.unwrap();
    assert!(store.bind_policy([9; 32]).await.is_err());
    assert_eq!(store.local_world().await.unwrap().revision(), 1);
    drop(store);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute("DELETE FROM meta WHERE key='policy'", [])
        .unwrap();
    drop(c);
    let store = Store::open(&path).unwrap();
    assert!(store.bind_policy([8; 32]).await.is_err());
    assert_eq!(store.local_world().await.unwrap().revision(), 1);
}
#[tokio::test]
async fn policy_binding_rejects_unbound_votes_and_rolls_back_failed_commits() {
    let dir = TempDir::new().unwrap();
    let mut store = Store::open(dir.path().join("vote.db")).unwrap();
    store.bind_member([7; 32], 1).await.unwrap();
    store.save_vote(&Vote::new(1, 1)).await.unwrap();
    assert!(store.bind_policy([8; 32]).await.is_err());
    let store = Store::open(dir.path().join("fresh.db")).unwrap();
    store.bind_member([7; 32], 1).await.unwrap();
    store.execute_for_test(|c| c.execute_batch("CREATE TRIGGER reject_policy BEFORE INSERT ON meta WHEN NEW.key='policy' BEGIN SELECT RAISE(ABORT,'injected'); END;")).await;
    assert!(store.bind_policy([8; 32]).await.is_err());
    store
        .execute_for_test(|c| c.execute_batch("DROP TRIGGER reject_policy;"))
        .await;
    // The failed attempted binding must not freeze that uncommitted policy.
    store.bind_policy([9; 32]).await.unwrap();
    assert!(store.bind_policy([8; 32]).await.is_err());
}
