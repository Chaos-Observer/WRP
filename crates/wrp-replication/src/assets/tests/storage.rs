//! Actual SQLite/OpenRaft trait tests, independent of a user-facing service.
use super::*;
use crate::{store::ApplicationStore, ApplicationConfig, LogId};
use openraft::storage::{IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::testing::log::{StoreBuilder, Suite};
use openraft::type_config::TypeConfigExt;
use openraft::vote::RaftLeaderId;
use openraft::RaftSnapshotBuilder;
use tempfile::TempDir;
type Config = ApplicationConfig<Assets>;
type Store = ApplicationStore<Assets>;
type Entry = openraft::type_config::alias::EntryOf<Config>;
struct Builder;
impl StoreBuilder<Config, Store, Store, TempDir> for Builder {
    async fn build(&self) -> Result<(TempDir, Store, Store), openraft::StorageError<Config>> {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path().join("assets.db")).unwrap();
        Ok((dir, store.clone(), store))
    }
}
#[test]
fn asset_upstream_storage_contracts() {
    Config::run(async {
        Suite::test_all(Builder).await.unwrap();
    });
}
fn id(index: u64) -> LogId {
    LogId::new(
        openraft::type_config::alias::CommittedLeaderIdOf::<Config>::new(1, 1),
        index,
    )
}
async fn apply(store: &mut Store, index: u64, request: Proposal) {
    let entry = Entry {
        log_id: id(index),
        payload: openraft::EntryPayload::Normal(request),
    };
    store
        .append(vec![entry.clone()], IOFlushed::noop())
        .await
        .unwrap();
    store
        .apply(futures_util::stream::iter(vec![Ok((entry, None))]))
        .await
        .unwrap();
}
#[tokio::test]
async fn asset_snapshot_reopen_rejects_rollback_and_cross_application_reinterpretation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("assets.db");
    let mut source = Store::open(&path).unwrap();
    apply(
        &mut source,
        0,
        Proposal::Initialize {
            issuers: vec![actor(1)],
        },
    )
    .await;
    apply(&mut source, 1, issue(1, 0, 10)).await;
    let previous = source.local_state().await.unwrap();
    let old = source.build_snapshot().await.unwrap();
    let target_path = dir.path().join("target.db");
    let mut target = Store::open(&target_path).unwrap();
    target
        .install_snapshot(&old.meta, old.snapshot.clone())
        .await
        .unwrap();
    assert_eq!(target.local_state().await.unwrap(), previous);
    let transfer = submit(
        2,
        2,
        1,
        Command::Transfer {
            item: item(),
            from: actor(2),
            to: actor(3),
            quantity: 6,
        },
    );
    apply(&mut target, 2, transfer.clone()).await;
    let expected = target.local_state().await.unwrap();
    assert_eq!(expected.total_supply(&item()).unwrap(), 10);
    assert_eq!(expected.position(&item(), actor(2)).available, 4);
    assert_eq!(expected.position(&item(), actor(3)).available, 6);
    let current = target.build_snapshot().await.unwrap();
    assert!(target
        .install_snapshot(&old.meta, old.snapshot.clone())
        .await
        .is_err());
    assert_eq!(target.local_state().await.unwrap(), expected);
    // A newer Raft index cannot disguise an alternative authorized history.
    let mut fork = previous.clone();
    assert!(matches!(
        Assets::apply(
            &mut fork,
            submit(
                2,
                2,
                1,
                Command::Transfer {
                    item: item(),
                    from: actor(2),
                    to: actor(4),
                    quantity: 6,
                }
            )
        ),
        Reply::Applied(_)
    ));
    let mut forged: crate::State = crate::decode(&current.snapshot).unwrap();
    forged.last = Some(id(9));
    forged.world = Assets::encode(&fork).unwrap();
    assert!(target
        .install_snapshot(&forged.meta(), crate::encode(&forged).unwrap())
        .await
        .is_err());
    assert_eq!(target.local_state().await.unwrap(), expected);
    drop(target);
    assert!(ApplicationStore::<WorldApplication>::open(&target_path).is_err());
    assert!(ApplicationStore::<SocialApplication>::open(&target_path).is_err());
    assert!(ApplicationStore::<crate::alpine::Alpine>::open(&target_path).is_err());
    let mut reopened = Store::open(&target_path).unwrap();
    assert_eq!(reopened.local_state().await.unwrap(), expected);
    assert!(reopened
        .local_state()
        .await
        .unwrap()
        .lookup(actor(3), key(2))
        .is_none());
    apply(&mut reopened, 3, transfer).await;
    assert_eq!(reopened.local_state().await.unwrap(), expected);
    let mut world =
        ApplicationStore::<WorldApplication>::open(dir.path().join("world.db")).unwrap();
    assert!(world
        .install_snapshot(&current.meta, current.snapshot)
        .await
        .is_err());
    let world_snapshot = world.build_snapshot().await.unwrap();
    assert!(reopened
        .install_snapshot(&world_snapshot.meta, world_snapshot.snapshot)
        .await
        .is_err());
    assert_eq!(reopened.local_state().await.unwrap(), expected);
}
