use crate::application::{Application, WorldApplication};
use crate::*;
use std::marker::PhantomData;
type AppEntry<A> = openraft::type_config::alias::EntryOf<ApplicationConfig<A>>;
use futures_util::{Stream, StreamExt};
use openraft::storage::{EntryResponder, IOFlushed, LogState, RaftLogStorage, RaftStateMachine};
use openraft::{OptionalSend, RaftLogReader, RaftSnapshotBuilder};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use std::{
    fmt::Debug,
    ops::RangeBounds,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const VERSION: i64 = 1;
const MAX_RECORD: usize = 8 * 1024 * 1024;
const MAX_LOGS: i64 = 65_536;
const MAX_LOG_BYTES: i64 = 64 * 1024 * 1024;

/// All clones share one connection and serialized SQLite transactions.
/// SQLite calls run on the blocking pool and FULL/WAL commits precede replies.
#[derive(Clone)]
pub struct ApplicationStore<A: Application>(Arc<Mutex<Connection>>, PhantomData<A>);
pub type Store = ApplicationStore<WorldApplication>;
impl<A: Application> ApplicationStore<A> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut c = Connection::open(path).map_err(io_error)?;
        c.busy_timeout(Duration::from_secs(5)).map_err(io_error)?;
        c.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .map_err(io_error)?;
        c.pragma_update(None, "synchronous", "FULL")
            .map_err(io_error)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(io_error)?;
        let app: i64 = tx
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .map_err(io_error)?;
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(io_error)?;
        let tables: i64 = tx.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |r| r.get(0)).map_err(io_error)?;
        if app == 0 && version == 0 && tables == 0 {
            tx.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE logs (idx INTEGER PRIMARY KEY CHECK(idx>=0), value BLOB NOT NULL);").map_err(io_error)?;
            put(&tx, "state", &State::empty_for::<A>()?)?;
            tx.pragma_update(None, "application_id", A::DATABASE_ID)
                .map_err(io_error)?;
            tx.pragma_update(None, "user_version", VERSION)
                .map_err(io_error)?;
        } else if app != A::DATABASE_ID || version != VERSION || tables != 2 {
            return Err(invalid("unsupported replica database"));
        }
        let state: State = get(&tx, "state")?.ok_or_else(|| invalid("missing applied state"))?;
        state.validate_for::<A>()?;
        if let Some((meta, bytes)) = get::<(Meta, Vec<u8>)>(&tx, "snapshot")? {
            let snapshot: State = decode(&bytes)?;
            snapshot.validate_for::<A>()?;
            if snapshot.meta() != meta {
                return Err(invalid("snapshot metadata mismatch"));
            }
        }
        read_all::<A>(&tx)?;
        let _: Option<Vote> = get(&tx, "vote")?;
        let _: Option<[u8; 32]> = get(&tx, "policy")?;
        tx.commit().map_err(io_error)?;
        let mode: String = c
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(io_error)?;
        if mode != "wal" {
            return Err(invalid("WAL unavailable"));
        }
        Ok(Self(Arc::new(Mutex::new(c)), PhantomData))
    }
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let inner = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = inner.lock().map_err(io_error)?;
            f(&mut c)
        })
        .await
        .map_err(io_error)?
    }
    /// Bind a pristine database once, then require the same cluster and member.
    /// Existing unbound history is rejected and requires an explicit migration.
    pub async fn bind_member(&self, cluster: [u8; 32], member: u64) -> io::Result<()> {
        if member == 0 {
            return Err(invalid("zero replica member"));
        }
        self.run(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            let expected = (cluster, member);
            if let Some(existing) = get::<([u8; 32], u64)>(&tx, "context")? {
                if existing != expected {
                    return Err(invalid("replica cluster/member mismatch"));
                }
            } else {
                let state: State = get(&tx, "state")?.ok_or_else(|| invalid("missing state"))?;
                let count: i64 = tx
                    .query_row("SELECT count(*) FROM logs", [], |r| r.get(0))
                    .map_err(io_error)?;
                if state.last.is_some()
                    || get::<Vote>(&tx, "vote")?.is_some()
                    || get::<LogId>(&tx, "purged")?.is_some()
                    || get::<(Meta, Vec<u8>)>(&tx, "snapshot")?.is_some()
                    || count != 0
                {
                    return Err(invalid("cannot bind existing unbound replica history"));
                }
                put(&tx, "context", &expected)?;
            }
            tx.commit().map_err(io_error)
        })
        .await
    }
    /// Freeze this alpha's static authorization enrollment before Raft starts.
    /// No implicit adoption of existing unbound history or policy mutation.
    pub async fn bind_policy(&self, policy: [u8; 32]) -> io::Result<()> {
        self.run(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            if get::<([u8; 32], u64)>(&tx, "context")?.is_none() {
                return Err(invalid("bind replica member before policy"));
            }
            if let Some(existing) = get::<[u8; 32]>(&tx, "policy")? {
                if existing != policy {
                    return Err(invalid("static replica authorization policy changed"));
                }
            } else {
                let state: State = get(&tx, "state")?.ok_or_else(|| invalid("missing state"))?;
                let count: i64 = tx
                    .query_row("SELECT count(*) FROM logs", [], |r| r.get(0))
                    .map_err(io_error)?;
                if state.last.is_some()
                    || count != 0
                    || get::<Vote>(&tx, "vote")?.is_some()
                    || get::<LogId>(&tx, "purged")?.is_some()
                    || get::<(Meta, Vec<u8>)>(&tx, "snapshot")?.is_some()
                {
                    return Err(invalid(
                        "cannot bind policy to existing unbound replica history",
                    ));
                }
                put(&tx, "policy", &policy)?;
            }
            tx.commit().map_err(io_error)
        })
        .await
    }
    /// Local projection only. A service must obtain a Raft read barrier first.
    pub async fn local_state(&self) -> io::Result<A::State> {
        self.run(|c| {
            get::<State>(c, "state")?
                .ok_or_else(|| invalid("missing state"))?
                .validate_for::<A>()
        })
        .await
    }
}
fn put<T: Serialize>(c: &Connection, key: &str, value: &T) -> io::Result<()> {
    let bytes = encode(value)?;
    if bytes.len() > MAX_RECORD {
        return Err(invalid("record budget exceeded"));
    }
    c.execute(
        "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        rusqlite::params![key, bytes],
    )
    .map_err(io_error)?;
    Ok(())
}
fn get<T: serde::de::DeserializeOwned>(c: &Connection, key: &str) -> io::Result<Option<T>> {
    let size: Option<(String, i64)> = c
        .query_row(
            "SELECT typeof(value),length(value) FROM meta WHERE key=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(io_error)?;
    let Some((kind, len)) = size else {
        return Ok(None);
    };
    if kind != "blob" || len < 0 || len > MAX_RECORD as i64 {
        return Err(invalid("invalid metadata envelope"));
    }
    let bytes: Vec<u8> = c
        .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .map_err(io_error)?;
    Ok(Some(decode(&bytes)?))
}
fn sql_index(index: u64) -> io::Result<i64> {
    i64::try_from(index).map_err(invalid)
}
fn read_all<A: Application>(c: &Connection) -> io::Result<Vec<AppEntry<A>>> {
    let (count, size): (i64, i64) = c
        .query_row(
            "SELECT count(*),coalesce(sum(length(value)),0) FROM logs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(io_error)?;
    if count > MAX_LOGS || size > MAX_LOG_BYTES {
        return Err(invalid("log budget exceeded"));
    }
    let purged: Option<LogId> = get(c, "purged")?;
    let mut stmt = c
        .prepare("SELECT idx, typeof(value),length(value),value FROM logs ORDER BY idx")
        .map_err(io_error)?;
    let mut rows = stmt.query([]).map_err(io_error)?;
    let mut result: Vec<AppEntry<A>> = Vec::new();
    while let Some(row) = rows.next().map_err(io_error)? {
        let idx: i64 = row.get(0).map_err(io_error)?;
        let kind: String = row.get(1).map_err(io_error)?;
        let len: i64 = row.get(2).map_err(io_error)?;
        if idx < 0 || kind != "blob" || len < 0 || len > MAX_RECORD as i64 {
            return Err(invalid("invalid log envelope"));
        }
        let entry: AppEntry<A> = decode(&row.get::<_, Vec<u8>>(3).map_err(io_error)?)?;
        if entry.log_id.index != idx as u64 || purged.is_some_and(|p| entry.log_id.index <= p.index)
        {
            return Err(invalid("log index mismatch"));
        }
        if let Some(previous) = result.last() {
            if previous.log_id.index.checked_add(1) != Some(entry.log_id.index) {
                return Err(invalid("log gap"));
            }
        } else if purged.is_some_and(|p| p.index.checked_add(1) != Some(entry.log_id.index)) {
            return Err(invalid("gap after purge"));
        }
        result.push(entry);
    }
    Ok(result)
}
impl<A: Application> RaftLogReader<ApplicationConfig<A>> for ApplicationStore<A> {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> io::Result<Vec<AppEntry<A>>> {
        let start = range.start_bound().cloned();
        let end = range.end_bound().cloned();
        self.run(move |c| {
            Ok(read_all::<A>(c)?
                .into_iter()
                .filter(|e| (start, end).contains(&e.log_id.index))
                .collect())
        })
        .await
    }
    async fn read_vote(&mut self) -> io::Result<Option<Vote>> {
        self.run(|c| get(c, "vote")).await
    }
}
impl<A: Application> RaftLogStorage<ApplicationConfig<A>> for ApplicationStore<A> {
    type LogReader = Self;
    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }
    async fn get_log_state(&mut self) -> io::Result<LogState<ApplicationConfig<A>>> {
        self.run(|c| {
            let purged = get(c, "purged")?;
            let entries = read_all::<A>(c)?;
            Ok(LogState {
                last_purged_log_id: purged,
                last_log_id: entries.last().map(|e| e.log_id).or(purged),
            })
        })
        .await
    }
    async fn save_vote(&mut self, vote: &Vote) -> io::Result<()> {
        let vote = *vote;
        self.run(move |c| put(c, "vote", &vote)).await
    }
    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<ApplicationConfig<A>>,
    ) -> io::Result<()>
    where
        I: IntoIterator<Item = AppEntry<A>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let entries: Vec<AppEntry<A>> = entries.into_iter().collect();
        let result = self.run(move |c| {
            let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(io_error)?;
            for entry in entries {
                let bytes=encode(&entry)?;
                if bytes.len()>MAX_RECORD { return Err(invalid("log record budget")); }
                tx.execute("INSERT INTO logs VALUES (?1,?2) ON CONFLICT(idx) DO UPDATE SET value=excluded.value",rusqlite::params![sql_index(entry.log_id.index)?,bytes]).map_err(io_error)?;
            }
            read_all::<A>(&tx)?;
            tx.commit().map_err(io_error)
        }).await;
        callback.io_completed(result.as_ref().map(|_| ()).map_err(io_error));
        result
    }
    async fn truncate_after(&mut self, last: Option<LogId>) -> io::Result<()> {
        self.run(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            if let Some(id) = last {
                tx.execute("DELETE FROM logs WHERE idx>?1", [sql_index(id.index)?])
                    .map_err(io_error)?;
            } else {
                tx.execute("DELETE FROM logs", []).map_err(io_error)?;
            }
            read_all::<A>(&tx)?;
            tx.commit().map_err(io_error)
        })
        .await
    }
    async fn purge(&mut self, id: LogId) -> io::Result<()> {
        self.run(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            if get::<LogId>(&tx, "purged")?.is_some_and(|old| old.index > id.index) {
                return Err(invalid("purge regression"));
            }
            tx.execute("DELETE FROM logs WHERE idx<=?1", [sql_index(id.index)?])
                .map_err(io_error)?;
            put(&tx, "purged", &id)?;
            read_all::<A>(&tx)?;
            tx.commit().map_err(io_error)
        })
        .await
    }
}
impl<A: Application> RaftSnapshotBuilder<ApplicationConfig<A>> for ApplicationStore<A> {
    type SnapshotData = Vec<u8>;
    async fn build_snapshot(&mut self) -> io::Result<Snapshot> {
        self.run(|c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            let state: State = get(&tx, "state")?.ok_or_else(|| invalid("missing state"))?;
            state.validate_for::<A>()?;
            let meta = state.meta();
            let bytes = encode(&state)?;
            put(&tx, "snapshot", &(meta.clone(), bytes.clone()))?;
            tx.commit().map_err(io_error)?;
            Ok(Snapshot {
                meta,
                snapshot: bytes,
            })
        })
        .await
    }
}
impl<A: Application> RaftStateMachine<ApplicationConfig<A>> for ApplicationStore<A> {
    type SnapshotData = Vec<u8>;
    type SnapshotBuilder = Self;
    async fn applied_state(&mut self) -> io::Result<(Option<LogId>, Membership)> {
        self.run(|c| {
            let s: State = get(c, "state")?.ok_or_else(|| invalid("missing state"))?;
            Ok((s.last, s.membership))
        })
        .await
    }
    async fn apply<Strm>(&mut self, mut entries: Strm) -> io::Result<()>
    where
        Strm:
            Stream<Item = io::Result<EntryResponder<ApplicationConfig<A>>>> + Unpin + OptionalSend,
    {
        // Each entry commits metadata and effects together. Responses follow FULL commit.
        while let Some(item) = entries.next().await {
            let (entry, responder) = item?;
            let response = self
                .run(move |c| {
                    let tx = c
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(io_error)?;
                    let mut s: State =
                        get(&tx, "state")?.ok_or_else(|| invalid("missing state"))?;
                    // OpenRaft supplies the committed range. The storage trait also
                    // permits metadata-only synthetic states in its conformance suite.
                    // Log readers enforce continuity. Never reapply an applied index.
                    if s.last.is_some_and(|id| id.index >= entry.log_id.index) {
                        return Err(invalid("apply index regression"));
                    }
                    if matches!(&entry.payload, openraft::EntryPayload::Normal(_))
                        && s.last.map_or(entry.log_id.index != 0, |id| {
                            id.index.checked_add(1) != Some(entry.log_id.index)
                        })
                    {
                        return Err(invalid("nonconsecutive application command"));
                    }
                    let mut world = s.validate_for::<A>()?;
                    let response = match entry.payload {
                        openraft::EntryPayload::Blank => A::noop(),
                        openraft::EntryPayload::Membership(m) => {
                            s.membership = Membership::new(Some(entry.log_id), m);
                            A::noop()
                        }
                        openraft::EntryPayload::Normal(request) => A::apply(&mut world, request),
                    };
                    s.last = Some(entry.log_id);
                    s.world = A::encode(&world)?;
                    put(&tx, "state", &s)?;
                    tx.commit().map_err(io_error)?;
                    Ok(response)
                })
                .await?;
            if let Some(responder) = responder {
                responder.send(response);
            }
        }
        Ok(())
    }
    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }
    async fn install_snapshot(&mut self, meta: &Meta, bytes: Vec<u8>) -> io::Result<()> {
        if bytes.len() > MAX_RECORD {
            return Err(invalid("snapshot budget"));
        }
        let meta = meta.clone();
        self.run(move |c| {
            let s: State = decode(&bytes)?;
            let incoming_world = s.validate_for::<A>()?;
            if s.meta() != meta {
                return Err(invalid("snapshot metadata mismatch"));
            }
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(io_error)?;
            let old: State = get(&tx, "state")?.ok_or_else(|| invalid("missing state"))?;
            if old
                .last
                .is_some_and(|old| s.last.is_none_or(|new| new.index < old.index))
            {
                return Err(invalid("snapshot regression"));
            }
            let old_world = old.validate_for::<A>()?;
            if !A::extends_history(&incoming_world, &old_world) {
                return Err(invalid("snapshot discarded accepted history"));
            }
            if old.last.map(|l| l.index) == s.last.map(|l| l.index) && old != s {
                return Err(invalid("snapshot conflicts with applied state"));
            }
            put(&tx, "state", &s)?;
            put(&tx, "snapshot", &(meta, bytes))?;
            tx.commit().map_err(io_error)
        })
        .await
    }
    async fn get_current_snapshot(&mut self) -> io::Result<Option<Snapshot>> {
        self.run(|c| {
            Ok(get::<(Meta, Vec<u8>)>(c, "snapshot")?
                .map(|(meta, snapshot)| Snapshot { meta, snapshot }))
        })
        .await
    }
}

#[cfg(test)]
impl<A: Application> ApplicationStore<A> {
    pub(crate) async fn execute_for_test(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<()> + Send + 'static,
    ) {
        self.run(|c| f(c).map_err(io_error)).await.unwrap();
    }
}

impl Store {
    /// Local projection only. The host must obtain a fresh quorum read barrier.
    pub async fn local_world(&self) -> io::Result<World> {
        self.local_state().await
    }
}
