//! Local durable social consent and opaque-envelope decisions.
//! Hosts authenticate actors before this adapter. No encryption, federation,
//! replication or external rollback protection is provided. The bounded history
//! is replayed for each transaction and has no retention or compaction policy.
use rusqlite::{Connection, TransactionBehavior};
use std::{fmt, path::Path, time::Duration};
use wrp_social::{Decision, Error as SocialError, Intent, SocialState, MAX_OPERATIONS};

const APPLICATION_ID: i64 = 0x57525331;
const SCHEMA_VERSION: i64 = 2;
const MAX_RECORD_BYTES: usize = 270336;
const MAX_HISTORY_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug)]
pub enum JournalError {
    Storage(rusqlite::Error),
    Encoding(serde_json::Error),
    Rejected(SocialError),
    InvalidHistory,
    UnsupportedSchema,
}
impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never include serialized envelopes or private message bytes.
        match self {
            Self::Storage(_) => f.write_str("social journal storage error"),
            Self::Encoding(_) => f.write_str("social journal encoding error"),
            Self::Rejected(error) => write!(f, "social operation rejected ({error:?})"),
            Self::InvalidHistory => f.write_str("invalid social journal history"),
            Self::UnsupportedSchema => f.write_str("unsupported social journal schema"),
        }
    }
}
impl std::error::Error for JournalError {}
impl From<rusqlite::Error> for JournalError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}
impl From<serde_json::Error> for JournalError {
    fn from(value: serde_json::Error) -> Self {
        Self::Encoding(value)
    }
}
impl From<SocialError> for JournalError {
    fn from(value: SocialError) -> Self {
        Self::Rejected(value)
    }
}

pub struct SocialJournal {
    connection: Connection,
}
impl SocialJournal {
    /// Keep the operator-selected database path private. Opening this database
    /// grants no WRP identity or authority. The SQL format is local schema 2. Older schemas are preserved and rejected.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let app: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let tables: i64 = tx.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |row| row.get(0))?;
            if version == 0 && app == 0 && tables == 0 {
                tx.execute_batch("CREATE TABLE decisions (revision INTEGER PRIMARY KEY CHECK(revision > 0), intent TEXT NOT NULL, decision TEXT NOT NULL); CREATE TABLE service_domain (singleton INTEGER PRIMARY KEY CHECK(singleton=1), domain BLOB NOT NULL CHECK(length(domain)=32));")?;
                tx.pragma_update(None, "application_id", APPLICATION_ID)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            } else if version != SCHEMA_VERSION || app != APPLICATION_ID || tables != 2 {
                return Err(JournalError::UnsupportedSchema);
            }
            validate_schema(&tx)?;
            replay(&tx)?;
            tx.commit()?;
        }
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(JournalError::InvalidHistory);
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { connection })
    }
    /// Bind only a fresh unbound journal, or reopen its existing domain.
    /// A service must not reinterpret another domain's accepted history.
    pub fn bind_domain(&mut self, domain: [u8; 32]) -> Result<(), JournalError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = replay(&tx)?;
        match service_domain(&tx)? {
            Some(current) if current == domain => {}
            Some(_) => return Err(JournalError::InvalidHistory),
            None if state.revision() == 0 => {
                tx.execute(
                    "INSERT INTO service_domain VALUES (1,?1)",
                    [domain.as_slice()],
                )?;
                if service_domain(&tx)? != Some(domain) {
                    return Err(JournalError::InvalidHistory);
                }
            }
            None => return Err(JournalError::InvalidHistory),
        }
        tx.commit()?;
        Ok(())
    }
    pub fn snapshot(&mut self) -> Result<SocialState, JournalError> {
        let tx = self.connection.transaction()?;
        let state = replay(&tx)?;
        tx.commit()?;
        Ok(state)
    }
    /// Export a bounded checkpoint only after the journal's durable domain has
    /// been read from SQLite. The caller supplies the separately authenticated
    /// static policy. This does not sign or publish the checkpoint.
    pub fn checkpoint_bound(&mut self, policy: [u8; 32]) -> Result<Vec<u8>, JournalError> {
        let tx = self.connection.transaction()?;
        let state = replay(&tx)?;
        let domain = service_domain(&tx)?.ok_or(JournalError::InvalidHistory)?;
        tx.commit()?;
        state
            .encode_checkpoint_bound(domain, policy)
            .map_err(|_| JournalError::InvalidHistory)
    }
    /// The caller derives `actor` from authenticated identity. This response
    /// contains mailbox-relative positions and no global revision or offset.
    pub fn read_mailbox(
        &mut self,
        actor: wrp_social::IdentityId,
        scope: wrp_social::MailboxScope,
        cursor: Option<&wrp_social::MailboxCursor>,
        limit: usize,
    ) -> Result<wrp_social::MailboxPage, JournalError> {
        Ok(self.snapshot()?.read_mailbox(actor, scope, cursor, limit)?)
    }
    /// Persist intent and decision atomically under a SQLite writer reservation.
    /// Never automatically rekey or rebuild an operation after an unknown result.
    pub fn apply(&mut self, intent: Intent) -> Result<Decision, JournalError> {
        self.transact(move |state| state.apply(intent))
    }
    /// Derive actor from the authenticated session before calling. The exact
    /// command is immutable under its actor-scoped key, across unrelated writes.
    pub fn submit(
        &mut self,
        actor: wrp_social::IdentityId,
        operation: wrp_core::OperationId,
        command: wrp_social::Command,
    ) -> Result<Decision, JournalError> {
        self.transact(move |state| state.submit(actor, operation, command))
    }
    fn transact(
        &mut self,
        apply: impl FnOnce(&mut SocialState) -> Result<Decision, SocialError>,
    ) -> Result<Decision, JournalError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = replay(&tx)?;
        let before_revision = state.revision();
        let decision = apply(&mut state)?;
        if !decision.replayed {
            // Retrieve the actual accepted intent, including the revision
            // chosen inside this same writer transaction.
            let intent = state
                .accepted_intent(decision.revision)
                .ok_or(JournalError::InvalidHistory)?;
            if decision.revision != before_revision + 1 {
                return Err(JournalError::InvalidHistory);
            }
            let intent = serde_json::to_string(&intent)?;
            let encoded_decision = serde_json::to_string(&decision)?;
            if intent.len() > MAX_RECORD_BYTES || encoded_decision.len() > MAX_RECORD_BYTES {
                return Err(JournalError::InvalidHistory);
            }
            tx.execute(
                "INSERT INTO decisions VALUES (?1,?2,?3)",
                rusqlite::params![
                    i64::try_from(decision.revision).map_err(|_| JournalError::InvalidHistory)?,
                    intent,
                    encoded_decision
                ],
            )?;
            // Also validate the stored result and aggregate storage budget before
            // committing. A trigger cannot silently rewrite an accepted record.
            if replay(&tx)? != state {
                return Err(JournalError::InvalidHistory);
            }
        }
        tx.commit()?;
        Ok(decision)
    }
}
fn validate_schema(connection: &Connection) -> Result<(), JournalError> {
    let domain_columns: Vec<(String, String, i64, i64)> = connection
        .prepare("PRAGMA table_info(service_domain)")?
        .query_map([], |row| {
            Ok((row.get(1)?, row.get(2)?, row.get(3)?, row.get(5)?))
        })?
        .collect::<Result<_, _>>()?;
    if domain_columns
        != vec![
            ("singleton".into(), "INTEGER".into(), 0, 1),
            ("domain".into(), "BLOB".into(), 1, 0),
        ]
    {
        return Err(JournalError::UnsupportedSchema);
    }

    let mut statement = connection.prepare("PRAGMA table_info(decisions)")?;
    let columns: Vec<(String, String, i64, i64)> = statement
        .query_map([], |row| {
            Ok((row.get(1)?, row.get(2)?, row.get(3)?, row.get(5)?))
        })?
        .collect::<Result<_, _>>()?;
    if columns
        != vec![
            ("revision".into(), "INTEGER".into(), 0, 1),
            ("intent".into(), "TEXT".into(), 1, 0),
            ("decision".into(), "TEXT".into(), 1, 0),
        ]
    {
        return Err(JournalError::UnsupportedSchema);
    }
    Ok(())
}
fn service_domain(connection: &Connection) -> Result<Option<[u8; 32]>, JournalError> {
    let invalid:bool=connection.query_row("SELECT count(*) > 1 OR coalesce(sum(CASE WHEN singleton != 1 OR typeof(domain) != 'blob' OR length(domain) != 32 THEN 1 ELSE 0 END),0) > 0 FROM service_domain",[],|r|r.get(0))?;
    if invalid {
        return Err(JournalError::InvalidHistory);
    }
    let mut statement = connection.prepare("SELECT domain FROM service_domain")?;
    let mut rows = statement.query([])?;
    match rows.next()? {
        Some(row) => Ok(Some(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| JournalError::InvalidHistory)?,
        )),
        None => Ok(None),
    }
}
fn replay(connection: &Connection) -> Result<SocialState, JournalError> {
    service_domain(connection)?;
    let count: i64 =
        connection.query_row("SELECT count(*) FROM decisions", [], |row| row.get(0))?;
    if !(0..=MAX_OPERATIONS as i64).contains(&count) {
        return Err(JournalError::InvalidHistory);
    }
    let invalid: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM decisions WHERE typeof(revision) != 'integer' OR typeof(intent) != 'text' OR typeof(decision) != 'text' OR length(CAST(intent AS BLOB)) > ?1 OR length(CAST(decision AS BLOB)) > ?1)", [MAX_RECORD_BYTES as i64], |row| row.get(0))?;
    let total: i64 = connection.query_row("SELECT coalesce(sum(length(CAST(intent AS BLOB)) + length(CAST(decision AS BLOB))),0) FROM decisions", [], |row| row.get(0))?;
    if invalid || !(0..=MAX_HISTORY_BYTES as i64).contains(&total) {
        return Err(JournalError::InvalidHistory);
    }
    let mut state = SocialState::default();
    let mut statement =
        connection.prepare("SELECT revision,intent,decision FROM decisions ORDER BY revision")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let revision: u64 =
            u64::try_from(row.get::<_, i64>(0)?).map_err(|_| JournalError::InvalidHistory)?;
        if revision != state.revision() + 1 {
            return Err(JournalError::InvalidHistory);
        }
        let intent: Intent = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let stored: Decision = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let computed = state
            .apply(intent)
            .map_err(|_| JournalError::InvalidHistory)?;
        if computed != stored || computed.revision != revision || computed.replayed {
            return Err(JournalError::InvalidHistory);
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests;
