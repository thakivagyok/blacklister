//! SQLite backend of the blacklister storage traits.
//!
//! `STRICT` tables, `UUIDv7` ids as text, RFC 3339 UTC timestamps as fixed-width text, JSON as
//! text, and IP addresses as `family` plus 16-byte big-endian `net_start`/`net_end` BLOBs so
//! that range lookups use an index. Connections are opened with WAL, `busy_timeout`,
//! `foreign_keys = ON` and `synchronous = NORMAL`.
//!
//! SQLite allows one writer at a time. [`SqliteStore`] therefore keeps two pools: a writer pool
//! with a single connection, through which every write transaction runs (`BEGIN IMMEDIATE`,
//! so a transaction takes the write lock up front instead of failing on upgrade), and a reader
//! pool for queries, which WAL lets run alongside the writer. Deployments are single-instance;
//! outbox claiming uses `UPDATE ... RETURNING` under the leader lease, and `busy_timeout`
//! covers a second process (such as `blacklister db backup`) on the same file.
//!
//! Queries are checked at compile time against `SQLITE_DATABASE_URL` (see `sqlx.toml`); offline
//! metadata lives in `.sqlx/`. The crate passes the shared contract suite
//! (`blacklister_core::storage_contract_tests!`).

mod catalog;
mod codec;
mod maintenance;
mod outbox;
mod scans;

use std::{str::FromStr, time::Duration};

use blacklister_core::storage::StoreError;
use sqlx::{
    Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use self::codec::db;
pub use self::maintenance::{MigrationBackup, prune_migration_backups};

/// Connection settings of a [`SqliteStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteOptions {
    /// Connections of the reader pool. Writes always use one dedicated connection.
    pub max_readers: u32,
    /// How long a statement waits for a lock held by another connection or process before it
    /// fails with "database is locked".
    pub busy_timeout: Duration,
    /// How long a caller waits for a free pool connection.
    pub acquire_timeout: Duration,
    /// Create the database file if it does not exist.
    pub create_if_missing: bool,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            max_readers: 4,
            busy_timeout: Duration::from_secs(5),
            acquire_timeout: Duration::from_secs(30),
            create_if_missing: true,
        }
    }
}

/// The SQLite implementation of [`blacklister_core::storage::Store`].
///
/// Cheap to clone: it wraps two connection pools.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    /// One connection; every write transaction runs here.
    writer: SqlitePool,
    /// Read-only use; the same pool as `writer` for in-memory databases.
    reader: SqlitePool,
}

impl SqliteStore {
    /// Opens the database at `url` (for example `sqlite:///data/blacklister.db` or
    /// `sqlite::memory:`) with the documented connection settings.
    ///
    /// [`StoreError::Validation`] if `url` is not a `sqlite:` URL.
    ///
    /// Does not run migrations; call
    /// [`MaintenanceRepo::migrate`](blacklister_core::storage::MaintenanceRepo::migrate) or
    /// [`SqliteStore::migrate_with_backup`].
    pub async fn connect(url: &str, options: &SqliteOptions) -> Result<Self, StoreError> {
        // sqlx strips an optional `sqlite:` prefix and takes anything else as a file name, so
        // a URL of another backend would silently become a new database file.
        if !url.starts_with("sqlite:") {
            return Err(StoreError::Validation(
                "a SQLite database URL starts with `sqlite:`".to_owned(),
            ));
        }
        let in_memory = is_in_memory(url);
        let mut connect = SqliteConnectOptions::from_str(url)
            .map_err(|error| StoreError::Validation(format!("invalid SQLite URL: {error}")))?
            .create_if_missing(options.create_if_missing)
            .foreign_keys(true)
            .busy_timeout(options.busy_timeout)
            .synchronous(SqliteSynchronous::Normal);
        if !in_memory {
            connect = connect.journal_mode(SqliteJournalMode::Wal);
        }

        // The writer connection is kept open for the life of the pool: it is the only one, and
        // an in-memory database lives exactly as long as its last connection.
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .acquire_timeout(options.acquire_timeout)
            .connect_with(connect.clone())
            .await
            .map_err(db)?;
        let reader = if in_memory {
            writer.clone()
        } else {
            SqlitePoolOptions::new()
                .max_connections(options.max_readers.max(1))
                .acquire_timeout(options.acquire_timeout)
                .connect_with(connect)
                .await
                .map_err(db)?
        };
        Ok(Self { writer, reader })
    }

    /// Wraps an existing pool, used for both reads and writes. The pool must have been opened
    /// with foreign keys on; give it a single connection unless it is file-backed in WAL mode.
    pub fn from_pool(pool: SqlitePool) -> Self {
        Self {
            writer: pool.clone(),
            reader: pool,
        }
    }

    /// The pool write transactions run on.
    pub const fn writer_pool(&self) -> &SqlitePool {
        &self.writer
    }

    /// The pool queries run on.
    pub const fn reader_pool(&self) -> &SqlitePool {
        &self.reader
    }

    /// Closes both pools, waiting for checked-out connections to be returned.
    pub async fn close(&self) {
        self.reader.close().await;
        self.writer.close().await;
    }

    /// Starts a write transaction that holds the database write lock from its first
    /// statement (`BEGIN IMMEDIATE`), so it can neither deadlock on a lock upgrade nor see a
    /// stale snapshot.
    pub(crate) async fn write(&self) -> Result<Transaction<'static, Sqlite>, StoreError> {
        self.writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)
    }

    /// Starts a read transaction: one consistent snapshot for several queries.
    pub(crate) async fn read(&self) -> Result<Transaction<'static, Sqlite>, StoreError> {
        self.reader.begin().await.map_err(db)
    }
}

/// Whether a URL names an in-memory database, which has no WAL and must use one connection.
fn is_in_memory(url: &str) -> bool {
    url.contains(":memory:") || url.contains("mode=memory")
}
