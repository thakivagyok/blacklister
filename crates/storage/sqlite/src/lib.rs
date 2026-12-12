//! SQLite backend of the blacklister storage traits.
//!
//! `STRICT` tables, `UUIDv7` ids as text, RFC 3339 UTC timestamps as text, JSON as text, and IP
//! addresses as `family` plus 16-byte big-endian `net_start`/`net_end` BLOBs so that range
//! lookups use an index. Connections are opened with WAL, `busy_timeout`, `foreign_keys = ON`
//! and `synchronous = NORMAL`. Deployments are single-instance; outbox claiming uses
//! `UPDATE ... RETURNING` under the leader lease.
//!
//! Queries are checked at compile time against `SQLITE_DATABASE_URL` (see `sqlx.toml`); offline
//! metadata lives in `.sqlx/`. The crate must pass the shared contract suite:
//! `blacklister_core::storage_contract_tests!`.

use blacklister_core::storage::StoreError;
use sqlx::SqlitePool;

/// The SQLite implementation of [`blacklister_core::storage::Store`].
///
/// Cheap to clone: it wraps a connection pool.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Opens a connection pool for `url` (for example `sqlite:///data/blacklister.db`).
    ///
    /// Does not run migrations; call
    /// [`MaintenanceRepo::migrate`](blacklister_core::storage::MaintenanceRepo::migrate).
    #[expect(
        clippy::todo,
        unused_variables,
        reason = "skeleton; implemented with the storage milestone"
    )]
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        todo!("open the pool with the documented connection options")
    }

    /// Wraps an existing pool (tests).
    pub const fn from_pool(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// The underlying pool.
    pub const fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}
