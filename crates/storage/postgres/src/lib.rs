//! PostgreSQL backend of the blacklister storage traits.
//!
//! Native `uuid`, `timestamptz`, `inet`/`cidr` and `jsonb` columns. Outbox claiming uses
//! `FOR UPDATE SKIP LOCKED`, and the single running scan is enforced by a partial unique
//! index, so several replicas can share one database.
//!
//! Queries are checked at compile time against `POSTGRES_DATABASE_URL` (see `sqlx.toml`); offline
//! metadata lives in `.sqlx/`. The crate must pass the shared contract suite:
//! `blacklister_core::storage_contract_tests!`.

use blacklister_core::storage::StoreError;
use sqlx::PgPool;

/// The PostgreSQL implementation of [`blacklister_core::storage::Store`].
///
/// Cheap to clone: it wraps a connection pool.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// Opens a connection pool for `url` (for example `postgres://user:password@host/blacklister`).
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
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool.
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}
