//! PostgreSQL backend of the blacklister storage traits.
//!
//! Native `uuid`, `timestamptz`, `inet`/`cidr` and `jsonb` columns. Outbox claiming uses
//! `FOR UPDATE SKIP LOCKED`, the leader lease is taken with a race-free
//! `INSERT .. ON CONFLICT .. DO UPDATE .. WHERE`, fenced writes lock the lease row
//! `FOR SHARE` inside their own transaction, and the single running scan is enforced by a
//! partial unique index, so several replicas can share one database.
//!
//! Queries are checked at compile time against `POSTGRES_DATABASE_URL` (see `sqlx.toml`); offline
//! metadata lives in `.sqlx/`. The crate passes the shared contract suite:
//! `blacklister_core::storage_contract_tests!`.

mod catalog;
mod convert;
mod keys;
mod lease;
mod maintenance;
mod outbox;
mod scans;
mod state;

use std::{str::FromStr, time::Duration};

use blacklister_core::storage::StoreError;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

/// Connection pool settings of a [`PgStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgStoreOptions {
    /// Upper bound of open connections.
    pub max_connections: u32,
    /// Connections kept open while idle.
    pub min_connections: u32,
    /// How long a caller waits for a free connection before the call fails.
    pub acquire_timeout: Duration,
    /// Idle connections above `min_connections` are closed after this long.
    pub idle_timeout: Option<Duration>,
    /// Connections are recycled after this long.
    pub max_lifetime: Option<Duration>,
    /// Server-side `statement_timeout` of every connection; `None` keeps the server default.
    pub statement_timeout: Option<Duration>,
    /// `application_name` reported to the server (visible in `pg_stat_activity`).
    pub application_name: String,
}

impl Default for PgStoreOptions {
    fn default() -> Self {
        Self {
            max_connections: 10,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Some(Duration::from_mins(10)),
            max_lifetime: Some(Duration::from_mins(30)),
            statement_timeout: Some(Duration::from_secs(30)),
            application_name: "blacklister".to_owned(),
        }
    }
}

/// The PostgreSQL implementation of [`blacklister_core::storage::Store`].
///
/// Cheap to clone: it wraps a connection pool.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// Opens a connection pool for `url` (for example
    /// `postgres://user:password@host/blacklister`) and checks that the server is reachable.
    ///
    /// Does not run migrations; call
    /// [`MaintenanceRepo::migrate`](blacklister_core::storage::MaintenanceRepo::migrate).
    pub async fn connect(url: &str, options: &PgStoreOptions) -> Result<Self, StoreError> {
        let mut connect = PgConnectOptions::from_str(url)
            .map_err(|error| StoreError::Validation(format!("invalid Postgres URL: {error}")))?
            .application_name(&options.application_name);
        if let Some(timeout) = options.statement_timeout {
            connect =
                connect.options([("statement_timeout", format!("{}ms", timeout.as_millis()))]);
        }
        let pool = PgPoolOptions::new()
            .max_connections(options.max_connections)
            .min_connections(options.min_connections)
            .acquire_timeout(options.acquire_timeout)
            .idle_timeout(options.idle_timeout)
            .max_lifetime(options.max_lifetime)
            .connect_with(connect)
            .await
            .map_err(StoreError::backend)?;
        Ok(Self { pool })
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
