//! The storage backend chosen at boot.

#[cfg(feature = "postgres")]
use storage_postgres::PgStore;
#[cfg(feature = "sqlite")]
use storage_sqlite::SqliteStore;

/// The storage backend of this process, selected once from the scheme of the database URL.
///
/// Enum dispatch at the binary boundary keeps `AppState`, handlers and `utoipa` routes
/// concrete (non-generic) types and compiles the application once instead of once per
/// backend. Cargo features `sqlite` and `postgres` (both on by default) allow single-backend
/// builds.
//
// TODO(storage milestone): implement the `blacklister_core::storage` repository traits
// (`TargetRepo`, `RblRepo`, `StateRepo`, `ScanRepo`, `EventRepo`, `OutboxRepo`, `ChannelRepo`,
// `KeyRepo`, `LeaseRepo`, `AuditRepo`, `MaintenanceRepo`) for `AnyStore` by delegating every
// method with a `match` over the variants, once `SqliteStore` and `PgStore` implement them.
// `Store` then follows from the blanket impl. Add `open_store(url)` here: `sqlite:` URLs map
// to `AnyStore::Sqlite`, `postgres:`/`postgresql:` URLs to `AnyStore::Postgres`, and a scheme
// whose feature is disabled is a configuration error.
#[derive(Debug, Clone)]
#[expect(
    dead_code,
    reason = "skeleton; constructed by `open_store` in the storage milestone"
)]
pub(crate) enum AnyStore {
    /// `SQLite`, the single-binary default.
    #[cfg(feature = "sqlite")]
    Sqlite(SqliteStore),
    /// `PostgreSQL`, for multi-replica deployments.
    #[cfg(feature = "postgres")]
    Postgres(PgStore),
}
