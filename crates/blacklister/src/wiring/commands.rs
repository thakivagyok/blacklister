//! Facade between the command line and the wiring: every CLI command that needs the store,
//! the DNS adapter or the engine calls exactly one function here.
//!
//! The logic of the commands lives in testable functions that take `&impl Store` (or a
//! narrower repository trait); the functions below only open the store from the
//! configuration and call them. Each doc comment says which function to call.
//!
//! TODO(integrator): implement these once `AnyStore` implements the storage traits and the
//! engine, DNS and API modules are merged; then drop the `#![expect]` below.

#![expect(
    clippy::todo,
    dead_code,
    unused_variables,
    reason = "facade stubs, implemented when the storage, engine and API milestones are wired"
)]

use std::{path::Path, process::ExitCode};

use blacklister_core::storage::ApiKey;

#[cfg(feature = "sqlite")]
use crate::legacy::{ImportOptions, ImportPlan, ImportReport};
use crate::{
    cli::{CheckRequest, keys::CreatedKey, keys::NewKeyRequest},
    config::Config,
    crypto::keyring::RotationReport,
};

/// Options of `serve`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServeOptions {
    /// Run pending migrations before serving (`database.migrate_on_start` unless
    /// `--no-migrate`).
    pub(crate) migrate: bool,
}

/// `blacklister serve`: initialise logging from `config.observability`, install the rustls
/// ring provider, open the store (`open_store(&config.database)`), migrate when
/// `options.migrate` (SQLite: `VACUUM INTO` backup first if `backup_before_migrate`), seed
/// the built-in catalog, start the engine with `config.engine_config()`, the API on
/// `config.server.listen` and metrics on `config.observability.metrics_listen`, and shut down
/// on SIGTERM/SIGINT within `config.server.shutdown_timeout`.
pub(crate) async fn serve(config: Config, options: ServeOptions) -> anyhow::Result<()> {
    todo!("wire store, engine and API")
}

/// `blacklister migrate`: open the store and call `MaintenanceRepo::migrate` (with the SQLite
/// pre-migration backup when enabled), then seed the built-in catalog.
pub(crate) async fn migrate(config: &Config) -> anyhow::Result<()> {
    todo!("open the store and migrate")
}

/// `blacklister db backup <path>`: SQLite `VACUUM INTO <path>` (safe while the server runs in
/// WAL mode). For Postgres return an error that points to `pg_dump`.
pub(crate) async fn db_backup(config: &Config, destination: &Path) -> anyhow::Result<()> {
    todo!("VACUUM INTO via the SQLite backend")
}

/// `blacklister check <ip>`: build the DNS resolver from `config.dns`, look the address up on
/// the requested zones (default: the enabled catalog entries of the store if it is reachable,
/// otherwise the built-in catalog) with the on-demand check path, print one line per RBL and
/// return exit code 1 if the address is listed anywhere, 0 if clean, 2 on errors only.
pub(crate) async fn check(config: &Config, request: CheckRequest) -> anyhow::Result<ExitCode> {
    todo!("on-demand check through the DNS adapter")
}

/// `blacklister keys create`: open the store and return
/// `crate::cli::keys::create_key(&store, &config.security.peppers, request, Timestamp::now())`.
pub(crate) async fn create_key(
    config: &Config,
    request: NewKeyRequest,
) -> anyhow::Result<CreatedKey> {
    todo!("open the store and call cli::keys::create_key")
}

/// `blacklister keys list`: open the store and return `crate::cli::keys::list_keys(&store)`.
pub(crate) async fn list_keys(config: &Config) -> anyhow::Result<Vec<ApiKey>> {
    todo!("open the store and call cli::keys::list_keys")
}

/// `blacklister import-legacy`: open the store, migrate and seed the built-in catalog (so
/// legacy zones can be matched), then return
/// `crate::legacy::import(&store, &plan, &config.security.peppers, options, Timestamp::now())`.
#[cfg(feature = "sqlite")]
pub(crate) async fn import_legacy(
    config: &Config,
    plan: ImportPlan,
    options: ImportOptions,
) -> anyhow::Result<ImportReport> {
    todo!("open the store and call legacy::import")
}

/// `blacklister secrets rotate`: open the store and return
/// `crate::crypto::keyring::rotate_channel_secrets(&store, &config.security.encryption_keys,
/// dry_run, Timestamp::now())`.
pub(crate) async fn rotate_secrets(
    config: &Config,
    dry_run: bool,
) -> anyhow::Result<RotationReport> {
    todo!("open the store and call crypto::keyring::rotate_channel_secrets")
}
