//! Facade between the command line and the wiring: every CLI command that needs the store,
//! the DNS adapter or the engine calls exactly one function here.
//!
//! The logic of the commands lives in testable functions that take `&impl Store` (or a
//! narrower repository trait); the functions below open the store from the configuration
//! and call them.

use std::{path::Path, process::ExitCode, sync::Arc};

use anyhow::Context as _;
use blacklister_core::{
    domain::{CatalogOptions, RblDefinition, RblZone, Severity, builtin_catalog},
    storage::{ApiKey, RblFilter, RblRepo as _},
};
use jiff::Timestamp;

use super::{
    bootstrap::prepare_store,
    check,
    deps::resolver_config,
    serve,
    store::{AnyStore, open_existing_store, open_store},
};
#[cfg(feature = "sqlite")]
use crate::legacy::{ImportOptions, ImportPlan, ImportReport};
use crate::{
    cli::{CheckRequest, keys::CreatedKey, keys::NewKeyRequest},
    config::Config,
    crypto::keyring::RotationReport,
    dns::HickoryResolver,
};

/// Options of `serve`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServeOptions {
    /// Run pending migrations before serving (`database.migrate_on_start` unless
    /// `--no-migrate`).
    pub(crate) migrate: bool,
}

/// `blacklister serve`: initialise logging from `config.observability`, install the rustls
/// ring provider, open the store, migrate when `options.migrate` (SQLite: `VACUUM INTO`
/// backup first if `backup_before_migrate`), seed the built-in catalog, start the engine
/// with `config.engine_config()`, the API on `config.server.listen` and metrics on
/// `config.observability.metrics_listen`, and shut down on SIGTERM/SIGINT within
/// `config.server.shutdown_timeout`.
pub(crate) async fn serve(config: Config, options: ServeOptions) -> anyhow::Result<()> {
    serve::serve(config, options).await
}

/// `blacklister migrate`: open the store and apply pending migrations (with the SQLite
/// pre-migration backup when enabled), then seed the built-in catalog.
pub(crate) async fn migrate(config: &Config) -> anyhow::Result<()> {
    let store = open_store(&config.database).await?;
    let result = prepare_store(&store, config, true).await;
    store.close().await;
    result?;
    println!("database is up to date");
    Ok(())
}

/// `blacklister db backup <path>`: SQLite `VACUUM INTO <path>` (safe while the server runs in
/// WAL mode). Postgres returns an error that points to `pg_dump`.
pub(crate) async fn db_backup(config: &Config, destination: &Path) -> anyhow::Result<()> {
    let store = open_existing_store(&config.database).await?;
    let result = store.backup_to(destination).await;
    store.close().await;
    result.with_context(|| format!("cannot back the database up to {}", destination.display()))
}

/// `blacklister check <ip>`: looks the address up on the requested zones (default: the
/// enabled catalog entries of the store if it is reachable, otherwise the built-in catalog),
/// probing each zone's RFC 5782 test points first, prints one line per RBL and returns exit
/// code 1 if the address is listed anywhere, 2 if it is listed nowhere but a lookup failed,
/// 0 if clean.
pub(crate) async fn check(config: &Config, request: CheckRequest) -> anyhow::Result<ExitCode> {
    let dns = resolver_config(&config.dns);
    let timeout = dns.lookup_deadline();
    let resolver = Arc::new(HickoryResolver::new(&dns)?);
    let definitions = check_definitions(config, &request.rbls).await?;
    let checks = check::check_zones(resolver, request.ip, definitions, timeout).await;
    print!("{}", check::render(request.ip, &checks));
    Ok(check::exit_code(&checks))
}

/// The zones `check` queries: the requested ones (looked up in the store catalog, then the
/// built-in catalog, else checked with a generic definition), or every enabled zone.
async fn check_definitions(
    config: &Config,
    requested: &[RblZone],
) -> anyhow::Result<Vec<RblDefinition>> {
    let stored = stored_catalog(config).await;
    let builtin = builtin_catalog(&CatalogOptions {
        spamhaus_dqs_key: config
            .dns
            .spamhaus_dqs_key
            .as_ref()
            .map(|key| key.expose().to_owned()),
        abusix_key: None,
    })
    .context("invalid dns.spamhaus_dqs_key")?;

    if requested.is_empty() {
        return Ok(match stored {
            Some(catalog) => catalog
                .into_iter()
                .filter(|(_, enabled)| *enabled)
                .map(|(definition, _)| definition)
                .collect(),
            None => builtin
                .into_iter()
                .filter(|entry| entry.enabled)
                .map(|entry| entry.definition)
                .collect(),
        });
    }
    Ok(requested
        .iter()
        .map(|zone| {
            stored
                .iter()
                .flatten()
                .map(|(definition, _)| definition)
                .chain(builtin.iter().map(|entry| &entry.definition))
                .find(|definition| definition.zone == *zone)
                .cloned()
                .unwrap_or_else(|| {
                    RblDefinition::simple(zone.clone(), zone.as_str(), Severity::Medium)
                })
        })
        .collect())
}

/// The catalog of the configured database with each zone's enabled flag, or `None` if the
/// database cannot be read (missing, not migrated, unreachable).
async fn stored_catalog(config: &Config) -> Option<Vec<(RblDefinition, bool)>> {
    let store = match open_existing_store(&config.database).await {
        Ok(store) => store,
        Err(error) => {
            eprintln!("note: using the built-in catalog ({error})");
            return None;
        }
    };
    let result = store.list_rbls(&RblFilter::default()).await;
    store.close().await;
    match result {
        Ok(rbls) => Some(
            rbls.into_iter()
                .map(|rbl| (rbl.definition, rbl.enabled))
                .collect(),
        ),
        Err(error) => {
            eprintln!("note: using the built-in catalog (cannot read the RBL catalog: {error})");
            None
        }
    }
}

/// `blacklister keys create`: create a key under the active pepper and return its token.
pub(crate) async fn create_key(
    config: &Config,
    request: NewKeyRequest,
) -> anyhow::Result<CreatedKey> {
    with_store(config, async |store| {
        Ok(
            crate::cli::keys::create_key(
                store,
                &config.security.peppers,
                request,
                Timestamp::now(),
            )
            .await?,
        )
    })
    .await
}

/// `blacklister keys list`: every key, revoked ones included.
pub(crate) async fn list_keys(config: &Config) -> anyhow::Result<Vec<ApiKey>> {
    with_store(config, async |store| {
        Ok(crate::cli::keys::list_keys(store).await?)
    })
    .await
}

/// `blacklister import-legacy`: migrate and seed the built-in catalog (so legacy zones can be
/// matched), then import the plan.
#[cfg(feature = "sqlite")]
pub(crate) async fn import_legacy(
    config: &Config,
    plan: ImportPlan,
    options: ImportOptions,
) -> anyhow::Result<ImportReport> {
    with_store(config, async |store| {
        prepare_store(store, config, true).await?;
        Ok(crate::legacy::import(
            store,
            &plan,
            &config.security.peppers,
            options,
            Timestamp::now(),
        )
        .await?)
    })
    .await
}

/// `blacklister secrets rotate`: re-encrypt every channel secret under the active key.
pub(crate) async fn rotate_secrets(
    config: &Config,
    dry_run: bool,
) -> anyhow::Result<RotationReport> {
    with_store(config, async |store| {
        Ok(crate::crypto::keyring::rotate_channel_secrets(
            store,
            &config.security.encryption_keys,
            dry_run,
            Timestamp::now(),
        )
        .await?)
    })
    .await
}

/// Opens the store, runs `command` on it and closes the pools again, whatever the outcome.
async fn with_store<T>(
    config: &Config,
    command: impl AsyncFnOnce(&AnyStore) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let store = open_store(&config.database).await?;
    let result = command(&store).await;
    store.close().await;
    result
}
