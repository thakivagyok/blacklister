//! Getting a store ready for use: migrations (with the SQLite pre-migration backup) and the
//! built-in RBL catalog.

use blacklister_core::{
    domain::{CatalogOptions, ZoneError, builtin_catalog},
    storage::{NewRbl, RblRepo, RblSource, StoreError},
};
use jiff::Timestamp;

use super::store::{AnyStore, MigrationOutcome};
use crate::config::{Config, DnsSettings};

/// Why the store could not be prepared.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BootstrapError {
    /// Migrating failed.
    #[error("database migration failed: {0}")]
    Migrate(#[source] StoreError),
    /// The configured Spamhaus DQS key does not form a valid zone.
    #[error("invalid dns.spamhaus_dqs_key: {0}")]
    Catalog(#[from] ZoneError),
    /// Seeding the built-in catalog failed (for example: the schema is missing because
    /// migrations were skipped).
    #[error("cannot seed the built-in RBL catalog: {0}")]
    Seed(#[source] StoreError),
}

/// Migrates (when `migrate`) and seeds the built-in catalog. Idempotent: both steps leave an
/// up-to-date store unchanged.
pub(crate) async fn prepare_store(
    store: &AnyStore,
    config: &Config,
    migrate: bool,
) -> Result<(), BootstrapError> {
    if migrate {
        match store
            .migrate_with_backup(&config.database, Timestamp::now())
            .await
            .map_err(BootstrapError::Migrate)?
        {
            MigrationOutcome::Migrated => tracing::info!("database schema is up to date"),
            #[cfg(feature = "sqlite")]
            MigrationOutcome::BackedUpTo(path) => tracing::info!(
                backup = %path.display(),
                "database migrated after a pre-migration backup"
            ),
        }
    }
    let inserted = seed_catalog(store, &config.dns).await?;
    if inserted > 0 {
        tracing::info!(inserted, "seeded the built-in RBL catalog");
    }
    Ok(())
}

/// Seeds the built-in catalog (plan section 3.4) without touching existing rows, and returns
/// how many zones were added. With a Spamhaus DQS key the DQS zone is seeded instead of the
/// public ZEN mirror.
pub(crate) async fn seed_catalog(
    store: &impl RblRepo,
    dns: &DnsSettings,
) -> Result<u64, BootstrapError> {
    let options = CatalogOptions {
        spamhaus_dqs_key: dns
            .spamhaus_dqs_key
            .as_ref()
            .map(|key| key.expose().to_owned()),
        abusix_key: None,
    };
    let entries = builtin_catalog(&options)?
        .into_iter()
        .map(|entry| NewRbl {
            definition: entry.definition,
            enabled: entry.enabled,
            source: RblSource::Builtin,
        })
        .collect();
    store
        .seed_rbls(entries, Timestamp::now())
        .await
        .map_err(BootstrapError::Seed)
}
