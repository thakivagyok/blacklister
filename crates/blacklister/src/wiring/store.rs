//! The storage backend chosen at boot: [`AnyStore`] and [`open_store`].

#[cfg(feature = "sqlite")]
use std::path::PathBuf;
use std::{net::IpAddr, path::Path, time::Duration};

use blacklister_core::{
    domain::{
        ApiKeyId, ChannelId, Cidr, Event, NotificationId, RblHealthStatus, RblId, RblZone,
        ScanCounters, ScanRunId, TargetId,
    },
    storage::{
        ApiKey, ApiKeyPatch, AttemptRecord, AuditEntry, AuditFilter, AuditRepo, BatchOutcome,
        Channel, ChannelPatch, ChannelRepo, ClaimedNotification, EventFilter, EventRepo,
        FinalizeRun, ImportOutcome, KeyRepo, Lease, LeaseEpoch, LeaseRepo, ListingFilter,
        ListingState, ListingStats, MaintenanceRepo, MarkOutcome, NewApiKey, NewAuditEntry,
        NewChannel, NewNotification, NewRbl, NewScanRun, NewTarget, Notification,
        NotificationClaim, NotificationDetail, NotificationListFilter, OutboxCounts, OutboxRepo,
        Page, PageRequest, PausedKinds, ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblRepo,
        RblUpdate, RetentionPolicy, RetentionReport, ScanFilter, ScanRepo, ScanRun, StateRepo,
        StoreError, Target, TargetFilter, TargetPatch, TargetRepo, WriteBatch,
    },
};
use jiff::Timestamp;
#[cfg(feature = "postgres")]
use storage_postgres::{PgStore, PgStoreOptions};
#[cfg(feature = "sqlite")]
use storage_sqlite::{MigrationBackup, SqliteOptions, SqliteStore, prune_migration_backups};

use crate::config::{DatabaseConfig, DatabaseKind};

#[cfg(not(any(feature = "sqlite", feature = "postgres")))]
compile_error!("enable at least one storage backend: the `sqlite` or the `postgres` feature");

/// The storage backend of this process, selected once from the scheme of the database URL.
///
/// Enum dispatch at the binary boundary (decision 0003 in `docs/decisions.md`) keeps `AppState`, handlers and `utoipa`
/// routes concrete (non-generic) types and compiles the application once instead of once per
/// backend. Every repository trait is implemented by delegating to the variant with a
/// `match`; [`Store`](blacklister_core::storage::Store) follows from its blanket impl. Cargo
/// features `sqlite` and `postgres` (both on by default) allow single-backend builds.
#[derive(Debug, Clone)]
pub(crate) enum AnyStore {
    /// `SQLite`, the single-binary default.
    #[cfg(feature = "sqlite")]
    Sqlite(SqliteStore),
    /// `PostgreSQL`, for multi-replica deployments.
    #[cfg(feature = "postgres")]
    Postgres(PgStore),
}

/// Why the store could not be opened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenStoreError {
    /// The URL selects a backend this binary was built without.
    #[cfg(not(all(feature = "sqlite", feature = "postgres")))]
    #[error(
        "the database URL selects {kind:?}, but this build has no `{feature}` feature; \
         rebuild with `--features {feature}` or use another database URL"
    )]
    BackendDisabled {
        /// The backend the URL asks for.
        kind: DatabaseKind,
        /// The Cargo feature that provides it.
        feature: &'static str,
    },
    /// Connecting failed.
    #[error("cannot open the {kind:?} database: {source}")]
    Connect {
        /// The backend.
        kind: DatabaseKind,
        /// The backend error.
        #[source]
        source: StoreError,
    },
}

/// What migrating a store did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MigrationOutcome {
    /// Migrations ran (or none were pending) without a backup.
    Migrated,
    /// SQLite: the database was copied to `path` before pending migrations were applied,
    /// and the older pre-migration backups in `pruned` were deleted.
    #[cfg(feature = "sqlite")]
    BackedUpTo {
        /// The new backup.
        path: PathBuf,
        /// Older backups deleted to honour `database.keep_migration_backups`.
        pruned: Vec<PathBuf>,
    },
}

/// Opens the backend selected by the scheme of `config.url` (`sqlite:` or
/// `postgres:`/`postgresql:`), creating a missing SQLite file. Does not migrate.
///
/// A scheme whose Cargo feature is disabled is a configuration error (`BackendDisabled`,
/// which exists only in builds without both backends).
pub(crate) async fn open_store(config: &DatabaseConfig) -> Result<AnyStore, OpenStoreError> {
    connect(config, true).await
}

/// Like [`open_store`], but never creates a SQLite file: for commands that only read an
/// existing database (`check`).
pub(crate) async fn open_existing_store(
    config: &DatabaseConfig,
) -> Result<AnyStore, OpenStoreError> {
    connect(config, false).await
}

#[cfg_attr(
    not(feature = "sqlite"),
    expect(unused_variables, reason = "only SQLite creates its database file")
)]
async fn connect(
    config: &DatabaseConfig,
    create_if_missing: bool,
) -> Result<AnyStore, OpenStoreError> {
    let kind = config.url.kind();
    let connect_error = |source| OpenStoreError::Connect { kind, source };
    match kind {
        #[cfg(feature = "sqlite")]
        DatabaseKind::Sqlite => {
            let options = SqliteOptions {
                max_readers: config.max_connections.get(),
                create_if_missing,
                ..SqliteOptions::default()
            };
            SqliteStore::connect(config.url.expose(), &options)
                .await
                .map(AnyStore::Sqlite)
                .map_err(connect_error)
        }
        #[cfg(feature = "postgres")]
        DatabaseKind::Postgres => {
            let options = PgStoreOptions {
                max_connections: config.max_connections.get(),
                ..PgStoreOptions::default()
            };
            PgStore::connect(config.url.expose(), &options)
                .await
                .map(AnyStore::Postgres)
                .map_err(connect_error)
        }
        #[cfg(not(feature = "sqlite"))]
        DatabaseKind::Sqlite => Err(OpenStoreError::BackendDisabled {
            kind,
            feature: "sqlite",
        }),
        #[cfg(not(feature = "postgres"))]
        DatabaseKind::Postgres => Err(OpenStoreError::BackendDisabled {
            kind,
            feature: "postgres",
        }),
    }
}

impl AnyStore {
    /// Applies pending migrations. With `config.backup_before_migrate` on a SQLite store,
    /// the database is first copied next to its file with `VACUUM INTO` if it already has
    /// applied migrations and at least one is pending; after a successful migration only the
    /// newest `config.keep_migration_backups` of those copies are kept. A failed pruning is
    /// logged, never fatal. Postgres takes no backup (use `pg_dump`).
    #[cfg_attr(
        not(feature = "sqlite"),
        expect(unused_variables, reason = "only SQLite takes pre-migration backups")
    )]
    pub(crate) async fn migrate_with_backup(
        &self,
        config: &DatabaseConfig,
        now: Timestamp,
    ) -> Result<MigrationOutcome, StoreError> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(store) if config.backup_before_migrate => {
                let dir = sqlite_backup_dir(config.url.expose());
                match store.migrate_with_backup(&dir, now).await? {
                    MigrationBackup::BackedUp(path) => {
                        let pruned = prune_migration_backups(&dir, config.keep_migration_backups)
                            .unwrap_or_else(|error| {
                                tracing::warn!(
                                    %error,
                                    "pruning old pre-migration backups failed"
                                );
                                Vec::new()
                            });
                        Ok(MigrationOutcome::BackedUpTo { path, pruned })
                    }
                    MigrationBackup::UpToDate | MigrationBackup::NewDatabase => {
                        Ok(MigrationOutcome::Migrated)
                    }
                }
            }
            _ => self.migrate().await.map(|()| MigrationOutcome::Migrated),
        }
    }

    /// Writes a consistent copy of the database to `destination` (`blacklister db backup`):
    /// SQLite `VACUUM INTO`, safe while a server runs in WAL mode. Postgres has no in-process
    /// backup; the error points to `pg_dump`.
    #[cfg_attr(
        not(feature = "sqlite"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "only the SQLite backup awaits anything"
        )
    )]
    pub(crate) async fn backup_to(&self, destination: &Path) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(store) => store.backup_to(destination).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => Err(StoreError::Validation(format!(
                "cannot write {}: `db backup` copies SQLite databases only; back Postgres up \
                 with `pg_dump`",
                destination.display()
            ))),
        }
    }

    /// Closes the connection pools, waiting for checked-out connections to be returned.
    pub(crate) async fn close(&self) {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(store) => store.close().await,
            #[cfg(feature = "postgres")]
            Self::Postgres(store) => store.pool().close().await,
        }
    }
}

/// The directory of a SQLite database file, where pre-migration backups go. In-memory
/// databases and bare file names use the working directory.
#[cfg(feature = "sqlite")]
fn sqlite_backup_dir(url: &str) -> PathBuf {
    let path = url.strip_prefix("sqlite:").unwrap_or(url);
    let path = path.strip_prefix("//").unwrap_or(path);
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    Path::new(path)
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Implements repository traits for [`AnyStore`] by forwarding every method to the backend
/// of the active variant.
///
/// Each method is written once, as its signature; the macro adds a `match` with one arm per
/// enabled backend. The implementations are plain `async fn`s: the traits require the
/// returned futures to be `Send`, which the compiler checks against both backends.
macro_rules! delegate_to_backend {
    ($(
        impl $repo:ident {
            $( fn $method:ident(&self $(, $arg:ident: $ty:ty)* $(,)?) -> $ret:ty; )*
        }
    )*) => {$(
        impl $repo for AnyStore {
            $(
                async fn $method(&self $(, $arg: $ty)*) -> $ret {
                    match self {
                        #[cfg(feature = "sqlite")]
                        Self::Sqlite(store) => $repo::$method(store $(, $arg)*).await,
                        #[cfg(feature = "postgres")]
                        Self::Postgres(store) => $repo::$method(store $(, $arg)*).await,
                    }
                }
            )*
        }
    )*};
}

delegate_to_backend! {
    impl TargetRepo {
        fn list_targets(&self, filter: &TargetFilter, page: &PageRequest)
            -> Result<Page<Target>, StoreError>;
        fn get_target(&self, id: TargetId) -> Result<Target, StoreError>;
        fn create_target(&self, new: NewTarget, now: Timestamp) -> Result<Target, StoreError>;
        fn update_target(&self, id: TargetId, patch: TargetPatch, now: Timestamp)
            -> Result<Target, StoreError>;
        fn delete_target(&self, id: TargetId) -> Result<(), StoreError>;
        fn import_targets(&self, targets: Vec<NewTarget>, now: Timestamp)
            -> Result<ImportOutcome, StoreError>;
        fn enabled_target_cidrs(&self, only: Option<&[TargetId]>)
            -> Result<Vec<Cidr>, StoreError>;
        fn targets_covering(&self, ip: IpAddr) -> Result<Vec<Target>, StoreError>;
    }

    impl RblRepo {
        fn list_rbls(&self, filter: &RblFilter) -> Result<Vec<Rbl>, StoreError>;
        fn get_rbl(&self, id: RblId) -> Result<Rbl, StoreError>;
        fn get_rbl_by_zone(&self, zone: &RblZone) -> Result<Option<Rbl>, StoreError>;
        fn create_rbl(&self, new: NewRbl, now: Timestamp) -> Result<Rbl, StoreError>;
        fn update_rbl(&self, id: RblId, update: RblUpdate, now: Timestamp)
            -> Result<Rbl, StoreError>;
        fn delete_rbl(&self, id: RblId) -> Result<(), StoreError>;
        fn seed_rbls(&self, entries: Vec<NewRbl>, now: Timestamp) -> Result<u64, StoreError>;
        fn set_rbl_health(&self, update: RblHealthUpdate)
            -> Result<RblHealthStatus, StoreError>;
        fn record_probes(&self, probes: Vec<ProbeRecord>) -> Result<(), StoreError>;
        fn list_probes(&self, rbl_id: RblId, page: &PageRequest)
            -> Result<Page<ProbeRecord>, StoreError>;
    }

    impl StateRepo {
        fn get_listing_state(&self, ip: IpAddr, rbl_id: RblId)
            -> Result<Option<ListingState>, StoreError>;
        fn listing_states_for_ip(&self, ip: IpAddr) -> Result<Vec<ListingState>, StoreError>;
        fn listing_states_for_ips(&self, ips: &[IpAddr])
            -> Result<Vec<ListingState>, StoreError>;
        fn list_listings(&self, filter: &ListingFilter, page: &PageRequest)
            -> Result<Page<ListingState>, StoreError>;
        fn listing_stats(&self) -> Result<ListingStats, StoreError>;
        fn listed_count(&self, rbl_id: RblId) -> Result<u64, StoreError>;
        fn prune_orphaned_states(&self, checked_before: Timestamp) -> Result<u64, StoreError>;
    }

    impl ScanRepo {
        fn start_run(&self, epoch: LeaseEpoch, new: NewScanRun, now: Timestamp)
            -> Result<ScanRun, StoreError>;
        fn update_progress(&self, epoch: LeaseEpoch, id: ScanRunId, counters: ScanCounters)
            -> Result<(), StoreError>;
        fn apply_batch(&self, epoch: LeaseEpoch, batch: WriteBatch)
            -> Result<BatchOutcome, StoreError>;
        fn events_for_scan(&self, id: ScanRunId) -> Result<Vec<Event>, StoreError>;
        fn finalize_run(&self, epoch: LeaseEpoch, id: ScanRunId, finalize: FinalizeRun)
            -> Result<ScanRun, StoreError>;
        fn list_runs(&self, filter: &ScanFilter, page: &PageRequest)
            -> Result<Page<ScanRun>, StoreError>;
        fn get_run(&self, id: ScanRunId) -> Result<ScanRun, StoreError>;
        fn running_runs(&self) -> Result<Vec<ScanRun>, StoreError>;
        fn last_completed_run(&self) -> Result<Option<ScanRun>, StoreError>;
    }

    impl EventRepo {
        fn list_events(&self, filter: &EventFilter, page: &PageRequest)
            -> Result<Page<Event>, StoreError>;
    }

    impl OutboxRepo {
        fn enqueue_notification(&self, new: NewNotification) -> Result<bool, StoreError>;
        fn claim_notifications(
            &self,
            epoch: LeaseEpoch,
            limit: u32,
            now: Timestamp,
            lease: Duration,
            paused: PausedKinds,
        ) -> Result<Vec<ClaimedNotification>, StoreError>;
        fn mark_delivered(
            &self,
            epoch: LeaseEpoch,
            claim: NotificationClaim,
            attempt: AttemptRecord,
            now: Timestamp,
        ) -> Result<MarkOutcome, StoreError>;
        fn mark_retry(
            &self,
            epoch: LeaseEpoch,
            claim: NotificationClaim,
            next_attempt_at: Timestamp,
            attempt: AttemptRecord,
        ) -> Result<MarkOutcome, StoreError>;
        fn mark_dead(&self, epoch: LeaseEpoch, claim: NotificationClaim, attempt: AttemptRecord)
            -> Result<MarkOutcome, StoreError>;
        fn release_notifications(&self, epoch: LeaseEpoch, claims: &[NotificationClaim])
            -> Result<u64, StoreError>;
        fn revive_notification(&self, id: NotificationId, now: Timestamp)
            -> Result<Notification, StoreError>;
        fn discard_notification(&self, id: NotificationId) -> Result<Notification, StoreError>;
        fn list_notifications(&self, filter: &NotificationListFilter, page: &PageRequest)
            -> Result<Page<Notification>, StoreError>;
        fn get_notification(&self, id: NotificationId)
            -> Result<NotificationDetail, StoreError>;
        fn outbox_counts(&self, paused: PausedKinds) -> Result<OutboxCounts, StoreError>;
    }

    impl ChannelRepo {
        fn list_channels(&self, enabled: Option<bool>) -> Result<Vec<Channel>, StoreError>;
        fn get_channel(&self, id: ChannelId) -> Result<Channel, StoreError>;
        fn create_channel(&self, new: NewChannel, now: Timestamp) -> Result<Channel, StoreError>;
        fn update_channel(&self, id: ChannelId, patch: ChannelPatch, now: Timestamp)
            -> Result<Channel, StoreError>;
        fn delete_channel(&self, id: ChannelId) -> Result<(), StoreError>;
    }

    impl KeyRepo {
        fn create_api_key(&self, new: NewApiKey, now: Timestamp) -> Result<ApiKey, StoreError>;
        fn find_api_key(&self, key_id: &str) -> Result<Option<ApiKey>, StoreError>;
        fn list_api_keys(&self, page: &PageRequest) -> Result<Page<ApiKey>, StoreError>;
        fn get_api_key(&self, id: ApiKeyId) -> Result<ApiKey, StoreError>;
        fn update_api_key(&self, id: ApiKeyId, patch: ApiKeyPatch) -> Result<ApiKey, StoreError>;
        fn revoke_api_key(&self, id: ApiKeyId, now: Timestamp) -> Result<ApiKey, StoreError>;
        fn touch_api_keys(&self, uses: &[(ApiKeyId, Timestamp)]) -> Result<(), StoreError>;
    }

    impl LeaseRepo {
        fn try_acquire_lease(&self, name: &str, holder_id: &str, now: Timestamp, ttl: Duration)
            -> Result<Option<Lease>, StoreError>;
        fn renew_lease(
            &self,
            name: &str,
            holder_id: &str,
            epoch: LeaseEpoch,
            now: Timestamp,
            ttl: Duration,
        ) -> Result<Lease, StoreError>;
        fn release_lease(&self, name: &str, holder_id: &str, epoch: LeaseEpoch, now: Timestamp)
            -> Result<(), StoreError>;
        fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError>;
    }

    impl AuditRepo {
        fn append_audit(&self, entry: NewAuditEntry, now: Timestamp)
            -> Result<AuditEntry, StoreError>;
        fn list_audit(&self, filter: &AuditFilter, page: &PageRequest)
            -> Result<Page<AuditEntry>, StoreError>;
    }

    impl MaintenanceRepo {
        fn migrate(&self) -> Result<(), StoreError>;
        fn ping(&self) -> Result<(), StoreError>;
        fn apply_retention(&self, policy: &RetentionPolicy, now: Timestamp)
            -> Result<RetentionReport, StoreError>;
    }
}

#[cfg(test)]
mod tests;
