//! Leases, migrations, backups and retention.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use blacklister_core::storage::{
    Lease, LeaseEpoch, LeaseRepo, MaintenanceRepo, RetentionPolicy, RetentionReport, StoreError,
};
use jiff::Timestamp;
use sqlx::migrate::Migrator;

use crate::{
    SqliteStore,
    codec::{Ts, db, int, minus, plus, uint},
    scans::prune_orphans,
};

/// The embedded migrations of `migrations/`.
static MIGRATOR: Migrator = sqlx::migrate!();

/// Where [`SqliteStore::migrate_with_backup`] put its backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationBackup {
    /// No migration was pending: nothing was backed up and nothing changed.
    UpToDate,
    /// The database had no applied migrations yet (a new database): nothing to back up.
    NewDatabase,
    /// The database was copied to this file before the pending migrations were applied.
    BackedUp(PathBuf),
}

/// The backup file of [`SqliteStore::migrate_with_backup`] for the time stamp `stamp`.
fn backup_file_name(dir: &Path, stamp: &str) -> PathBuf {
    dir.join(format!("blacklister-pre-migration-{stamp}.db"))
}

struct LeaseRow {
    name: String,
    holder_id: String,
    epoch: i64,
    expires_at: Ts,
}

impl TryFrom<LeaseRow> for Lease {
    type Error = StoreError;

    fn try_from(row: LeaseRow) -> Result<Self, StoreError> {
        Ok(Self {
            name: row.name,
            holder_id: row.holder_id,
            epoch: LeaseEpoch(uint(row.epoch)?),
            expires_at: row.expires_at.into(),
        })
    }
}

impl SqliteStore {
    /// Copies the whole database into a new file at `path` with `VACUUM INTO`: a consistent,
    /// compacted snapshot taken while the store stays usable (`blacklister db backup`).
    ///
    /// [`StoreError::Conflict`] if `path` exists; [`StoreError::Validation`] if it is not
    /// valid UTF-8.
    pub async fn backup_to(&self, path: &Path) -> Result<(), StoreError> {
        if path.exists() {
            return Err(StoreError::Conflict(format!(
                "backup target {} already exists",
                path.display()
            )));
        }
        let target = path.to_str().ok_or_else(|| {
            StoreError::Validation(format!("backup path {} is not UTF-8", path.display()))
        })?;
        sqlx::query!("VACUUM INTO ?1", target)
            .execute(&self.reader)
            .await
            .map_err(db)?;
        Ok(())
    }

    /// Applies pending migrations like
    /// [`MaintenanceRepo::migrate`], but first backs the database up into `dir` (created if
    /// missing) with [`backup_to`](Self::backup_to) if it already has applied migrations and
    /// at least one is pending. The file is named after `now`
    /// (`blacklister-pre-migration-20261212T000000Z.db`).
    pub async fn migrate_with_backup(
        &self,
        dir: &Path,
        now: Timestamp,
    ) -> Result<MigrationBackup, StoreError> {
        self.migrate_with(&MIGRATOR, dir, now).await
    }

    /// [`migrate_with_backup`](Self::migrate_with_backup) with an explicit set of migrations.
    async fn migrate_with(
        &self,
        migrator: &Migrator,
        dir: &Path,
        now: Timestamp,
    ) -> Result<MigrationBackup, StoreError> {
        let applied = self.applied_migrations().await?;
        let pending = migrator
            .iter()
            .any(|migration| !applied.contains(&migration.version));
        if !pending {
            return Ok(MigrationBackup::UpToDate);
        }
        let outcome = if applied.is_empty() {
            MigrationBackup::NewDatabase
        } else {
            std::fs::create_dir_all(dir).map_err(|error| {
                StoreError::Backend(format!(
                    "cannot create backup directory {}: {error}",
                    dir.display()
                ))
            })?;
            let path = backup_file_name(dir, &now.strftime("%Y%m%dT%H%M%SZ").to_string());
            self.backup_to(&path).await?;
            MigrationBackup::BackedUp(path)
        };
        run_migrations(migrator, self).await?;
        Ok(outcome)
    }

    /// Versions of the migrations applied successfully so far (empty for a new database).
    async fn applied_migrations(&self) -> Result<BTreeSet<i64>, StoreError> {
        let mut tx = self.read().await?;
        let has_table = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!: i64" FROM sqlite_master
               WHERE type = 'table' AND name = '_sqlx_migrations'"#
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if has_table == 0 {
            return Ok(BTreeSet::new());
        }
        let versions = sqlx::query_scalar!(
            r#"SELECT version AS "version!: i64" FROM _sqlx_migrations WHERE success = 1"#
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        Ok(versions.into_iter().collect())
    }
}

/// Applies the pending migrations of `migrator` on the writer connection.
async fn run_migrations(migrator: &Migrator, store: &SqliteStore) -> Result<(), StoreError> {
    migrator
        .run(&store.writer)
        .await
        .map_err(|error| StoreError::Backend(format!("migration failed: {error}")))
}

impl LeaseRepo for SqliteStore {
    async fn try_acquire_lease(
        &self,
        name: &str,
        holder_id: &str,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Option<Lease>, StoreError> {
        let mut tx = self.write().await?;
        let current = sqlx::query_as!(
            LeaseRow,
            r#"SELECT name, holder_id, epoch, expires_at AS "expires_at: Ts"
               FROM leases WHERE name = ?1"#,
            name
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .map(Lease::try_from)
        .transpose()?;
        let epoch = match current {
            None => LeaseEpoch(1),
            Some(lease) if lease.expires_at <= now => lease.epoch.next(),
            Some(lease) if lease.holder_id == holder_id => lease.epoch,
            Some(_) => return Ok(None),
        };
        let lease = Lease {
            name: name.to_owned(),
            holder_id: holder_id.to_owned(),
            epoch,
            expires_at: plus(now, ttl),
        };
        let epoch = int(lease.epoch.0)?;
        let expires_at = Ts(lease.expires_at);
        sqlx::query!(
            "INSERT INTO leases (name, holder_id, epoch, expires_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (name) DO UPDATE SET
                 holder_id = excluded.holder_id,
                 epoch = excluded.epoch,
                 expires_at = excluded.expires_at",
            lease.name,
            lease.holder_id,
            epoch,
            expires_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Some(lease))
    }

    async fn renew_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Lease, StoreError> {
        let mut tx = self.write().await?;
        let current = sqlx::query_as!(
            LeaseRow,
            r#"SELECT name, holder_id, epoch, expires_at AS "expires_at: Ts"
               FROM leases WHERE name = ?1"#,
            name
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .map(Lease::try_from)
        .transpose()?;
        let Some(mut lease) = current else {
            return Err(StoreError::Fenced {
                presented: epoch,
                current: None,
            });
        };
        if lease.holder_id != holder_id || lease.epoch != epoch || now >= lease.expires_at {
            return Err(StoreError::Fenced {
                presented: epoch,
                current: Some(lease.epoch),
            });
        }
        lease.expires_at = plus(now, ttl);
        let expires_at = Ts(lease.expires_at);
        sqlx::query!(
            "UPDATE leases SET expires_at = ?2 WHERE name = ?1",
            name,
            expires_at
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(lease)
    }

    async fn release_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut tx = self.write().await?;
        let epoch = int(epoch.0)?;
        let now = Ts(now);
        sqlx::query!(
            "UPDATE leases SET expires_at = ?4 WHERE name = ?1 AND holder_id = ?2 AND epoch = ?3",
            name,
            holder_id,
            epoch,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError> {
        sqlx::query_as!(
            LeaseRow,
            r#"SELECT name, holder_id, epoch, expires_at AS "expires_at: Ts"
               FROM leases WHERE name = ?1"#,
            name
        )
        .fetch_optional(&self.reader)
        .await
        .map_err(db)?
        .map(Lease::try_from)
        .transpose()
    }
}

impl MaintenanceRepo for SqliteStore {
    async fn migrate(&self) -> Result<(), StoreError> {
        run_migrations(&MIGRATOR, self).await
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query_scalar!(r#"SELECT 1 AS "one!: i64""#)
            .fetch_one(&self.reader)
            .await
            .map(drop)
            .map_err(db)
    }

    async fn apply_retention(
        &self,
        policy: &RetentionPolicy,
        now: Timestamp,
    ) -> Result<RetentionReport, StoreError> {
        let events = Ts(minus(now, policy.events));
        let probes = Ts(minus(now, policy.probes));
        let scan_runs = Ts(minus(now, policy.scan_runs));
        let notifications = Ts(minus(now, policy.notifications));
        let dead = Ts(minus(now, policy.dead_notifications));
        let attempts = Ts(minus(now, policy.delivery_attempts));
        let audit = Ts(minus(now, policy.audit_log));
        let orphans = minus(now, policy.orphaned_states);

        let mut tx = self.write().await?;
        let mut report = RetentionReport {
            events: sqlx::query!("DELETE FROM events WHERE occurred_at < ?1", events)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected(),
            probes: sqlx::query!("DELETE FROM rbl_probes WHERE at < ?1", probes)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected(),
            scan_runs: sqlx::query!(
                "DELETE FROM scan_runs WHERE finished_at IS NOT NULL AND finished_at < ?1",
                scan_runs
            )
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected(),
            ..RetentionReport::default()
        };
        // Attempts go with their notification, and on their own once they are old enough. They
        // are deleted explicitly (not by the cascade) so that the report counts them.
        // A dead row's last attempt was due at its `next_attempt_at`.
        report.delivery_attempts = sqlx::query!(
            "DELETE FROM delivery_attempts
             WHERE started_at < ?1
                OR notification_id IN (
                    SELECT id FROM notifications
                    WHERE (status IN ('delivered', 'suppressed') AND created_at < ?2)
                       OR (status = 'dead' AND next_attempt_at < ?3))",
            attempts,
            notifications,
            dead
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        report.notifications = sqlx::query!(
            "DELETE FROM notifications
             WHERE (status IN ('delivered', 'suppressed') AND created_at < ?1)
                OR (status = 'dead' AND next_attempt_at < ?2)",
            notifications,
            dead
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        report.audit_entries = sqlx::query!("DELETE FROM audit_log WHERE at < ?1", audit)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        report.orphaned_states = prune_orphans(&mut tx, orphans).await?;
        tx.commit().await.map_err(db)?;

        // Housekeeping outside the transaction: refresh planner statistics where SQLite thinks
        // they are stale (cheap when nothing changed). Not a checked macro: the pragma returns
        // an untyped column.
        sqlx::query("PRAGMA optimize")
            .execute(&self.writer)
            .await
            .map_err(db)?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use blacklister_core::{
        domain::Cidr,
        storage::{NewTarget, PageRequest, TargetFilter, TargetRepo},
        testkit::test_epoch,
    };

    use super::*;
    use crate::SqliteOptions;

    async fn target_count(store: &SqliteStore) -> usize {
        store
            .list_targets(&TargetFilter::default(), &PageRequest::default())
            .await
            .unwrap()
            .items
            .len()
    }

    async fn has_note_column(store: &SqliteStore) -> bool {
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('targets')")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        columns.iter().any(|name| name == "note")
    }

    #[tokio::test]
    async fn pending_migrations_are_applied_after_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let backups = dir.path().join("backups");
        let url = format!("sqlite://{}", dir.path().join("live.db").display());
        let store = SqliteStore::connect(&url, &SqliteOptions::default())
            .await
            .unwrap();
        let now = test_epoch();

        // A new database has nothing to back up.
        assert_eq!(
            store.migrate_with_backup(&backups, now).await.unwrap(),
            MigrationBackup::NewDatabase
        );
        assert!(!backups.exists());
        let cidr = Cidr::parse("192.0.2.0/24").unwrap();
        store
            .create_target(NewTarget::new(cidr), now)
            .await
            .unwrap();
        assert_eq!(
            store.migrate_with_backup(&backups, now).await.unwrap(),
            MigrationBackup::UpToDate
        );

        // The next release ships one more migration.
        let migrations = dir.path().join("migrations");
        std::fs::create_dir(&migrations).unwrap();
        for migration in MIGRATOR.iter() {
            std::fs::write(
                migrations.join(format!("{}_{}.sql", migration.version, "schema")),
                migration.sql.as_ref(),
            )
            .unwrap();
        }
        std::fs::write(
            migrations.join("20991231000000_target_note.sql"),
            "ALTER TABLE targets ADD COLUMN note TEXT;",
        )
        .unwrap();
        let next = Migrator::new(migrations.as_path()).await.unwrap();

        let outcome = store.migrate_with(&next, &backups, now).await.unwrap();
        let expected = backups.join("blacklister-pre-migration-20261212T000000Z.db");
        assert_eq!(outcome, MigrationBackup::BackedUp(expected.clone()));
        assert!(has_note_column(&store).await);
        assert_eq!(
            store.migrate_with(&next, &backups, now).await.unwrap(),
            MigrationBackup::UpToDate
        );

        // The backup holds the data under the old schema.
        let backup_url = format!("sqlite://{}", expected.display());
        let backup = SqliteStore::connect(&backup_url, &SqliteOptions::default())
            .await
            .unwrap();
        assert_eq!(target_count(&backup).await, 1);
        assert!(!has_note_column(&backup).await);
        backup.close().await;
        store.close().await;
    }
}
