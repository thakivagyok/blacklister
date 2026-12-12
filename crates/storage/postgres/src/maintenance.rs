//! Migrations, liveness and retention.

use blacklister_core::storage::{MaintenanceRepo, RetentionPolicy, RetentionReport, StoreError};
use jiff::Timestamp;
use sqlx::migrate::Migrator;

use crate::{
    PgStore,
    convert::{db, minus, ts},
    state::prune_orphans,
};

/// The embedded migrations of `migrations/`. sqlx serializes concurrent runs with an advisory
/// lock, so replicas starting together migrate once.
static MIGRATOR: Migrator = sqlx::migrate!();

impl MaintenanceRepo for PgStore {
    async fn migrate(&self) -> Result<(), StoreError> {
        MIGRATOR.run(&self.pool).await.map_err(StoreError::backend)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query!("SELECT 1 AS one")
            .fetch_one(&self.pool)
            .await
            .map(drop)
            .map_err(db)
    }

    async fn apply_retention(
        &self,
        policy: &RetentionPolicy,
        now: Timestamp,
    ) -> Result<RetentionReport, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let events = sqlx::query!(
            "DELETE FROM events WHERE occurred_at < $1",
            ts(minus(now, policy.events)),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        let probes = sqlx::query!(
            "DELETE FROM rbl_probes WHERE at < $1",
            ts(minus(now, policy.probes)),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        // Running runs have no `finished_at` and are never deleted.
        let scan_runs = sqlx::query!(
            "DELETE FROM scan_runs WHERE finished_at < $1",
            ts(minus(now, policy.scan_runs)),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        // Attempts are deleted explicitly before their notifications (instead of by the
        // cascade) so that the report counts them: old ones on their own, and all attempts
        // of resolved and dead notifications that are about to go. A dead row's last attempt
        // was due at its `next_attempt_at`.
        let notification_cutoff = ts(minus(now, policy.notifications));
        let dead_cutoff = ts(minus(now, policy.dead_notifications));
        let delivery_attempts = sqlx::query!(
            "DELETE FROM delivery_attempts AS a
             WHERE a.started_at < $2
                OR EXISTS (SELECT FROM notifications AS n
                           WHERE n.id = a.notification_id
                             AND ((n.status IN ('delivered', 'suppressed') AND n.created_at < $1)
                                  OR (n.status = 'dead' AND n.next_attempt_at < $3)))",
            notification_cutoff,
            ts(minus(now, policy.delivery_attempts)),
            dead_cutoff,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        let notifications = sqlx::query!(
            "DELETE FROM notifications
             WHERE (status IN ('delivered', 'suppressed') AND created_at < $1)
                OR (status = 'dead' AND next_attempt_at < $2)",
            notification_cutoff,
            dead_cutoff,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        let audit_entries = sqlx::query!(
            "DELETE FROM audit_log WHERE at < $1",
            ts(minus(now, policy.audit_log)),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();

        let orphaned_states = prune_orphans(&mut tx, minus(now, policy.orphaned_states)).await?;

        tx.commit().await.map_err(db)?;
        Ok(RetentionReport {
            events,
            probes,
            scan_runs,
            notifications,
            delivery_attempts,
            audit_entries,
            orphaned_states,
        })
    }
}
