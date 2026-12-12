//! Leases for leader election.

use std::time::Duration;

use blacklister_core::storage::{Lease, LeaseEpoch, LeaseRepo, StoreError};
use jiff::Timestamp;

use crate::{
    PgStore,
    convert::{Ts, db, epoch_from, epoch_value, from_ts, plus, ts},
};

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
            epoch: epoch_from(row.epoch)?,
            expires_at: from_ts(row.expires_at),
        })
    }
}

impl LeaseRepo for PgStore {
    async fn try_acquire_lease(
        &self,
        name: &str,
        holder_id: &str,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Option<Lease>, StoreError> {
        // One statement decides atomically. `ON CONFLICT DO UPDATE` locks the existing row and
        // evaluates the `WHERE` against its latest committed version, so of several replicas
        // racing for an expired (or missing) lease exactly one gets it; the others see a live
        // lease held by someone else and get no row back.
        sqlx::query_as!(
            LeaseRow,
            "INSERT INTO leases (name, holder_id, epoch, expires_at)
             VALUES ($1, $2, 1, $4)
             ON CONFLICT (name) DO UPDATE SET
                 holder_id = EXCLUDED.holder_id,
                 epoch = CASE WHEN leases.expires_at <= $3 THEN leases.epoch + 1
                              ELSE leases.epoch END,
                 expires_at = EXCLUDED.expires_at
             WHERE leases.expires_at <= $3 OR leases.holder_id = EXCLUDED.holder_id
             RETURNING name, holder_id, epoch, expires_at",
            name,
            holder_id,
            ts(now),
            ts(plus(now, ttl)),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(Lease::try_from)
        .transpose()
    }

    async fn renew_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Lease, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let renewed = sqlx::query_as!(
            LeaseRow,
            "UPDATE leases SET expires_at = $5
             WHERE name = $1 AND holder_id = $2 AND epoch = $3 AND expires_at > $4
             RETURNING name, holder_id, epoch, expires_at",
            name,
            holder_id,
            epoch_value(epoch)?,
            ts(now),
            ts(plus(now, ttl)),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(row) = renewed {
            tx.commit().await.map_err(db)?;
            return row.try_into();
        }
        let current = sqlx::query_scalar!("SELECT epoch FROM leases WHERE name = $1", name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .map(epoch_from)
            .transpose()?;
        tx.commit().await.map_err(db)?;
        Err(StoreError::Fenced {
            presented: epoch,
            current,
        })
    }

    async fn release_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query!(
            "UPDATE leases SET expires_at = $4
             WHERE name = $1 AND holder_id = $2 AND epoch = $3",
            name,
            holder_id,
            epoch_value(epoch)?,
            ts(now),
        )
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError> {
        sqlx::query_as!(
            LeaseRow,
            "SELECT name, holder_id, epoch, expires_at FROM leases WHERE name = $1",
            name,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(Lease::try_from)
        .transpose()
    }
}
