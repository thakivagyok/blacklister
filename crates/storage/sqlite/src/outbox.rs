//! The notification outbox.

use std::time::Duration;

use blacklister_core::{
    domain::NotificationId,
    storage::{
        AttemptOutcome, AttemptRecord, DeliveryAttempt, LeaseEpoch, NewNotification, Notification,
        NotificationDetail, NotificationListFilter, NotificationStatus, OutboxCounts, OutboxRepo,
        Page, PageRequest, StoreError,
    },
};
use jiff::Timestamp;
use sqlx::SqliteConnection;

use crate::{
    SqliteStore,
    codec::{
        Ts, after, db, enum_text, fence, fetch_limit, from_json, from_ts_opt, into_page, parse,
        parse_enum, plus, ts_opt, uint,
    },
    scans::insert_notification,
};

struct NotificationRow {
    id: String,
    channel_id: String,
    dedupe_key: String,
    payload: String,
    status: String,
    attempts: i64,
    next_attempt_at: Ts,
    locked_until: Option<Ts>,
    last_error: Option<String>,
    last_http_status: Option<i64>,
    created_at: Ts,
    delivered_at: Option<Ts>,
}

impl TryFrom<NotificationRow> for Notification {
    type Error = StoreError;

    fn try_from(row: NotificationRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            channel_id: parse(&row.channel_id)?,
            dedupe_key: row.dedupe_key,
            payload: from_json(&row.payload)?,
            status: parse_enum(&row.status)?,
            attempts: uint(row.attempts)?,
            next_attempt_at: row.next_attempt_at.into(),
            locked_until: from_ts_opt(row.locked_until),
            last_error: row.last_error,
            last_http_status: row.last_http_status.map(uint).transpose()?,
            created_at: row.created_at.into(),
            delivered_at: from_ts_opt(row.delivered_at),
        })
    }
}

/// `SELECT` of full outbox rows; the arguments continue the statement after
/// `FROM notifications`.
macro_rules! select_notifications {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            NotificationRow,
            r#"SELECT id, channel_id, dedupe_key, payload, status, attempts,
                      next_attempt_at AS "next_attempt_at: Ts",
                      locked_until AS "locked_until: Ts", last_error, last_http_status,
                      created_at AS "created_at: Ts", delivered_at AS "delivered_at: Ts"
               FROM notifications "# + $($rest)*
        )
    };
}

async fn fetch_notification(
    conn: &mut SqliteConnection,
    id: NotificationId,
) -> Result<Option<Notification>, StoreError> {
    let key = id.to_string();
    select_notifications!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(Notification::try_from)
        .transpose()
}

struct AttemptRow {
    notification_id: String,
    attempt: i64,
    started_at: Ts,
    duration_ms: i64,
    outcome: String,
    http_status: Option<i64>,
    error: Option<String>,
}

impl TryFrom<AttemptRow> for DeliveryAttempt {
    type Error = StoreError;

    fn try_from(row: AttemptRow) -> Result<Self, StoreError> {
        Ok(Self {
            notification_id: parse(&row.notification_id)?,
            attempt: uint(row.attempt)?,
            started_at: row.started_at.into(),
            duration_ms: uint(row.duration_ms)?,
            outcome: parse_enum(&row.outcome)?,
            http_status: row.http_status.map(uint).transpose()?,
            error: row.error,
        })
    }
}

/// Fences, checks that the row is `sending`, records the attempt and stores its error and
/// HTTP status on the row. The caller then moves the row to its next status in the same
/// transaction.
async fn finish_attempt(
    conn: &mut SqliteConnection,
    epoch: LeaseEpoch,
    id: NotificationId,
    attempt: &AttemptRecord,
    outcome: AttemptOutcome,
) -> Result<(), StoreError> {
    fence(conn, epoch).await?;
    let key = id.to_string();
    let row = sqlx::query!(
        "SELECT status, attempts FROM notifications WHERE id = ?1",
        key
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?
    .ok_or_else(|| StoreError::not_found("notification", id))?;
    if row.status != "sending" {
        return Err(StoreError::Conflict(format!(
            "notification {id} is not being sent"
        )));
    }
    let started_at = Ts(attempt.started_at);
    let duration_ms = i64::try_from(attempt.duration.as_millis()).unwrap_or(i64::MAX);
    let outcome = enum_text(&outcome)?;
    let http_status = attempt.http_status.map(i64::from);
    sqlx::query!(
        "INSERT INTO delivery_attempts
             (notification_id, attempt, started_at, duration_ms, outcome, http_status, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        key,
        row.attempts,
        started_at,
        duration_ms,
        outcome,
        http_status,
        attempt.error,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    sqlx::query!(
        "UPDATE notifications SET locked_until = NULL, last_http_status = ?2, last_error = ?3
         WHERE id = ?1",
        key,
        http_status,
        attempt.error,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

impl OutboxRepo for SqliteStore {
    async fn enqueue_notification(&self, new: NewNotification) -> Result<bool, StoreError> {
        let id = new.id.to_string();
        let channel_id = new.channel_id.to_string();
        let mut tx = self.write().await?;
        let channel = sqlx::query_scalar!(
            r#"SELECT 1 AS "found!: i64" FROM channels WHERE id = ?1"#,
            channel_id
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if channel.is_none() {
            return Err(StoreError::not_found("channel", new.channel_id));
        }
        let duplicate = sqlx::query_scalar!(
            r#"SELECT 1 AS "found!: i64" FROM notifications
               WHERE channel_id = ?1 AND dedupe_key = ?2"#,
            channel_id,
            new.dedupe_key
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if duplicate.is_some() {
            return Ok(false);
        }
        let taken = sqlx::query_scalar!(
            r#"SELECT 1 AS "found!: i64" FROM notifications WHERE id = ?1"#,
            id
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if taken.is_some() {
            return Err(StoreError::Conflict(format!(
                "notification {} already exists",
                new.id
            )));
        }
        let inserted = insert_notification(&mut tx, &new).await?;
        tx.commit().await.map_err(db)?;
        Ok(inserted)
    }

    async fn claim_notifications(
        &self,
        epoch: LeaseEpoch,
        limit: u32,
        now: Timestamp,
        lease: Duration,
    ) -> Result<Vec<Notification>, StoreError> {
        let locked_until = Ts(plus(now, lease));
        let now = Ts(now);
        let limit = i64::from(limit);
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        // A lease `UPDATE ... RETURNING`: due pending rows, and sending rows whose claim
        // expired (a crashed dispatcher). The write lock serializes concurrent claims.
        let rows = sqlx::query_as!(
            NotificationRow,
            r#"UPDATE notifications
               SET status = 'sending', locked_until = ?2, attempts = attempts + 1
               WHERE id IN (
                   SELECT id FROM notifications
                   WHERE (status = 'pending' AND next_attempt_at <= ?1)
                      OR (status = 'sending' AND (locked_until IS NULL OR locked_until <= ?1))
                   ORDER BY next_attempt_at, id
                   LIMIT ?3)
               RETURNING id AS "id!", channel_id AS "channel_id!", dedupe_key AS "dedupe_key!",
                         payload AS "payload!", status AS "status!", attempts AS "attempts!",
                         next_attempt_at AS "next_attempt_at!: Ts",
                         locked_until AS "locked_until: Ts", last_error, last_http_status,
                         created_at AS "created_at!: Ts", delivered_at AS "delivered_at: Ts""#,
            now,
            locked_until,
            limit,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let mut claimed = rows
            .into_iter()
            .map(Notification::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        // `RETURNING` does not keep the order of the subquery.
        claimed.sort_by_key(|row| (row.next_attempt_at, row.id));
        Ok(claimed)
    }

    async fn mark_delivered(
        &self,
        epoch: LeaseEpoch,
        id: NotificationId,
        attempt: AttemptRecord,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let now = Ts(now);
        let mut tx = self.write().await?;
        finish_attempt(&mut tx, epoch, id, &attempt, AttemptOutcome::Delivered).await?;
        sqlx::query!(
            "UPDATE notifications SET status = 'delivered', delivered_at = ?2 WHERE id = ?1",
            key,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn mark_retry(
        &self,
        epoch: LeaseEpoch,
        id: NotificationId,
        next_attempt_at: Timestamp,
        attempt: AttemptRecord,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let next_attempt_at = Ts(next_attempt_at);
        let mut tx = self.write().await?;
        finish_attempt(&mut tx, epoch, id, &attempt, AttemptOutcome::Retryable).await?;
        sqlx::query!(
            "UPDATE notifications SET status = 'pending', next_attempt_at = ?2 WHERE id = ?1",
            key,
            next_attempt_at
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn mark_dead(
        &self,
        epoch: LeaseEpoch,
        id: NotificationId,
        attempt: AttemptRecord,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = self.write().await?;
        finish_attempt(&mut tx, epoch, id, &attempt, AttemptOutcome::Permanent).await?;
        sqlx::query!(
            "UPDATE notifications SET status = 'dead' WHERE id = ?1",
            key
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn release_notifications(
        &self,
        epoch: LeaseEpoch,
        ids: &[NotificationId],
    ) -> Result<u64, StoreError> {
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        let mut released = 0;
        for id in ids {
            let key = id.to_string();
            released += sqlx::query!(
                "UPDATE notifications
                 SET status = 'pending', locked_until = NULL, attempts = max(attempts - 1, 0)
                 WHERE id = ?1 AND status = 'sending'",
                key
            )
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        }
        tx.commit().await.map_err(db)?;
        Ok(released)
    }

    async fn revive_notification(
        &self,
        id: NotificationId,
        now: Timestamp,
    ) -> Result<Notification, StoreError> {
        let key = id.to_string();
        let now = Ts(now);
        let mut tx = self.write().await?;
        let status = sqlx::query_scalar!("SELECT status FROM notifications WHERE id = ?1", key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        if status != "dead" {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        sqlx::query!(
            "UPDATE notifications
             SET status = 'pending', attempts = 0, next_attempt_at = ?2, locked_until = NULL,
                 last_error = NULL, last_http_status = NULL
             WHERE id = ?1",
            key,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let row = fetch_notification(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        tx.commit().await.map_err(db)?;
        Ok(row)
    }

    async fn list_notifications(
        &self,
        filter: &NotificationListFilter,
        page: &PageRequest,
    ) -> Result<Page<Notification>, StoreError> {
        let status = filter.status.as_ref().map(enum_text).transpose()?;
        let channel_id = filter.channel_id.map(|id| id.to_string());
        let (after_at, after_id) = after::<(Timestamp, NotificationId)>(page)?.unzip();
        let after_at = ts_opt(after_at);
        let after_id = after_id.map(|id| id.to_string());
        let limit = fetch_limit(page);
        let rows = select_notifications!(
            "WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR channel_id = ?2)
               AND (?3 IS NULL OR (created_at, id) < (?3, ?4))
             ORDER BY created_at DESC, id DESC
             LIMIT ?5",
            status,
            channel_id,
            after_at,
            after_id,
            limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(Notification::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        into_page(rows, page, |row| (row.created_at, row.id))
    }

    async fn get_notification(&self, id: NotificationId) -> Result<NotificationDetail, StoreError> {
        let key = id.to_string();
        let mut tx = self.read().await?;
        let notification = fetch_notification(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        let attempts = sqlx::query_as!(
            AttemptRow,
            r#"SELECT notification_id, attempt, started_at AS "started_at: Ts", duration_ms,
                      outcome, http_status, error
               FROM delivery_attempts
               WHERE notification_id = ?1
               ORDER BY started_at, seq"#,
            key
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?
        .into_iter()
        .map(DeliveryAttempt::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        Ok(NotificationDetail {
            notification,
            attempts,
        })
    }

    async fn outbox_counts(&self) -> Result<OutboxCounts, StoreError> {
        let groups = sqlx::query!(
            r#"SELECT status, COUNT(*) AS "count!: i64" FROM notifications
               WHERE status IN ('pending', 'sending', 'dead')
               GROUP BY status"#
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        let mut counts = OutboxCounts::default();
        for group in groups {
            let count = uint(group.count)?;
            match parse_enum::<NotificationStatus>(&group.status)? {
                NotificationStatus::Pending => counts.pending = count,
                NotificationStatus::Sending => counts.sending = count,
                NotificationStatus::Dead => counts.dead = count,
                NotificationStatus::Delivered | NotificationStatus::Suppressed => {}
            }
        }
        Ok(counts)
    }
}
