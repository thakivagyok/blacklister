//! The notification outbox.

use std::time::Duration;

use blacklister_core::{
    domain::NotificationId,
    storage::{
        AttemptOutcome, AttemptRecord, ClaimToken, ClaimedNotification, DeliveryAttempt,
        LeaseEpoch, MarkOutcome, NewNotification, Notification, NotificationClaim,
        NotificationDetail, NotificationListFilter, NotificationStatus, OutboxCounts, OutboxRepo,
        Page, PageRequest, PausedKinds, StoreError,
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

/// A row returned by a claim: the outbox row and its new claim token.
struct ClaimedRow {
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
    claim_seq: i64,
}

impl TryFrom<ClaimedRow> for ClaimedNotification {
    type Error = StoreError;

    fn try_from(row: ClaimedRow) -> Result<Self, StoreError> {
        let token = ClaimToken(uint(row.claim_seq)?);
        let notification = Notification::try_from(NotificationRow {
            id: row.id,
            channel_id: row.channel_id,
            dedupe_key: row.dedupe_key,
            payload: row.payload,
            status: row.status,
            attempts: row.attempts,
            next_attempt_at: row.next_attempt_at,
            locked_until: row.locked_until,
            last_error: row.last_error,
            last_http_status: row.last_http_status,
            created_at: row.created_at,
            delivered_at: row.delivered_at,
        })?;
        Ok(Self {
            notification,
            token,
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

/// Fences and checks that the row is `sending` under `claim`; [`MarkOutcome::Stale`] (nothing
/// written) if not. Then records the attempt and stores its error and HTTP status on the row;
/// the caller moves the row to its next status in the same transaction.
async fn finish_attempt(
    conn: &mut SqliteConnection,
    epoch: LeaseEpoch,
    claim: NotificationClaim,
    attempt: &AttemptRecord,
    outcome: AttemptOutcome,
) -> Result<MarkOutcome, StoreError> {
    fence(conn, epoch).await?;
    let id = claim.id;
    let key = id.to_string();
    let row = sqlx::query!(
        "SELECT status, attempts, claim_seq FROM notifications WHERE id = ?1",
        key
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?
    .ok_or_else(|| StoreError::not_found("notification", id))?;
    if row.status != "sending" || uint::<u64>(row.claim_seq)? != claim.token.0 {
        return Ok(MarkOutcome::Stale);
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
    Ok(MarkOutcome::Recorded)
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
        paused: PausedKinds,
    ) -> Result<Vec<ClaimedNotification>, StoreError> {
        let locked_until = Ts(plus(now, lease));
        let email_paused = paused.email;
        let now = Ts(now);
        let limit = i64::from(limit);
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        // A lease `UPDATE ... RETURNING`: due pending rows, and sending rows whose claim
        // expired (a crashed dispatcher), of enabled channels only: rows of a disabled
        // channel, or of a paused kind, wait. The write lock serializes concurrent claims.
        let rows = sqlx::query_as!(
            ClaimedRow,
            r#"UPDATE notifications
               SET status = 'sending', locked_until = ?2, attempts = attempts + 1,
                   claim_seq = claim_seq + 1
               WHERE id IN (
                   SELECT id FROM notifications
                   WHERE ((status = 'pending' AND next_attempt_at <= ?1)
                          OR (status = 'sending'
                              AND (locked_until IS NULL OR locked_until <= ?1)))
                     AND channel_id IN (SELECT id FROM channels
                                        WHERE enabled = 1 AND NOT (kind = 'email' AND ?4))
                   ORDER BY next_attempt_at, id
                   LIMIT ?3)
               RETURNING id AS "id!", channel_id AS "channel_id!", dedupe_key AS "dedupe_key!",
                         payload AS "payload!", status AS "status!", attempts AS "attempts!",
                         next_attempt_at AS "next_attempt_at!: Ts",
                         locked_until AS "locked_until: Ts", last_error, last_http_status,
                         created_at AS "created_at!: Ts", delivered_at AS "delivered_at: Ts",
                         claim_seq AS "claim_seq!""#,
            now,
            locked_until,
            limit,
            email_paused,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let mut claimed = rows
            .into_iter()
            .map(ClaimedNotification::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        // `RETURNING` does not keep the order of the subquery.
        claimed.sort_by_key(|row| (row.notification.next_attempt_at, row.notification.id));
        Ok(claimed)
    }

    async fn mark_delivered(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
        now: Timestamp,
    ) -> Result<MarkOutcome, StoreError> {
        let key = claim.id.to_string();
        let now = Ts(now);
        let mut tx = self.write().await?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Delivered).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications SET status = 'delivered', delivered_at = ?2 WHERE id = ?1",
            key,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(MarkOutcome::Recorded)
    }

    async fn mark_retry(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        next_attempt_at: Timestamp,
        attempt: AttemptRecord,
    ) -> Result<MarkOutcome, StoreError> {
        let key = claim.id.to_string();
        let next_attempt_at = Ts(next_attempt_at);
        let mut tx = self.write().await?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Retryable).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications SET status = 'pending', next_attempt_at = ?2 WHERE id = ?1",
            key,
            next_attempt_at
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(MarkOutcome::Recorded)
    }

    async fn mark_dead(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
    ) -> Result<MarkOutcome, StoreError> {
        let key = claim.id.to_string();
        let mut tx = self.write().await?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Permanent).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications SET status = 'dead' WHERE id = ?1",
            key
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(MarkOutcome::Recorded)
    }

    async fn release_notifications(
        &self,
        epoch: LeaseEpoch,
        claims: &[NotificationClaim],
    ) -> Result<u64, StoreError> {
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        let mut released = 0;
        for claim in claims {
            // A token beyond the column's range was never handed out.
            let Ok(token) = i64::try_from(claim.token.0) else {
                continue;
            };
            let key = claim.id.to_string();
            released += sqlx::query!(
                "UPDATE notifications
                 SET status = 'pending', locked_until = NULL, attempts = max(attempts - 1, 0)
                 WHERE id = ?1 AND status = 'sending' AND claim_seq = ?2",
                key,
                token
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

    async fn discard_notification(&self, id: NotificationId) -> Result<Notification, StoreError> {
        let key = id.to_string();
        let mut tx = self.write().await?;
        let row = fetch_notification(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        if row.status != NotificationStatus::Dead {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        // The attempts go by the cascade.
        sqlx::query!("DELETE FROM notifications WHERE id = ?1", key)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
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

    async fn outbox_counts(&self, paused: PausedKinds) -> Result<OutboxCounts, StoreError> {
        let email_paused = paused.email;
        let groups = sqlx::query!(
            r#"SELECT n.status AS "status!", COUNT(*) AS "count!: i64",
                      COALESCE(SUM(c.enabled = 0 OR (c.kind = 'email' AND ?1)), 0)
                          AS "paused!: i64"
               FROM notifications AS n LEFT JOIN channels AS c ON c.id = n.channel_id
               WHERE n.status IN ('pending', 'sending', 'dead')
               GROUP BY n.status"#,
            email_paused
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        let mut counts = OutboxCounts::default();
        for group in groups {
            let count = uint(group.count)?;
            let paused: u64 = uint(group.paused)?;
            match parse_enum::<NotificationStatus>(&group.status)? {
                NotificationStatus::Pending => {
                    counts.pending = count;
                    counts.paused += paused;
                }
                NotificationStatus::Sending => {
                    counts.sending = count;
                    counts.paused += paused;
                }
                NotificationStatus::Dead => counts.dead = count,
                NotificationStatus::Delivered | NotificationStatus::Suppressed => {}
            }
        }
        Ok(counts)
    }
}
