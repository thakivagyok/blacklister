//! Notification channels and the outbox.

use std::{collections::HashSet, time::Duration};

use blacklister_core::{
    domain::{ChannelId, NotificationId},
    storage::{
        AttemptOutcome, AttemptRecord, Channel, ChannelPatch, ChannelRepo, ClaimToken,
        ClaimedNotification, DeliveryAttempt, LeaseEpoch, MarkOutcome, NewChannel, NewNotification,
        Notification, NotificationClaim, NotificationDetail, NotificationListFilter,
        NotificationStatus, OutboxCounts, OutboxRepo, Page, PageRequest, PausedKinds,
        SecretEnvelope, StoreError,
    },
};
use jiff::Timestamp;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    PgStore,
    convert::{
        Ts, after, db, enum_name, fence, fetch_limit, from_http_status, from_json, from_opt_ts,
        from_ts, http_status, is_unique_violation, paginate, parse_enum, plus, to_json, to_u32,
        to_u64, ts,
    },
};

// ---------------------------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------------------------

struct ChannelRow {
    id: Uuid,
    name: String,
    config: serde_json::Value,
    secret: Option<Vec<u8>>,
    filter: serde_json::Value,
    digest: bool,
    enabled: bool,
    created_at: Ts,
    updated_at: Ts,
}

impl TryFrom<ChannelRow> for Channel {
    type Error = StoreError;

    fn try_from(row: ChannelRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: ChannelId::from_uuid(row.id),
            name: row.name,
            config: from_json(row.config)?,
            secret: row.secret.map(SecretEnvelope::new),
            filter: from_json(row.filter)?,
            digest: row.digest,
            enabled: row.enabled,
            created_at: from_ts(row.created_at),
            updated_at: from_ts(row.updated_at),
        })
    }
}

impl ChannelRepo for PgStore {
    async fn list_channels(&self, enabled: Option<bool>) -> Result<Vec<Channel>, StoreError> {
        sqlx::query_as!(
            ChannelRow,
            "SELECT id, name, config, secret, filter, digest, enabled, created_at, updated_at
             FROM channels
             WHERE ($1::boolean IS NULL OR enabled = $1)
             ORDER BY id",
            enabled,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?
        .into_iter()
        .map(Channel::try_from)
        .collect()
    }

    async fn get_channel(&self, id: ChannelId) -> Result<Channel, StoreError> {
        sqlx::query_as!(
            ChannelRow,
            "SELECT id, name, config, secret, filter, digest, enabled, created_at, updated_at
             FROM channels WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("channel", id))?
        .try_into()
    }

    async fn create_channel(&self, new: NewChannel, now: Timestamp) -> Result<Channel, StoreError> {
        sqlx::query_as!(
            ChannelRow,
            "INSERT INTO channels (id, name, kind, config, secret, filter, digest, enabled,
                                   created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
             RETURNING id, name, config, secret, filter, digest, enabled, created_at, updated_at",
            new.id.as_uuid(),
            new.name,
            enum_name(&new.config.kind())?,
            to_json(&new.config)?,
            new.secret.as_ref().map(SecretEnvelope::as_bytes),
            to_json(&new.filter)?,
            new.digest,
            new.enabled,
            ts(now),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| {
            if is_unique_violation(&error, "channels_pkey") {
                StoreError::Conflict(format!("channel {} already exists", new.id))
            } else {
                db(error)
            }
        })?
        .try_into()
    }

    async fn update_channel(
        &self,
        id: ChannelId,
        patch: ChannelPatch,
        now: Timestamp,
    ) -> Result<Channel, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let mut channel: Channel = sqlx::query_as!(
            ChannelRow,
            "SELECT id, name, config, secret, filter, digest, enabled, created_at, updated_at
             FROM channels WHERE id = $1 FOR UPDATE",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("channel", id))?
        .try_into()?;
        if let Some(config) = &patch.config
            && config.kind() != channel.config.kind()
        {
            return Err(StoreError::Conflict(
                "the kind of a channel cannot change".to_owned(),
            ));
        }
        if let Some(name) = patch.name {
            channel.name = name;
        }
        if let Some(config) = patch.config {
            channel.config = config;
        }
        if let Some(secret) = patch.secret {
            channel.secret = secret;
        }
        if let Some(filter) = patch.filter {
            channel.filter = filter;
        }
        if let Some(digest) = patch.digest {
            channel.digest = digest;
        }
        if let Some(enabled) = patch.enabled {
            channel.enabled = enabled;
        }
        channel.updated_at = now;
        sqlx::query!(
            "UPDATE channels
             SET name = $2, config = $3, secret = $4, filter = $5, digest = $6, enabled = $7,
                 updated_at = $8
             WHERE id = $1",
            id.as_uuid(),
            channel.name,
            to_json(&channel.config)?,
            channel.secret.as_ref().map(SecretEnvelope::as_bytes),
            to_json(&channel.filter)?,
            channel.digest,
            channel.enabled,
            ts(now),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(channel)
    }

    async fn delete_channel(&self, id: ChannelId) -> Result<(), StoreError> {
        // Notifications and their attempts go with it (`ON DELETE CASCADE`).
        let result = sqlx::query!("DELETE FROM channels WHERE id = $1", id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(db)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::not_found("channel", id));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------------------------

struct NotificationRow {
    id: Uuid,
    channel_id: Uuid,
    dedupe_key: String,
    payload: serde_json::Value,
    status: String,
    attempts: i64,
    next_attempt_at: Ts,
    locked_until: Option<Ts>,
    last_error: Option<String>,
    last_http_status: Option<i32>,
    created_at: Ts,
    delivered_at: Option<Ts>,
}

impl TryFrom<NotificationRow> for Notification {
    type Error = StoreError;

    fn try_from(row: NotificationRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: NotificationId::from_uuid(row.id),
            channel_id: ChannelId::from_uuid(row.channel_id),
            dedupe_key: row.dedupe_key,
            payload: from_json(row.payload)?,
            status: parse_enum(&row.status)?,
            attempts: to_u32(row.attempts)?,
            next_attempt_at: from_ts(row.next_attempt_at),
            locked_until: from_opt_ts(row.locked_until),
            last_error: row.last_error,
            last_http_status: from_http_status(row.last_http_status)?,
            created_at: from_ts(row.created_at),
            delivered_at: from_opt_ts(row.delivered_at),
        })
    }
}

fn into_notifications(rows: Vec<NotificationRow>) -> Result<Vec<Notification>, StoreError> {
    rows.into_iter().map(Notification::try_from).collect()
}

/// Of the given channel ids, the ones that exist, locked `FOR KEY SHARE` until the end of the
/// transaction so they cannot be deleted before their notifications are inserted.
async fn lock_existing_channels(
    conn: &mut PgConnection,
    ids: impl IntoIterator<Item = ChannelId>,
) -> Result<HashSet<ChannelId>, StoreError> {
    let mut ids: Vec<Uuid> = ids.into_iter().map(|id| id.as_uuid()).collect();
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    ids.sort_unstable();
    ids.dedup();
    let rows = sqlx::query_scalar!(
        "SELECT id FROM channels WHERE id = ANY ($1) ORDER BY id FOR KEY SHARE",
        &ids,
    )
    .fetch_all(conn)
    .await
    .map_err(db)?;
    Ok(rows.into_iter().map(ChannelId::from_uuid).collect())
}

/// Inserts outbox rows with the skipping rules of `WriteBatch::notifications`: rows of unknown
/// channels, rows whose id exists and rows whose `(channel_id, dedupe_key)` exists (in the
/// table or earlier in the input) are skipped. Returns the number inserted.
pub(crate) async fn insert_notifications(
    conn: &mut PgConnection,
    notifications: Vec<NewNotification>,
) -> Result<u64, StoreError> {
    if notifications.is_empty() {
        return Ok(0);
    }
    let channels =
        lock_existing_channels(conn, notifications.iter().map(|new| new.channel_id)).await?;
    let notifications: Vec<NewNotification> = notifications
        .into_iter()
        .filter(|new| channels.contains(&new.channel_id))
        .collect();
    if notifications.is_empty() {
        return Ok(0);
    }
    let len = notifications.len();
    let mut ids = Vec::with_capacity(len);
    let mut channel_ids = Vec::with_capacity(len);
    let mut keys = Vec::with_capacity(len);
    let mut payloads = Vec::with_capacity(len);
    let mut statuses = Vec::with_capacity(len);
    let mut created = Vec::with_capacity(len);
    for new in notifications {
        let status = if new.suppressed {
            NotificationStatus::Suppressed
        } else {
            NotificationStatus::Pending
        };
        ids.push(new.id.as_uuid());
        channel_ids.push(new.channel_id.as_uuid());
        payloads.push(to_json(&new.payload)?);
        keys.push(new.dedupe_key);
        statuses.push(enum_name(&status)?);
        created.push(ts(new.created_at));
    }
    // `ON CONFLICT DO NOTHING` without a target covers both the primary key and the
    // `(channel_id, dedupe_key)` constraint; `ORDER BY ord` makes the first duplicate win.
    let result = sqlx::query!(
        "INSERT INTO notifications (id, channel_id, dedupe_key, payload, status, attempts,
                                    next_attempt_at, created_at)
         SELECT id, channel_id, dedupe_key, payload, status, 0, created_at, created_at
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::jsonb[], $5::text[],
                     $6::timestamptz[])
              WITH ORDINALITY
              AS input (id, channel_id, dedupe_key, payload, status, created_at, ord)
         ORDER BY ord
         ON CONFLICT DO NOTHING",
        &ids,
        &channel_ids,
        &keys,
        &payloads,
        &statuses,
        &created,
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(result.rows_affected())
}

/// Fences and checks that the row is `sending` under `claim`; [`MarkOutcome::Stale`] (nothing
/// written) if not. Then records the attempt; the caller moves the row to its next status in
/// the same transaction.
async fn finish_attempt(
    conn: &mut PgConnection,
    epoch: LeaseEpoch,
    claim: NotificationClaim,
    attempt: &AttemptRecord,
    outcome: AttemptOutcome,
) -> Result<MarkOutcome, StoreError> {
    fence(conn, epoch).await?;
    let id = claim.id;
    let row = sqlx::query!(
        "SELECT status, attempts, claim_seq FROM notifications WHERE id = $1 FOR UPDATE",
        id.as_uuid(),
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?
    .ok_or_else(|| StoreError::not_found("notification", id))?;
    if row.status != enum_name(&NotificationStatus::Sending)?
        || to_u64(row.claim_seq)? != claim.token.0
    {
        return Ok(MarkOutcome::Stale);
    }
    let duration_ms = u64::try_from(attempt.duration.as_millis()).unwrap_or(u64::MAX);
    sqlx::query!(
        "INSERT INTO delivery_attempts (notification_id, attempt, started_at, duration_ms,
                                        outcome, http_status, error)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        id.as_uuid(),
        row.attempts,
        ts(attempt.started_at),
        i64::try_from(duration_ms).unwrap_or(i64::MAX),
        enum_name(&outcome)?,
        http_status(attempt.http_status),
        attempt.error.as_deref(),
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(MarkOutcome::Recorded)
}

impl OutboxRepo for PgStore {
    async fn enqueue_notification(&self, new: NewNotification) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        if lock_existing_channels(&mut tx, [new.channel_id])
            .await?
            .is_empty()
        {
            return Err(StoreError::not_found("channel", new.channel_id));
        }
        let (id, channel_id, dedupe_key) = (new.id, new.channel_id, new.dedupe_key.clone());
        if insert_notifications(&mut tx, vec![new]).await? == 1 {
            tx.commit().await.map_err(db)?;
            return Ok(true);
        }
        // Not inserted: a duplicate key is a normal outcome, a reused id is a caller bug.
        let duplicate = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT FROM notifications
                              WHERE channel_id = $1 AND dedupe_key = $2) AS "exists!""#,
            channel_id.as_uuid(),
            dedupe_key,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if duplicate {
            Ok(false)
        } else {
            Err(StoreError::Conflict(format!(
                "notification {id} already exists"
            )))
        }
    }

    async fn claim_notifications(
        &self,
        epoch: LeaseEpoch,
        limit: u32,
        now: Timestamp,
        lease: Duration,
        paused: PausedKinds,
    ) -> Result<Vec<ClaimedNotification>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        // `SKIP LOCKED`: a row another transaction is claiming right now is left to it. Once
        // that claim commits the row is `sending` with a future `locked_until` and no longer
        // matches, so concurrent claims never return the same row. Rows of a disabled
        // channel, or of a paused kind, are skipped: they wait.
        let rows = sqlx::query!(
            "WITH due AS (
                 SELECT id FROM notifications
                 WHERE ((status = 'pending' AND next_attempt_at <= $1)
                        OR (status = 'sending' AND (locked_until IS NULL OR locked_until <= $1)))
                   AND EXISTS (SELECT FROM channels AS c
                               WHERE c.id = notifications.channel_id AND c.enabled
                                 AND NOT (c.kind = 'email' AND $4))
                 ORDER BY next_attempt_at, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED
             )
             UPDATE notifications AS n
             SET status = 'sending', locked_until = $3, attempts = n.attempts + 1,
                 claim_seq = n.claim_seq + 1
             FROM due
             WHERE n.id = due.id
             RETURNING n.id, n.channel_id, n.dedupe_key, n.payload, n.status, n.attempts,
                       n.next_attempt_at, n.locked_until, n.last_error, n.last_http_status,
                       n.created_at, n.delivered_at, n.claim_seq",
            ts(now),
            i64::from(limit),
            ts(plus(now, lease)),
            paused.email,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let mut claimed = Vec::with_capacity(rows.len());
        for row in rows {
            let token = ClaimToken(to_u64(row.claim_seq)?);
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
            claimed.push(ClaimedNotification {
                notification,
                token,
            });
        }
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
        let id = claim.id;
        let mut tx = self.pool.begin().await.map_err(db)?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Delivered).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications
             SET status = 'delivered', locked_until = NULL, last_http_status = $2,
                 last_error = $3, delivered_at = $4
             WHERE id = $1",
            id.as_uuid(),
            http_status(attempt.http_status),
            attempt.error.as_deref(),
            ts(now),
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
        let id = claim.id;
        let mut tx = self.pool.begin().await.map_err(db)?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Retryable).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications
             SET status = 'pending', locked_until = NULL, last_http_status = $2,
                 last_error = $3, next_attempt_at = $4
             WHERE id = $1",
            id.as_uuid(),
            http_status(attempt.http_status),
            attempt.error.as_deref(),
            ts(next_attempt_at),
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
        let id = claim.id;
        let mut tx = self.pool.begin().await.map_err(db)?;
        let finished =
            finish_attempt(&mut tx, epoch, claim, &attempt, AttemptOutcome::Permanent).await?;
        if finished == MarkOutcome::Stale {
            return Ok(finished);
        }
        sqlx::query!(
            "UPDATE notifications
             SET status = 'dead', locked_until = NULL, last_http_status = $2, last_error = $3
             WHERE id = $1",
            id.as_uuid(),
            http_status(attempt.http_status),
            attempt.error.as_deref(),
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
        // A token beyond the column's range was never handed out.
        let (ids, tokens): (Vec<Uuid>, Vec<i64>) = claims
            .iter()
            .filter_map(|claim| Some((claim.id.as_uuid(), i64::try_from(claim.token.0).ok()?)))
            .unzip();
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        let result = sqlx::query!(
            "UPDATE notifications AS n
             SET status = 'pending', locked_until = NULL, attempts = GREATEST(n.attempts - 1, 0)
             FROM UNNEST($1::uuid[], $2::bigint[]) AS claim (id, token)
             WHERE n.id = claim.id AND n.claim_seq = claim.token AND n.status = 'sending'",
            &ids,
            &tokens,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(result.rows_affected())
    }

    async fn revive_notification(
        &self,
        id: NotificationId,
        now: Timestamp,
    ) -> Result<Notification, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let status = sqlx::query_scalar!(
            "SELECT status FROM notifications WHERE id = $1 FOR UPDATE",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("notification", id))?;
        if status != enum_name(&NotificationStatus::Dead)? {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        let row = sqlx::query_as!(
            NotificationRow,
            "UPDATE notifications
             SET status = 'pending', attempts = 0, next_attempt_at = $2, locked_until = NULL,
                 last_error = NULL, last_http_status = NULL
             WHERE id = $1
             RETURNING id, channel_id, dedupe_key, payload, status, attempts, next_attempt_at,
                       locked_until, last_error, last_http_status, created_at, delivered_at",
            id.as_uuid(),
            ts(now),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        row.try_into()
    }

    async fn discard_notification(&self, id: NotificationId) -> Result<Notification, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let status = sqlx::query_scalar!(
            "SELECT status FROM notifications WHERE id = $1 FOR UPDATE",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("notification", id))?;
        if status != enum_name(&NotificationStatus::Dead)? {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        // The attempts go by the cascade.
        let row = sqlx::query_as!(
            NotificationRow,
            "DELETE FROM notifications
             WHERE id = $1
             RETURNING id, channel_id, dedupe_key, payload, status, attempts, next_attempt_at,
                       locked_until, last_error, last_http_status, created_at, delivered_at",
            id.as_uuid(),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        row.try_into()
    }

    async fn list_notifications(
        &self,
        filter: &NotificationListFilter,
        page: &PageRequest,
    ) -> Result<Page<Notification>, StoreError> {
        let after: Option<(Timestamp, NotificationId)> = after(page)?;
        let status = filter.status.as_ref().map(enum_name).transpose()?;
        let rows = sqlx::query_as!(
            NotificationRow,
            "SELECT id, channel_id, dedupe_key, payload, status, attempts, next_attempt_at,
                    locked_until, last_error, last_http_status, created_at, delivered_at
             FROM notifications
             WHERE ($1::text IS NULL OR status = $1)
               AND ($2::uuid IS NULL OR channel_id = $2)
               AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4::uuid))
             ORDER BY created_at DESC, id DESC
             LIMIT $5",
            status,
            filter.channel_id.map(|id| id.as_uuid()),
            after.map(|(at, _)| ts(at)),
            after.map(|(_, id)| id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        paginate(into_notifications(rows)?, page, |row: &Notification| {
            (row.created_at, row.id)
        })
    }

    async fn get_notification(&self, id: NotificationId) -> Result<NotificationDetail, StoreError> {
        // One snapshot, so the attempts belong to the row as returned.
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(db)?;
        let notification: Notification = sqlx::query_as!(
            NotificationRow,
            "SELECT id, channel_id, dedupe_key, payload, status, attempts, next_attempt_at,
                    locked_until, last_error, last_http_status, created_at, delivered_at
             FROM notifications WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("notification", id))?
        .try_into()?;
        let rows = sqlx::query!(
            "SELECT attempt, started_at, duration_ms, outcome, http_status, error
             FROM delivery_attempts
             WHERE notification_id = $1
             ORDER BY started_at, id",
            id.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let mut attempts = Vec::with_capacity(rows.len());
        for row in rows {
            attempts.push(DeliveryAttempt {
                notification_id: id,
                attempt: to_u32(row.attempt)?,
                started_at: from_ts(row.started_at),
                duration_ms: to_u64(row.duration_ms)?,
                outcome: parse_enum(&row.outcome)?,
                http_status: from_http_status(row.http_status)?,
                error: row.error,
            });
        }
        Ok(NotificationDetail {
            notification,
            attempts,
        })
    }

    async fn outbox_counts(&self, paused: PausedKinds) -> Result<OutboxCounts, StoreError> {
        let row = sqlx::query!(
            r#"SELECT count(*) FILTER (WHERE n.status = 'pending') AS "pending!",
                      count(*) FILTER (WHERE n.status = 'sending') AS "sending!",
                      count(*) FILTER (WHERE n.status = 'dead') AS "dead!",
                      count(*) FILTER (
                          WHERE n.status IN ('pending', 'sending')
                            AND (NOT c.enabled OR (c.kind = 'email' AND $1))
                      ) AS "paused!"
               FROM notifications AS n LEFT JOIN channels AS c ON c.id = n.channel_id"#,
            paused.email,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(OutboxCounts {
            pending: to_u64(row.pending)?,
            sending: to_u64(row.sending)?,
            dead: to_u64(row.dead)?,
            paused: to_u64(row.paused)?,
        })
    }
}
