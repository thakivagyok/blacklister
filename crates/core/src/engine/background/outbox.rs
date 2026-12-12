//! Outbox dispatcher.
//!
//! [`run`] is active only while this replica leads. Per leader session it keeps up to
//! [`OutboxConfig::max_concurrency`] deliveries in flight: it claims due rows
//! ([`OutboxRepo::claim_notifications`]: `pending` and due, or `sending` with an expired
//! claim after a crash) under the session's epoch whenever a slot is free and it was woken
//! by `EngineContext::outbox_wake`, a finished delivery or the
//! [`OutboxConfig::poll_interval`] tick. Each claimed row is sent once through
//! [`Notifier::send`] and its result recorded explicitly (plan section 6):
//!
//! - delivered: `mark_delivered`;
//! - retryable (5xx, 429, timeout, network): `mark_retry` at `now + delay`, where the delay
//!   is full-jitter exponential backoff capped at [`BackoffPolicy::cap`] that honours
//!   `Retry-After` ([`retry_decision`]);
//! - permanent failure, exhausted attempts ([`BackoffPolicy::max_attempts`]), or a missing or
//!   disabled channel: `mark_dead`.
//!
//! Delivery is at least once. When the session ends (lease lost, shutdown) in-flight sends
//! are aborted and their claims given back with `release_notifications` within
//! [`ShutdownConfig::outbox`](crate::engine::ShutdownConfig::outbox). A fenced write means
//! another replica leads now: the dispatcher stops at once and waits for the next session.
//!
//! Also backs `EngineHandle::test_channel` ([`test_channel`]), which sends a
//! [`NotificationData::Test`] payload directly, without an outbox row.

use std::{collections::HashSet, sync::Arc, time::Duration};

use jiff::Timestamp;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::{
    domain::{
        BackoffPolicy, ChannelId, NotificationData, NotificationId, NotificationPayload,
        RetryDecision, TestMessage, retry_decision,
    },
    engine::{
        config::OutboxConfig,
        context::{EngineContext, LeaderSession},
        types::EngineError,
    },
    ports::{Clock, DeliveryOutcome, Deps, Notifier},
    storage::{
        AttemptRecord, ChannelKind, ChannelRepo, LeaseEpoch, Notification, NotificationStatus,
        OutboxRepo, StoreError,
    },
};

/// What happens to a row after one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// The receiver accepted it.
    Delivered,
    /// Try again after this delay.
    Retry(Duration),
    /// Give up until revived.
    Dead,
}

impl Disposition {
    /// The `status` label of `blacklister_notifications_total`.
    const fn label(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Retry(_) => "retry",
            Self::Dead => "dead",
        }
    }
}

/// Applies the dispatcher state machine to the outcome of attempt number `attempts`.
///
/// `random` is a value in `[0, 1)` that picks the jittered delay.
pub(crate) fn disposition(
    outcome: &DeliveryOutcome,
    attempts: u32,
    policy: &BackoffPolicy,
    random: f64,
) -> Disposition {
    match outcome {
        DeliveryOutcome::Delivered { .. } => Disposition::Delivered,
        DeliveryOutcome::Permanent { .. } => Disposition::Dead,
        DeliveryOutcome::Retryable { retry_after, .. } => {
            match retry_decision(policy, attempts, random, *retry_after) {
                RetryDecision::RetryAfter(delay) => Disposition::Retry(delay),
                RetryDecision::GiveUp => Disposition::Dead,
            }
        }
    }
}

/// How a dispatching session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Shutdown or the session was cancelled.
    Stopped,
    /// A write was fenced: another replica leads.
    Fenced,
}

/// The result of one delivery task.
#[derive(Debug)]
struct Finished {
    /// The row.
    id: NotificationId,
    /// Kind of its channel, if the channel exists.
    kind: Option<ChannelKind>,
    /// What was recorded, or why recording failed.
    result: Result<Disposition, StoreError>,
}

/// Runs the outbox dispatcher until `cancel` fires or the lease loop goes away.
///
/// Dispatches only while `leader_rx` holds a live [`LeaderSession`]; wakes on
/// `ctx.outbox_wake` (call `notify_one` after committing outbox rows, so that a wake-up
/// during a busy phase is not lost) or every [`OutboxConfig::poll_interval`].
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    mut leader_rx: watch::Receiver<Option<LeaderSession>>,
    cancel: CancellationToken,
) {
    while let Some(session) = super::wait_for_session(&mut leader_rx, &cancel).await {
        tracing::debug!(epoch = %session.epoch, "outbox dispatcher started");
        let end = Dispatcher::new(Arc::clone(&ctx), session.clone())
            .run(&cancel)
            .await;
        if end == End::Fenced {
            // Step back until the lease loop notices and ends the session.
            tokio::select! {
                () = cancel.cancelled() => {}
                () = session.cancel.cancelled() => {}
            }
        }
        tracing::debug!(epoch = %session.epoch, ?end, "outbox dispatcher stopped");
    }
}

/// The dispatcher of one leader session.
struct Dispatcher<D: Deps> {
    ctx: Arc<EngineContext<D>>,
    session: LeaderSession,
    /// Delivery tasks in flight.
    in_flight: JoinSet<Finished>,
    /// Rows claimed and not yet finished; released on stop.
    claimed: HashSet<NotificationId>,
    /// The last claim returned less than asked for: claim again only on a wake-up or tick.
    drained: bool,
}

impl<D: Deps> Dispatcher<D> {
    fn new(ctx: Arc<EngineContext<D>>, session: LeaderSession) -> Self {
        Self {
            ctx,
            session,
            in_flight: JoinSet::new(),
            claimed: HashSet::new(),
            drained: false,
        }
    }

    fn config(&self) -> &OutboxConfig {
        &self.ctx.config.outbox
    }

    /// Dispatches until the session ends, then aborts and releases what is in flight.
    async fn run(mut self, cancel: &CancellationToken) -> End {
        let mut poll = tokio::time::interval(super::period(self.config().poll_interval));
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let session_cancel = self.session.cancel.clone();
        let ctx = Arc::clone(&self.ctx);
        let mut claim = false;
        let end = loop {
            if claim && let Err(end) = self.fill().await {
                break end;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => break End::Stopped,
                () = session_cancel.cancelled() => break End::Stopped,
                Some(joined) = self.in_flight.join_next(), if !self.in_flight.is_empty() => {
                    if let Err(end) = self.finish(joined) {
                        break end;
                    }
                    claim = !self.drained;
                }
                () = ctx.outbox_wake.notified() => {
                    self.drained = false;
                    claim = true;
                }
                _ = poll.tick() => {
                    self.drained = false;
                    claim = true;
                    self.update_gauges().await;
                }
            }
        };
        self.stop().await;
        end
    }

    /// Claims as many rows as there are free slots and starts their delivery.
    async fn fill(&mut self) -> Result<(), End> {
        let config = *self.config();
        let free = config.max_concurrency.saturating_sub(self.in_flight.len());
        let limit = u32::try_from(free)
            .unwrap_or(u32::MAX)
            .min(config.batch_size);
        if limit == 0 {
            return Ok(());
        }
        let now = self.ctx.deps.clock().now();
        let claimed = self
            .ctx
            .deps
            .store()
            .claim_notifications(self.session.epoch, limit, now, config.claim_lease)
            .await;
        let rows = match claimed {
            Ok(rows) => rows,
            Err(error @ StoreError::Fenced { .. }) => {
                tracing::warn!(%error, "outbox claim was fenced; stepping back");
                return Err(End::Fenced);
            }
            Err(error) => {
                tracing::warn!(%error, "claiming notifications failed");
                self.drained = true;
                return Ok(());
            }
        };
        self.drained = rows.len() < usize::try_from(limit).unwrap_or(usize::MAX);
        for row in rows {
            self.claimed.insert(row.id);
            self.in_flight
                .spawn(deliver(Arc::clone(&self.ctx), self.session.epoch, row));
        }
        Ok(())
    }

    /// Handles a finished delivery task.
    fn finish(&mut self, joined: Result<Finished, tokio::task::JoinError>) -> Result<(), End> {
        let finished = match joined {
            Ok(finished) => finished,
            Err(error) => {
                // Only a panic gets here (tasks are aborted in `stop` only). Its row stays in
                // `claimed`: released when the session ends, or retried once the claim
                // expires.
                tracing::error!(%error, "a delivery task failed");
                return Ok(());
            }
        };
        self.claimed.remove(&finished.id);
        let kind = finished.kind.map_or("unknown", kind_label);
        match finished.result {
            Ok(disposition) => {
                metrics::counter!(
                    "blacklister_notifications_total",
                    "kind" => kind,
                    "status" => disposition.label(),
                )
                .increment(1);
                Ok(())
            }
            Err(error @ StoreError::Fenced { .. }) => {
                tracing::warn!(id = %finished.id, %error, "recording a delivery was fenced; stepping back");
                Err(End::Fenced)
            }
            Err(error) => {
                tracing::warn!(id = %finished.id, %error, "recording a delivery failed");
                Ok(())
            }
        }
    }

    /// Aborts in-flight deliveries and gives their claims back.
    async fn stop(mut self) {
        self.in_flight.abort_all();
        while let Some(joined) = self.in_flight.join_next().await {
            if let Ok(finished) = joined {
                self.claimed.remove(&finished.id);
            }
        }
        if self.claimed.is_empty() {
            return;
        }
        let ids: Vec<NotificationId> = self.claimed.drain().collect();
        let release = self
            .ctx
            .deps
            .store()
            .release_notifications(self.session.epoch, &ids);
        match tokio::time::timeout(self.ctx.config.shutdown.outbox, release).await {
            Ok(Ok(released)) => tracing::info!(released, "released outbox claims"),
            Ok(Err(error)) => tracing::warn!(
                %error,
                claims = ids.len(),
                "releasing outbox claims failed; they are retried once they expire"
            ),
            Err(_elapsed) => tracing::warn!(
                claims = ids.len(),
                "releasing outbox claims timed out; they are retried once they expire"
            ),
        }
    }

    /// Sets `blacklister_outbox_pending` and `blacklister_outbox_dead`.
    async fn update_gauges(&self) {
        match self.ctx.deps.store().outbox_counts().await {
            Ok(counts) => {
                metrics::gauge!("blacklister_outbox_pending")
                    .set(super::gauge_value(counts.pending));
                metrics::gauge!("blacklister_outbox_dead").set(super::gauge_value(counts.dead));
            }
            Err(error) => tracing::debug!(%error, "reading outbox counts failed"),
        }
    }
}

/// Performs and records one delivery attempt of a claimed row.
async fn deliver<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    row: Notification,
) -> Finished {
    let deps = &ctx.deps;
    let started_at = deps.clock().now();
    let start = Instant::now();
    let channel = match deps.store().get_channel(row.channel_id).await {
        Ok(channel) => channel,
        Err(error) if error.is_not_found() => {
            let attempt = failed_attempt(started_at, start, "channel not found");
            return Finished {
                id: row.id,
                kind: None,
                result: record_dead(&ctx, epoch, row.id, attempt).await,
            };
        }
        Err(error) => {
            // The row stays claimed and is retried once its claim expires.
            return Finished {
                id: row.id,
                kind: None,
                result: Err(error),
            };
        }
    };
    let kind = Some(channel.config.kind());
    if !channel.enabled {
        let attempt = failed_attempt(started_at, start, "channel disabled");
        return Finished {
            id: row.id,
            kind,
            result: record_dead(&ctx, epoch, row.id, attempt).await,
        };
    }

    let outcome = deps.notifier().send(&channel, &row).await;
    let attempt = AttemptRecord {
        started_at,
        duration: start.elapsed(),
        http_status: outcome.http_status(),
        error: outcome.error().map(str::to_owned),
    };
    let disposition = disposition(
        &outcome,
        row.attempts,
        &ctx.config.outbox.backoff,
        rand::random(),
    );
    let store = deps.store();
    let recorded = match disposition {
        Disposition::Delivered => {
            store
                .mark_delivered(epoch, row.id, attempt, deps.clock().now())
                .await
        }
        Disposition::Retry(delay) => {
            let next = plus(deps.clock().now(), delay);
            tracing::debug!(id = %row.id, attempts = row.attempts, %next, "delivery failed; retrying");
            store.mark_retry(epoch, row.id, next, attempt).await
        }
        Disposition::Dead => {
            tracing::warn!(id = %row.id, attempts = row.attempts, error = ?outcome.error(), "notification is dead");
            store.mark_dead(epoch, row.id, attempt).await
        }
    };
    Finished {
        id: row.id,
        kind,
        result: recorded.map(|()| disposition),
    }
}

/// Marks a row dead because it cannot be sent at all.
async fn record_dead<D: Deps>(
    ctx: &EngineContext<D>,
    epoch: LeaseEpoch,
    id: NotificationId,
    attempt: AttemptRecord,
) -> Result<Disposition, StoreError> {
    tracing::warn!(%id, error = ?attempt.error, "notification is dead");
    match ctx.deps.store().mark_dead(epoch, id, attempt).await {
        Ok(()) => Ok(Disposition::Dead),
        // The channel was deleted together with its notifications.
        Err(error) if error.is_not_found() => Ok(Disposition::Dead),
        Err(error) => Err(error),
    }
}

/// An attempt that failed before anything was sent.
fn failed_attempt(started_at: Timestamp, start: Instant, error: &str) -> AttemptRecord {
    AttemptRecord {
        started_at,
        duration: start.elapsed(),
        http_status: None,
        error: Some(error.to_owned()),
    }
}

/// Sends a test message to one channel (enabled or not) directly, without an outbox row, and
/// returns what the receiver said. Works on every replica.
pub(crate) async fn test_channel<D: Deps>(
    ctx: &EngineContext<D>,
    channel_id: ChannelId,
) -> Result<DeliveryOutcome, EngineError> {
    let channel = ctx
        .deps
        .store()
        .get_channel(channel_id)
        .await
        .map_err(|error| match error {
            StoreError::NotFound { entity, id } => EngineError::NotFound { entity, id },
            other => EngineError::Store(other),
        })?;
    let now = ctx.deps.clock().now();
    let id = NotificationId::generate();
    let notification = Notification {
        id,
        channel_id,
        dedupe_key: format!("test:{id}"),
        payload: NotificationPayload {
            timestamp: now,
            data: NotificationData::Test(TestMessage {
                channel_id,
                message: format!(
                    "Test message from blacklister to channel `{}`.",
                    channel.name
                ),
            }),
        },
        status: NotificationStatus::Sending,
        attempts: 1,
        next_attempt_at: now,
        locked_until: None,
        last_error: None,
        last_http_status: None,
        created_at: now,
        delivered_at: None,
    };
    Ok(ctx.deps.notifier().send(&channel, &notification).await)
}

/// The `kind` label of `blacklister_notifications_total`.
const fn kind_label(kind: ChannelKind) -> &'static str {
    match kind {
        ChannelKind::Email => "email",
        ChannelKind::Slack => "slack",
        ChannelKind::Webhook => "webhook",
    }
}

/// `now + delay`, saturating at the end of time.
fn plus(now: Timestamp, delay: Duration) -> Timestamp {
    now.saturating_add(delay).unwrap_or(Timestamp::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposition_follows_the_state_machine() {
        let policy = BackoffPolicy {
            base: Duration::from_secs(30),
            cap: Duration::from_hours(6),
            max_attempts: 3,
        };
        assert_eq!(
            disposition(&DeliveryOutcome::delivered(), 3, &policy, 0.5),
            Disposition::Delivered
        );
        assert_eq!(
            disposition(&DeliveryOutcome::permanent("400"), 1, &policy, 0.5),
            Disposition::Dead
        );
        assert_eq!(
            disposition(&DeliveryOutcome::retryable("503"), 1, &policy, 0.5),
            Disposition::Retry(Duration::from_secs(15))
        );
        assert_eq!(
            disposition(&DeliveryOutcome::retryable("503"), 2, &policy, 1.0),
            Disposition::Retry(Duration::from_mins(1))
        );
        assert_eq!(
            disposition(&DeliveryOutcome::retryable("503"), 3, &policy, 0.5),
            Disposition::Dead
        );
        let throttled = DeliveryOutcome::Retryable {
            error: "429".into(),
            http_status: Some(429),
            retry_after: Some(Duration::from_mins(10)),
        };
        assert_eq!(
            disposition(&throttled, 1, &policy, 0.5),
            Disposition::Retry(Duration::from_mins(10))
        );
        let far = DeliveryOutcome::Retryable {
            error: "429".into(),
            http_status: Some(429),
            retry_after: Some(Duration::from_hours(48)),
        };
        assert_eq!(
            disposition(&far, 1, &policy, 0.5),
            Disposition::Retry(Duration::from_hours(6))
        );
    }
}
