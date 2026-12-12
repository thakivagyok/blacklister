//! Outbox dispatcher.
//!
//! [`run`] is active only while this replica leads. Per leader session it keeps up to
//! [`OutboxConfig::max_concurrency`] deliveries in flight: it claims due rows
//! ([`OutboxRepo::claim_notifications`]: `pending` and due, or `sending` with an expired
//! claim after a crash) under the session's epoch whenever a slot is free and it was woken
//! by `EngineContext::outbox_wake`, a finished delivery or the
//! [`OutboxConfig::poll_interval`] tick. Each claimed row is sent once through
//! [`Notifier::send`] and its result recorded explicitly:
//!
//! - delivered: `mark_delivered`;
//! - retryable (5xx, 429, timeout, network): `mark_retry` at `now + delay`, where the delay
//!   is full-jitter exponential backoff capped at [`BackoffPolicy::cap`] that honours
//!   `Retry-After` ([`retry_decision`]);
//! - permanent failure, exhausted attempts ([`BackoffPolicy::max_attempts`]), or a deleted
//!   channel: `mark_dead` (deleting a channel normally deletes its rows with it; this covers
//!   a delete that races the claim).
//!
//! Rows of a disabled channel are not claimed ([`OutboxRepo::claim_notifications`] skips
//! them, an expired claim included); they keep their attempts and resume once the channel
//! is enabled again, at the next wake-up or poll. A channel disabled between claim and send
//! gets its row back through `release_notifications`, without consuming an attempt. Rows of
//! a kind this deployment cannot deliver ([`OutboxConfig::paused`]: email without an SMTP
//! relay) wait the same way. Such rows are counted in `blacklister_outbox_paused` (they are
//! also part of `blacklister_outbox_pending`).
//!
//! Every result is recorded under the [`NotificationClaim`] of the claim it belongs to. A send
//! can outlive its claim ([`OutboxConfig::claim_lease`]), after which the row is reclaimed and
//! sent again; the late result of the first send is then stale: the store writes nothing, and
//! the dispatcher logs it and counts it in `blacklister_outbox_stale_results_total{kind}`
//! instead of overwriting the outcome of the newer attempt.
//!
//! Delivery is at least once. When the session ends (lease lost, shutdown) in-flight sends
//! are aborted and their claims given back with `release_notifications` within
//! [`ShutdownConfig::outbox`](crate::engine::ShutdownConfig::outbox). A fenced write means
//! another replica leads now: the dispatcher stops at once and waits for the next session.
//!
//! `EngineHandle::test_channel`
//! ([`ondemand::test_channel`](crate::engine::scan::ondemand::test_channel)) sends a
//! [`NotificationData::Test`](crate::domain::NotificationData::Test) payload directly, without
//! an outbox row.

use std::{collections::HashSet, sync::Arc, time::Duration};

use jiff::Timestamp;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::{
    domain::{BackoffPolicy, RetryDecision, retry_decision},
    engine::{
        config::OutboxConfig,
        context::{EngineContext, LeaderSession},
        gauges::LeaderGauge,
    },
    ports::{Clock, DeliveryOutcome, Deps, Notifier},
    storage::{
        AttemptRecord, ChannelKind, ChannelRepo, ClaimedNotification, LeaseEpoch, MarkOutcome,
        NotificationClaim, OutboxRepo, StoreError,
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

/// What became of the result of one delivery task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// The row moved on as the disposition says.
    Applied(Disposition),
    /// The channel is disabled: the claim was given back, the row waits for the channel.
    Paused,
    /// The claim was no longer current: nothing was written. The label names the result
    /// that was discarded.
    Stale(&'static str),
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
pub(super) struct Finished {
    /// The claim the task worked under.
    claim: NotificationClaim,
    /// Kind of its channel, if the channel exists.
    kind: Option<ChannelKind>,
    /// What was recorded, or why recording failed.
    result: Result<Recorded, StoreError>,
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
    /// Claims taken and not yet finished; released on stop. The same row can appear twice
    /// (under different tokens) when a send outlived its claim and the row was reclaimed.
    claimed: HashSet<NotificationClaim>,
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
            .claim_notifications(
                self.session.epoch,
                limit,
                now,
                config.claim_lease,
                config.paused,
            )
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
            self.claimed.insert(row.claim());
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
        let claim = finished.claim;
        self.claimed.remove(&claim);
        let kind = finished.kind.map_or("unknown", kind_label);
        match finished.result {
            Ok(Recorded::Applied(disposition)) => {
                metrics::counter!(
                    "blacklister_notifications_total",
                    "kind" => kind,
                    "status" => disposition.label(),
                )
                .increment(1);
                Ok(())
            }
            Ok(Recorded::Paused) => {
                tracing::debug!(id = %claim.id, "channel disabled; notification waits for it");
                Ok(())
            }
            Ok(Recorded::Stale(result)) => {
                // Not an error: the row was reclaimed (its newer attempt owns the outcome)
                // or has finished since. Nothing to retry.
                tracing::warn!(
                    id = %claim.id,
                    token = %claim.token,
                    result,
                    "a delivery result arrived after its claim was taken over; discarded"
                );
                metrics::counter!("blacklister_outbox_stale_results_total", "kind" => kind)
                    .increment(1);
                Ok(())
            }
            Err(error @ StoreError::Fenced { .. }) => {
                tracing::warn!(id = %claim.id, %error, "recording a delivery was fenced; stepping back");
                Err(End::Fenced)
            }
            Err(error) => {
                tracing::warn!(id = %claim.id, %error, "recording a delivery failed");
                Ok(())
            }
        }
    }

    /// Aborts in-flight deliveries and gives their claims back.
    async fn stop(mut self) {
        self.in_flight.abort_all();
        while let Some(joined) = self.in_flight.join_next().await {
            if let Ok(finished) = joined {
                self.claimed.remove(&finished.claim);
            }
        }
        if self.claimed.is_empty() {
            return;
        }
        let claims: Vec<NotificationClaim> = self.claimed.drain().collect();
        let release = self
            .ctx
            .deps
            .store()
            .release_notifications(self.session.epoch, &claims);
        match tokio::time::timeout(self.ctx.config.shutdown.outbox, release).await {
            Ok(Ok(released)) => tracing::info!(released, "released outbox claims"),
            Ok(Err(error)) => tracing::warn!(
                %error,
                claims = claims.len(),
                "releasing outbox claims failed; they are retried once they expire"
            ),
            Err(_elapsed) => tracing::warn!(
                claims = claims.len(),
                "releasing outbox claims timed out; they are retried once they expire"
            ),
        }
    }

    /// Sets `blacklister_outbox_pending`, `blacklister_outbox_dead` and
    /// `blacklister_outbox_paused`.
    async fn update_gauges(&self) {
        let paused = self.ctx.config.outbox.paused;
        match self.ctx.deps.store().outbox_counts(paused).await {
            Ok(counts) => {
                let gauges = &self.ctx.gauges;
                gauges.set(
                    LeaderGauge::OutboxPending,
                    super::gauge_value(counts.pending),
                );
                gauges.set(LeaderGauge::OutboxDead, super::gauge_value(counts.dead));
                gauges.set(LeaderGauge::OutboxPaused, super::gauge_value(counts.paused));
            }
            Err(error) => tracing::debug!(%error, "reading outbox counts failed"),
        }
    }
}

/// Performs and records one delivery attempt of a claimed row.
pub(super) async fn deliver<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    claimed: ClaimedNotification,
) -> Finished {
    let claim = claimed.claim();
    let row = claimed.notification;
    let deps = &ctx.deps;
    let started_at = deps.clock().now();
    let start = Instant::now();
    let channel = match deps.store().get_channel(row.channel_id).await {
        Ok(channel) => channel,
        Err(error) if error.is_not_found() => {
            let attempt = failed_attempt(started_at, start, "channel not found");
            return Finished {
                claim,
                kind: None,
                result: record_dead(&ctx, epoch, claim, attempt).await,
            };
        }
        Err(error) => {
            // The row stays claimed and is retried once its claim expires.
            return Finished {
                claim,
                kind: None,
                result: Err(error),
            };
        }
    };
    let kind = Some(channel.config.kind());
    if !channel.enabled {
        // Disabled after the claim: give the row back without consuming an attempt. It is
        // not claimed again until the channel is enabled.
        let released = deps.store().release_notifications(epoch, &[claim]).await;
        return Finished {
            claim,
            kind,
            result: released.map(|count| {
                if count == 0 {
                    Recorded::Stale("paused")
                } else {
                    Recorded::Paused
                }
            }),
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
                .mark_delivered(epoch, claim, attempt, deps.clock().now())
                .await
        }
        Disposition::Retry(delay) => {
            let next = plus(deps.clock().now(), delay);
            tracing::debug!(id = %row.id, attempts = row.attempts, %next, "delivery failed; retrying");
            store.mark_retry(epoch, claim, next, attempt).await
        }
        Disposition::Dead => store.mark_dead(epoch, claim, attempt).await,
    };
    let result = recorded.map(|recorded| match recorded {
        MarkOutcome::Recorded => {
            if disposition == Disposition::Dead {
                tracing::warn!(id = %row.id, attempts = row.attempts, error = ?outcome.error(), "notification is dead");
            }
            Recorded::Applied(disposition)
        }
        MarkOutcome::Stale => Recorded::Stale(disposition.label()),
    });
    Finished {
        claim,
        kind,
        result,
    }
}

/// Marks a row dead because it cannot be sent at all.
async fn record_dead<D: Deps>(
    ctx: &EngineContext<D>,
    epoch: LeaseEpoch,
    claim: NotificationClaim,
    attempt: AttemptRecord,
) -> Result<Recorded, StoreError> {
    let error = attempt.error.clone();
    match ctx.deps.store().mark_dead(epoch, claim, attempt).await {
        Ok(MarkOutcome::Recorded) => {
            tracing::warn!(id = %claim.id, ?error, "notification is dead");
            Ok(Recorded::Applied(Disposition::Dead))
        }
        Ok(MarkOutcome::Stale) => Ok(Recorded::Stale(Disposition::Dead.label())),
        // The channel was deleted together with its notifications.
        Err(error) if error.is_not_found() => Ok(Recorded::Applied(Disposition::Dead)),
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
