//! Leader lease loop.
//!
//! Every replica runs [`run`] for its whole life. A follower tries to acquire
//! [`LEADER_LEASE`] every [`LeaseConfig::renew_interval`]; the leader renews it at the same
//! pace. Leadership is published as `Option<LeaderSession>` on a `watch` channel that the
//! leader-only tasks (scheduler, outbox dispatcher, janitor) follow, and as `is_leader` /
//! `lease_epoch` in [`EngineStatus`](crate::engine::EngineStatus) and the
//! `blacklister_leader{replica}` gauge. The gauge is set on every attempt and renewal, and the
//! leader re-emits its other gauges at the same pace ([`LeaderGauges`]), so the recorder can
//! drop gauges that nobody sets any more.
//!
//! [`LeaderGauges`]: crate::engine::gauges::LeaderGauges
//!
//! Stepping down (the session token is cancelled first, then `None` is published):
//!
//! - immediately when a renewal is rejected ([`StoreError::Fenced`]: the lease expired or
//!   another replica took it over);
//! - when a renewal keeps failing (backend errors are retried every
//!   [`retry_interval`]) and the lease is within [`step_down_margin`] of its expiry, so the
//!   leader-only tasks stop *before* another replica can acquire the lease, even under modest
//!   clock skew between replicas. A renewal that hangs is cut off at the same deadline.
//!
//! On shutdown the session is cancelled, the lease is kept alive (renewed) while the leader
//! tasks drain and make their final fenced writes, i.e. until every receiver of the leader
//! channel is dropped or the shutdown budget (`writer + outbox`) is spent, and is then
//! released (within `shutdown.lease`) so that a follower can take over at once.

use std::{sync::Arc, time::Duration};

use jiff::Timestamp;
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    engine::{
        config::LeaseConfig,
        context::{EngineContext, LeaderSession},
    },
    ports::{Clock, Deps},
    storage::{LEADER_LEASE, Lease, LeaseEpoch, LeaseRepo, StoreError},
};

/// How long before the lease expires a leader whose renewals keep failing steps down: half
/// the renew interval (5 s by default).
pub(crate) fn step_down_margin(config: &LeaseConfig) -> Duration {
    config.renew_interval / 2
}

/// Delay between renewal attempts after a failed renewal: a fifth of the renew interval (2 s
/// by default), so that a short database hiccup does not cost leadership.
pub(crate) fn retry_interval(config: &LeaseConfig) -> Duration {
    super::period(config.renew_interval / 5)
}

/// Why a term of leadership ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermEnd {
    /// The engine is shutting down; the lease has been released.
    Shutdown,
    /// The lease was lost or could not be renewed in time.
    Lost,
}

/// The result of one renewal attempt.
#[derive(Debug)]
enum Renewal {
    /// The lease was extended.
    Renewed(Lease),
    /// The renewal failed, but there is still time to retry before the step-down deadline.
    Failed,
    /// The lease is gone (fenced, expired, or the step-down deadline passed).
    Lost,
}

/// Runs the leader lease loop until `cancel` fires.
///
/// Publishes `Some(LeaderSession)` on `leader_tx` whenever this replica acquires the lease
/// and `None` as soon as it stops being the leader. The session token is a child of
/// `cancel`, so shutdown also cancels the session. Returns after the lease has been released
/// (or given up) on shutdown.
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    leader_tx: watch::Sender<Option<LeaderSession>>,
    cancel: CancellationToken,
) {
    let config = &ctx.config.lease;
    loop {
        set_leader_gauge(config, false);
        let attempt = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            attempt = try_acquire(&ctx) => attempt,
        };
        match attempt {
            Ok(Some(lease)) => {
                if lead(&ctx, &leader_tx, &cancel, lease).await == TermEnd::Shutdown {
                    return;
                }
            }
            Ok(None) => tracing::trace!("leader lease is held by another replica"),
            Err(error) => tracing::warn!(%error, "acquiring the leader lease failed"),
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(super::period(config.renew_interval)) => {}
        }
    }
    tracing::debug!("lease loop stopped");
}

/// One attempt to acquire the lease as a follower.
async fn try_acquire<D: Deps>(ctx: &EngineContext<D>) -> Result<Option<Lease>, StoreError> {
    let config = &ctx.config.lease;
    let now = ctx.deps.clock().now();
    ctx.deps
        .store()
        .try_acquire_lease(LEADER_LEASE, &config.holder_id, now, config.ttl)
        .await
}

/// Holds the lease until it is lost or the engine shuts down.
async fn lead<D: Deps>(
    ctx: &EngineContext<D>,
    leader_tx: &watch::Sender<Option<LeaderSession>>,
    cancel: &CancellationToken,
    lease: Lease,
) -> TermEnd {
    let config = &ctx.config.lease;
    let session = LeaderSession {
        epoch: lease.epoch,
        cancel: cancel.child_token(),
    };
    tracing::info!(epoch = %session.epoch, holder = %config.holder_id, "became leader");
    publish(ctx, leader_tx, Some(session.clone()));

    let mut expires_at = lease.expires_at;
    let mut delay = config.renew_interval;
    let end = loop {
        let Some(left) = time_left(ctx.deps.clock().now(), expires_at, step_down_margin(config))
        else {
            break TermEnd::Lost;
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => break TermEnd::Shutdown,
            () = tokio::time::sleep(super::period(delay.min(left))) => {}
        }
        set_leader_gauge(config, true);
        ctx.gauges.refresh();
        match renew(ctx, session.epoch, expires_at).await {
            Renewal::Renewed(lease) => {
                expires_at = lease.expires_at;
                delay = config.renew_interval;
            }
            Renewal::Failed => delay = retry_interval(config),
            Renewal::Lost => break TermEnd::Lost,
        }
    };

    match end {
        TermEnd::Lost => {
            tracing::warn!(epoch = %session.epoch, "lost the leader lease; stepping down");
            session.cancel.cancel();
            publish(ctx, leader_tx, None);
        }
        TermEnd::Shutdown => shut_down(ctx, leader_tx, &session, expires_at).await,
    }
    end
}

/// One renewal attempt, cut off at the step-down deadline.
async fn renew<D: Deps>(
    ctx: &EngineContext<D>,
    epoch: LeaseEpoch,
    expires_at: Timestamp,
) -> Renewal {
    let config = &ctx.config.lease;
    let margin = step_down_margin(config);
    let now = ctx.deps.clock().now();
    let Some(left) = time_left(now, expires_at, margin) else {
        return Renewal::Lost;
    };
    let renewal =
        ctx.deps
            .store()
            .renew_lease(LEADER_LEASE, &config.holder_id, epoch, now, config.ttl);
    match tokio::time::timeout(left, renewal).await {
        Ok(Ok(lease)) => Renewal::Renewed(lease),
        Ok(Err(error @ StoreError::Fenced { .. })) => {
            tracing::warn!(%error, "leader lease renewal was rejected");
            Renewal::Lost
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "renewing the leader lease failed; retrying");
            if time_left(ctx.deps.clock().now(), expires_at, margin).is_some() {
                Renewal::Failed
            } else {
                Renewal::Lost
            }
        }
        Err(_elapsed) => {
            tracing::warn!("renewing the leader lease timed out");
            Renewal::Lost
        }
    }
}

/// Ends the term on shutdown: cancels the session, keeps the lease alive while the leader
/// tasks drain, then releases it.
async fn shut_down<D: Deps>(
    ctx: &EngineContext<D>,
    leader_tx: &watch::Sender<Option<LeaderSession>>,
    session: &LeaderSession,
    mut expires_at: Timestamp,
) {
    let config = &ctx.config.lease;
    session.cancel.cancel();
    leader_tx.send_replace(None);

    let budget = ctx
        .config
        .shutdown
        .writer
        .saturating_add(ctx.config.shutdown.outbox);
    let deadline = Instant::now() + budget;
    // Until the lease is about to expire (a renewal failed for good) at the latest.
    while let Some(left) = time_left(ctx.deps.clock().now(), expires_at, step_down_margin(config)) {
        tokio::select! {
            biased;
            () = leader_tx.closed() => break,
            () = tokio::time::sleep_until(deadline) => {
                tracing::warn!("leader tasks did not stop within the shutdown budget");
                break;
            }
            () = tokio::time::sleep(super::period(config.renew_interval.min(left))) => {
                match renew(ctx, session.epoch, expires_at).await {
                    Renewal::Renewed(lease) => expires_at = lease.expires_at,
                    Renewal::Failed => {}
                    Renewal::Lost => break,
                }
            }
        }
    }

    // A no-op if the lease was lost in the meantime.
    let now = ctx.deps.clock().now();
    let release =
        ctx.deps
            .store()
            .release_lease(LEADER_LEASE, &config.holder_id, session.epoch, now);
    match tokio::time::timeout(super::period(ctx.config.shutdown.lease), release).await {
        Ok(Ok(())) => tracing::info!(epoch = %session.epoch, "released the leader lease"),
        Ok(Err(error)) => tracing::warn!(%error, "releasing the leader lease failed"),
        Err(_elapsed) => tracing::warn!("releasing the leader lease timed out"),
    }
    publish(ctx, leader_tx, None);
}

/// Publishes a leadership change on the channel, in the engine status and as a metric.
fn publish<D: Deps>(
    ctx: &EngineContext<D>,
    leader_tx: &watch::Sender<Option<LeaderSession>>,
    session: Option<LeaderSession>,
) {
    let epoch = session.as_ref().map(|session| session.epoch);
    if epoch.is_some() {
        ctx.gauges.begin_term();
    }
    leader_tx.send_replace(session);
    ctx.status.send_modify(|status| {
        status.is_leader = epoch.is_some();
        status.lease_epoch = epoch;
    });
    set_leader_gauge(&ctx.config.lease, epoch.is_some());
    if epoch.is_none() {
        ctx.gauges.end_term();
    }
}

/// Sets `blacklister_leader{replica}`.
fn set_leader_gauge(config: &LeaseConfig, leader: bool) {
    metrics::gauge!("blacklister_leader", "replica" => config.holder_id.clone()).set(if leader {
        1.0
    } else {
        0.0
    });
}

/// Time from `now` until `margin` before `expires_at`; `None` if that point has passed.
fn time_left(now: Timestamp, expires_at: Timestamp, margin: Duration) -> Option<Duration> {
    let deadline = expires_at.saturating_sub(margin).unwrap_or(Timestamp::MIN);
    Duration::try_from(now.duration_until(deadline))
        .ok()
        .filter(|left| !left.is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::test_epoch;

    #[test]
    fn time_left_honours_the_margin() {
        let now = test_epoch();
        let expires = now + Duration::from_secs(30);
        assert_eq!(
            time_left(now, expires, Duration::from_secs(5)),
            Some(Duration::from_secs(25))
        );
        assert_eq!(time_left(now, expires, Duration::from_secs(30)), None);
        assert_eq!(time_left(now, expires, Duration::from_secs(31)), None);
        assert_eq!(time_left(expires, now, Duration::ZERO), None);
    }

    #[test]
    fn derived_timings() {
        let config = LeaseConfig::default();
        assert_eq!(step_down_margin(&config), Duration::from_secs(5));
        assert_eq!(retry_interval(&config), Duration::from_secs(2));
    }
}
