//! Janitor: retention.
//!
//! [`run`] is active only while this replica leads. At the start of every leader session and
//! then every `EngineConfig::janitor_interval` (hourly by default) it calls
//! [`MaintenanceRepo::apply_retention`] with `EngineConfig::retention`, which enforces every
//! retention period of plan section 4 (events and audit log 400 days, scan runs and resolved
//! notifications 90 days, delivery attempts 30 days, probes 7 days), prunes listing rows whose
//! address is no longer covered by an enabled target 30 days after their last check, and
//! runs backend housekeeping (`PRAGMA optimize` on SQLite).
//!
//! Retention is not fenced in storage, so the janitor gates itself on leadership: a pass
//! in progress is abandoned (the backend rolls it back) when the session ends.

use std::sync::Arc;

use tokio::{sync::watch, time::MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::{
    engine::context::{EngineContext, LeaderSession},
    ports::{Clock, Deps},
    storage::{MaintenanceRepo, RetentionReport, StoreError},
};

/// Runs the janitor until `cancel` fires or the lease loop goes away.
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    mut leader_rx: watch::Receiver<Option<LeaderSession>>,
    cancel: CancellationToken,
) {
    while let Some(session) = super::wait_for_session(&mut leader_rx, &cancel).await {
        // The first tick completes immediately: a new leader cleans up right away.
        let mut interval = tokio::time::interval(super::period(ctx.config.janitor_interval));
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = session.cancel.cancelled() => break,
                _ = interval.tick() => {}
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = session.cancel.cancelled() => break,
                result = tick(&ctx) => match result {
                    Ok(report) => tracing::info!(?report, "retention applied"),
                    Err(error) => tracing::warn!(%error, "applying retention failed"),
                },
            }
        }
    }
}

/// One retention pass.
pub(crate) async fn tick<D: Deps>(ctx: &EngineContext<D>) -> Result<RetentionReport, StoreError> {
    let now = ctx.deps.clock().now();
    ctx.deps
        .store()
        .apply_retention(&ctx.config.retention, now)
        .await
}
