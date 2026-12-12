//! Scan finalization and recovery of orphaned runs.
//!
//! When a run ends (completed, failed, cancelled or interrupted), one call to
//! [`ScanRepo::finalize_run`] sets the final status and inserts the digest outbox rows. The
//! digests are built here from [`ScanRepo::events_for_scan`] with [`ScanDigest::build`], one
//! per enabled digest channel whose filter matches (`dedupe_key = digest_dedupe_key(scan_id)`);
//! runs with `notify = false` get none. A failed run also records a `scan.failed` event
//! (with outbox rows for matching per-event channels). Digest rows are never written
//! mid-scan, so a partial digest cannot be sent and a crash cannot lose transitions that were
//! already committed.
//!
//! [`finalize_with_retry`] retries a transient failure with bounded backoff while this
//! replica leads, so that a database hiccup at the end of a scan neither loses the digest nor
//! leaves the run `running` (which would block every later scan).
//!
//! Recovery: after acquiring the lease, the new leader finalizes every run returned by
//! [`ScanRepo::running_runs`] as `interrupted` under its own epoch, which emits their digests.
//! The scheduler does the same when storage reports a running run that no scan of its own
//! owns (a run whose finalization gave up).

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;

use super::{
    metrics::{self, ScanFault},
    writer::event_notifications,
};
use crate::{
    domain::{
        Event, EventBody, EventId, EventSource, NotificationData, NotificationId,
        NotificationPayload, ScanCounters, ScanDigest, ScanFailure, ScanStatus, ScanSummary,
        digest_dedupe_key,
    },
    engine::context::{EngineContext, lock},
    ports::Deps,
    storage::{
        ChannelRepo, FinalizeRun, LeaseEpoch, NewNotification, RblFilter, RblRepo, ScanRepo,
        ScanRun, StateRepo, StoreError,
    },
};

/// Ends `run` with `status` in one transaction, together with its digests.
pub(crate) async fn finalize<D: Deps>(
    ctx: &EngineContext<D>,
    epoch: LeaseEpoch,
    run: &ScanRun,
    status: ScanStatus,
    counters: ScanCounters,
    error: Option<String>,
) -> Result<ScanRun, StoreError> {
    let store = ctx.deps.store();
    let now = ctx.now();
    let mut events = store.events_for_scan(run.id).await?;
    let mut new_events = Vec::new();
    if status == ScanStatus::Failed {
        let failure = Event {
            scan_id: Some(run.id),
            source: if run.notify {
                EventSource::Scan
            } else {
                EventSource::Baseline
            },
            body: EventBody::ScanFailed(ScanFailure {
                event_id: EventId::generate(),
                occurred_at: now,
                scan_id: run.id,
                trigger: run.trigger,
                error: error.clone().unwrap_or_else(|| "scan failed".to_owned()),
            }),
        };
        events.push(failure.clone());
        new_events.push(failure);
    }

    let mut notifications: Vec<NewNotification> = Vec::new();
    if run.notify {
        let channels = store.list_channels(Some(true)).await?;
        let summary = ScanSummary {
            id: run.id,
            trigger: run.trigger,
            status,
            started_at: run.started_at,
            finished_at: now,
            counters,
        };
        for channel in channels.iter().filter(|channel| channel.digest) {
            if let Some(digest) = ScanDigest::build(summary.clone(), &events, &channel.filter) {
                notifications.push(NewNotification {
                    id: NotificationId::generate(),
                    channel_id: channel.id,
                    dedupe_key: digest_dedupe_key(run.id),
                    payload: NotificationPayload {
                        timestamp: now,
                        data: NotificationData::ScanDigest(digest),
                    },
                    suppressed: false,
                    created_at: now,
                });
            }
        }
        for event in &new_events {
            notifications.extend(event_notifications(&channels, &event.body, now));
        }
    }
    let enqueued = !notifications.is_empty();

    let finished = store
        .finalize_run(
            epoch,
            run.id,
            FinalizeRun {
                status,
                counters,
                error,
                finished_at: now,
                events: new_events,
                notifications,
            },
        )
        .await?;
    if enqueued {
        ctx.wake_outbox();
    }
    tracing::info!(
        scan = %run.id,
        trigger = run.trigger.as_str(),
        status = status.as_str(),
        checks = counters.checks_done,
        transitions = counters.transitions,
        errors = counters.errors,
        "scan finalized"
    );
    let duration = Duration::try_from(now.duration_since(run.started_at)).unwrap_or_default();
    metrics::scan_finished(run.trigger, status, duration, now);
    if let Err(error) = refresh_listing_gauges(ctx).await {
        tracing::warn!(%error, "refreshing the listings gauge failed");
    }
    Ok(finished)
}

/// Finalization attempts while leading, the first included.
const FINALIZE_ATTEMPTS: u32 = 8;
/// Wait before the second attempt; doubled after every further failure.
const FINALIZE_FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// Upper bound of the wait between two attempts.
const FINALIZE_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// [`finalize`] with retries. Returns the finalized run, or `None` when the run could not
/// be finalized by this replica (it then stays `running` and is recovered as `interrupted`
/// by the next start or the next leader).
///
/// - Backend errors are retried with exponential backoff ([`FINALIZE_ATTEMPTS`] attempts,
///   about 90 s in total) as long as `term` is not cancelled.
/// - Once `term` is cancelled (lease lost or shutdown), one last attempt runs within the
///   writer's shutdown budget.
/// - A fenced epoch ends the attempts at once: another replica leads and recovers the run.
/// - A conflict means the run is no longer `running` (an earlier attempt committed although
///   its reply was lost, or another recovery finalized it): the stored run is returned.
pub(crate) async fn finalize_with_retry<D: Deps>(
    ctx: &EngineContext<D>,
    epoch: LeaseEpoch,
    run: &ScanRun,
    status: ScanStatus,
    counters: ScanCounters,
    error: Option<String>,
    term: &CancellationToken,
) -> Option<ScanRun> {
    let mut backoff = FINALIZE_FIRST_BACKOFF;
    let mut attempt = 1;
    loop {
        let last_chance = term.is_cancelled();
        let finalizing = finalize(ctx, epoch, run, status, counters, error.clone());
        let result = if last_chance {
            if let Ok(result) = tokio::time::timeout(ctx.config.shutdown.writer, finalizing).await {
                result
            } else {
                tracing::error!(scan = %run.id, "finalizing the scan ran out of its shutdown budget; it will be recovered as interrupted");
                return None;
            }
        } else {
            finalizing.await
        };
        match result {
            Ok(finished) => return Some(finished),
            Err(StoreError::Fenced { .. }) => {
                tracing::warn!(scan = %run.id, "finalizing the scan was fenced; the next leader recovers it");
                return None;
            }
            Err(StoreError::Conflict(reason)) => {
                tracing::warn!(scan = %run.id, %reason, "the scan was already finalized");
                return ctx
                    .deps
                    .store()
                    .get_run(run.id)
                    .await
                    .ok()
                    .filter(|stored| stored.status.is_terminal());
            }
            Err(error @ StoreError::Backend(_)) if !last_chance && attempt < FINALIZE_ATTEMPTS => {
                metrics::scan_fault(ScanFault::FinalizeRetried);
                tracing::warn!(
                    scan = %run.id,
                    %error,
                    attempt,
                    retry_in = ?backoff,
                    "finalizing the scan failed; retrying"
                );
                tokio::select! {
                    () = term.cancelled() => {}
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(FINALIZE_MAX_BACKOFF);
                attempt += 1;
            }
            Err(error) => {
                metrics::scan_fault(ScanFault::FinalizeGaveUp);
                tracing::error!(
                    scan = %run.id,
                    %error,
                    attempt,
                    "finalizing the scan failed; it stays running until it is recovered as interrupted"
                );
                return None;
            }
        }
    }
}

/// Finalizes every run left `running` by a previous leader as `interrupted`. Returns how
/// many runs were recovered.
pub(crate) async fn recover_orphaned_runs<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
) -> Result<usize, StoreError> {
    let orphans = ctx.deps.store().running_runs().await?;
    let mut recovered = 0;
    for run in orphans {
        tracing::warn!(scan = %run.id, "recovering orphaned scan run as interrupted");
        match finalize(
            ctx,
            epoch,
            &run,
            ScanStatus::Interrupted,
            run.counters,
            None,
        )
        .await
        {
            Ok(_) => {
                metrics::scan_fault(ScanFault::OrphanRecovered);
                recovered += 1;
            }
            // Someone else finalized it in the meantime.
            Err(StoreError::Conflict(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(recovered)
}

/// Sets `blacklister_listings{rbl,severity}` from the current statistics.
async fn refresh_listing_gauges<D: Deps>(ctx: &EngineContext<D>) -> Result<(), StoreError> {
    let store = ctx.deps.store();
    let stats = store.listing_stats().await?;
    let zones: std::collections::HashMap<_, _> = store
        .list_rbls(&RblFilter::default())
        .await?
        .into_iter()
        .map(|rbl| (rbl.id, rbl.definition.zone.to_string()))
        .collect();
    let mut current = BTreeSet::new();
    for count in stats.by_rbl {
        let Some(zone) = zones.get(&count.rbl_id) else {
            continue;
        };
        let severity = count.severity.map_or_else(
            || "unknown".to_owned(),
            |severity| severity.as_str().to_owned(),
        );
        metrics::listings(zone.clone(), severity.clone(), count.count);
        current.insert((zone.clone(), severity));
    }
    let mut previous = lock(&ctx.listing_gauges);
    for (zone, severity) in previous.difference(&current) {
        metrics::listings(zone.clone(), severity.clone(), 0);
    }
    *previous = current;
    Ok(())
}
