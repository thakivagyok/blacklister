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
//! Recovery: after acquiring the lease, the new leader finalizes every run returned by
//! [`ScanRepo::running_runs`] as `interrupted` under its own epoch, which emits their digests.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use super::{metrics, writer::event_notifications};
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
            Ok(_) => recovered += 1,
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
