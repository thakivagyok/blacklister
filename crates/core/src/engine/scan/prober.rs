//! Health prober: RFC 5782 test-point checks per zone.
//!
//! Before each scan and every [`EngineConfig::health_interval`](crate::engine::EngineConfig),
//! for every enabled RBL: send the probes of [`probe_plan`], judge them with
//! [`evaluate_health`], record them ([`RblRepo::record_probes`]) and commit the new health in
//! one [`ScanRepo::apply_batch`] together with an `rbl.health_changed` event and its outbox
//! rows when the health changed. Probes share the per-RBL limits of scheduled scans.
//!
//! A zone that was `unknown` and turns out `up` is not an event (it would only report every
//! zone on first boot); every other change is.

use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::{
    sync::OwnedSemaphorePermit,
    task::JoinSet,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    limits::{OnDemandBudget, RblLimiter},
    lookup::{millis, resolve_a},
    metrics,
    writer::event_notifications,
};
use crate::{
    domain::{
        DnsOutcome, Event, EventBody, EventId, EventSource, HealthReport, Probe, ProbeResult,
        RblHealthChange, RblHealthStatus, RblId, RblRef, evaluate_health, evaluate_probe,
        probe_plan, query_name,
    },
    engine::{context::EngineContext, types::EngineError},
    ports::Deps,
    storage::{
        ChannelRepo, LeaseEpoch, ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblRepo, ScanRepo,
        ScanRun, StoreError, WriteBatch,
    },
};

/// How the lookups of a probe round are budgeted.
#[derive(Debug, Clone)]
pub(crate) enum ProbeBudget {
    /// The per-RBL limits of scheduled scans.
    Scan(Arc<RblLimiter>),
    /// The on-demand budget (`POST /rbls/{id}/test`).
    OnDemand(Arc<OnDemandBudget>),
}

impl ProbeBudget {
    async fn acquire(&self, rbl_id: RblId) -> Result<OwnedSemaphorePermit, EngineError> {
        match self {
            Self::Scan(limiter) => limiter.acquire().await.ok_or(EngineError::ShuttingDown),
            Self::OnDemand(budget) => budget.acquire(rbl_id).await,
        }
    }
}

/// The outcome of probing one RBL.
#[derive(Debug, Clone)]
pub(crate) struct ProbeRun {
    /// The derived health.
    pub(crate) report: HealthReport,
    /// The probes with their raw results, in plan order.
    pub(crate) results: Vec<ProbeResult>,
    /// The probe history rows to store.
    pub(crate) records: Vec<ProbeRecord>,
}

/// A fresh random value for the wildcard probe address.
pub(crate) fn random_u32() -> u32 {
    let bytes = Uuid::now_v7().into_bytes();
    u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]])
}

/// Probes the test points of one RBL. Stores nothing.
pub(crate) async fn probe_rbl<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    rbl: Rbl,
    budget: ProbeBudget,
) -> Result<ProbeRun, EngineError> {
    let plan = probe_plan(&rbl.definition, random_u32());
    let mut lookups = JoinSet::new();
    for (index, probe) in plan.iter().copied().enumerate() {
        let ctx = Arc::clone(&ctx);
        let budget = budget.clone();
        let name = query_name(probe.ip, &rbl.definition.zone);
        let rbl_id = rbl.id;
        lookups.spawn(async move {
            let _permit = budget.acquire(rbl_id).await?;
            let at = ctx.now();
            let started = Instant::now();
            let outcome = resolve_a(ctx.deps.resolver(), &name, ctx.config.dns.timeout).await;
            Ok::<_, EngineError>((index, probe, outcome, at, started.elapsed()))
        });
    }
    let mut answers: Vec<(usize, Probe, DnsOutcome, jiff::Timestamp, Duration)> =
        Vec::with_capacity(plan.len());
    while let Some(joined) = lookups.join_next().await {
        match joined {
            Ok(answer) => answers.push(answer?),
            Err(error) => {
                tracing::error!(rbl = %rbl.definition.zone, %error, "probe task failed");
            }
        }
    }
    answers.sort_by_key(|(index, ..)| *index);

    let results: Vec<ProbeResult> = answers
        .iter()
        .map(|(_, probe, outcome, ..)| ProbeResult {
            probe: *probe,
            outcome: outcome.clone(),
        })
        .collect();
    let records = answers
        .into_iter()
        .map(|(_, probe, outcome, at, duration)| {
            let verdict = evaluate_probe(&rbl.definition, probe.kind, &outcome);
            ProbeRecord {
                rbl_id: rbl.id,
                probe,
                outcome,
                passed: verdict.is_ok(),
                detail: verdict.err().map(|failure| failure.to_string()),
                duration_ms: millis(duration),
                at,
            }
        })
        .collect();
    let report = evaluate_health(&rbl.definition, &results);
    Ok(ProbeRun {
        report,
        results,
        records,
    })
}

/// Whether a health change is reported as an event.
const fn is_reported(from: RblHealthStatus, to: RblHealthStatus) -> bool {
    matches!(
        (from, to),
        (
            RblHealthStatus::Up | RblHealthStatus::Unknown,
            RblHealthStatus::Down
        ) | (RblHealthStatus::Down, RblHealthStatus::Up)
    )
}

/// The reference of an RBL stored in events.
pub(crate) fn rbl_ref(rbl: &Rbl) -> RblRef {
    RblRef {
        id: rbl.id,
        zone: rbl.definition.zone.clone(),
        name: rbl.definition.name.clone(),
    }
}

/// Probes the enabled RBLs (all, or those in `only`), records the probes and commits the new
/// health under `epoch`, with `rbl.health_changed` events (attached to `scan`, if given) and
/// per-event outbox rows for changes. Returns the new health per probed RBL.
///
/// Rounds are serialized, so a change is reported once.
pub(crate) async fn probe_and_record<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    only: Option<&[RblId]>,
    scan: Option<&ScanRun>,
) -> Result<HashMap<RblId, RblHealthStatus>, StoreError> {
    let _round = ctx.probe_lock.lock().await;
    let store = ctx.deps.store();
    let rbls: Vec<Rbl> = store
        .list_rbls(&RblFilter {
            enabled: Some(true),
            ..RblFilter::default()
        })
        .await?
        .into_iter()
        .filter(|rbl| only.is_none_or(|ids| ids.contains(&rbl.id)))
        .collect();

    let mut rounds = JoinSet::new();
    for rbl in rbls {
        let budget = ProbeBudget::Scan(ctx.rbl_limits.get(&rbl));
        let ctx = Arc::clone(ctx);
        rounds.spawn(async move {
            let run = probe_rbl(ctx, rbl.clone(), budget).await;
            (rbl, run)
        });
    }
    let mut probed = Vec::new();
    while let Some(joined) = rounds.join_next().await {
        match joined {
            Ok((rbl, Ok(run))) => probed.push((rbl, run)),
            Ok((rbl, Err(error))) => {
                tracing::warn!(rbl = %rbl.definition.zone, %error, "health probe failed");
            }
            Err(error) => tracing::error!(%error, "health probe task failed"),
        }
    }
    probed.sort_by(|(a, _), (b, _)| a.definition.zone.cmp(&b.definition.zone));

    let records: Vec<ProbeRecord> = probed
        .iter()
        .flat_map(|(_, run)| run.records.iter().cloned())
        .collect();
    if let Err(error) = store.record_probes(records).await {
        tracing::warn!(%error, "storing probe history failed");
    }

    let now = ctx.now();
    let notify = scan.is_none_or(|run| run.notify);
    let channels = if notify {
        store.list_channels(Some(true)).await?
    } else {
        Vec::new()
    };
    let mut batch = WriteBatch::default();
    let mut health = HashMap::new();
    for (rbl, run) in &probed {
        let status = run.report.status;
        let reason = run.report.reason();
        health.insert(rbl.id, status);
        metrics::rbl_up(&rbl.definition.zone, status == RblHealthStatus::Up);
        if is_reported(rbl.health, status) {
            tracing::warn!(
                rbl = %rbl.definition.zone,
                from = rbl.health.as_str(),
                to = status.as_str(),
                reason = reason.as_deref().unwrap_or(""),
                "RBL health changed"
            );
            let body = EventBody::RblHealthChanged(RblHealthChange {
                event_id: EventId::generate(),
                occurred_at: now,
                rbl: rbl_ref(rbl),
                from: rbl.health,
                to: status,
                reason: reason.clone(),
            });
            batch
                .notifications
                .extend(event_notifications(&channels, &body, now));
            batch.events.push(Event {
                scan_id: scan.map(|run| run.id),
                source: EventSource::Health,
                body,
            });
        }
        batch.rbl_health.push(RblHealthUpdate {
            rbl_id: rbl.id,
            status,
            reason,
            checked_at: now,
        });
    }
    if !batch.is_empty() {
        let outcome = store.apply_batch(epoch, batch).await?;
        if outcome.notifications_enqueued > 0 {
            ctx.wake_outbox();
        }
    }
    Ok(health)
}

/// The periodic prober of one leader term: probes all enabled RBLs after `initial_delay` and
/// then every [`EngineConfig::health_interval`](crate::engine::EngineConfig) until `cancel`
/// fires or the epoch is fenced.
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    cancel: CancellationToken,
    initial_delay: Duration,
) {
    let mut delay = initial_delay;
    loop {
        if cancel.run_until_cancelled(sleep(delay)).await.is_none() {
            return;
        }
        match cancel
            .run_until_cancelled(probe_and_record(&ctx, epoch, None, None))
            .await
        {
            None | Some(Err(StoreError::Fenced { .. })) => return,
            Some(Err(error)) => tracing::warn!(%error, "periodic health probe failed"),
            Some(Ok(_)) => {}
        }
        delay = ctx.config.health_interval;
    }
}
