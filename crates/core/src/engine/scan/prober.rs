//! Health prober: RFC 5782 test-point checks per zone.
//!
//! Before each scan and every [`EngineConfig::health_interval`](crate::engine::EngineConfig),
//! for every enabled RBL: send the probes of [`probe_plan`] (IPv6 test points only when IPv6
//! targets are in scope), judge the round with [`evaluate_health`], derive the zone health
//! with [`next_health`], record the probes ([`RblRepo::record_probes`]) and commit the new
//! health in one [`ScanRepo::apply_batch`] together with an `rbl.health_changed` event and
//! its outbox rows when the health changed. Probes share the per-RBL limits of scheduled
//! scans.
//!
//! A probe whose lookup fails inconclusively (timeout, SERVFAIL, ...) is asked again up to
//! [`PROBE_ATTEMPTS`] times within the round. If it still fails, the round is inconclusive and
//! the zone only goes down when the next round is inconclusive too; the stored
//! `health_reason` of a zone that is not down marks such a round, so the rule survives
//! restarts and leader changes. A definitive failure (wrong answer) takes the zone down at
//! once.
//!
//! A zone that was `unknown` and turns out `up` is not an event (it would only report every
//! zone on first boot); every other change is. Health changes always notify, also when the
//! round runs for a baseline scan (`notify = false` silences listing events only).

use std::{collections::HashMap, sync::Arc, time::Duration};

use jiff::Timestamp;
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
        DnsOutcome, Event, EventBody, EventId, EventSource, FamilyHealth, HealthReport, IpFamily,
        Probe, ProbeResult, RblHealthChange, RblHealthStatus, RblId, RblRef, evaluate_health,
        evaluate_probe, family_health, next_health, probe_plan, query_name,
    },
    engine::{context::EngineContext, types::EngineError},
    ports::Deps,
    storage::{
        Channel, ChannelRepo, LeaseEpoch, ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblRepo,
        ScanRepo, ScanRun, StoreError, TargetRepo, WriteBatch,
    },
};

/// Lookups per probe and round: an inconclusive answer is asked again twice.
pub(crate) const PROBE_ATTEMPTS: u32 = 3;
/// Pause before asking a probe again.
const PROBE_RETRY_DELAY: Duration = Duration::from_millis(500);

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
    /// The planned probes.
    pub(crate) plan: Vec<Probe>,
    /// The verdict of the round.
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

/// Probes the test points of one RBL (IPv6 test points only with `ipv6_targets`). Stores
/// nothing.
///
/// A probe whose answer fails inconclusively ([`ProbeFailure::is_definitive`]) is asked again,
/// up to [`PROBE_ATTEMPTS`] lookups; the last answer counts. A probe whose task fails has no
/// result and fails the round ([`evaluate_health`]).
///
/// [`ProbeFailure::is_definitive`]: crate::domain::ProbeFailure::is_definitive
pub(crate) async fn probe_rbl<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    rbl: Rbl,
    budget: ProbeBudget,
    ipv6_targets: bool,
) -> Result<ProbeRun, EngineError> {
    let plan = probe_plan(&rbl.definition, random_u32(), ipv6_targets);
    let definition = Arc::new(rbl.definition.clone());
    let mut lookups = JoinSet::new();
    for (index, probe) in plan.iter().copied().enumerate() {
        let ctx = Arc::clone(&ctx);
        let budget = budget.clone();
        let definition = Arc::clone(&definition);
        let rbl_id = rbl.id;
        lookups.spawn(async move {
            let name = query_name(probe.ip, &definition.zone);
            let mut attempt = 1;
            loop {
                let permit = budget.acquire(rbl_id).await?;
                let at = ctx.now();
                let started = Instant::now();
                let outcome = resolve_a(ctx.deps.resolver(), &name, ctx.config.dns.timeout).await;
                let elapsed = started.elapsed();
                drop(permit);
                let inconclusive = evaluate_probe(&definition, probe.kind, &outcome)
                    .is_err_and(|failure| !failure.is_definitive());
                if !inconclusive || attempt >= PROBE_ATTEMPTS {
                    return Ok::<_, EngineError>((index, probe, outcome, at, elapsed, attempt));
                }
                tracing::debug!(
                    rbl = %definition.zone,
                    probe = %probe.ip,
                    result = outcome.label(),
                    attempt,
                    "probe failed inconclusively; asking again"
                );
                attempt += 1;
                sleep(PROBE_RETRY_DELAY).await;
            }
        });
    }
    let mut answers: Vec<(usize, Probe, DnsOutcome, Timestamp, Duration, u32)> =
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
        .map(|(_, probe, outcome, at, duration, attempts)| {
            let verdict = evaluate_probe(&rbl.definition, probe.kind, &outcome);
            ProbeRecord {
                rbl_id: rbl.id,
                probe,
                outcome,
                passed: verdict.is_ok(),
                detail: verdict.err().map(|failure| {
                    if attempts > 1 {
                        format!("{failure} (after {attempts} attempts)")
                    } else {
                        failure.to_string()
                    }
                }),
                duration_ms: millis(duration),
                at,
            }
        })
        .collect();
    let report = evaluate_health(&rbl.definition, &plan, &results);
    Ok(ProbeRun {
        plan,
        report,
        results,
        records,
    })
}

/// The health of one RBL after a probe round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbedHealth {
    /// The zone health after this round ([`next_health`]).
    pub(crate) status: RblHealthStatus,
    /// Which lookups a scan may trust: the stored zone health ([`next_health`]) split per
    /// family ([`family_health`]). A single inconclusive round leaves the zone usable.
    pub(crate) gate: FamilyHealth,
    /// What this round alone verified, per family: `up` only where every relevant probe
    /// passed. The mass-clear guard requires this, not the damped health.
    pub(crate) verified: FamilyHealth,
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
/// per-event outbox rows for changes. Returns the health per probed RBL.
///
/// IPv6 test points are probed only if the scan's scope (or, without a scan, the set of
/// enabled targets) contains IPv6 targets.
///
/// Rounds are serialized, so a change is reported once.
pub(crate) async fn probe_and_record<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    only: Option<&[RblId]>,
    scan: Option<&ScanRun>,
) -> Result<HashMap<RblId, ProbedHealth>, StoreError> {
    let _round = ctx.probe_lock.lock().await;
    let store = ctx.deps.store();
    let enabled = store
        .list_rbls(&RblFilter {
            enabled: Some(true),
            ..RblFilter::default()
        })
        .await?;
    // A disabled or deleted zone stops being exported instead of keeping its last health.
    ctx.gauges
        .retain_rbls(|zone| enabled.iter().any(|rbl| rbl.definition.zone == *zone));
    let rbls: Vec<Rbl> = enabled
        .into_iter()
        .filter(|rbl| only.is_none_or(|ids| ids.contains(&rbl.id)))
        .collect();
    let ipv6_targets = store
        .enabled_target_cidrs(scan.and_then(|run| run.scope.target_ids.as_deref()))
        .await?
        .iter()
        .any(|cidr| cidr.family() == IpFamily::V6);

    let mut rounds = JoinSet::new();
    for rbl in rbls {
        let budget = ProbeBudget::Scan(ctx.rbl_limits.get(&rbl));
        let ctx = Arc::clone(ctx);
        rounds.spawn(async move {
            let run = probe_rbl(ctx, rbl.clone(), budget, ipv6_targets).await;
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
    // Health changes notify even during baseline runs: they are about the monitoring itself,
    // not about the (silently recorded) listings.
    let channels = store.list_channels(Some(true)).await?;
    let mut batch = WriteBatch::default();
    let health = probed
        .iter()
        .map(|(rbl, run)| {
            let health = apply_round(rbl, run, &channels, scan, now, &mut batch);
            metrics::rbl_up(
                &ctx.gauges,
                &rbl.definition.zone,
                health.status == RblHealthStatus::Up,
            );
            (rbl.id, health)
        })
        .collect();
    if !batch.is_empty() {
        let outcome = store.apply_batch(epoch, batch).await?;
        if outcome.notifications_enqueued > 0 {
            ctx.wake_outbox();
        }
    }
    Ok(health)
}

/// Derives the new health of `rbl` from its round, and adds the health update (and, for a
/// reported change, the event with its outbox rows) to `batch`.
fn apply_round(
    rbl: &Rbl,
    run: &ProbeRun,
    channels: &[Channel],
    scan: Option<&ScanRun>,
    now: Timestamp,
    batch: &mut WriteBatch,
) -> ProbedHealth {
    // A zone that is not down but has a reason had an inconclusive previous round.
    let previous_inconclusive = rbl.health != RblHealthStatus::Down && rbl.health_reason.is_some();
    let status = next_health(rbl.health, previous_inconclusive, &run.report);
    let reason = run.report.reason().map(|reason| {
        if status == RblHealthStatus::Down {
            reason
        } else {
            format!("inconclusive round: {reason}")
        }
    });
    if status != RblHealthStatus::Down && reason.is_some() {
        tracing::warn!(
            rbl = %rbl.definition.zone,
            health = status.as_str(),
            reason = reason.as_deref().unwrap_or(""),
            "RBL probes failed inconclusively; the zone goes down if the next round fails too"
        );
    }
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
            .extend(event_notifications(channels, &body, now));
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
    ProbedHealth {
        status,
        gate: family_health(status, &run.plan, &run.report),
        verified: family_health(run.report.status, &run.plan, &run.report),
    }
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
