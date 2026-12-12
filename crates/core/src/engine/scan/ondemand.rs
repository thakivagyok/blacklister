//! On-demand checks, RBL tests and channel tests.
//!
//! Backs [`EngineHandle::check_now`](crate::engine::EngineHandle::check_now) and
//! [`EngineHandle::test_rbl`](crate::engine::EngineHandle::test_rbl). Lookups go through the
//! dedicated budget of [`OnDemandConfig`](crate::engine::OnDemandConfig) (a global
//! concurrency limit and a per-RBL rate), never through the limits of scheduled scans, and
//! nothing is written to storage. When the budget cannot be obtained within
//! `OnDemandConfig::max_wait`, the request fails with [`EngineError::Saturated`]. Available
//! on every replica.
//!
//! Also backs [`EngineHandle::test_channel`](crate::engine::EngineHandle::test_channel),
//! which sends a test message through the [`Notifier`] directly, without an outbox row.

use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use tokio::task::JoinSet;

use super::{
    lookup::{lookup, millis},
    prober::{ProbeBudget, probe_rbl, rbl_ref},
};
use crate::{
    domain::{
        ChannelId, IpFamily, NotificationData, NotificationId, NotificationPayload, Observation,
        RblHealthStatus, RblId, TestMessage, canonical_ip, family_health, overall_status,
    },
    engine::{
        context::EngineContext,
        types::{EngineError, IpCheck, RblCheck, RblTestReport},
    },
    ports::{DeliveryOutcome, Deps, Notifier},
    storage::{ChannelRepo, Notification, NotificationStatus, Rbl, RblFilter, RblRepo, StoreError},
};

/// Maps "not found" from storage to the engine's not-found error.
fn not_found(entity: &'static str, id: impl ToString) -> impl FnOnce(StoreError) -> EngineError {
    move |error| match error {
        StoreError::NotFound { .. } => EngineError::NotFound {
            entity,
            id: id.to_string(),
        },
        error => EngineError::Store(error),
    }
}

/// Looks `ip` up on `rbl` under the on-demand budget.
async fn check_one<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    ip: IpAddr,
    rbl: Rbl,
    health: RblHealthStatus,
    include_txt: bool,
) -> Result<RblCheck, EngineError> {
    let _permit = ctx.on_demand.acquire(rbl.id).await?;
    let (observation, duration) = lookup(
        ctx.deps.resolver(),
        ip,
        &rbl.definition,
        health,
        ctx.config.dns.timeout,
        include_txt,
    )
    .await;
    let (severity, meanings) = match &observation {
        Observation::Listed { codes, .. } => (
            rbl.definition.severity_of(codes),
            rbl.definition.meanings_of(codes),
        ),
        _ => (None, Vec::new()),
    };
    Ok(RblCheck {
        rbl: rbl_ref(&rbl),
        observation,
        severity,
        meanings,
        duration_ms: millis(duration),
    })
}

/// Checks `ips` against `rbls` (all enabled ones by default) without touching state.
pub(crate) async fn check_now<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    ips: Vec<IpAddr>,
    rbls: Option<Vec<RblId>>,
    include_txt: bool,
) -> Result<Vec<IpCheck>, EngineError> {
    let max_batch = ctx.on_demand.config().max_batch;
    if ips.is_empty() {
        return Err(EngineError::Invalid("no address given".to_owned()));
    }
    if ips.len() > max_batch {
        return Err(EngineError::Invalid(format!(
            "at most {max_batch} addresses per request"
        )));
    }
    let mut unique: Vec<IpAddr> = Vec::with_capacity(ips.len());
    for ip in ips.into_iter().map(canonical_ip) {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }

    let store = ctx.deps.store();
    let selected: Vec<Rbl> = match rbls {
        None => {
            store
                .list_rbls(&RblFilter {
                    enabled: Some(true),
                    ..RblFilter::default()
                })
                .await?
        }
        Some(ids) => {
            let all = store.list_rbls(&RblFilter::default()).await?;
            if let Some(unknown) = ids.iter().find(|id| !all.iter().any(|rbl| rbl.id == **id)) {
                return Err(EngineError::Invalid(format!("unknown RBL {unknown}")));
            }
            all.into_iter()
                .filter(|rbl| ids.contains(&rbl.id))
                .collect()
        }
    };

    let mut lookups = JoinSet::new();
    for (index, ip) in unique.iter().copied().enumerate() {
        for rbl in selected
            .iter()
            .filter(|rbl| rbl.definition.families.supports(IpFamily::of(ip)))
        {
            let ctx = Arc::clone(ctx);
            let rbl = rbl.clone();
            let health = rbl.health;
            lookups.spawn(async move {
                let zone = rbl.definition.zone.clone();
                check_one(ctx, ip, rbl, health, include_txt)
                    .await
                    .map(|check| (index, zone, check))
            });
        }
    }
    let mut results: BTreeMap<usize, Vec<(crate::domain::RblZone, RblCheck)>> = BTreeMap::new();
    while let Some(joined) = lookups.join_next().await {
        match joined {
            Ok(Ok((index, zone, check))) => results.entry(index).or_default().push((zone, check)),
            Ok(Err(error)) => return Err(error),
            Err(error) => {
                return Err(EngineError::Invalid(format!("lookup task failed: {error}")));
            }
        }
    }

    Ok(unique
        .into_iter()
        .enumerate()
        .map(|(index, ip)| {
            let mut checks = results.remove(&index).unwrap_or_default();
            checks.sort_by(|(a, _), (b, _)| a.cmp(b));
            let results: Vec<RblCheck> = checks.into_iter().map(|(_, check)| check).collect();
            let status = overall_status(
                results
                    .iter()
                    .filter_map(|check| check.observation.status()),
            );
            IpCheck {
                ip,
                status,
                results,
            }
        })
        .collect())
}

/// Probes the test points of one RBL and optionally looks `ip` up, without storing anything.
pub(crate) async fn test_rbl<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    rbl_id: RblId,
    ip: Option<IpAddr>,
) -> Result<RblTestReport, EngineError> {
    let rbl = ctx
        .deps
        .store()
        .get_rbl(rbl_id)
        .await
        .map_err(not_found("rbl", rbl_id))?;
    let probes = probe_rbl(
        Arc::clone(ctx),
        rbl.clone(),
        ProbeBudget::OnDemand(Arc::clone(&ctx.on_demand)),
        true,
    )
    .await?;
    let check = match ip {
        Some(ip) => {
            let ip = canonical_ip(ip);
            // The address is trusted only as far as the probes of its own family passed.
            let health = family_health(probes.report.status, &probes.plan, &probes.report);
            Some(
                check_one(
                    Arc::clone(ctx),
                    ip,
                    rbl.clone(),
                    health.for_ip(ip),
                    rbl.definition.fetch_txt,
                )
                .await?,
            )
        }
        None => None,
    };
    Ok(RblTestReport {
        rbl: rbl_ref(&rbl),
        health: probes.report,
        probes: probes.results,
        check,
    })
}

/// Sends a test message to one channel through the notifier, bypassing the outbox.
pub(crate) async fn test_channel<D: Deps>(
    ctx: &EngineContext<D>,
    channel_id: ChannelId,
) -> Result<DeliveryOutcome, EngineError> {
    let channel = ctx
        .deps
        .store()
        .get_channel(channel_id)
        .await
        .map_err(not_found("channel", channel_id))?;
    let now = ctx.now();
    let id = NotificationId::generate();
    let notification = Notification {
        id,
        channel_id,
        dedupe_key: format!("test:{id}"),
        payload: NotificationPayload {
            timestamp: now,
            data: NotificationData::Test(TestMessage {
                channel_id,
                message: format!("Test notification for channel \"{}\".", channel.name),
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
