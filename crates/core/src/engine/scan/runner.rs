//! Scan runner: executes one scan run.
//!
//! - loads the enabled RBLs and targets of the run's scope, coalesces the targets into a
//!   [`TargetSet`] and rejects sets above
//!   [`EngineConfig::max_scan_addresses`](crate::engine::EngineConfig) (the scan fails with
//!   a `scan.failed` alert that says how to fix it);
//! - probes every RBL before the first lookup; RBLs that are not `up` are skipped and all
//!   their checks count as errors ([`ObservationError::RblUnhealthy`]);
//! - a generator streams (IP, RBL) jobs lazily through a bounded channel
//!   ([`PIPELINE_CAPACITY`]); the coordinator fans them out to workers bounded by the global
//!   semaphore and each RBL's `max_concurrency` and `max_qps`;
//! - workers classify each answer (TXT only after a positive A answer) and send observations
//!   to the state writer through another bounded channel;
//! - a circuit breaker per RBL opens when more than half of the last 50 lookups failed; the
//!   remaining checks of that RBL are reported as [`ObservationError::CircuitOpen`] and a
//!   [`ScanStreamEvent::RblSkipped`] is published;
//! - targeted re-checks of pending changes requested by the writer are scheduled after their
//!   delay within the same run, so the confirmed transition belongs to this run's digest;
//! - the run ends when every job and re-check has been committed, or promptly on
//!   cancellation; the writer then drains, and the run is finalized (transient failures are
//!   retried);
//! - [`supervise_scan`] runs all of this in its own task and finalizes the run as failed if
//!   that task panics.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc},
    task::JoinSet,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    finalize::finalize_with_retry,
    limits::{CircuitBreaker, RblLimiter},
    lookup::lookup,
    metrics::{self, ScanFault},
    prober::{ProbedHealth, probe_and_record, rbl_ref},
    writer::{Checked, Feedback, Writer, WriterEnd, sleep_until_opt},
};
use crate::{
    domain::{
        DampingConfig, FamilyHealth, IpFamily, Observation, ObservationError, RblHealthStatus,
        RblId, RblRef, ScanCounters, ScanStatus, TargetSet, coalesce,
    },
    engine::{
        context::{EngineContext, PIPELINE_CAPACITY},
        types::ScanStreamEvent,
    },
    ports::Deps,
    storage::{
        Channel, ChannelRepo, LeaseEpoch, Rbl, RblFilter, RblRepo, ScanRepo, ScanRun, StoreError,
        TargetRepo,
    },
};

/// Everything a scan needs to know about one RBL.
#[derive(Debug)]
pub(crate) struct ScanRbl {
    /// The catalog entry as loaded at scan start.
    pub(crate) rbl: Rbl,
    /// Its reference for events.
    pub(crate) reference: RblRef,
    /// Health per address family after the pre-scan probe.
    pub(crate) health: FamilyHealth,
    /// Damping parameters.
    pub(crate) damping: DampingConfig,
    /// Rate and concurrency limits.
    limiter: Arc<RblLimiter>,
    /// The circuit breaker of this scan.
    breaker: CircuitBreaker,
}

/// One (IP, RBL) check.
#[derive(Debug, Clone)]
struct Job {
    ip: IpAddr,
    rbl: Arc<ScanRbl>,
}

/// How a scan is controlled from the scheduler.
#[derive(Debug, Clone)]
pub(crate) struct ScanControl {
    /// Cancels this scan (a child of `term`).
    pub(crate) cancel: CancellationToken,
    /// Set before `cancel` fires when a user cancelled the scan.
    pub(crate) user_cancelled: Arc<AtomicBool>,
    /// The leader term; cancelled on lease loss and shutdown.
    pub(crate) term: CancellationToken,
}

/// How a scan ended.
#[derive(Debug, Clone)]
pub(crate) struct ScanOutcome {
    /// The status the run ended with.
    pub(crate) status: ScanStatus,
    /// The finalized run, if finalization succeeded.
    pub(crate) finalized: Option<ScanRun>,
}

/// How the work of a scan ended, before finalization.
enum Execution {
    /// Ran to the end or was cancelled; finalize with the counters.
    Finished(ScanCounters),
    /// Failed; finalize as failed.
    Failed(ScanCounters, String),
    /// The epoch was fenced or the shutdown budget ran out: do not write anything more.
    Abandoned(ScanCounters),
}

/// Runs [`run_scan`] in its own task and makes sure the run is finalized even if that task
/// panics or is aborted: the run is then finalized as failed (which records a `scan.failed`
/// event and alerts), and the stream is completed and unregistered.
pub(crate) async fn supervise_scan<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    run: ScanRun,
    control: ScanControl,
    stream: broadcast::Sender<ScanStreamEvent>,
) -> ScanOutcome {
    let task = ctx.tracker.spawn(run_scan(
        Arc::clone(&ctx),
        epoch,
        run.clone(),
        control.clone(),
        stream.clone(),
    ));
    let failure = match task.await {
        Ok(outcome) => return outcome,
        Err(failure) => failure,
    };
    metrics::scan_fault(ScanFault::TaskFailed);
    tracing::error!(scan = %run.id, error = %failure, "the scan task failed; finalizing the run as failed");
    let status = ScanStatus::Failed;
    // The last progress the run committed, if it can be read.
    let counters = ctx
        .deps
        .store()
        .get_run(run.id)
        .await
        .map_or(run.counters, |stored| stored.counters);
    let error = format!("the scan task failed unexpectedly: {failure}");
    let finalized = finalize_with_retry(
        &ctx,
        epoch,
        &run,
        status,
        counters,
        Some(error),
        &control.term,
    )
    .await;
    let _ = stream.send(ScanStreamEvent::Completed {
        scan_id: run.id,
        status,
        counters,
    });
    ctx.remove_stream(run.id);
    ScanOutcome { status, finalized }
}

/// Runs the scan `run` under `epoch` and finalizes it. Publishes
/// [`ScanStreamEvent::Completed`] at the end and unregisters the stream.
pub(crate) async fn run_scan<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    run: ScanRun,
    control: ScanControl,
    stream: broadcast::Sender<ScanStreamEvent>,
) -> ScanOutcome {
    tracing::info!(scan = %run.id, trigger = run.trigger.as_str(), "scan started");
    let execution = execute(&ctx, epoch, &run, &control, &stream).await;
    let (status, counters, error, write) = match execution {
        Execution::Finished(counters) => {
            let status = if control.term.is_cancelled() {
                ScanStatus::Interrupted
            } else if control.user_cancelled.load(Ordering::Acquire) {
                ScanStatus::Cancelled
            } else {
                ScanStatus::Completed
            };
            (status, counters, None, true)
        }
        Execution::Failed(counters, error) => (ScanStatus::Failed, counters, Some(error), true),
        Execution::Abandoned(counters) => (ScanStatus::Interrupted, counters, None, false),
    };

    let finalized = if write {
        finalize_with_retry(&ctx, epoch, &run, status, counters, error, &control.term).await
    } else {
        None
    };
    let _ = stream.send(ScanStreamEvent::Completed {
        scan_id: run.id,
        status,
        counters,
    });
    ctx.remove_stream(run.id);
    ScanOutcome { status, finalized }
}

/// Loads the scope, probes, and runs the pipeline.
async fn execute<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    run: &ScanRun,
    control: &ScanControl,
    stream: &broadcast::Sender<ScanStreamEvent>,
) -> Execution {
    let mut counters = ScanCounters::default();
    let (rbls, targets, channels) = match load_scope(ctx, run).await {
        Ok(loaded) => loaded,
        Err(error) => return store_failure(counters, error),
    };
    if let Err(error) = targets.ensure_at_most(u128::from(ctx.config.max_scan_addresses)) {
        return Execution::Failed(
            counters,
            format!(
                "{error}: raise `scan.max_addresses` in the configuration, or narrow or disable \
                 targets (or scan a subset of them) so that one scan covers at most {} addresses",
                error.max
            ),
        );
    }

    // Fresh health before the first lookup.
    let ids: Vec<RblId> = rbls.iter().map(|rbl| rbl.id).collect();
    let health = match control
        .cancel
        .run_until_cancelled(probe_and_record(ctx, epoch, Some(&ids), Some(run)))
        .await
    {
        None => return Execution::Finished(counters),
        Some(Ok(health)) => health,
        Some(Err(error)) => return store_failure(counters, error),
    };

    let scan_rbls = prepare_rbls(ctx, run, rbls, &health, stream);

    counters.ips_total = u64::try_from(targets.address_count()).unwrap_or(u64::MAX);
    counters.checks_total = planned_checks(&targets, &scan_rbls);

    let stop = control.cancel.child_token();
    let (jobs_tx, jobs_rx) = mpsc::channel(PIPELINE_CAPACITY);
    let (observations_tx, observations_rx) = mpsc::channel(PIPELINE_CAPACITY);
    let (feedback_tx, feedback_rx) = mpsc::unbounded_channel();
    let by_id: HashMap<RblId, Arc<ScanRbl>> = scan_rbls
        .iter()
        .map(|rbl| (rbl.rbl.id, Arc::clone(rbl)))
        .collect();
    let writer = Writer::new(
        Arc::clone(ctx),
        epoch,
        run.clone(),
        by_id.clone(),
        channels,
        stream.clone(),
        feedback_tx,
        counters,
    );
    let coordinator = Coordinator {
        ctx: Arc::clone(ctx),
        scan_id: run.id,
        rbls: by_id,
        observations: observations_tx,
        stream: stream.clone(),
        stop: stop.clone(),
    };
    let pipeline = async {
        let ((), (), result) = tokio::join!(
            generate(targets, scan_rbls.clone(), jobs_tx, stop.clone()),
            coordinator.run(jobs_rx, feedback_rx),
            writer.run(observations_rx, stop.clone(), control.cancel.clone()),
        );
        result
    };
    tokio::pin!(pipeline);
    let result = tokio::select! {
        result = &mut pipeline => Some(result),
        () = control.term.cancelled() => {
            // Shutdown or lease loss: the pipeline winds down on its own (the scan token is a
            // child of the term); give the writer its budget to drain and commit.
            tokio::time::timeout(ctx.config.shutdown.writer, &mut pipeline).await.ok()
        }
    };
    for rbl in &scan_rbls {
        if rbl.breaker.is_open() {
            metrics::circuit_open(&ctx.gauges, &rbl.reference.zone, false);
        }
    }
    let Some(result) = result else {
        tracing::error!(scan = %run.id, "the state writer ran out of its shutdown budget");
        return Execution::Abandoned(counters);
    };
    match result.end {
        WriterEnd::Done => Execution::Finished(result.counters),
        WriterEnd::Fenced => Execution::Abandoned(result.counters),
        WriterEnd::Failed(error) => Execution::Failed(result.counters, error.to_string()),
    }
}

/// Loads the enabled RBLs and the coalesced targets of the run's scope, and the enabled
/// channels.
async fn load_scope<D: Deps>(
    ctx: &EngineContext<D>,
    run: &ScanRun,
) -> Result<(Vec<Rbl>, TargetSet, Vec<Channel>), StoreError> {
    let store = ctx.deps.store();
    let rbls: Vec<Rbl> = store
        .list_rbls(&RblFilter {
            enabled: Some(true),
            ..RblFilter::default()
        })
        .await?
        .into_iter()
        .filter(|rbl| {
            run.scope
                .rbl_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(&rbl.id))
        })
        .collect();
    let cidrs = store
        .enabled_target_cidrs(run.scope.target_ids.as_deref())
        .await?;
    let channels = store.list_channels(Some(true)).await?;
    Ok((rbls, coalesce(cidrs), channels))
}

/// Builds the per-scan view of each RBL with its fresh health, and announces the RBLs that
/// are skipped because they are not healthy.
fn prepare_rbls<D: Deps>(
    ctx: &EngineContext<D>,
    run: &ScanRun,
    rbls: Vec<Rbl>,
    health: &HashMap<RblId, ProbedHealth>,
    stream: &broadcast::Sender<ScanStreamEvent>,
) -> Vec<Arc<ScanRbl>> {
    let interval = ctx.scan_interval();
    let scan_rbls: Vec<Arc<ScanRbl>> = rbls
        .into_iter()
        .map(|rbl| {
            let damping = DampingConfig {
                recheck_delay: ctx.config.recheck_delay,
                ..DampingConfig::for_rbl(&rbl.definition, interval)
            };
            Arc::new(ScanRbl {
                reference: rbl_ref(&rbl),
                health: health
                    .get(&rbl.id)
                    .map_or_else(|| FamilyHealth::uniform(rbl.health), |probed| probed.gate),
                damping,
                limiter: ctx.rbl_limits.get(&rbl),
                breaker: CircuitBreaker::new(ctx.config.circuit_breaker),
                rbl,
            })
        })
        .collect();
    for (rbl, reason) in scan_rbls
        .iter()
        .filter_map(|rbl| rbl.health.skip_reason().map(|reason| (rbl, reason)))
    {
        tracing::warn!(scan = %run.id, rbl = %rbl.reference.zone, reason, "RBL skipped: not healthy");
        let _ = stream.send(ScanStreamEvent::RblSkipped {
            scan_id: run.id,
            rbl: rbl.reference.clone(),
            reason,
        });
    }
    scan_rbls
}

/// Maps a storage error of the scan to its end: fenced writes abandon the run, everything
/// else fails it.
fn store_failure(counters: ScanCounters, error: StoreError) -> Execution {
    match error {
        StoreError::Fenced { .. } => Execution::Abandoned(counters),
        error => Execution::Failed(counters, error.to_string()),
    }
}

/// Number of (IP, RBL) checks a target set needs, honouring each RBL's address families.
fn planned_checks(targets: &TargetSet, rbls: &[Arc<ScanRbl>]) -> u64 {
    let total = targets.ranges().iter().fold(0u128, |sum, range| {
        let applicable = rbls
            .iter()
            .filter(|rbl| rbl.rbl.definition.families.supports(range.family()))
            .count();
        let applicable = u128::try_from(applicable).unwrap_or(u128::MAX);
        sum.saturating_add(range.address_count().saturating_mul(applicable))
    });
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Streams the jobs of a scan lazily: addresses in ascending order, each against every RBL
/// that supports its family.
async fn generate(
    targets: TargetSet,
    rbls: Vec<Arc<ScanRbl>>,
    jobs: mpsc::Sender<Job>,
    stop: CancellationToken,
) {
    for ip in targets {
        let family = IpFamily::of(ip);
        for rbl in rbls
            .iter()
            .filter(|rbl| rbl.rbl.definition.families.supports(family))
        {
            let job = Job {
                ip,
                rbl: Arc::clone(rbl),
            };
            match stop.run_until_cancelled(jobs.send(job)).await {
                Some(Ok(())) => {}
                None | Some(Err(_)) => return,
            }
        }
    }
}

/// Dispatches jobs and re-checks to workers and decides when the scan is done.
struct Coordinator<D: Deps> {
    ctx: Arc<EngineContext<D>>,
    scan_id: crate::domain::ScanRunId,
    rbls: HashMap<RblId, Arc<ScanRbl>>,
    observations: mpsc::Sender<Checked>,
    stream: broadcast::Sender<ScanStreamEvent>,
    stop: CancellationToken,
}

impl<D: Deps> Coordinator<D> {
    async fn run(
        self,
        mut jobs: mpsc::Receiver<Job>,
        mut feedback: mpsc::UnboundedReceiver<Feedback>,
    ) {
        let global = Arc::new(Semaphore::new(
            self.ctx
                .config
                .dns
                .max_concurrency
                .clamp(1, Semaphore::MAX_PERMITS),
        ));
        let mut workers = JoinSet::new();
        // Dispatched checks the writer has not processed yet.
        let mut outstanding: u64 = 0;
        let mut generator_done = false;
        let mut rechecks: BinaryHeap<Reverse<(Instant, u64, IpAddr, RblId)>> = BinaryHeap::new();
        let mut sequence: u64 = 0;
        loop {
            if generator_done && outstanding == 0 && rechecks.is_empty() {
                break;
            }
            let next_recheck = rechecks.peek().map(|Reverse((at, ..))| *at);
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                Some(report) = feedback.recv() => {
                    outstanding = outstanding.saturating_sub(report.processed);
                    let now = Instant::now();
                    for recheck in report.rechecks {
                        sequence += 1;
                        let at = now.checked_add(recheck.after).unwrap_or(now);
                        rechecks.push(Reverse((at, sequence, recheck.ip, recheck.rbl_id)));
                    }
                }
                Some(joined) = workers.join_next(), if !workers.is_empty() => {
                    if let Err(error) = joined && error.is_panic() {
                        // The check will never reach the writer.
                        tracing::error!(scan = %self.scan_id, %error, "scan worker panicked");
                        outstanding = outstanding.saturating_sub(1);
                    }
                }
                () = sleep_until_opt(next_recheck), if next_recheck.is_some() => {
                    let now = Instant::now();
                    while let Some(Reverse((at, _, ip, rbl_id))) = rechecks.peek().copied()
                        && at <= now
                    {
                        rechecks.pop();
                        let Some(rbl) = self.rbls.get(&rbl_id) else { continue };
                        let job = Job { ip, rbl: Arc::clone(rbl) };
                        if !self.dispatch(&global, &mut workers, job).await {
                            break;
                        }
                        outstanding += 1;
                    }
                }
                job = jobs.recv(), if !generator_done => match job {
                    Some(job) => {
                        if self.dispatch(&global, &mut workers, job).await {
                            outstanding += 1;
                        }
                    }
                    None => generator_done = true,
                },
            }
        }
        workers.abort_all();
        while workers.join_next().await.is_some() {}
    }

    /// Waits for a global slot and starts a worker; `false` if the scan stopped meanwhile.
    async fn dispatch(&self, global: &Arc<Semaphore>, workers: &mut JoinSet<()>, job: Job) -> bool {
        let Some(Ok(permit)) = self
            .stop
            .run_until_cancelled(Arc::clone(global).acquire_owned())
            .await
        else {
            return false;
        };
        workers.spawn(work(
            Arc::clone(&self.ctx),
            self.scan_id,
            job,
            permit,
            self.observations.clone(),
            self.stream.clone(),
            self.stop.clone(),
        ));
        true
    }
}

/// One check: skip it if the RBL is unhealthy or its breaker is open, otherwise look it up
/// under the RBL's limits; then hand the observation to the writer.
async fn work<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    scan_id: crate::domain::ScanRunId,
    job: Job,
    _global: OwnedSemaphorePermit,
    observations: mpsc::Sender<Checked>,
    stream: broadcast::Sender<ScanStreamEvent>,
    stop: CancellationToken,
) {
    let rbl = &job.rbl;
    let skipped = |error| (Observation::Error { error }, true);
    let health = rbl.health.for_ip(job.ip);
    let (observation, skipped) = if health != RblHealthStatus::Up {
        skipped(ObservationError::RblUnhealthy)
    } else if rbl.breaker.is_open() {
        skipped(ObservationError::CircuitOpen)
    } else {
        let Some(Some(_permit)) = stop.run_until_cancelled(rbl.limiter.slot()).await else {
            return;
        };
        // The breaker may have opened while this check waited for its slot.
        if rbl.breaker.is_open() {
            return send(
                &observations,
                &stop,
                &job,
                skipped(ObservationError::CircuitOpen),
            )
            .await;
        }
        if stop.run_until_cancelled(rbl.limiter.pace()).await.is_none() {
            return;
        }
        let lookup = lookup(
            ctx.deps.resolver(),
            job.ip,
            &rbl.rbl.definition,
            health,
            ctx.config.dns.timeout,
            rbl.rbl.definition.fetch_txt,
        );
        let Some((observation, _)) = stop.run_until_cancelled(lookup).await else {
            return;
        };
        if rbl.breaker.record(observation.is_error()) {
            let config = ctx.config.circuit_breaker;
            tracing::warn!(scan = %scan_id, rbl = %rbl.reference.zone, "circuit breaker open; skipping the RBL for the rest of the scan");
            metrics::circuit_open(&ctx.gauges, &rbl.reference.zone, true);
            let _ = stream.send(ScanStreamEvent::RblSkipped {
                scan_id,
                rbl: rbl.reference.clone(),
                reason: format!(
                    "circuit breaker open: more than {}% of the last {} lookups failed",
                    config.max_error_percent, config.window
                ),
            });
        }
        (observation, false)
    };
    send(&observations, &stop, &job, (observation, skipped)).await;
}

/// Hands the result of a check to the writer.
async fn send(
    observations: &mpsc::Sender<Checked>,
    stop: &CancellationToken,
    job: &Job,
    (observation, skipped): (Observation, bool),
) {
    let checked = Checked {
        ip: job.ip,
        rbl_id: job.rbl.rbl.id,
        observation,
        skipped,
    };
    let _ = stop.run_until_cancelled(observations.send(checked)).await;
}
