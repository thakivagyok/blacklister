//! Scheduler: the single place that decides when a scan starts.
//!
//! One task for the whole life of the engine. It owns the command channel and follows the
//! leadership published by the lease loop:
//!
//! - as a follower it answers commands with [`EngineError::NotLeader`];
//! - when this replica becomes leader (a new [`LeaderSession`]) it starts a *term*: it first
//!   finalizes orphaned `running` runs as `interrupted` (with their digests), then starts the
//!   periodic health prober and the scan schedule;
//! - when the published session changes away from the term's (lease lost) or the root token
//!   fires, the term token is cancelled at once: the running scan stops scanning and its
//!   writer drains within its budget.
//!
//! Within a term:
//!
//! - fire at the times of [`ScanSchedule`](crate::engine::ScanSchedule) (`trigger = schedule`);
//! - run one scan when this replica first becomes leader after start (`startup`), if enabled;
//! - otherwise run a catch-up scan when the last scheduled time is later than the start of the
//!   last completed run (`catchup`), if enabled;
//! - serve [`Command::TriggerScan`] (`manual`, `baseline`) and [`Command::CancelScan`];
//! - never overlap: triggers get [`EngineError::AlreadyRunning`] while a scan runs (storage
//!   enforces the same with [`StoreError::AlreadyRunning`]); a schedule tick that arrives
//!   while a scan runs is remembered (several coalesce into one) and its scan starts as soon
//!   as the running scan ends;
//! - an automatic scan (schedule, startup, catch-up) that fails to start is retried with
//!   backoff ([`START_FIRST_BACKOFF`] up to [`START_MAX_BACKOFF`]) instead of waiting for the
//!   next scheduled time;
//! - when storage reports a running run although no scan of this term runs (its
//!   finalization gave up), that orphan is recovered as `interrupted` and the start is
//!   retried once, so a failed finalization cannot block scanning;
//! - publish leadership, `next_scheduled_at`, the running scan and the last success in
//!   [`EngineStatus`](crate::engine::EngineStatus).

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{broadcast, mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    finalize::{self, recover_orphaned_runs},
    metrics::{self, ScanFault},
    prober,
    runner::{ScanControl, ScanOutcome, supervise_scan},
    writer::sleep_until_opt,
};
use crate::{
    domain::{ScanRunId, ScanStatus, ScanTrigger},
    engine::{
        context::{Command, EngineContext, LeaderSession, STREAM_CAPACITY},
        types::{EngineError, RunningScan, ScanRequest},
    },
    ports::Deps,
    storage::{
        LeaseEpoch, NewScanRun, RblFilter, RblRepo, ScanRepo, ScanScope, StoreError, TargetRepo,
    },
};

/// Wait before retrying an automatic scan that failed to start; doubled after every further
/// failure.
const START_FIRST_BACKOFF: Duration = Duration::from_secs(10);
/// Upper bound of the wait between two start attempts of an automatic scan.
const START_MAX_BACKOFF: Duration = Duration::from_mins(5);

/// Runs the scheduler until the root token is cancelled.
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    mut leader: watch::Receiver<Option<LeaderSession>>,
    mut commands: mpsc::Receiver<Command>,
) {
    let mut first_term = true;
    let mut leadership_open = true;
    loop {
        // Follower: wait for a session.
        let session = loop {
            if let Some(session) = leader.borrow_and_update().clone() {
                break session;
            }
            tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => return,
                changed = leader.changed(), if leadership_open => {
                    if changed.is_err() {
                        leadership_open = false;
                    }
                }
                Some(command) = commands.recv() => reply_not_leader(command),
            }
        };
        let startup = first_term && ctx.config.startup_scan;
        first_term = false;
        let term = Term::new(Arc::clone(&ctx), session);
        term.run(&mut leader, &mut leadership_open, &mut commands, startup)
            .await;
        if ctx.cancel.is_cancelled() {
            return;
        }
    }
}

fn reply_not_leader(command: Command) {
    match command {
        Command::TriggerScan { reply, .. } => {
            let _ = reply.send(Err(EngineError::NotLeader));
        }
        Command::CancelScan { reply, .. } => {
            let _ = reply.send(Err(EngineError::NotLeader));
        }
    }
}

/// The scan running in this term.
struct Running {
    id: ScanRunId,
    cancel: CancellationToken,
    user_cancelled: Arc<AtomicBool>,
    handle: JoinHandle<ScanOutcome>,
}

/// Waits for the running scan; never completes without one.
async fn finished(running: &mut Option<Running>) -> Option<ScanOutcome> {
    match running {
        Some(running) => match (&mut running.handle).await {
            Ok(outcome) => Some(outcome),
            Err(error) => {
                // The supervisor finalizes a failed scan task itself, so this is not expected;
                // should the run be left `running`, the next start recovers it.
                metrics::scan_fault(ScanFault::TaskFailed);
                tracing::error!(scan = %running.id, %error, "scan supervisor task failed");
                Some(ScanOutcome {
                    status: ScanStatus::Failed,
                    finalized: None,
                })
            }
        },
        None => std::future::pending().await,
    }
}

/// One term of leadership.
struct Term<D: Deps> {
    ctx: Arc<EngineContext<D>>,
    session: LeaderSession,
    token: CancellationToken,
    running: Option<Running>,
    next_fire: Option<Instant>,
    /// An automatic scan that is due but has not started: its tick arrived while a scan
    /// ran, or starting it failed.
    pending: Option<ScanTrigger>,
    /// When to start `pending`; `None` while a scan runs (it starts when that scan ends).
    retry_at: Option<Instant>,
    /// Wait after the next failed start of an automatic scan.
    start_backoff: Duration,
}

impl<D: Deps> Term<D> {
    fn new(ctx: Arc<EngineContext<D>>, session: LeaderSession) -> Self {
        let token = ctx.cancel.child_token();
        Self {
            ctx,
            session,
            token,
            running: None,
            next_fire: None,
            pending: None,
            retry_at: None,
            start_backoff: START_FIRST_BACKOFF,
        }
    }

    const fn epoch(&self) -> LeaseEpoch {
        self.session.epoch
    }

    async fn run(
        mut self,
        leader: &mut watch::Receiver<Option<LeaderSession>>,
        leadership_open: &mut bool,
        commands: &mut mpsc::Receiver<Command>,
        startup: bool,
    ) {
        let epoch = self.epoch();
        tracing::info!(%epoch, "leadership acquired");
        let last_success = self
            .ctx
            .deps
            .store()
            .last_completed_run()
            .await
            .ok()
            .flatten()
            .and_then(|run| run.finished_at);
        self.ctx.status.send_modify(|status| {
            status.is_leader = true;
            status.lease_epoch = Some(epoch);
            status.last_success_at = last_success.or(status.last_success_at);
        });
        // A new leader exports the scan gauges at once, not only after its first scan.
        if let Some(finished_at) = last_success {
            metrics::last_success(&self.ctx.gauges, finished_at);
        }
        if let Err(error) = finalize::refresh_listing_gauges(&self.ctx).await {
            tracing::warn!(%error, "refreshing the listings gauge failed");
        }

        match recover_orphaned_runs(&self.ctx, epoch).await {
            Ok(0) => {}
            Ok(count) => tracing::warn!(count, "recovered orphaned scan runs"),
            Err(error) => tracing::error!(%error, "recovering orphaned scan runs failed"),
        }

        let initial = self.initial_trigger(startup).await;
        let prober_delay = if initial.is_some() {
            self.ctx.config.health_interval
        } else {
            Duration::ZERO
        };
        let prober = self.ctx.tracker.spawn(prober::run(
            Arc::clone(&self.ctx),
            epoch,
            self.token.clone(),
            prober_delay,
        ));
        if let Some(trigger) = initial {
            self.start_automatic(trigger).await;
        }
        self.schedule_next();

        let session_cancel = self.session.cancel.clone();
        loop {
            tokio::select! {
                biased;
                () = self.token.cancelled() => break,
                () = session_cancel.cancelled() => break,
                changed = leader.changed(), if *leadership_open => {
                    if changed.is_err() {
                        *leadership_open = false;
                        break;
                    }
                    let same = leader
                        .borrow_and_update()
                        .as_ref()
                        .is_some_and(|session| session.epoch == epoch);
                    if !same {
                        break;
                    }
                }
                Some(outcome) = finished(&mut self.running) => self.scan_finished(&outcome),
                Some(command) = commands.recv() => self.handle(command).await,
                () = sleep_until_opt(self.next_fire), if self.next_fire.is_some() => {
                    self.scheduled_tick().await;
                }
                () = sleep_until_opt(self.retry_at), if self.retry_at.is_some() => {
                    self.retry_at = None;
                    if let Some(trigger) = self.pending.take() {
                        self.start_automatic(trigger).await;
                    }
                }
            }
        }

        // Lease lost or shutting down: stop scanning at once; the writer drains within its
        // budget and finalizes the run.
        self.token.cancel();
        tracing::info!(%epoch, "leadership term ended");
        let mut running = self.running.take();
        if running.is_some()
            && let Some(outcome) = finished(&mut running).await
        {
            self.scan_finished(&outcome);
        }
        if let Err(error) = prober.await {
            tracing::error!(%error, "health prober task failed");
        }
        self.ctx.status.send_modify(|status| {
            status.is_leader = false;
            status.lease_epoch = None;
            status.current_scan = None;
            status.next_scheduled_at = None;
        });
    }

    /// The scan to start when the term begins, if any.
    async fn initial_trigger(&self, startup: bool) -> Option<ScanTrigger> {
        if startup {
            return Some(ScanTrigger::Startup);
        }
        if !self.ctx.config.catch_up {
            return None;
        }
        let schedule = self.ctx.config.schedule.as_ref()?;
        let last_due = schedule.last_at_or_before(self.ctx.now())?;
        match self.ctx.deps.store().last_completed_run().await {
            Ok(None) => Some(ScanTrigger::Catchup),
            Ok(Some(run)) if run.started_at < last_due => Some(ScanTrigger::Catchup),
            Ok(Some(_)) => None,
            Err(error) => {
                tracing::error!(%error, "checking for a missed scan failed");
                None
            }
        }
    }

    /// Computes the next scheduled time and publishes it.
    fn schedule_next(&mut self) {
        let now = self.ctx.now();
        let next = self
            .ctx
            .config
            .schedule
            .as_ref()
            .and_then(|schedule| schedule.next_after(now));
        self.next_fire = next.map(|at| {
            let wait = Duration::try_from(at.duration_since(now)).unwrap_or_default();
            Instant::now()
                .checked_add(wait)
                .unwrap_or_else(Instant::now)
        });
        self.ctx
            .status
            .send_modify(|status| status.next_scheduled_at = next);
    }

    async fn scheduled_tick(&mut self) {
        self.start_automatic(ScanTrigger::Schedule).await;
        self.schedule_next();
    }

    /// Starts an automatic scan, or remembers it as pending: until the running scan ends,
    /// or for a retry after a failed start.
    async fn start_automatic(&mut self, trigger: ScanTrigger) {
        if let Some(running) = &self.running {
            tracing::warn!(
                scan = %running.id,
                trigger = trigger.as_str(),
                "a scan is still running; the due scan starts when it ends"
            );
            self.pending = Some(trigger);
            self.retry_at = None;
            return;
        }
        match self.start_scan(trigger, None).await {
            Ok(_) => {
                self.pending = None;
                self.retry_at = None;
                self.start_backoff = START_FIRST_BACKOFF;
            }
            // The lease is gone; the term is about to end.
            Err(EngineError::NotLeader) => {
                tracing::warn!(
                    trigger = trigger.as_str(),
                    "scan not started: no longer the leader"
                );
                self.pending = None;
                self.retry_at = None;
            }
            Err(error) => {
                metrics::scan_fault(ScanFault::StartFailed);
                let backoff = self.start_backoff;
                tracing::error!(
                    trigger = trigger.as_str(),
                    %error,
                    retry_in = ?backoff,
                    "starting the scan failed; retrying"
                );
                self.pending = Some(trigger);
                self.retry_at = Some(
                    Instant::now()
                        .checked_add(backoff)
                        .unwrap_or_else(Instant::now),
                );
                self.start_backoff = backoff.saturating_mul(2).min(START_MAX_BACKOFF);
            }
        }
    }

    async fn handle(&mut self, command: Command) {
        match command {
            Command::TriggerScan { request, reply } => {
                let trigger = request.trigger;
                let result = self.start_scan(trigger, Some(request)).await;
                let _ = reply.send(result);
            }
            Command::CancelScan { id, reply } => {
                let result = match &self.running {
                    Some(running) if running.id == id => {
                        tracing::info!(scan = %id, "scan cancellation requested");
                        running.user_cancelled.store(true, Ordering::Release);
                        running.cancel.cancel();
                        Ok(())
                    }
                    _ => Err(EngineError::ScanNotRunning(id)),
                };
                let _ = reply.send(result);
            }
        }
    }

    fn scan_finished(&mut self, outcome: &ScanOutcome) {
        if let Some(running) = self.running.take() {
            tracing::debug!(scan = %running.id, status = outcome.status.as_str(), "scan ended");
        }
        let finished_at = outcome
            .finalized
            .as_ref()
            .filter(|run| run.status == ScanStatus::Completed)
            .and_then(|run| run.finished_at);
        self.ctx.status.send_modify(|status| {
            status.current_scan = None;
            if finished_at.is_some() {
                status.last_success_at = finished_at;
            }
        });
        if self.pending.is_some() {
            // A due scan waited for this one: start it now.
            self.retry_at = Some(Instant::now());
        }
    }

    /// Checks that a requested scope selects something.
    async fn validate(&self, request: &ScanRequest) -> Result<(), EngineError> {
        let store = self.ctx.deps.store();
        let rbls = store.list_rbls(&RblFilter::default()).await?;
        match &request.rbls {
            Some(ids) => {
                if let Some(unknown) = ids.iter().find(|id| !rbls.iter().any(|rbl| rbl.id == **id))
                {
                    return Err(EngineError::Invalid(format!("unknown RBL {unknown}")));
                }
                if !rbls.iter().any(|rbl| rbl.enabled && ids.contains(&rbl.id)) {
                    return Err(EngineError::Invalid("no enabled RBL selected".to_owned()));
                }
            }
            None if !rbls.iter().any(|rbl| rbl.enabled) => {
                return Err(EngineError::Invalid("no RBL is enabled".to_owned()));
            }
            None => {}
        }
        if store
            .enabled_target_cidrs(request.target_ids.as_deref())
            .await?
            .is_empty()
        {
            return Err(EngineError::Invalid(
                "the scope selects no enabled target".to_owned(),
            ));
        }
        Ok(())
    }

    /// Starts a scan unless one is running. Returns once the run row exists.
    async fn start_scan(
        &mut self,
        trigger: ScanTrigger,
        request: Option<ScanRequest>,
    ) -> Result<ScanRunId, EngineError> {
        if let Some(running) = &self.running {
            return Err(EngineError::AlreadyRunning { run_id: running.id });
        }
        if let Some(request) = &request {
            self.validate(request).await?;
        }
        let new = match request {
            Some(request) => NewScanRun {
                trigger,
                notify: request.notify,
                requested_by: request.requested_by,
                scope: ScanScope {
                    rbl_ids: request.rbls,
                    target_ids: request.target_ids,
                },
            },
            None => NewScanRun {
                trigger,
                notify: true,
                requested_by: None,
                scope: ScanScope::default(),
            },
        };
        let store = self.ctx.deps.store();
        let run = match store
            .start_run(self.epoch(), new.clone(), self.ctx.now())
            .await
        {
            // No scan of this term runs, so the running run is an orphan: its finalization
            // gave up (or a scan task was lost). Recover it and try once more.
            Err(StoreError::AlreadyRunning { run_id }) => {
                tracing::warn!(scan = %run_id, "a scan run is left running; recovering it as interrupted");
                recover_orphaned_runs(&self.ctx, self.epoch())
                    .await
                    .map_err(start_error)?;
                store
                    .start_run(self.epoch(), new, self.ctx.now())
                    .await
                    .map_err(start_error)?
            }
            result => result.map_err(start_error)?,
        };

        let (stream, _) = broadcast::channel(STREAM_CAPACITY);
        self.ctx.register_stream(run.id, stream.clone());
        let control = ScanControl {
            cancel: self.token.child_token(),
            user_cancelled: Arc::new(AtomicBool::new(false)),
            term: self.token.clone(),
        };
        self.ctx.status.send_modify(|status| {
            status.current_scan = Some(RunningScan {
                id: run.id,
                trigger: run.trigger,
                started_at: run.started_at,
                counters: run.counters,
            });
        });
        let id = run.id;
        let handle = self.ctx.tracker.spawn(supervise_scan(
            Arc::clone(&self.ctx),
            self.epoch(),
            run,
            control.clone(),
            stream,
        ));
        self.running = Some(Running {
            id,
            cancel: control.cancel,
            user_cancelled: control.user_cancelled,
            handle,
        });
        Ok(id)
    }
}

/// Maps a storage error of starting a run.
fn start_error(error: StoreError) -> EngineError {
    match error {
        StoreError::AlreadyRunning { run_id } => EngineError::AlreadyRunning { run_id },
        StoreError::Fenced { .. } => EngineError::NotLeader,
        error => EngineError::Store(error),
    }
}
