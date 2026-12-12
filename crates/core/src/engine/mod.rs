//! The engine: everything that runs in the background on top of the ports.
//!
//! ```text
//! EngineHandle --cmd mpsc(8)--> Scheduler (cron, startup scan, catch-up, manual, no overlap)
//!                                   |
//!                                   v
//!                              ScanRunner --jobs mpsc(1024)--> worker pool
//!                                   ^                (global semaphore + per-RBL limits)
//!                 HealthProber -----+                         | observations mpsc(1024)
//!                                                             v
//!                                             StateWriter (sole writer of scan results)
//!                                                             | broadcast -> SSE
//! OutboxDispatcher <-- Notify wake / 5 s poll ----------------+
//! Janitor (retention, hourly)          LeaseLoop (acquire, renew, fence)
//! ```
//!
//! Every replica runs the lease loop; scheduler, writer, prober, dispatcher and janitor run
//! on the leader only and stop as soon as the lease is lost. On-demand checks run on every
//! replica and never write listing state.
//!
//! Module ownership (so the two halves can be developed independently):
//!
//! - `scan/`: scheduler, runner, state writer, finalization, health prober, mass-clear guard
//!   and on-demand checks;
//! - `background/`: leader lease loop, outbox dispatcher and janitor;
//! - `context.rs`: the shared state both halves build on;
//! - this file, `config.rs`, `types.rs` and `schedule.rs`: the public API.

mod background;
mod config;
mod context;
mod scan;
mod schedule;
mod types;

use std::{marker::PhantomData, net::IpAddr, sync::Arc};

use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use self::context::{COMMAND_CAPACITY, Command, EngineContext, LeaderSession};
pub use self::{
    config::{
        CircuitBreakerConfig, DnsConfig, EngineConfig, LeaseConfig, OnDemandConfig, OutboxConfig,
        ShutdownConfig, WriterConfig,
    },
    schedule::{ScanSchedule, ScheduleError},
    types::{
        EngineError, EngineStatus, IpCheck, RblCheck, RblTestReport, RunningScan, ScanRequest,
        ScanStreamEvent,
    },
};
use crate::{
    domain::{ChannelId, RblId, ScanRunId},
    ports::{DeliveryOutcome, Deps},
};

/// Entry point of the engine.
///
/// The type only carries the dependency bundle as a parameter; all state lives in the tasks
/// started by [`Engine::start`] and behind the returned [`EngineHandle`].
#[derive(Debug)]
pub struct Engine<D: Deps>(PhantomData<fn() -> D>);

impl<D: Deps> Engine<D> {
    /// Starts the engine and returns the handle the API talks to.
    ///
    /// Spawns the lease loop, the scheduler, the outbox dispatcher and the janitor on
    /// `tracker`. Whenever this replica acquires the leader lease, the scheduler first
    /// finalizes orphaned `running` runs as `interrupted` (which also emits their digests),
    /// then starts the health prober and the schedule under that lease's epoch; the
    /// dispatcher and the janitor follow the same leadership. All of them stop the moment
    /// the lease is lost.
    ///
    /// Shutdown: cancel `cancel`, then `tracker.close()` and `tracker.wait()`. The engine
    /// stops scheduling and scanning at once (in-flight DNS is abandoned, bounded by the DNS
    /// timeout), lets the state writer drain, commit and finalize a running scan as
    /// `interrupted` within [`ShutdownConfig::writer`], then stops the dispatcher (which
    /// releases its claims) within [`ShutdownConfig::outbox`], and only then lets the lease
    /// loop release the lease, so every write of the shutdown still carries a valid epoch.
    ///
    /// Must be called inside a tokio runtime. Returns immediately; nothing is awaited.
    pub fn start(
        deps: Arc<D>,
        config: EngineConfig,
        cancel: CancellationToken,
        tracker: TaskTracker,
    ) -> EngineHandle<D> {
        let (handle, leader_tx, scan_side) = Self::start_scan_side(deps, config, cancel, tracker);
        let ctx = &handle.context;
        let tracker = &ctx.tracker;
        // The dispatcher and the lease loop get their own tokens, cancelled in order by
        // `shut_down_in_order` once the scan side has finished.
        let outbox_cancel = CancellationToken::new();
        let lease_cancel = CancellationToken::new();
        let outbox = tracker.spawn(background::outbox::run(
            Arc::clone(ctx),
            leader_tx.subscribe(),
            outbox_cancel.clone(),
        ));
        tracker.spawn(background::janitor::run(
            Arc::clone(ctx),
            leader_tx.subscribe(),
            ctx.cancel.clone(),
        ));
        tracker.spawn(background::lease::run(
            Arc::clone(ctx),
            leader_tx,
            lease_cancel.clone(),
        ));
        tracker.spawn(shut_down_in_order(
            Arc::clone(ctx),
            scan_side,
            outbox,
            outbox_cancel,
            lease_cancel,
        ));
        handle
    }

    /// Creates the shared context and spawns the scheduler (the scan side). Leadership is
    /// driven through the returned sender.
    fn start_scan_side(
        deps: Arc<D>,
        config: EngineConfig,
        cancel: CancellationToken,
        tracker: TaskTracker,
    ) -> (
        EngineHandle<D>,
        watch::Sender<Option<LeaderSession>>,
        JoinHandle<()>,
    ) {
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (leader_tx, leader_rx) = watch::channel(None);
        let context = Arc::new(EngineContext::new(
            deps,
            config,
            cancel,
            tracker,
            commands_tx,
        ));
        let scheduler = context.tracker.spawn(scan::scheduler::run(
            Arc::clone(&context),
            leader_rx,
            commands_rx,
        ));
        (EngineHandle { context }, leader_tx, scheduler)
    }

    /// Starts only the scan side, for tests that drive leadership themselves.
    #[cfg(test)]
    pub(crate) fn start_scan_side_for_test(
        deps: Arc<D>,
        config: EngineConfig,
        cancel: CancellationToken,
        tracker: TaskTracker,
    ) -> (EngineHandle<D>, watch::Sender<Option<LeaderSession>>) {
        let (handle, leader, _scheduler) = Self::start_scan_side(deps, config, cancel, tracker);
        (handle, leader)
    }
}

/// The shutdown order of plan section 3.2 after the root token fired: the scan side
/// (in-flight DNS, writer drain, finalization), then the dispatcher, then the lease.
async fn shut_down_in_order<D: Deps, T>(
    ctx: Arc<EngineContext<D>>,
    scan_side: JoinHandle<()>,
    outbox: JoinHandle<T>,
    outbox_cancel: CancellationToken,
    lease_cancel: CancellationToken,
) {
    ctx.cancel.cancelled().await;
    let shutdown = ctx.config.shutdown;
    let scan_budget = ctx.config.dns.timeout.saturating_add(shutdown.writer);
    if tokio::time::timeout(scan_budget, scan_side).await.is_err() {
        tracing::error!("the scan side did not stop within its shutdown budget");
    }
    outbox_cancel.cancel();
    if tokio::time::timeout(shutdown.outbox, outbox).await.is_err() {
        tracing::error!("the outbox dispatcher did not stop within its shutdown budget");
    }
    lease_cancel.cancel();
}

/// Cheap, cloneable handle to a running engine. This is the only way the API and the CLI
/// interact with scans, on-demand checks and tests.
pub struct EngineHandle<D: Deps> {
    context: Arc<EngineContext<D>>,
}

impl<D: Deps> Clone for EngineHandle<D> {
    fn clone(&self) -> Self {
        Self {
            context: Arc::clone(&self.context),
        }
    }
}

impl<D: Deps> std::fmt::Debug for EngineHandle<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineHandle").finish_non_exhaustive()
    }
}

impl<D: Deps> EngineHandle<D> {
    /// Sends a command to the scheduler and waits for its answer.
    async fn command<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, EngineError>>) -> Command,
    ) -> Result<T, EngineError> {
        if self.context.cancel.is_cancelled() {
            return Err(EngineError::ShuttingDown);
        }
        let (reply, answer) = oneshot::channel();
        self.context
            .commands
            .send(make(reply))
            .await
            .map_err(|_| EngineError::ShuttingDown)?;
        answer.await.map_err(|_| EngineError::ShuttingDown)?
    }

    /// Starts a scan now and returns its run id as soon as the run row exists (the scan
    /// itself continues in the background; follow it with [`EngineHandle::subscribe`] or
    /// `ScanRepo::get_run`).
    ///
    /// Errors: [`EngineError::NotLeader`] on a follower,
    /// [`EngineError::AlreadyRunning`] if a scan is in progress (scans never overlap or
    /// queue), [`EngineError::Invalid`] if the scope selects nothing,
    /// [`EngineError::ShuttingDown`].
    pub async fn trigger_scan(&self, request: ScanRequest) -> Result<ScanRunId, EngineError> {
        self.command(|reply| Command::TriggerScan { request, reply })
            .await
    }

    /// Cancels the running scan `id`. Observations already made are committed and the run is
    /// finalized as `cancelled` (including its digest). Returns once cancellation has been
    /// requested, not when the run has ended.
    ///
    /// Errors: [`EngineError::ScanNotRunning`], [`EngineError::NotLeader`].
    pub async fn cancel_scan(&self, id: ScanRunId) -> Result<(), EngineError> {
        self.command(|reply| Command::CancelScan { id, reply })
            .await
    }

    /// Subscribes to the live events of the running scan `id` (progress at most twice a
    /// second, transitions, skipped RBLs, completion). The stream ends with
    /// [`ScanStreamEvent::Completed`], after which the channel closes.
    ///
    /// Errors: [`EngineError::ScanNotRunning`] if the scan is not running on this replica
    /// (finished scans are read from storage instead).
    pub fn subscribe(
        &self,
        scan_id: ScanRunId,
    ) -> Result<broadcast::Receiver<ScanStreamEvent>, EngineError> {
        self.context
            .stream(scan_id)
            .map(|sender| sender.subscribe())
            .ok_or(EngineError::ScanNotRunning(scan_id))
    }

    /// Checks addresses against RBLs right now, without touching listing state.
    ///
    /// `rbls = None` checks all enabled RBLs that support the address family. TXT records
    /// are fetched for listings when `include_txt` is set. Lookups use the on-demand budget
    /// ([`OnDemandConfig`]), which is separate from the budget of scheduled scans. Results
    /// are classified under each RBL's stored health, so a zone that is down reports errors.
    /// Works on every replica.
    ///
    /// Errors: [`EngineError::Saturated`] when the budget is exhausted,
    /// [`EngineError::Invalid`] for no or more than [`OnDemandConfig::max_batch`] addresses
    /// or an unknown RBL id.
    pub async fn check_now(
        &self,
        ips: Vec<IpAddr>,
        rbls: Option<Vec<RblId>>,
        include_txt: bool,
    ) -> Result<Vec<IpCheck>, EngineError> {
        scan::ondemand::check_now(&self.context, ips, rbls, include_txt).await
    }

    /// Probes the test points of one RBL (enabled or not) and, if `ip` is given, also looks
    /// that address up. Uses the on-demand budget and changes no stored state.
    ///
    /// Errors: [`EngineError::NotFound`], [`EngineError::Saturated`].
    pub async fn test_rbl(
        &self,
        rbl_id: RblId,
        ip: Option<IpAddr>,
    ) -> Result<RblTestReport, EngineError> {
        scan::ondemand::test_rbl(&self.context, rbl_id, ip).await
    }

    /// Sends a test notification to one channel (enabled or not) directly, bypassing the
    /// outbox, and returns what the receiver said.
    ///
    /// Errors: [`EngineError::NotFound`].
    pub async fn test_channel(
        &self,
        channel_id: ChannelId,
    ) -> Result<DeliveryOutcome, EngineError> {
        scan::ondemand::test_channel(&self.context, channel_id).await
    }

    /// Wakes the outbox dispatcher, so that notifications that became deliverable outside the
    /// engine (a channel enabled again, a revived notification) are claimed now rather than at
    /// the next poll. Cheap and never blocks; on a follower, whose dispatcher is idle, the
    /// wake-up is simply consumed by its next leadership.
    pub fn wake_outbox(&self) {
        self.context.wake_outbox();
    }

    /// A snapshot of this replica's engine: leadership, the running scan, the last
    /// successful scan and the next scheduled one. Cheap; never blocks.
    pub fn status(&self) -> EngineStatus {
        self.context.status.borrow().clone()
    }
}
