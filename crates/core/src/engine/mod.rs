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

use tokio::sync::broadcast;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use self::context::EngineContext;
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
    /// Spawns the lease loop on `tracker`. Whenever this replica acquires the leader lease it
    /// first finalizes orphaned `running` runs as `interrupted` (which also emits their
    /// digests), then starts the scheduler, health prober, outbox dispatcher and janitor
    /// under that lease's epoch; all of them are cancelled the moment a renewal fails.
    ///
    /// Shutdown: cancel `cancel`, then `tracker.close()` and `tracker.wait()`. The engine
    /// stops scheduling, bounds in-flight DNS by its timeout, drains the state writer,
    /// finalizes a running scan as `interrupted`, releases outbox claims and finally the
    /// lease, each within its budget from [`EngineConfig::shutdown`].
    ///
    /// Must be called inside a tokio runtime. Returns immediately; nothing is awaited.
    #[expect(
        clippy::todo,
        clippy::needless_pass_by_value,
        unused_variables,
        reason = "public API skeleton; the body is implemented by the engine agents"
    )]
    pub fn start(
        deps: Arc<D>,
        config: EngineConfig,
        cancel: CancellationToken,
        tracker: TaskTracker,
    ) -> EngineHandle<D> {
        todo!("wire EngineContext, spawn background::lease::run")
    }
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

#[expect(
    clippy::todo,
    unused_variables,
    reason = "public API skeleton; bodies are implemented by the engine agents"
)]
impl<D: Deps> EngineHandle<D> {
    /// Starts a scan now and returns its run id as soon as the run row exists (the scan
    /// itself continues in the background; follow it with [`EngineHandle::subscribe`] or
    /// `ScanRepo::get_run`).
    ///
    /// Errors: [`EngineError::NotLeader`] on a follower,
    /// [`EngineError::AlreadyRunning`] if a scan is in progress (scans never overlap or
    /// queue), [`EngineError::Invalid`] if the scope selects nothing,
    /// [`EngineError::ShuttingDown`].
    pub async fn trigger_scan(&self, request: ScanRequest) -> Result<ScanRunId, EngineError> {
        todo!("send Command::TriggerScan and await the reply")
    }

    /// Cancels the running scan `id`. Observations already made are committed and the run is
    /// finalized as `cancelled` (including its digest). Returns once cancellation has been
    /// requested, not when the run has ended.
    ///
    /// Errors: [`EngineError::ScanNotRunning`], [`EngineError::NotLeader`].
    pub async fn cancel_scan(&self, id: ScanRunId) -> Result<(), EngineError> {
        todo!("send Command::CancelScan and await the reply")
    }

    /// Subscribes to the live events of the running scan `id` (progress, transitions,
    /// skipped RBLs, completion). The stream ends with
    /// [`ScanStreamEvent::Completed`], after which the channel closes.
    ///
    /// Errors: [`EngineError::ScanNotRunning`] if the scan is not running on this replica
    /// (finished scans are read from storage instead).
    pub fn subscribe(
        &self,
        scan_id: ScanRunId,
    ) -> Result<broadcast::Receiver<ScanStreamEvent>, EngineError> {
        todo!("look the sender up in EngineContext::streams")
    }

    /// Checks addresses against RBLs right now, without touching listing state.
    ///
    /// `rbls = None` checks all enabled RBLs that support the address family. TXT records
    /// are fetched for listings when `include_txt` is set. Lookups use the on-demand budget
    /// ([`OnDemandConfig`]), which is separate from the budget of scheduled scans. Works on
    /// every replica.
    ///
    /// Errors: [`EngineError::Saturated`] when the budget is exhausted,
    /// [`EngineError::Invalid`] for more than [`OnDemandConfig::max_batch`] addresses or an
    /// unknown RBL id.
    pub async fn check_now(
        &self,
        ips: Vec<IpAddr>,
        rbls: Option<Vec<RblId>>,
        include_txt: bool,
    ) -> Result<Vec<IpCheck>, EngineError> {
        todo!("scan::ondemand::check_now")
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
        todo!("scan::ondemand::test_rbl")
    }

    /// Sends a test notification to one channel (enabled or not) directly, bypassing the
    /// outbox, and returns what the receiver said.
    ///
    /// Errors: [`EngineError::NotFound`].
    pub async fn test_channel(
        &self,
        channel_id: ChannelId,
    ) -> Result<DeliveryOutcome, EngineError> {
        todo!("background::outbox::test_channel")
    }

    /// A snapshot of this replica's engine: leadership, the running scan, the last
    /// successful scan and the next scheduled one. Cheap; never blocks.
    pub fn status(&self) -> EngineStatus {
        todo!("read EngineContext::status")
    }
}
