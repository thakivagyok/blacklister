//! State shared by the engine's tasks. Both the scan side (`engine::scan`) and the background
//! side (`engine::background`) build on these types; neither owns them.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use jiff::Timestamp;
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    config::EngineConfig,
    scan::limits::{OnDemandBudget, RblLimits},
    types::{EngineError, EngineStatus, ScanRequest, ScanStreamEvent},
};
use crate::{
    domain::ScanRunId,
    ports::{Clock, Deps},
    storage::LeaseEpoch,
};

/// Capacity of the command channel between handle and scheduler.
pub(crate) const COMMAND_CAPACITY: usize = 8;
/// Capacity of the job and observation channels of a scan.
pub(crate) const PIPELINE_CAPACITY: usize = 1024;
/// Capacity of the per-scan broadcast channel feeding SSE subscribers.
pub(crate) const STREAM_CAPACITY: usize = 256;

/// A request from an [`EngineHandle`](super::EngineHandle) to the scheduler.
#[derive(Debug)]
pub(crate) enum Command {
    /// Start a scan now.
    TriggerScan {
        /// What to scan.
        request: ScanRequest,
        /// Receives the id of the started run.
        reply: oneshot::Sender<Result<ScanRunId, EngineError>>,
    },
    /// Cancel the running scan.
    CancelScan {
        /// The scan to cancel.
        id: ScanRunId,
        /// Receives the result.
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
}

/// One term of leadership, published by the lease loop through a
/// `watch::Sender<Option<LeaderSession>>`: `Some` while this replica holds the lease, `None`
/// otherwise. Everything that writes under the lease uses the session's epoch and stops when
/// the published value changes away from this session or its token is cancelled.
#[derive(Debug, Clone)]
pub(crate) struct LeaderSession {
    /// The fencing epoch to pass to storage.
    pub(crate) epoch: LeaseEpoch,
    /// Cancelled when the lease is lost or the engine shuts down.
    pub(crate) cancel: CancellationToken,
}

/// Everything the engine's tasks share.
pub(crate) struct EngineContext<D: Deps> {
    /// Store, resolver, notifier and clock.
    pub(crate) deps: Arc<D>,
    /// Engine configuration.
    pub(crate) config: EngineConfig,
    /// The root cancellation token (process shutdown).
    pub(crate) cancel: CancellationToken,
    /// Every task of the engine is spawned on this tracker; nothing is detached.
    pub(crate) tracker: TaskTracker,
    /// Sender side of the command channel (the scheduler owns the receiver).
    pub(crate) commands: mpsc::Sender<Command>,
    /// Published snapshot of leadership, the running scan and the schedule.
    pub(crate) status: watch::Sender<EngineStatus>,
    /// Broadcast senders of running scans, for [`EngineHandle::subscribe`](super::EngineHandle::subscribe).
    pub(crate) streams: Mutex<HashMap<ScanRunId, broadcast::Sender<ScanStreamEvent>>>,
    /// Wakes the outbox dispatcher after a commit that enqueued notifications.
    pub(crate) outbox_wake: Arc<Notify>,
    /// Per-RBL concurrency and rate limits of scheduled scans and health probes.
    pub(crate) rbl_limits: RblLimits,
    /// The separate budget of on-demand checks and RBL tests.
    pub(crate) on_demand: Arc<OnDemandBudget>,
    /// Serializes health probe rounds, so that two rounds cannot both report the same health
    /// change.
    pub(crate) probe_lock: tokio::sync::Mutex<()>,
    /// The `(rbl, severity)` label pairs of the `blacklister_listings` gauge set so far, so
    /// that pairs that disappeared can be reset to zero.
    pub(crate) listing_gauges: Mutex<BTreeSet<(String, String)>>,
}

impl<D: Deps> EngineContext<D> {
    /// Builds the shared state. Spawns nothing.
    pub(crate) fn new(
        deps: Arc<D>,
        config: EngineConfig,
        cancel: CancellationToken,
        tracker: TaskTracker,
        commands: mpsc::Sender<Command>,
    ) -> Self {
        let on_demand = Arc::new(OnDemandBudget::new(config.on_demand));
        Self {
            deps,
            config,
            cancel,
            tracker,
            commands,
            status: watch::Sender::new(EngineStatus::default()),
            streams: Mutex::new(HashMap::new()),
            outbox_wake: Arc::new(Notify::new()),
            rbl_limits: RblLimits::default(),
            on_demand,
            probe_lock: tokio::sync::Mutex::new(()),
            listing_gauges: Mutex::new(BTreeSet::new()),
        }
    }

    /// The current wall-clock time.
    pub(crate) fn now(&self) -> Timestamp {
        self.deps.clock().now()
    }

    /// The scan interval used for the pending-change expiry: the gap between the next two
    /// scheduled times, or [`EngineConfig::fallback_scan_interval`] without a schedule.
    pub(crate) fn scan_interval(&self) -> Duration {
        self.config
            .schedule
            .as_ref()
            .and_then(|schedule| schedule.interval_after(self.now()))
            .unwrap_or(self.config.fallback_scan_interval)
    }

    /// Wakes the outbox dispatcher.
    pub(crate) fn wake_outbox(&self) {
        self.outbox_wake.notify_one();
    }

    /// The broadcast sender of the running scan `id`, if it runs on this replica.
    pub(crate) fn stream(&self, id: ScanRunId) -> Option<broadcast::Sender<ScanStreamEvent>> {
        lock(&self.streams).get(&id).cloned()
    }

    /// Registers the broadcast sender of a scan that is starting.
    pub(crate) fn register_stream(
        &self,
        id: ScanRunId,
        sender: broadcast::Sender<ScanStreamEvent>,
    ) {
        lock(&self.streams).insert(id, sender);
    }

    /// Forgets the broadcast sender of a scan that ended; subscribers see the channel close
    /// once the last clone is dropped.
    pub(crate) fn remove_stream(&self, id: ScanRunId) {
        lock(&self.streams).remove(&id);
    }
}

/// Locks a std mutex, ignoring poisoning: the protected data stays consistent because no
/// critical section in the engine can panic halfway.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
