//! State shared by the engine's tasks. Both the scan side (`engine::scan`) and the background
//! side (`engine::background`) build on these types; neither owns them.

#![expect(
    dead_code,
    reason = "skeleton: constructed and read once the engine tasks exist"
)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    config::EngineConfig,
    types::{EngineError, EngineStatus, ScanRequest, ScanStreamEvent},
};
use crate::{domain::ScanRunId, ports::Deps, storage::LeaseEpoch};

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

/// One term of leadership. Everything that writes under the lease holds a session and stops
/// when its token is cancelled.
#[derive(Debug, Clone)]
pub(crate) struct LeaderSession {
    /// The fencing epoch to pass to storage.
    pub(crate) epoch: LeaseEpoch,
    /// Cancelled when the lease is lost or the engine shuts down. A child of the root token.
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
    pub(crate) outbox_wake: Notify,
}
