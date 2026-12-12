//! Request, response and stream types of the engine's public API.

use std::{net::IpAddr, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    domain::{
        HealthReport, ListingChange, ListingStatus, Observation, ProbeResult, RblId, RblRef,
        ScanCounters, ScanRunId, ScanStatus, ScanTrigger, Severity, TargetId,
    },
    storage::{LeaseEpoch, StoreError},
};

/// Errors of [`EngineHandle`](super::EngineHandle) methods.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EngineError {
    /// This replica is not the leader; scans run on the leader only. Maps to 503.
    #[error("this replica is not the leader")]
    NotLeader,
    /// A scan is in progress; scans never overlap. Maps to 409.
    #[error("scan {run_id} is already running")]
    AlreadyRunning {
        /// The run in progress.
        run_id: ScanRunId,
    },
    /// The scan does not exist, or is not running on this replica (for cancel and
    /// subscribe). Maps to 404 or 409.
    #[error("scan {0} is not running here")]
    ScanNotRunning(ScanRunId),
    /// The on-demand budget is exhausted. Maps to 503 with `Retry-After`.
    #[error("on-demand check budget exhausted; retry after {retry_after:?}")]
    Saturated {
        /// Suggested wait.
        retry_after: Duration,
    },
    /// The request is invalid (too many addresses, unknown RBL, nothing to scan).
    #[error("invalid request: {0}")]
    Invalid(String),
    /// The addressed RBL or channel does not exist.
    #[error("{entity} `{id}` not found")]
    NotFound {
        /// Kind of entity.
        entity: &'static str,
        /// The id that was looked up.
        id: String,
    },
    /// The engine is shutting down.
    #[error("the engine is shutting down")]
    ShuttingDown,
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A request to start a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Only these RBLs; `None` for all enabled ones.
    pub rbls: Option<Vec<RblId>>,
    /// Only these targets; `None` for all enabled ones.
    pub target_ids: Option<Vec<TargetId>>,
    /// Whether transitions of the run notify. `false` for baseline runs.
    pub notify: bool,
    /// Who asked (API key name or `cli`).
    pub requested_by: Option<String>,
    /// [`ScanTrigger::Manual`] or [`ScanTrigger::Baseline`].
    pub trigger: ScanTrigger,
}

impl ScanRequest {
    /// A manual scan of everything, with notifications.
    pub const fn manual(requested_by: Option<String>) -> Self {
        Self {
            rbls: None,
            target_ids: None,
            notify: true,
            requested_by,
            trigger: ScanTrigger::Manual,
        }
    }

    /// A baseline scan of everything: establishes state without notifying.
    pub const fn baseline(requested_by: Option<String>) -> Self {
        Self {
            rbls: None,
            target_ids: None,
            notify: false,
            requested_by,
            trigger: ScanTrigger::Baseline,
        }
    }
}

/// Live events of one scan, fanned out to SSE subscribers.
///
/// Delivery is best effort: a slow subscriber sees
/// [`RecvError::Lagged`](tokio::sync::broadcast::error::RecvError::Lagged) and continues with
/// newer events. The durable record is the scan run and its events in storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ScanStreamEvent {
    /// Counters changed.
    Progress {
        /// The scan.
        scan_id: ScanRunId,
        /// Current counters.
        counters: ScanCounters,
    },
    /// A transition was committed.
    Transition {
        /// The scan.
        scan_id: ScanRunId,
        /// The committed change.
        change: ListingChange,
    },
    /// An RBL is skipped for the rest of the scan (down, or circuit breaker open).
    RblSkipped {
        /// The scan.
        scan_id: ScanRunId,
        /// The skipped RBL.
        rbl: RblRef,
        /// Why.
        reason: String,
    },
    /// The scan ended. Always the last event of a stream.
    Completed {
        /// The scan.
        scan_id: ScanRunId,
        /// Final status.
        status: ScanStatus,
        /// Final counters.
        counters: ScanCounters,
    },
}

/// The on-demand result of one (IP, RBL) lookup. Never written to listing state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblCheck {
    /// The RBL.
    pub rbl: RblRef,
    /// The classified answer, including TXT if requested and available.
    pub observation: Observation,
    /// Severity of the listing, if listed.
    pub severity: Option<Severity>,
    /// Meanings of the listed codes.
    pub meanings: Vec<String>,
    /// Lookup time in milliseconds.
    pub duration_ms: u64,
}

/// The on-demand result for one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpCheck {
    /// The address (canonical form).
    pub ip: IpAddr,
    /// `listed` if any RBL lists it; `unknown` if every lookup failed.
    pub status: ListingStatus,
    /// One entry per RBL that supports the address family, ordered by zone.
    pub results: Vec<RblCheck>,
}

/// The result of `POST /rbls/{id}/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblTestReport {
    /// The tested RBL.
    pub rbl: RblRef,
    /// Health derived from the probes. The stored health of the RBL is not changed.
    pub health: HealthReport,
    /// The probes and their raw results.
    pub probes: Vec<ProbeResult>,
    /// The lookup of the requested address, if one was given.
    pub check: Option<RblCheck>,
}

/// A running scan as reported by [`EngineStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningScan {
    /// Run id.
    pub id: ScanRunId,
    /// What started it.
    pub trigger: ScanTrigger,
    /// Start time.
    pub started_at: Timestamp,
    /// Current counters.
    pub counters: ScanCounters,
}

/// A snapshot of the engine on this replica.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    /// Whether this replica currently holds the leader lease.
    pub is_leader: bool,
    /// The epoch of the lease this replica holds.
    pub lease_epoch: Option<LeaseEpoch>,
    /// The scan running on this replica.
    pub current_scan: Option<RunningScan>,
    /// End time of the last completed scan known to this replica.
    pub last_success_at: Option<Timestamp>,
    /// Next scheduled scan; `None` without a schedule or on a follower.
    pub next_scheduled_at: Option<Timestamp>,
}
