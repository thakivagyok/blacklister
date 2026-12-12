//! Scan run vocabulary shared by storage, engine and notifications.

use serde::{Deserialize, Serialize};

/// What started a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTrigger {
    /// The scan every process start performs.
    Startup,
    /// The cron schedule.
    Schedule,
    /// A scheduled scan that was missed while the service was down.
    Catchup,
    /// A request through the API or CLI.
    Manual,
    /// The mandatory first scan after an import; never notifies.
    Baseline,
}

impl ScanTrigger {
    /// The lowercase name used in JSON, metrics labels and the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Schedule => "schedule",
            Self::Catchup => "catchup",
            Self::Manual => "manual",
            Self::Baseline => "baseline",
        }
    }
}

/// Lifecycle state of a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    /// In progress. At most one run is in this state.
    Running,
    /// Finished normally.
    Completed,
    /// Aborted by an error.
    Failed,
    /// Cancelled on request.
    Cancelled,
    /// Cut short by shutdown, a crash or loss of the leader lease.
    Interrupted,
}

impl ScanStatus {
    /// The lowercase name used in JSON, metrics labels and the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    /// Whether the run has ended.
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Progress and result counters of a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanCounters {
    /// Distinct addresses in scope.
    pub ips_total: u64,
    /// (IP, RBL) lookups planned.
    pub checks_total: u64,
    /// Lookups finished, including errors and skipped ones.
    pub checks_done: u64,
    /// Lookups that observed a listing.
    pub listed: u64,
    /// Lookups that observed no listing.
    pub not_listed: u64,
    /// Lookups that ended in an error (including skipped ones).
    pub errors: u64,
    /// Lookups skipped because the RBL was down or its circuit breaker open.
    pub skipped: u64,
    /// Confirmed state transitions recorded as events.
    pub transitions: u64,
}
