//! Engine configuration. Every value has a default matching the plan; the binary overrides
//! them from its validated configuration file.

use std::{num::NonZeroU32, time::Duration};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::schedule::ScanSchedule;
use crate::{
    domain::{BackoffPolicy, DEFAULT_RECHECK_DELAY, MassClearConfig},
    storage::{PausedKinds, RetentionPolicy},
};

/// Limits of scheduled-scan DNS lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Upper bound of in-flight lookups across all RBLs (the global semaphore). Per-RBL
    /// concurrency and QPS come from each [`RblDefinition`](crate::domain::RblDefinition).
    pub max_concurrency: usize,
    /// Overall deadline of one lookup, retries included (the resolver's per-attempt timeout
    /// times its attempts); also bounds how long shutdown waits for in-flight DNS.
    pub timeout: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 64,
            timeout: Duration::from_secs(3),
        }
    }
}

/// Per-RBL circuit breaker: an RBL whose recent lookups mostly fail is skipped for the rest
/// of the scan; skipped checks count as errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Number of most recent lookups considered.
    pub window: usize,
    /// The breaker opens when more than this percentage of the window failed.
    pub max_error_percent: u8,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            window: 50,
            max_error_percent: 50,
        }
    }
}

/// Batching of the state writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterConfig {
    /// Observations per transaction.
    pub batch_size: usize,
    /// A partial batch is committed after this long.
    pub max_batch_delay: Duration,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_batch_delay: Duration::from_secs(1),
        }
    }
}

/// The separate budget of on-demand checks (`GET /checks/{ip}`), so that they can neither
/// starve nor rate-limit scheduled scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnDemandConfig {
    /// On-demand lookups in flight at once; further requests are rejected as saturated.
    pub max_concurrency: usize,
    /// Per-RBL query rate of on-demand lookups.
    pub per_rbl_qps: NonZeroU32,
    /// Maximum addresses per request (`POST /checks`).
    pub max_batch: usize,
    /// How long a request may wait for budget before it is rejected as saturated.
    pub max_wait: Duration,
}

impl Default for OnDemandConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 32,
            per_rbl_qps: NonZeroU32::MIN.saturating_add(4),
            max_batch: 20,
            max_wait: Duration::from_secs(2),
        }
    }
}

/// Leader lease timing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseConfig {
    /// Identifier of this replica; unique per process.
    pub holder_id: String,
    /// Lease lifetime without renewal.
    pub ttl: Duration,
    /// How often the lease is renewed (by the leader) or tried (by followers).
    pub renew_interval: Duration,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self {
            holder_id: Uuid::now_v7().to_string(),
            ttl: Duration::from_secs(30),
            renew_interval: Duration::from_secs(10),
        }
    }
}

/// Outbox dispatcher settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxConfig {
    /// Poll interval when no wake-up arrives.
    pub poll_interval: Duration,
    /// Rows claimed per poll.
    pub batch_size: u32,
    /// How long a claim is valid; must exceed the slowest possible delivery attempt.
    pub claim_lease: Duration,
    /// Deliveries in flight at once.
    pub max_concurrency: usize,
    /// Retry policy (full jitter, 6 hour cap, 12 attempts).
    pub backoff: BackoffPolicy,
    /// Channel kinds that cannot be delivered here; their notifications wait.
    pub paused: PausedKinds,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            batch_size: 20,
            claim_lease: Duration::from_mins(2),
            max_concurrency: 4,
            backoff: BackoffPolicy::default(),
            paused: PausedKinds::NONE,
        }
    }
}

/// Time budgets of graceful shutdown; their sum stays under the container grace period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownConfig {
    /// For the state writer to drain, commit and finalize the run as `interrupted`.
    pub writer: Duration,
    /// For the dispatcher to abort in-flight sends and release its claims.
    pub outbox: Duration,
    /// For the lease loop to release the leader lease, after the leader tasks stopped. If it
    /// runs out, the lease simply expires after its TTL.
    pub lease: Duration,
}

impl ShutdownConfig {
    /// The longest the engine takes to stop: the writer and the dispatcher drain, then the
    /// lease is released.
    pub fn engine_budget(&self) -> Duration {
        self.writer
            .saturating_add(self.outbox)
            .saturating_add(self.lease)
    }
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            writer: Duration::from_secs(10),
            outbox: Duration::from_secs(5),
            lease: Duration::from_secs(2),
        }
    }
}

/// Configuration of [`Engine::start`](super::Engine::start).
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// When scheduled scans run; `None` disables the schedule (manual scans only).
    pub schedule: Option<ScanSchedule>,
    /// Scan interval assumed when there is no schedule, for the pending-change expiry.
    pub fallback_scan_interval: Duration,
    /// Run a scan when this replica becomes leader for the first time after start.
    pub startup_scan: bool,
    /// Run a catch-up scan when a scheduled time was missed while no leader was running.
    pub catch_up: bool,
    /// Scheduled-scan DNS limits.
    pub dns: DnsConfig,
    /// Delay of the targeted re-check of a pending change.
    pub recheck_delay: Duration,
    /// How often RBL health is probed between scans (it is always probed before a scan).
    pub health_interval: Duration,
    /// Per-RBL circuit breaker.
    pub circuit_breaker: CircuitBreakerConfig,
    /// Mass-clear guard thresholds.
    pub mass_clear: MassClearConfig,
    /// State writer batching.
    pub writer: WriterConfig,
    /// On-demand check budget.
    pub on_demand: OnDemandConfig,
    /// Leader lease.
    pub lease: LeaseConfig,
    /// Outbox dispatcher.
    pub outbox: OutboxConfig,
    /// Retention periods enforced by the janitor.
    pub retention: RetentionPolicy,
    /// How often the janitor runs.
    pub janitor_interval: Duration,
    /// Upper bound of distinct addresses in one scan; a larger target set fails the scan.
    pub max_scan_addresses: u64,
    /// Shutdown budgets.
    pub shutdown: ShutdownConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            schedule: None,
            fallback_scan_interval: Duration::from_hours(1),
            startup_scan: true,
            catch_up: true,
            dns: DnsConfig::default(),
            recheck_delay: DEFAULT_RECHECK_DELAY,
            health_interval: Duration::from_mins(10),
            circuit_breaker: CircuitBreakerConfig::default(),
            mass_clear: MassClearConfig::default(),
            writer: WriterConfig::default(),
            on_demand: OnDemandConfig::default(),
            lease: LeaseConfig::default(),
            outbox: OutboxConfig::default(),
            retention: RetentionPolicy::default(),
            janitor_interval: Duration::from_hours(1),
            max_scan_addresses: 1_000_000,
            shutdown: ShutdownConfig::default(),
        }
    }
}
