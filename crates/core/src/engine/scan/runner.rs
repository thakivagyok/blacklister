//! Scan runner: executes one scan run.
//!
//! - loads enabled RBLs and targets (respecting the scope of the run), coalesces the targets
//!   into a `TargetSet` and rejects sets above `EngineConfig::max_scan_addresses`;
//! - asks the prober for fresh health of every RBL before the first lookup;
//! - streams (IP, RBL) jobs lazily through a bounded channel (`PIPELINE_CAPACITY`) to a
//!   worker pool bounded by the global semaphore and each RBL's `max_concurrency` and
//!   `max_qps`;
//! - classifies each answer with `domain::classify` (TXT only after a positive A answer; a
//!   failed TXT lookup never invalidates the listing) and sends observations to the writer;
//! - keeps a circuit breaker per RBL (`CircuitBreakerConfig`): once open, the remaining
//!   checks of that RBL are reported as `ObservationError::CircuitOpen` and a
//!   `ScanStreamEvent::RblSkipped` is published;
//! - stops promptly on cancellation, bounded by the DNS timeout.
//!
//! Planned entry point:
//! `pub(crate) async fn run_scan<D: Deps>(ctx: &EngineContext<D>, session: &LeaderSession,
//! run: ScanRun, cancel: CancellationToken) -> ScanStatus`.
