//! The scan side of the engine: from "a scan is due" to committed listing state.
//!
//! - `scheduler`: follows leadership, decides when a scan starts (cron, startup, catch-up,
//!   manual) and guarantees that scans never overlap;
//! - `runner`: expands targets lazily and fans (IP, RBL) lookups out to the worker pool
//!   under the global and per-RBL limits, with the per-RBL circuit breaker;
//! - `writer`: the sole writer of scan results, applying the state machine and committing
//!   batches;
//! - `finalize`: ends a run and creates its digests; recovers orphaned runs;
//! - `prober`: RBL health checks before each scan and periodically;
//! - `guard`: the mass-clear guard;
//! - `ondemand`: on-demand checks, RBL tests and channel tests with their own budget;
//! - `limits`, `lookup`, `metrics`: shared building blocks.

mod finalize;
mod guard;
pub(super) mod limits;
mod lookup;
mod metrics;
pub(super) mod ondemand;
mod prober;
mod runner;
pub(super) mod scheduler;
#[cfg(test)]
mod tests;
mod writer;
