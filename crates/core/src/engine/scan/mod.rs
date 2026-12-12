//! The scan side of the engine: from "a scan is due" to committed listing state.
//!
//! - `scheduler`: decides when a scan starts (cron, startup, catch-up, manual) and
//!   guarantees that scans never overlap;
//! - `runner`: expands targets lazily and fans (IP, RBL) lookups out to the worker pool
//!   under the global and per-RBL limits, with the per-RBL circuit breaker;
//! - `writer`: the sole writer of scan results, applying the state machine and committing
//!   batches;
//! - `finalize`: ends a run and creates its digests; recovers orphaned runs;
//! - `prober`: RBL health checks before each scan and periodically;
//! - `guard`: the mass-clear guard;
//! - `ondemand`: on-demand checks and RBL tests with their own budget.

mod finalize;
mod guard;
mod ondemand;
mod prober;
mod runner;
mod scheduler;
mod writer;
