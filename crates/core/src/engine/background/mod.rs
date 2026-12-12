//! The background side of the engine: leadership, notification delivery and housekeeping.
//!
//! - `lease`: the leader lease loop every replica runs; publishes the current
//!   [`LeaderSession`] on a `watch` channel that the leader-only tasks follow;
//! - `outbox`: the outbox dispatcher (claim, send, retry with backoff, dead-letter) and
//!   channel tests;
//! - `janitor`: retention.
//!
//! Wiring (done by `Engine::start`): create one `watch::channel(None)` of
//! `Option<LeaderSession>`, spawn `lease::run` with the sender and every leader-only task
//! (`outbox::run`, `janitor::run`, the scheduler) with a receiver, all on
//! `EngineContext::tracker` and with the root cancellation token. The lease loop releases the
//! lease on shutdown only after every receiver has been dropped (or the shutdown budget is
//! spent), so leader tasks must not leak their receiver into longer-lived places.

// The entry points are spawned by `Engine::start`, which is wired by the engine integrator;
// until then the non-test build sees them as unused. Remove these expectations together with
// the wiring.
pub(crate) mod janitor;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "spawned by Engine::start once the engine is wired"
    )
)]
pub(crate) mod lease;
pub(crate) mod outbox;

#[cfg(test)]
mod tests;

use std::time::Duration;

/// Smallest period of any background timer; protects against busy loops (and the panic of
/// `tokio::time::interval` on a zero period) under a misconfigured zero interval.
const MIN_PERIOD: Duration = Duration::from_millis(10);

/// `period`, but at least [`MIN_PERIOD`].
fn period(period: Duration) -> Duration {
    period.max(MIN_PERIOD)
}
