//! The background side of the engine: leadership, notification delivery and housekeeping.
//!
//! - `lease`: the leader lease loop every replica runs; starts and stops the leader-only
//!   tasks;
//! - `outbox`: the outbox dispatcher (claim, send, retry with backoff, dead-letter) and
//!   channel tests;
//! - `janitor`: retention.

pub(super) mod janitor;
pub(super) mod lease;
pub(super) mod outbox;
