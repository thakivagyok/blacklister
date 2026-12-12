//! Outbox dispatcher.
//!
//! Runs on the leader. Woken by `EngineContext::outbox_wake` or every
//! `OutboxConfig::poll_interval`: claim due rows (`OutboxRepo::claim_notifications`), send
//! each through `Notifier::send`, and record the result explicitly: `mark_delivered`,
//! `mark_retry` at `now + delay` from `domain::retry_decision` (full jitter, honouring
//! `Retry-After`), or `mark_dead` for permanent failures, exhausted attempts and missing or
//! disabled channels. At-least-once delivery. On shutdown or lease loss, in-flight sends are
//! aborted and their claims released (`OutboxRepo::release_notifications`).
//!
//! Also backs `EngineHandle::test_channel`, which sends a `NotificationData::Test` payload
//! directly without an outbox row.
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, session: LeaderSession)`.
