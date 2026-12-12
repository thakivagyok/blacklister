//! State writer: the sole writer of scan results.
//!
//! Receives observations over a bounded channel, loads the affected rows
//! (`StateRepo::listing_states_for_ips`), applies `domain::step` with the RBL's
//! `DampingConfig`, and commits batches with `ScanRepo::apply_batch` under the session epoch:
//! listing rows, events for transitions (`Transition::event_type`), and outbox rows for
//! per-event channels whose `NotificationFilter` matches, all in one transaction. Runs with
//! `notify = false` write events with `EventSource::Baseline` and no outbox rows.
//!
//! Also: publishes `ScanStreamEvent::Progress` and `Transition`, updates run counters
//! (`ScanRepo::update_progress`), hands `ImmediateRecheck` requests to the scheduler, consults
//! the mass-clear guard before committing clears, wakes the outbox dispatcher after a commit
//! that enqueued notifications, and on `StoreError::Fenced` stops at once.
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: &EngineContext<D>, session: &LeaderSession,
//! run: &ScanRun, observations: mpsc::Receiver<..>) -> Result<ScanCounters, StoreError>`.
