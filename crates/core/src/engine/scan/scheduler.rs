//! Scheduler: the single place that decides when a scan starts.
//!
//! Runs on the leader for the lifetime of a `LeaderSession`. Responsibilities:
//!
//! - fire at the times of [`ScanSchedule`](crate::engine::ScanSchedule) (`trigger = schedule`);
//! - run one scan when this replica first becomes leader (`startup`), if enabled;
//! - run a catch-up scan when the last scheduled time is later than the last completed run
//!   (`catchup`), if enabled;
//! - serve `Command::TriggerScan` and `Command::CancelScan` from the handle (`manual`,
//!   `baseline`);
//! - never overlap: while a scan runs, schedule ticks are skipped and manual triggers get
//!   `EngineError::AlreadyRunning` (storage enforces the same with `StoreError::AlreadyRunning`);
//! - publish `next_scheduled_at` and the running scan in `EngineStatus`;
//! - queue the targeted re-checks requested by the state writer (`ImmediateRecheck`).
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, session: LeaderSession,
//! commands: mpsc::Receiver<Command>)`.
