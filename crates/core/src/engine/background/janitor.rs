//! Janitor: retention.
//!
//! Runs on the leader every `EngineConfig::janitor_interval` and calls
//! `MaintenanceRepo::apply_retention` with `EngineConfig::retention`, logging the report.
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, session: LeaderSession)`.
