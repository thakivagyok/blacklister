//! Health prober: RFC 5782 test-point checks per zone.
//!
//! Before each scan and every `EngineConfig::health_interval`, for every enabled RBL: send
//! the probes of `domain::probe_plan` (random value from the caller), judge them with
//! `domain::evaluate_health`, record them (`RblRepo::record_probes`) and, when health
//! changed, commit the new health together with an `rbl.health_changed` event and its outbox
//! rows in one `ScanRepo::apply_batch`. Probes share the per-RBL limits of scheduled scans.
//!
//! Planned entry points:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, session: LeaderSession)`
//! (periodic loop) and
//! `pub(crate) async fn probe_rbl<D: Deps>(ctx: &EngineContext<D>, rbl: &Rbl)
//! -> (HealthReport, Vec<ProbeResult>)` (also used by the mass-clear guard and `test_rbl`).
