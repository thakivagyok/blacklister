//! Metrics of the scan side, emitted through the `metrics` facade. The
//! binary installs the Prometheus exporter; without one these calls are no-ops. No metric
//! carries an IP address label. Gauges go through
//! [`LeaderGauges`](crate::engine::gauges::LeaderGauges).

use std::time::Duration;

use jiff::Timestamp;

use crate::{
    domain::{RblZone, ScanStatus, ScanTrigger},
    engine::gauges::{LeaderGauge, LeaderGauges},
};

/// `blacklister_rbl_queries_total{rbl,result}`.
const RBL_QUERIES: &str = "blacklister_rbl_queries_total";
/// `blacklister_rbl_query_duration_seconds{rbl}`.
const RBL_QUERY_DURATION: &str = "blacklister_rbl_query_duration_seconds";
/// `blacklister_scan_duration_seconds{trigger}`.
const SCAN_DURATION: &str = "blacklister_scan_duration_seconds";
/// `blacklister_scans_total{trigger,status}`.
const SCANS: &str = "blacklister_scans_total";
/// `blacklister_scan_faults_total{kind}`.
const SCAN_FAULTS: &str = "blacklister_scan_faults_total";

/// A recoverable fault of the scan lifecycle, counted in `blacklister_scan_faults_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanFault {
    /// A finalization attempt failed and will be retried.
    FinalizeRetried,
    /// Finalization gave up; the run stays `running` until it is recovered.
    FinalizeGaveUp,
    /// The scan task panicked or was aborted; the run is finalized as failed.
    TaskFailed,
    /// A leader finalized a run left `running` (by a previous leader, or by a finalization
    /// that gave up) as `interrupted`.
    OrphanRecovered,
    /// Starting an automatic (scheduled, startup or catch-up) scan failed; it is retried.
    StartFailed,
}

impl ScanFault {
    /// The `kind` label.
    const fn as_str(self) -> &'static str {
        match self {
            Self::FinalizeRetried => "finalize_retried",
            Self::FinalizeGaveUp => "finalize_gave_up",
            Self::TaskFailed => "task_failed",
            Self::OrphanRecovered => "orphan_recovered",
            Self::StartFailed => "start_failed",
        }
    }
}

/// Converts a count for a gauge. Gauges are `f64`; counts beyond 2^53 lose precision, which
/// is irrelevant at this scale.
#[expect(
    clippy::cast_precision_loss,
    reason = "gauge values are f64 by definition"
)]
pub(crate) const fn as_gauge(value: u64) -> f64 {
    value as f64
}

const fn flag(on: bool) -> f64 {
    if on { 1.0 } else { 0.0 }
}

/// One finished lookup.
pub(crate) fn query(zone: &RblZone, result: &'static str, duration: Duration) {
    metrics::counter!(RBL_QUERIES, "rbl" => zone.to_string(), "result" => result).increment(1);
    metrics::histogram!(RBL_QUERY_DURATION, "rbl" => zone.to_string()).record(duration);
}

/// Health of a zone after a probe round.
pub(crate) fn rbl_up(gauges: &LeaderGauges, zone: &RblZone, up: bool) {
    gauges.set(LeaderGauge::RblUp(zone.clone()), flag(up));
}

/// The circuit breaker of a zone opened or was reset.
pub(crate) fn circuit_open(gauges: &LeaderGauges, zone: &RblZone, open: bool) {
    gauges.set(LeaderGauge::RblCircuitOpen(zone.clone()), flag(open));
}

/// A scan run was finalized.
pub(crate) fn scan_finished(
    gauges: &LeaderGauges,
    trigger: ScanTrigger,
    status: ScanStatus,
    duration: Duration,
    finished_at: Timestamp,
) {
    metrics::counter!(SCANS, "trigger" => trigger.as_str(), "status" => status.as_str())
        .increment(1);
    metrics::histogram!(SCAN_DURATION, "trigger" => trigger.as_str()).record(duration);
    if status == ScanStatus::Completed {
        last_success(gauges, finished_at);
    }
}

/// The time the last completed scan finished.
pub(crate) fn last_success(gauges: &LeaderGauges, finished_at: Timestamp) {
    let millis = u64::try_from(finished_at.as_millisecond()).unwrap_or(0);
    gauges.set(LeaderGauge::ScanLastSuccess, as_gauge(millis) / 1000.0);
}

/// A recoverable fault of the scan lifecycle happened.
pub(crate) fn scan_fault(fault: ScanFault) {
    metrics::counter!(SCAN_FAULTS, "kind" => fault.as_str()).increment(1);
}
