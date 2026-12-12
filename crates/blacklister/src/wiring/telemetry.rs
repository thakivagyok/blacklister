//! Process-wide observability: the `tracing` subscriber and the Prometheus recorder.
//!
//! Both are global and can be installed once per process. The functions here are
//! idempotent, so tests can start several servers in one process; only the first
//! installation takes effect.

use std::{sync::OnceLock, time::Duration};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};
use metrics_util::MetricKindMask;
use tracing_subscriber::{EnvFilter, fmt};

use crate::config::{LogFormat, ObservabilitySettings};

/// An invalid `observability.log_level`.
#[derive(Debug, thiserror::Error)]
#[error("invalid observability.log_level `{directives}`: {source}")]
pub(crate) struct LogFilterError {
    directives: String,
    #[source]
    source: tracing_subscriber::filter::ParseError,
}

/// Installs the global `tracing` subscriber: JSON lines or human-readable output, filtered by
/// the `EnvFilter` directives of `observability.log_level`. A subscriber installed earlier
/// (tests) is kept.
pub(crate) fn init_tracing(settings: &ObservabilitySettings) -> Result<(), LogFilterError> {
    let filter = EnvFilter::try_new(&settings.log_level).map_err(|source| LogFilterError {
        directives: settings.log_level.clone(),
        source,
    })?;
    let builder = fmt().with_env_filter(filter).with_target(true);
    // `try_init` fails only if a global subscriber already exists, which is fine.
    let _ = match settings.log_format {
        LogFormat::Json => builder
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .try_init(),
        LogFormat::Pretty => builder.pretty().try_init(),
    };
    Ok(())
}

/// How long a gauge stays in the scrape output without being set.
///
/// The lease loop sets `blacklister_leader` and re-emits every gauge of the leader on each
/// attempt and renewal (every 10 seconds), so only a gauge that nobody sets any more goes
/// idle: the health of a disabled RBL, or the outbox and RBL gauges of a replica that lost
/// leadership. Counters and summaries never expire.
pub(crate) const GAUGE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A Prometheus recorder that drops gauges idle for `gauge_idle_timeout`.
fn recorder(gauge_idle_timeout: Duration) -> PrometheusRecorder {
    PrometheusBuilder::new()
        .idle_timeout(MetricKindMask::GAUGE, Some(gauge_idle_timeout))
        .build_recorder()
}

/// The Prometheus recorder of this process, installed as the global `metrics` recorder on
/// first use. Its handle renders the scrape output and runs upkeep.
pub(crate) fn metrics_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let recorder = recorder(GAUGE_IDLE_TIMEOUT);
        let handle = recorder.handle();
        if let Err(error) = metrics::set_global_recorder(recorder) {
            tracing::warn!(%error, "another metrics recorder is installed; /metrics stays empty");
        }
        handle
    })
}

/// Installs ring as the process-wide rustls crypto provider (once; later calls are no-ops).
///
/// reqwest, lettre and sqlx all use rustls; the workspace builds them without a default
/// provider so that ring is the only crypto backend in the binary.
pub(crate) fn install_tls_provider() {
    crate::notify::http::ensure_crypto_provider();
}

#[cfg(test)]
mod tests {
    use blacklister_core::engine::LeaseConfig;

    use super::*;

    #[test]
    fn idle_gauges_leave_the_scrape_output() {
        let recorder = recorder(Duration::from_millis(50));
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            metrics::gauge!("test_kept").set(1.0);
            metrics::gauge!("test_dropped").set(1.0);
            metrics::counter!("test_total").increment(1);
        });
        let rendered = handle.render();
        assert!(rendered.contains("test_dropped 1"), "{rendered}");

        std::thread::sleep(Duration::from_millis(120));
        metrics::with_local_recorder(&recorder, || metrics::gauge!("test_kept").set(1.0));
        let rendered = handle.render();
        assert!(rendered.contains("test_kept 1"), "{rendered}");
        assert!(!rendered.contains("test_dropped"), "{rendered}");
        assert!(rendered.contains("test_total 1"), "counters never expire");
    }

    #[test]
    fn the_lease_loop_refreshes_gauges_well_within_the_timeout() {
        assert!(GAUGE_IDLE_TIMEOUT >= 5 * LeaseConfig::default().renew_interval);
    }
}
