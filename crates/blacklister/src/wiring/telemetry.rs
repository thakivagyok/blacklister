//! Process-wide observability: the `tracing` subscriber and the Prometheus recorder.
//!
//! Both are global and can be installed once per process. The functions here are
//! idempotent, so tests can start several servers in one process; only the first
//! installation takes effect.

use std::sync::OnceLock;

use axum::{Router, http::header, response::IntoResponse, routing::get};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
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

/// The Prometheus recorder of this process, installed as the global `metrics` recorder on
/// first use. Its handle renders the scrape output and runs upkeep.
pub(crate) fn metrics_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        if let Err(error) = metrics::set_global_recorder(recorder) {
            tracing::warn!(%error, "another metrics recorder is installed; /metrics stays empty");
        }
        handle
    })
}

/// The router of the metrics listener: `GET /metrics` in the Prometheus text format.
pub(crate) fn metrics_router(handle: &'static PrometheusHandle) -> Router {
    Router::new().route(
        "/metrics",
        get(move || async move {
            (
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                handle.render(),
            )
                .into_response()
        }),
    )
}

/// Installs ring as the process-wide rustls crypto provider (once; later calls are no-ops).
///
/// reqwest, lettre and sqlx all use rustls; the workspace builds them without a default
/// provider so that ring is the only crypto backend in the binary.
pub(crate) fn install_tls_provider() {
    crate::notify::http::ensure_crypto_provider();
}
