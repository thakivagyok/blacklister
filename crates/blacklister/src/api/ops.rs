//! Unversioned, unauthenticated operations endpoints: `/livez`, `/readyz` and the
//! Prometheus `/metrics` router for the separate metrics listener.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use blacklister_core::{
    ports::Deps,
    storage::{LEADER_LEASE, LeaseRepo, MaintenanceRepo},
};
use jiff::Timestamp;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::state::AppState;

/// The ops routes.
pub(crate) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(livez))
        .routes(routes!(readyz))
}

/// Liveness: the process serves HTTP.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct Liveness {
    /// Always `ok`.
    #[schema(example = "ok")]
    status: &'static str,
}

/// Liveness probe.
///
/// Answers as long as the process can serve HTTP. Never touches the database.
#[utoipa::path(
    get,
    path = "/livez",
    tag = "ops",
    responses((status = 200, description = "The process is alive", body = Liveness)),
)]
pub(crate) async fn livez() -> Json<Liveness> {
    Json(Liveness { status: "ok" })
}

/// Result of one readiness check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckStatus {
    /// The check passed.
    Ok,
    /// The check failed.
    Failing,
}

/// State of the shared leader lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LeaseFreshness {
    /// Some replica holds the lease (or held it within the grace period).
    Fresh,
    /// The lease expired longer ago than the grace period: no replica is scanning.
    Stale,
    /// No replica has ever taken the lease.
    Missing,
    /// The lease could not be read.
    Unknown,
}

/// Readiness report.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct Readiness {
    /// `ready` or `not_ready`.
    #[schema(example = "ready")]
    pub(crate) status: &'static str,
    /// Database reachability.
    pub(crate) database: CheckStatus,
    /// Freshness of the shared leader lease (not whether this replica is the leader).
    pub(crate) leader_lease: LeaseFreshness,
    /// Expiry of the leader lease, if one exists.
    #[schema(value_type = Option<String>, format = DateTime)]
    pub(crate) lease_expires_at: Option<Timestamp>,
    /// This process is shutting down: it finishes in-flight requests but should receive no
    /// new ones.
    pub(crate) shutting_down: bool,
}

/// Readiness probe.
///
/// Ready when the database answers and the shared leader lease is fresh, that is some
/// replica (not necessarily this one) is running the scheduler. Answers `503` as soon as
/// graceful shutdown begins, while in-flight requests are still being served.
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "ops",
    responses(
        (status = 200, description = "Ready", body = Readiness),
        (status = 503, description = "Not ready", body = Readiness),
    ),
)]
pub(crate) async fn readyz<D: Deps>(State(state): State<AppState<D>>) -> Response {
    let database = match state.store().ping().await {
        Ok(()) => CheckStatus::Ok,
        Err(error) => {
            tracing::warn!(%error, "readiness: database ping failed");
            CheckStatus::Failing
        }
    };
    let (leader_lease, lease_expires_at) = match state.store().get_lease(LEADER_LEASE).await {
        Ok(Some(lease)) => {
            let deadline = lease
                .expires_at
                .checked_add(state.config().lease_grace)
                .unwrap_or(Timestamp::MAX);
            let freshness = if state.now() < deadline {
                LeaseFreshness::Fresh
            } else {
                LeaseFreshness::Stale
            };
            (freshness, Some(lease.expires_at))
        }
        Ok(None) => (LeaseFreshness::Missing, None),
        Err(error) => {
            tracing::warn!(%error, "readiness: reading the leader lease failed");
            (LeaseFreshness::Unknown, None)
        }
    };
    let shutting_down = state.draining().is_cancelled();
    let ready =
        !shutting_down && database == CheckStatus::Ok && leader_lease == LeaseFreshness::Fresh;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut response = (
        status,
        Json(Readiness {
            status: if ready { "ready" } else { "not_ready" },
            database,
            leader_lease,
            lease_expires_at,
            shutting_down,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The Prometheus scrape endpoint, for the separate metrics listener (default loopback).
pub(crate) fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                    )],
                    handle.render(),
                )
            }
        }),
    )
}
