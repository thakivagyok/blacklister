//! HTTP API: axum router, extractors, middleware stack (request id, timeout, body limit,
//! client IP, rate limits, auth), handlers for `/api/v1`, problem+json errors, `OpenAPI`
//! document and the unversioned ops endpoints (`/livez`, `/readyz`, `/metrics`, `/docs`).
//!
//! Everything is generic over the dependency bundle `D: Deps` (see
//! `docs/adr/0011-api-generic-over-deps.md`): tests drive the real router against
//! `TestDeps`, production instantiates it once with `ProdDeps`.
//!
//! Entry points: [`state::AppState::new`] (with [`state::ApiConfig`],
//! [`state::ApiSecrets`] and a [`secrets::SecretSealer`]), [`router`], [`serve`],
//! [`state::run_maintenance`] and [`ops::metrics_router`] for the separate metrics
//! listener.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the API is started by `blacklister serve`, which the wiring milestone adds"
    )
)]

mod auth;
mod client_ip;
mod error;
mod extract;
mod middleware;
mod openapi;
pub(crate) mod ops;
mod pagination;
pub(crate) mod ratelimit;
mod resources;
mod schemas;
pub(crate) mod secrets;
pub(crate) mod state;
#[cfg(test)]
mod tests;

use std::{io, net::SocketAddr};

use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderValue, header},
    middleware::{from_fn_with_state, map_response},
    routing::get,
};
use blacklister_core::ports::Deps;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::{
    catch_panic::CatchPanicLayer,
    request_id::{PropagateRequestIdLayer, SetRequestIdLayer},
    sensitive_headers::SetSensitiveRequestHeadersLayer,
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use utoipa::OpenApi as _;
use utoipa_axum::router::OpenApiRouter;
use utoipa_scalar::{Scalar, Servable as _};

use self::state::AppState;

/// Path of the `OpenAPI` document.
pub(crate) const OPENAPI_PATH: &str = "/api/v1/openapi.json";
/// Path of the Scalar API reference.
pub(crate) const DOCS_PATH: &str = "/docs";

/// Builds the `/api/v1` routes (protected and legacy) plus the ops routes, and the `OpenAPI`
/// document describing exactly those routes.
fn api_routes<D: Deps>(state: &AppState<D>) -> (Router<AppState<D>>, utoipa::openapi::OpenApi) {
    let config = state.config();
    let no_store = || {
        SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )
    };

    // Innermost first: the per-key bucket runs after authentication.
    let protected = resources::protected_routes::<D>(config)
        .layer(from_fn_with_state(
            state.clone(),
            ratelimit::limit_per_key::<D>,
        ))
        .layer(from_fn_with_state(state.clone(), auth::authenticate::<D>));

    let (router, document) = OpenApiRouter::with_openapi(openapi::ApiDoc::openapi())
        .merge(protected)
        .merge(resources::public_routes::<D>(config))
        .layer(no_store())
        .layer(from_fn_with_state(state.clone(), ratelimit::limit_per_ip::<D>))
        // Health probes are neither authenticated nor rate limited.
        .merge(ops::routes::<D>())
        .split_for_parts();
    (router, openapi::finalize(document))
}

/// Builds the complete application: API, ops endpoints, `OpenAPI` document and Scalar
/// reference, wrapped in the middleware stack.
pub(crate) fn router<D: Deps>(state: AppState<D>) -> Router {
    let config = state.config().clone();
    let (api, document) = api_routes(&state);

    let openapi_json = Bytes::from(document.to_pretty_json().unwrap_or_else(|error| {
        tracing::error!(%error, "could not serialize the OpenAPI document");
        "{}".to_owned()
    }));
    let docs: Router<AppState<D>> = Router::new()
        .route(
            OPENAPI_PATH,
            get(move || {
                let body = openapi_json.clone();
                async move {
                    (
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )],
                        body,
                    )
                }
            }),
        )
        .merge(Router::from(Scalar::with_url(DOCS_PATH, document)).layer(
            SetResponseHeaderLayer::overriding(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(middleware::DOCS_CSP),
            ),
        ))
        .layer(from_fn_with_state(
            state.clone(),
            ratelimit::limit_per_ip::<D>,
        ));

    let mut app = api
        .merge(docs)
        .fallback(middleware::route_not_found)
        .method_not_allowed_fallback(middleware::method_not_allowed)
        .layer(from_fn_with_state(
            state.clone(),
            client_ip::resolve_client_ip::<D>,
        ))
        .layer(DefaultBodyLimit::max(config.body_limit))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            config.request_timeout,
        ))
        .layer(map_response(middleware::timeout_problem))
        .with_state(state);
    for (name, value) in middleware::security_headers() {
        app = app.layer(SetResponseHeaderLayer::if_not_present(name, value));
    }
    app.layer(CatchPanicLayer::custom(
        |panic: Box<dyn std::any::Any + Send>| middleware::panic_response(panic.as_ref()),
    ))
    .layer(PropagateRequestIdLayer::x_request_id())
    .layer(
        TraceLayer::new_for_http()
            .make_span_with(middleware::make_span)
            .on_response(middleware::on_response),
    )
    .layer(SetRequestIdLayer::x_request_id(
        middleware::MakeRequestUuidV7,
    ))
    .layer(SetSensitiveRequestHeadersLayer::new([
        header::AUTHORIZATION,
        header::COOKIE,
        error::headers::X_API_KEY,
    ]))
}

/// Serves `router` on `listener` until `cancel` fires, then stops accepting connections
/// and waits for in-flight requests (graceful shutdown). The socket peer address is made
/// available to the client IP resolution.
pub(crate) async fn serve(
    listener: TcpListener,
    router: Router,
    cancel: CancellationToken,
) -> io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(cancel.cancelled_owned())
    .await
}
