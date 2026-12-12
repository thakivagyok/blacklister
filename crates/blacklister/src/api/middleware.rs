//! The cross-cutting middleware stack (outermost first):
//!
//! 1. sensitive headers are masked for every later layer;
//! 2. request id (`x-request-id`, `UUIDv7` unless the client sent one) and a tracing span
//!    with OpenTelemetry semantic field names; the id is echoed on the response;
//! 3. panics become a `500` problem;
//! 4. security headers (the helmet set, `Cache-Control: no-store` on API responses);
//! 5. timeout (`503` timeout problem; SSE bodies stream past it because only the response
//!    head is timed);
//! 6. body limit (1 MiB; 10 MiB on the target import route);
//! 7. client IP resolution;
//!
//! followed, on the rate-limited part of the router, by the per-IP bucket, authentication
//! (with the penalty bucket) and the per-key bucket (see [`super::router`]).

use std::time::Duration;

use axum::{
    body::Body,
    extract::{MatchedPath, OriginalUri},
    http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, header},
    response::IntoResponse,
};
use tower_http::request_id::{MakeRequestId, RequestId};
use tracing::{Span, field::Empty};
use uuid::Uuid;

use super::error::{ApiError, headers};

/// Generates `UUIDv7` request ids (time-ordered, so logs sort naturally).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MakeRequestUuidV7;

impl MakeRequestId for MakeRequestUuidV7 {
    fn make_request_id<B>(&mut self, _request: &Request<B>) -> Option<RequestId> {
        HeaderValue::from_str(&Uuid::now_v7().to_string())
            .ok()
            .map(RequestId::new)
    }
}

/// The request span, with OpenTelemetry HTTP semantic convention names.
pub(crate) fn make_span<B>(request: &Request<B>) -> Span {
    let method = request.method();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |uri| uri.0.path());
    let request_id = request
        .headers()
        .get(headers::X_REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {}", route.unwrap_or("unmatched")),
        otel.kind = "server",
        otel.status_code = Empty,
        http.request.method = %method,
        http.route = route,
        url.path = %path,
        http.response.status_code = Empty,
        http.request.id = %request_id,
        client.address = Empty,
        enduser.id = Empty,
    )
}

/// Records the status on the span and logs the request.
pub(crate) fn on_response<B>(response: &Response<B>, latency: Duration, span: &Span) {
    let status = response.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    tracing::info!(
        http.response.status_code = status.as_u16(),
        latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
        "request finished"
    );
}

/// `500` problem for a panicking handler. The panic message is logged, not returned.
pub(crate) fn panic_response(panic: &(dyn std::any::Any + Send)) -> Response<Body> {
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic payload");
    ApiError::Internal(format!("handler panicked: {message}")).into_response()
}

/// Turns the bare `503` of the timeout layer into a timeout problem.
pub(crate) async fn timeout_problem(response: Response<Body>) -> Response<Body> {
    if response.status() == StatusCode::SERVICE_UNAVAILABLE
        && !response.headers().contains_key(header::CONTENT_TYPE)
    {
        return ApiError::Timeout.into_response();
    }
    response
}

/// Fallback for unknown paths.
pub(crate) async fn route_not_found(method: Method, uri: OriginalUri) -> ApiError {
    ApiError::RouteNotFound(format!("{method} {}", uri.0.path()))
}

/// Fallback for a known path with an unsupported method.
pub(crate) async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}

/// Response headers every response carries unless a route set its own (helmet defaults,
/// adapted to a JSON API).
pub(crate) fn security_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        ),
        (
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            HeaderName::from_static("x-permitted-cross-domain-policies"),
            HeaderValue::from_static("none"),
        ),
    ]
}

/// The Scalar bundle URL: an exact version of `@scalar/api-reference`, never `latest`.
macro_rules! scalar_script {
    () => {
        "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.88.0/dist/browser/standalone.js"
    };
}

/// Subresource integrity hash of [`scalar_script!`]. To upgrade Scalar, change the version
/// and recompute it from the downloaded file:
/// `curl -sS <url> | openssl dgst -sha384 -binary | openssl base64 -A`.
macro_rules! scalar_integrity {
    () => {
        "sha384-EqxZbpc6fWzLoOtNJjm24j61zNQ6Rx5036TDFn84mI+ScgpUOYBghjuYMGddOviy"
    };
}

/// The Scalar page (a `utoipa-scalar` template: `$title` and `$spec` are filled in).
///
/// The document is embedded as JSON (not executed), the configuration is a data attribute,
/// and the only script is the pinned bundle, checked with SRI: no inline script, no
/// `latest` tag, no requests to Scalar's hosted proxy (`proxyUrl` empty) or telemetry, and
/// neither the AI agent nor the link to Scalar's hosted client, which would need
/// `api.scalar.com` and `client.scalar.com` (the CSP blocks both anyway).
pub(crate) const DOCS_HTML: &str = concat!(
    r#"<!doctype html>
<html>
<head>
    <title>$title</title>
    <meta charset="utf-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1"/>
</head>
<body>
<script id="api-reference" type="application/json" data-configuration='{"proxyUrl":"","telemetry":false,"showDeveloperTools":"never","agent":{"disabled":true},"hideClientButton":true}'>
$spec
</script>
<script src=""#,
    scalar_script!(),
    r#"" integrity=""#,
    scalar_integrity!(),
    r#"" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
</body>
</html>
"#
);

/// Content security policy of the Scalar documentation page: scripts only from the pinned
/// bundle URL, styles inline (Scalar injects them), system fonts, no remote images, and
/// requests only to this origin.
pub(crate) const DOCS_CSP: &str = concat!(
    "default-src 'none'; script-src ",
    scalar_script!(),
    "; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; \
     connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
);
