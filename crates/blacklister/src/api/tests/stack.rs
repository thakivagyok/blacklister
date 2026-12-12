//! The middleware stack and the ops endpoints.

use std::time::Duration;

use axum::{
    body::Body,
    http::{Response, StatusCode},
};
use blacklister_core::storage::{LEADER_LEASE, LeaseRepo};

use super::TestApp;
use crate::api::middleware::{panic_response, timeout_problem};

#[tokio::test]
async fn security_headers_are_set() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/targets").token(&app.read).send().await;
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("cross-origin-opener-policy", "same-origin"),
        ("cache-control", "no-store"),
    ] {
        assert_eq!(response.header(name), Some(value), "{name}");
    }
    // Errors carry them too.
    let response = app.get("/nope").send().await;
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
}

#[tokio::test]
async fn request_ids_are_generated_or_echoed() {
    let app = TestApp::new().await;
    let response = app.get("/livez").send().await;
    let generated = response.header("x-request-id").unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(generated).unwrap().get_version_num(),
        7
    );

    let response = app
        .get("/livez")
        .header("x-request-id", "trace-me-123")
        .send()
        .await;
    assert_eq!(response.header("x-request-id"), Some("trace-me-123"));
}

#[tokio::test]
async fn livez_needs_no_credentials() {
    let app = TestApp::new().await;
    let response = app.get("/livez").send().await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json(), serde_json::json!({ "status": "ok" }));
}

#[tokio::test]
async fn readyz_follows_the_shared_lease() {
    let app = TestApp::new().await;
    // No replica has taken the lease yet.
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["leader_lease"], "missing");
    assert_eq!(response.json()["database"], "ok");

    // Some replica (not necessarily this one) holds it.
    app.store()
        .try_acquire_lease(
            LEADER_LEASE,
            "other-replica",
            app.state.now(),
            Duration::from_secs(30),
        )
        .await
        .unwrap()
        .unwrap();
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["status"], "ready");
    assert_eq!(response.header("cache-control"), Some("no-store"));

    // Expired, but within the grace period.
    app.deps.clock.advance(Duration::from_secs(45));
    app.get("/readyz")
        .send()
        .await
        .assert_status(StatusCode::OK);

    // Expired beyond the grace period: nobody is scanning.
    app.deps.clock.advance(Duration::from_secs(30));
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["leader_lease"], "stale");
}

#[tokio::test]
async fn readyz_turns_unavailable_once_shutdown_begins() {
    let app = TestApp::new().await;
    app.store()
        .try_acquire_lease(
            LEADER_LEASE,
            "this-replica",
            app.state.now(),
            Duration::from_secs(30),
        )
        .await
        .unwrap()
        .unwrap();
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["shutting_down"], false);

    // Database and lease are still fine, but the process is going away.
    app.state.begin_draining();
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["status"], "not_ready");
    assert_eq!(response.json()["shutting_down"], true);
    assert_eq!(response.json()["database"], "ok");
    assert_eq!(response.json()["leader_lease"], "fresh");
    // Liveness is unaffected: the process must not be restarted while it drains.
    app.get("/livez").send().await.assert_status(StatusCode::OK);
}

#[tokio::test]
async fn readyz_reports_an_unreachable_database() {
    let app = TestApp::new().await;
    app.store().fail_next(2);
    let response = app.get("/readyz").send().await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["database"], "failing");
}

#[tokio::test]
async fn openapi_and_docs_are_served() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/openapi.json").send().await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["openapi"], "3.1.0");

    let response = app.get("/docs").send().await;
    response.assert_status(StatusCode::OK);
    let html = response.text();
    assert!(html.contains("<html"));
    // The Scalar bundle is pinned to an exact version and checked with SRI...
    let script =
        "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.88.0/dist/browser/standalone.js";
    assert!(html.contains(&format!(r#"src="{script}""#)), "not pinned");
    assert!(html.contains(r#"integrity="sha384-"#), "no SRI hash");
    assert!(
        html.contains(r#"crossorigin="anonymous""#),
        "no CORS mode for SRI"
    );
    // ...no request goes to Scalar's hosted proxy, and no inline script runs.
    assert!(
        html.contains(r#""proxyUrl":"""#),
        "the hosted proxy is used"
    );
    // ...nor to Scalar's AI agent or hosted client, which the CSP would block anyway.
    assert!(
        html.contains(r#""agent":{"disabled":true}"#),
        "the AI agent is on"
    );
    assert!(
        html.contains(r#""hideClientButton":true"#),
        "the hosted client link is shown"
    );
    assert!(!html.contains("<script>"), "an inline script");
    let csp = response.header("content-security-policy").unwrap();
    assert!(csp.contains(&format!("script-src {script};")), "{csp}");
    for loose in [
        "'unsafe-inline' https",
        "https:;",
        "img-src 'self' data: https:",
        "googleapis",
        "'unsafe-eval'",
    ] {
        assert!(!csp.contains(loose), "{csp} contains {loose}");
    }
}

#[tokio::test]
async fn bare_timeouts_become_problems() {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let mapped = timeout_problem(response).await;
    assert_eq!(mapped.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mapped.headers()["content-type"], "application/problem+json");
    let bytes = axum::body::to_bytes(mapped.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["type"], "urn:blacklister:problem:timeout");
}

#[tokio::test]
async fn panics_become_500_problems_without_the_message() {
    let response = panic_response(&"secret detail".to_owned());
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("urn:blacklister:problem:internal"));
    assert!(!text.contains("secret detail"));
}

#[tokio::test]
async fn serve_uses_the_socket_peer_and_shuts_down_gracefully() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let app = TestApp::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let server = tokio::spawn(crate::api::serve(
        listener,
        crate::api::router(app.state.clone()),
        cancel.clone(),
    ));

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET /livez HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("{\"status\":\"ok\"}"));

    cancel.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn metrics_are_rendered_for_prometheus() {
    use tower::ServiceExt as _;

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let router = crate::api::ops::metrics_router(recorder.handle());
    let response = router
        .oneshot(
            axum::http::Request::get("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
}

#[tokio::test]
async fn maintenance_flushes_key_usage_on_shutdown() {
    use blacklister_core::storage::KeyRepo;

    let app = TestApp::new().await;
    app.get("/api/v1/targets")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::OK);
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    crate::api::state::run_maintenance(app.state.clone(), cancel).await;
    let key_id = crate::crypto::apikey::parse(&app.read).unwrap().key_id;
    let key = app.store().find_api_key(key_id).await.unwrap().unwrap();
    assert!(key.last_used_at.is_some());
}
