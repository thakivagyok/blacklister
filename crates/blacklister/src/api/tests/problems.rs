//! Problem documents (RFC 9457) for the error paths shared by all routes.

use axum::http::StatusCode;
use serde_json::json;

use super::{TestApp, TestResponse};

fn snapshot(response: &TestResponse) -> serde_json::Value {
    json!({
        "status": response.status.as_u16(),
        "content_type": response.header("content-type"),
        "body": response.json(),
    })
}

#[tokio::test]
async fn unknown_route() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/nope").send().await;
    response.assert_status(StatusCode::NOT_FOUND);
    response.problem("route-not-found");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn method_not_allowed() {
    let app = TestApp::new().await;
    let response = app
        .request(axum::http::Method::PUT, "/api/v1/targets")
        .send()
        .await;
    response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
    response.problem("method-not-allowed");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn unauthorized() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/targets").send().await;
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn forbidden() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.read)
        .json(&json!({ "cidr": "198.41.0.4" }))
        .send()
        .await;
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn validation_failed_with_pointers() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .json(&json!({ "cidr": "10.0.0.0/24", "labels": ["ok", "not ok"] }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    response.problem("validation-failed");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn wrong_json_shape() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .json(&json!({ "cidr": 42 }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let problem = response.problem("validation-failed");
    assert_eq!(problem["errors"][0]["pointer"], "/cidr");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn malformed_json() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .raw_body("application/json", "{\"cidr\": ")
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    response.problem("bad-request");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn missing_content_type() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .raw_body("text/plain", "cidr=1.2.3.4")
        .send()
        .await;
    response.assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    response.problem("unsupported-media-type");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn body_too_large() {
    let app = TestApp::new().await;
    let big = format!("{{\"cidr\": \"{}\"}}", "a".repeat(2 * 1024 * 1024));
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .raw_body("application/json", big)
        .send()
        .await;
    response.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    response.problem("payload-too-large");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn invalid_query_parameter() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets?limit=abc")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let problem = response.problem("bad-request");
    assert_eq!(problem["errors"][0]["parameter"], "limit");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn out_of_range_limit() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets?limit=0")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn invalid_cursor() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets?cursor=not-a-cursor!")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let problem = response.problem("bad-request");
    assert_eq!(problem["errors"][0]["parameter"], "cursor");
}

#[tokio::test]
async fn malformed_path_id() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets/not-a-uuid")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    response.problem("bad-request");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn unknown_resource() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets/0190a5b4-0000-7000-8000-000000000000")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::NOT_FOUND);
    response.problem("not-found");
    insta::assert_json_snapshot!(snapshot(&response));
}

#[tokio::test]
async fn storage_failure_is_a_500_without_details() {
    let app = TestApp::new().await;
    app.store().fail_next(1);
    let response = app.get("/api/v1/targets").token(&app.read).send().await;
    response.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    let problem = response.problem("internal");
    assert!(!problem.to_string().contains("injected"));
}
