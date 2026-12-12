//! The `OpenAPI` document: snapshot, and consistency with the router.

use axum::http::{Method, StatusCode};
use serde_json::Value;

use super::TestApp;

async fn document(app: &TestApp) -> Value {
    let response = app.get("/api/v1/openapi.json").send().await;
    response.assert_status(StatusCode::OK);
    response.json()
}

/// Every documented operation as `(method, path)`.
fn operations(document: &Value) -> Vec<(Method, String)> {
    let mut operations = Vec::new();
    for (path, item) in document["paths"].as_object().unwrap() {
        for (method, _) in item.as_object().unwrap() {
            if let Ok(method) = method.to_uppercase().parse::<Method>() {
                operations.push((method, path.clone()));
            }
        }
    }
    operations
}

/// A concrete URI for a templated path.
fn concrete(path: &str) -> String {
    path.replace("{id}", "0190a5b4-0000-7000-8000-000000000000")
        .replace("{ip}", "198.51.100.7")
}

#[tokio::test]
async fn document_snapshot() {
    let app = TestApp::new().await;
    let mut document = document(&app).await;
    // The version differs between local and release builds; it is checked on its own.
    assert_eq!(document["info"]["version"], crate::VERSION);
    document["info"]["version"] = "[version]".into();
    insta::assert_json_snapshot!(document);
}

#[tokio::test]
async fn every_documented_operation_is_routed() {
    let app = TestApp::new().await;
    let document = document(&app).await;
    let operations = operations(&document);
    assert_ne!(operations.len(), 0);
    for (method, path) in operations {
        let response = app
            .request(method.clone(), &concrete(&path))
            .token(&app.admin)
            .json(&serde_json::json!({}))
            .send()
            .await;
        if response.header("content-type") == Some("application/problem+json") {
            let kind = response.json()["type"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            assert!(
                !kind.ends_with(":route-not-found") && !kind.ends_with(":method-not-allowed"),
                "{method} {path} is documented but not routed: {kind}"
            );
        }
    }
}

#[tokio::test]
async fn authenticated_operations_document_security_and_shared_errors() {
    let app = TestApp::new().await;
    let document = document(&app).await;
    for (path, item) in document["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let public = path == "/livez" || path == "/readyz";
            let security = operation.get("security");
            assert_eq!(
                security.is_none(),
                public,
                "{method} {path}: security {security:?}"
            );
            assert!(
                operation["responses"].get("500").is_some(),
                "{method} {path}"
            );
            if !public {
                for status in ["401", "403", "429"] {
                    assert!(
                        operation["responses"].get(status).is_some(),
                        "{method} {path} lacks {status}"
                    );
                }
            }
            assert!(
                operation.get("tags").is_some(),
                "{method} {path} has no tag"
            );
        }
    }
}

/// The v1.0 endpoints, as `(method, path)`.
const PLANNED: &[(&str, &str)] = &[
    ("GET", "/api/v1/targets"),
    ("POST", "/api/v1/targets"),
    ("GET", "/api/v1/targets/{id}"),
    ("PATCH", "/api/v1/targets/{id}"),
    ("DELETE", "/api/v1/targets/{id}"),
    ("POST", "/api/v1/targets/import"),
    ("GET", "/api/v1/checks/{ip}"),
    ("POST", "/api/v1/checks"),
    ("GET", "/api/v1/listings"),
    ("GET", "/api/v1/ips/{ip}"),
    ("GET", "/api/v1/ips/{ip}/events"),
    ("GET", "/api/v1/events"),
    ("GET", "/api/v1/scans"),
    ("POST", "/api/v1/scans"),
    ("GET", "/api/v1/scans/{id}"),
    ("POST", "/api/v1/scans/{id}/cancel"),
    ("GET", "/api/v1/scans/{id}/results"),
    ("GET", "/api/v1/scans/{id}/stream"),
    ("GET", "/api/v1/rbls"),
    ("POST", "/api/v1/rbls"),
    ("GET", "/api/v1/rbls/{id}"),
    ("PATCH", "/api/v1/rbls/{id}"),
    ("DELETE", "/api/v1/rbls/{id}"),
    ("GET", "/api/v1/rbls/{id}/health"),
    ("POST", "/api/v1/rbls/{id}/test"),
    ("GET", "/api/v1/channels"),
    ("POST", "/api/v1/channels"),
    ("GET", "/api/v1/channels/{id}"),
    ("PATCH", "/api/v1/channels/{id}"),
    ("DELETE", "/api/v1/channels/{id}"),
    ("POST", "/api/v1/channels/{id}/test"),
    ("GET", "/api/v1/notifications"),
    ("GET", "/api/v1/notifications/{id}"),
    ("DELETE", "/api/v1/notifications/{id}"),
    ("POST", "/api/v1/notifications/{id}/retry"),
    ("GET", "/api/v1/api-keys"),
    ("POST", "/api/v1/api-keys"),
    ("GET", "/api/v1/api-keys/{id}"),
    ("PATCH", "/api/v1/api-keys/{id}"),
    ("DELETE", "/api/v1/api-keys/{id}"),
    ("GET", "/api/v1/me"),
    ("GET", "/api/v1/stats"),
    ("GET", "/api/v1/audit-log"),
    ("GET", "/livez"),
    ("GET", "/readyz"),
];

#[tokio::test]
async fn every_planned_endpoint_is_documented() {
    let app = TestApp::new().await;
    let documented = operations(&document(&app).await);
    let missing: Vec<_> = PLANNED
        .iter()
        .filter(|(method, path)| {
            !documented
                .iter()
                .any(|(m, p)| m.as_str() == *method && p == path)
        })
        .collect();
    assert!(missing.is_empty(), "not documented: {missing:?}");
    for (method, path) in [("GET", "/api/v1/openapi.json"), ("GET", "/docs")] {
        app.request(method.parse().unwrap(), path)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
}
