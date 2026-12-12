//! Tests of the API key routes.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use blacklister_core::storage::{AuditFilter, AuditRepo, KeyRepo, PageRequest, Scope};
use serde_json::json;

use crate::{
    api::tests::{TestApp, redact},
    crypto::apikey::{self, testing::test_pepper},
};

#[tokio::test]
async fn create_returns_a_working_token_once() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/api-keys")
        .token(&app.admin)
        .json(&json!({ "name": " ci ", "scopes": ["read"] }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    let body = response.json();
    let id = body["id"].as_str().unwrap();
    assert_eq!(
        response.header("location"),
        Some(format!("/api/v1/api-keys/{id}").as_str())
    );
    let token = body["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("blk_"));
    insta::assert_json_snapshot!(redact(
        body.clone(),
        &["id", "key_id", "token", "created_at"]
    ));

    // The token authenticates with the granted scope only.
    app.get("/api/v1/targets")
        .token(&token)
        .send()
        .await
        .assert_status(StatusCode::OK);
    app.post("/api/v1/targets")
        .token(&token)
        .json(&json!({ "cidr": "198.41.0.1" }))
        .send()
        .await
        .problem("forbidden");

    // Never shown again.
    let fetched = app
        .get(&format!("/api/v1/api-keys/{id}"))
        .token(&app.admin)
        .send()
        .await;
    fetched.assert_status(StatusCode::OK);
    assert!(fetched.json().get("token").is_none());
    assert!(!fetched.text().contains(&token));

    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items[0].action, "api_key.create");
    assert!(
        !audit.items[0]
            .diff
            .as_ref()
            .unwrap()
            .to_string()
            .contains(&token)
    );
}

#[tokio::test]
async fn create_validates_fields() {
    let app = TestApp::new().await;
    let problem = app
        .post("/api/v1/api-keys")
        .token(&app.admin)
        .json(&json!({ "name": "  ", "scopes": [], "expires_at": "2000-01-01T00:00:00Z" }))
        .send()
        .await
        .problem("validation-failed");
    let pointers: Vec<_> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["pointer"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(pointers, ["/name", "/scopes", "/expires_at"]);

    let unknown_scope = app
        .post("/api/v1/api-keys")
        .token(&app.admin)
        .json(&json!({ "name": "x", "scopes": ["root"] }))
        .send()
        .await
        .problem("validation-failed");
    assert_eq!(unknown_scope["errors"][0]["pointer"], "/scopes/0");
}

#[tokio::test]
async fn requires_admin() {
    let app = TestApp::new().await;
    app.get("/api/v1/api-keys")
        .token(&app.write)
        .send()
        .await
        .problem("forbidden");
    app.post("/api/v1/api-keys")
        .token(&app.write)
        .json(&json!({ "name": "x", "scopes": ["admin"] }))
        .send()
        .await
        .problem("forbidden");
}

#[tokio::test]
async fn list_paginates() {
    let app = TestApp::new().await;
    // The harness created three keys (admin, write, read).
    let first = app
        .get("/api/v1/api-keys?limit=2")
        .token(&app.admin)
        .send()
        .await;
    first.assert_status(StatusCode::OK);
    let body = first.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    let cursor = body["next_cursor"].as_str().unwrap();
    assert!(first.header("link").unwrap().contains("rel=\"next\""));
    let second = app
        .get(&format!("/api/v1/api-keys?limit=2&cursor={cursor}"))
        .token(&app.admin)
        .send()
        .await
        .json();
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert!(second["next_cursor"].is_null());
}

#[tokio::test]
async fn keys_show_the_pepper_they_were_hashed_with() {
    let app = TestApp::new().await;
    let (id, old) = test_pepper("p1", b"test-pepper-one");
    let generated = apikey::generate((&id, &old), BTreeSet::from([Scope::Read]));
    let old_key = app
        .store()
        .create_api_key(
            generated.new_api_key("old".to_owned(), None),
            app.state.now(),
        )
        .await
        .unwrap();

    let body = app
        .get("/api/v1/api-keys?limit=100")
        .token(&app.admin)
        .send()
        .await
        .json();
    let peppers: Vec<(&str, &str)> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| {
            (
                key["name"].as_str().unwrap(),
                key["pepper_id"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(peppers.contains(&("old", "p1")), "{peppers:?}");
    // The harness keys were created under the active pepper.
    assert_eq!(
        peppers.iter().filter(|(_, pepper)| *pepper == "p2").count(),
        3,
        "{peppers:?}"
    );

    let fetched = app
        .get(&format!("/api/v1/api-keys/{}", old_key.id))
        .token(&app.admin)
        .send()
        .await
        .json();
    assert_eq!(fetched["pepper_id"], "p1");
}

#[tokio::test]
async fn patch_updates_and_clears_expiry() {
    let app = TestApp::new().await;
    let created = app
        .post("/api/v1/api-keys")
        .token(&app.admin)
        .json(&json!({ "name": "ci", "scopes": ["read"], "expires_at": "2999-01-01T00:00:00Z" }))
        .send()
        .await
        .json();
    let id = created["id"].as_str().unwrap();
    let path = format!("/api/v1/api-keys/{id}");

    let updated = app
        .patch(&path)
        .token(&app.admin)
        .json(&json!({ "name": "deploy", "scopes": ["write", "read"] }))
        .send()
        .await;
    updated.assert_status(StatusCode::OK);
    let updated = updated.json();
    assert_eq!(updated["name"], "deploy");
    assert_eq!(updated["scopes"], json!(["read", "write"]));
    assert_eq!(updated["expires_at"], "2999-01-01T00:00:00Z");

    let cleared = app
        .patch(&path)
        .token(&app.admin)
        .json(&json!({ "expires_at": null }))
        .send()
        .await
        .json();
    assert!(cleared["expires_at"].is_null());
    assert_eq!(cleared["name"], "deploy");

    app.patch(&path)
        .token(&app.admin)
        .json(&json!({ "scopes": [] }))
        .send()
        .await
        .problem("validation-failed");
}

#[tokio::test]
async fn delete_revokes_and_is_idempotent() {
    let app = TestApp::new().await;
    let created = app
        .post("/api/v1/api-keys")
        .token(&app.admin)
        .json(&json!({ "name": "temp", "scopes": ["read"] }))
        .send()
        .await
        .json();
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();
    let path = format!("/api/v1/api-keys/{id}");

    app.delete(&path)
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    app.delete(&path)
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);

    let revoked = app.get(&path).token(&app.admin).send().await.json();
    assert!(revoked["revoked_at"].is_string());
    app.get("/api/v1/me")
        .token(token)
        .send()
        .await
        .problem("unauthorized");
    app.patch(&path)
        .token(&app.admin)
        .json(&json!({ "name": "again" }))
        .send()
        .await
        .problem("conflict");

    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    let revocations = audit
        .items
        .iter()
        .filter(|entry| entry.action == "api_key.revoke")
        .count();
    assert_eq!(revocations, 1);
}

#[tokio::test]
async fn unknown_and_malformed_ids() {
    let app = TestApp::new().await;
    app.get("/api/v1/api-keys/0190d6f2-0000-7000-8000-000000000000")
        .token(&app.admin)
        .send()
        .await
        .problem("not-found");
    let problem = app
        .get("/api/v1/api-keys/nope")
        .token(&app.admin)
        .send()
        .await;
    assert_eq!(problem.status.as_u16() / 100, 4);
}
