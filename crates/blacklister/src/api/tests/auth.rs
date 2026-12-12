//! Authentication and scope checks.

use std::{collections::BTreeSet, time::Duration};

use axum::http::StatusCode;
use blacklister_core::storage::{ApiKeyPatch, KeyRepo, PageRequest, Scope};
use serde_json::json;

use super::{LEGACY_KEY, TestApp};
use crate::crypto::apikey::{self, testing::test_pepper};

#[tokio::test]
async fn missing_credentials_are_401_with_a_challenge() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/targets").send().await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    response.problem("unauthorized");
    assert_eq!(
        response.header("www-authenticate"),
        Some(r#"Bearer realm="blacklister""#)
    );
}

#[tokio::test]
async fn bearer_and_x_api_key_both_authenticate() {
    let app = TestApp::new().await;
    app.get("/api/v1/targets")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::OK);
    app.get("/api/v1/targets")
        .header("x-api-key", &app.read)
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn unknown_and_wrong_keys_are_rejected() {
    let app = TestApp::new().await;
    // Well-formed token of a key that does not exist.
    let (id, other) = test_pepper("p2", b"other");
    let stranger = apikey::generate((&id, &other), BTreeSet::new());
    let response = app
        .get("/api/v1/targets")
        .token(stranger.token.expose())
        .send()
        .await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.problem("unauthorized")["detail"],
        "invalid credentials"
    );

    // Right key id, wrong secret, valid checksum: reaches the hash comparison.
    let parsed = apikey::parse(&app.read).unwrap();
    let forged = apikey::assemble(parsed.key_id, &"x".repeat(apikey::SECRET_LEN));
    assert!(apikey::parse(&forged).is_ok());
    app.get("/api/v1/targets")
        .token(&forged)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn typos_are_rejected_without_a_database_lookup() {
    let app = TestApp::new().await;
    let mut typo = app.read.clone();
    let last = typo.pop().unwrap();
    typo.push(if last == 'a' { 'b' } else { 'a' });
    let before = app.store().call_count();
    app.get("/api/v1/targets")
        .token(&typo)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.store().call_count(),
        before,
        "the typo reached the store"
    );
}

#[tokio::test]
async fn revoked_and_expired_keys_are_rejected() {
    let app = TestApp::new().await;
    let token = app.create_key("temp", &[Scope::Read]).await;
    let key_id = apikey::parse(&token).unwrap().key_id.to_owned();
    let key = app.store().find_api_key(&key_id).await.unwrap().unwrap();

    app.store()
        .update_api_key(
            key.id,
            ApiKeyPatch {
                expires_at: Some(Some(app.state.now())),
                ..ApiKeyPatch::default()
            },
        )
        .await
        .unwrap();
    app.get("/api/v1/targets")
        .token(&token)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);

    app.store()
        .update_api_key(
            key.id,
            ApiKeyPatch {
                expires_at: Some(None),
                ..ApiKeyPatch::default()
            },
        )
        .await
        .unwrap();
    app.get("/api/v1/targets")
        .token(&token)
        .send()
        .await
        .assert_status(StatusCode::OK);

    app.store()
        .revoke_api_key(key.id, app.state.now())
        .await
        .unwrap();
    app.get("/api/v1/targets")
        .token(&token)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn keys_hashed_with_an_older_pepper_still_work() {
    let app = TestApp::new().await;
    let (id, old) = test_pepper("p1", b"test-pepper-one");
    let generated = apikey::generate((&id, &old), BTreeSet::from([Scope::Read]));
    app.store()
        .create_api_key(
            generated.new_api_key("old".to_owned(), None),
            app.state.now(),
        )
        .await
        .unwrap();
    app.get("/api/v1/targets")
        .token(generated.token.expose())
        .send()
        .await
        .assert_status(StatusCode::OK);

    // A pepper that is no longer configured cannot verify anything.
    let (id, retired) = test_pepper("p0", b"retired");
    let generated = apikey::generate((&id, &retired), BTreeSet::from([Scope::Read]));
    app.store()
        .create_api_key(
            generated.new_api_key("retired".to_owned(), None),
            app.state.now(),
        )
        .await
        .unwrap();
    app.get("/api/v1/targets")
        .token(generated.token.expose())
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn scopes_are_enforced() {
    let app = TestApp::new().await;
    let body = json!({ "cidr": "198.41.0.4" });
    let response = app
        .post("/api/v1/targets")
        .token(&app.read)
        .json(&body)
        .send()
        .await;
    response.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(response.problem("forbidden")["required_scope"], "write");

    app.post("/api/v1/targets")
        .token(&app.write)
        .json(&body)
        .send()
        .await
        .assert_status(StatusCode::CREATED);
    // Admin implies write.
    app.post("/api/v1/targets")
        .token(&app.admin)
        .json(&json!({ "cidr": "198.41.0.5" }))
        .send()
        .await
        .assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn the_legacy_key_only_runs_checks() {
    let app = TestApp::new().await;
    let response = app
        .get("/api/v1/targets")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await;
    response.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(response.problem("forbidden")["required_scope"], "read");

    // A wrong legacy key is a failed authentication, not a forbidden one.
    app.get("/api/v1/targets")
        .header("x-api-key", "legacy-secret-kez")
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_imported_legacy_record_is_authoritative() {
    let app = TestApp::new().await;
    let (pepper_id, pepper) = app.state.secrets().peppers.active();
    let record = app
        .store()
        .create_api_key(
            blacklister_core::storage::NewApiKey {
                key_id: apikey::LEGACY_KEY_ID.to_owned(),
                hash: apikey::hash_secret(pepper, "imported-old-key").to_vec(),
                pepper_id: pepper_id.to_string(),
                scopes: BTreeSet::from([Scope::ChecksRun]),
                name: apikey::LEGACY_KEY_ID.to_owned(),
                expires_at: None,
            },
            app.state.now(),
        )
        .await
        .unwrap();

    let me = app
        .get("/api/v1/me")
        .header("x-api-key", "imported-old-key")
        .send()
        .await;
    me.assert_status(StatusCode::OK);
    assert_eq!(me.json()["legacy"], true);
    assert_eq!(me.json()["scopes"], json!(["checks:run"]));
    // With a record, the configured raw key no longer applies.
    app.get("/api/v1/me")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);

    // Revoking the record through the API locks the legacy key out.
    app.delete(&format!("/api/v1/api-keys/{}", record.id))
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    app.get("/api/v1/me")
        .header("x-api-key", "imported-old-key")
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn key_usage_is_recorded_with_coalescing() {
    let app = TestApp::new().await;
    for _ in 0..3 {
        app.get("/api/v1/targets")
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    let key_id = apikey::parse(&app.read).unwrap().key_id.to_owned();
    let key = app.store().find_api_key(&key_id).await.unwrap().unwrap();
    assert_eq!(key.last_used_at, None, "written before the flush");

    app.deps.clock.advance(Duration::from_secs(5));
    app.state.maintain().await;
    let key = app.store().find_api_key(&key_id).await.unwrap().unwrap();
    assert!(key.last_used_at.is_some());
    // Only that key was used.
    let page = app
        .store()
        .list_api_keys(&PageRequest::default())
        .await
        .unwrap();
    assert_eq!(
        page.items
            .iter()
            .filter(|key| key.last_used_at.is_some())
            .count(),
        1
    );
}
