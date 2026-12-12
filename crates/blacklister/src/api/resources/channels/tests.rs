//! Tests of the channel routes.

use axum::http::StatusCode;
use blacklister_core::{
    domain::ChannelId,
    storage::{AuditFilter, AuditRepo, ChannelRepo, PageRequest},
};
use serde_json::{Value, json};

use crate::api::{
    secrets::{SecretSealer, fake::FakeSealer},
    tests::{TestApp, redact},
};

/// base64 of 32 bytes.
const WHSEC: &str = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
/// Another valid secret (24 bytes).
const WHSEC_2: &str = "whsec_YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4";
const SLACK_URL: &str = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX";

async fn create(app: &TestApp, body: &Value) -> Value {
    let response = app
        .post("/api/v1/channels")
        .token(&app.admin)
        .json(body)
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    response.json()
}

fn webhook() -> Value {
    json!({
        "name": "Ops webhook",
        "kind": "webhook",
        "url": "https://hooks.example.com/blacklister",
        "secret": WHSEC,
    })
}

fn id_of(channel: &Value) -> ChannelId {
    channel["id"].as_str().unwrap().parse().unwrap()
}

async fn stored_secret(app: &TestApp, id: ChannelId) -> Option<Vec<u8>> {
    app.store()
        .get_channel(id)
        .await
        .unwrap()
        .secret
        .map(|envelope| envelope.as_bytes().to_vec())
}

async fn unsealed(app: &TestApp, id: ChannelId) -> String {
    let envelope = app.store().get_channel(id).await.unwrap().secret.unwrap();
    String::from_utf8(FakeSealer.unseal(id, &envelope).unwrap().0).unwrap()
}

async fn audit_text(app: &TestApp) -> (Vec<String>, String) {
    let items = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap()
        .items;
    let actions = items.iter().map(|entry| entry.action.clone()).collect();
    let text = serde_json::to_string(&items.iter().map(|e| &e.diff).collect::<Vec<_>>()).unwrap();
    (actions, text)
}

#[tokio::test]
async fn webhook_secrets_are_sealed_and_masked() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/channels")
        .token(&app.admin)
        .json(&json!({
            "name": "Ops webhook",
            "kind": "webhook",
            "url": "https://hooks.example.com/blacklister",
            "secret": WHSEC,
            "filter": { "min_severity": "high", "labels": ["mail"], "event_types": ["listing.listed"] },
            "digest": false
        }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    assert!(!response.text().contains("whsec_"));
    let channel = response.json();
    let id = id_of(&channel);
    assert_eq!(
        response.header("location"),
        Some(format!("/api/v1/channels/{id}").as_str())
    );
    insta::assert_json_snapshot!(redact(channel.clone(), &["id", "created_at", "updated_at"]));

    // Stored sealed (bound to the channel id), never as plaintext.
    let stored = stored_secret(&app, id).await.unwrap();
    assert_ne!(stored, WHSEC.as_bytes());
    assert!(stored.starts_with(format!("fake:{id}:").as_bytes()));
    assert_eq!(unsealed(&app, id).await, WHSEC);

    let fetched = app
        .get(&format!("/api/v1/channels/{id}"))
        .token(&app.read)
        .send()
        .await;
    fetched.assert_status(StatusCode::OK);
    assert_eq!(fetched.json(), channel);

    let (actions, text) = audit_text(&app).await;
    assert_eq!(actions, ["channel.create"]);
    assert!(!text.contains("whsec_"), "{text}");
}

#[test]
fn webhook_urls_are_redacted_for_display() {
    use super::redact_url;
    for (url, shown) in [
        (
            "https://hooks.example.com/blacklister",
            "https://hooks.example.com/blacklister",
        ),
        (
            "https://user:pa55word@hooks.example.com:8443/a/b?token=s3cr3t&x=1#frag",
            "https://***@hooks.example.com:8443/a/b?***#***",
        ),
        (
            "https://only-user@hooks.example.com/",
            "https://***@hooks.example.com/",
        ),
        (
            "https://hooks.example.com/?s3cr3t",
            "https://hooks.example.com/?***",
        ),
        ("https://[2001:db8::1]/hook", "https://[2001:db8::1]/hook"),
        ("not a url", "***"),
    ] {
        assert_eq!(redact_url(url), shown, "{url}");
    }
}

/// Collects every log line written while the returned guard is alive (current thread).
fn capture_logs() -> (
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    tracing::subscriber::DefaultGuard,
) {
    #[derive(Clone)]
    struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Buffer(std::sync::Arc::clone(&buffer));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn webhook_url_credentials_never_leave_the_store() {
    const URL: &str = "https://hookuser:pa55word@hooks.example.com/blacklister?token=s3cr3t";
    const NEW_URL: &str = "https://other.example.com/hook?sig=n3wt0ken";
    let (logs, _guard) = capture_logs();
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/channels")
        .token(&app.admin)
        .json(&json!({ "name": "W", "kind": "webhook", "url": URL, "secret": WHSEC }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    let channel = response.json();
    assert_eq!(
        channel["url"],
        "https://***@hooks.example.com/blacklister?***"
    );
    let id = id_of(&channel);
    // Delivery still has the complete URL.
    match app.store().get_channel(id).await.unwrap().config {
        blacklister_core::storage::ChannelConfig::Webhook { url, .. } => assert_eq!(url, URL),
        other => panic!("{other:?}"),
    }

    let mut texts = vec![response.text()];
    for request in [
        app.get(&format!("/api/v1/channels/{id}")).token(&app.read),
        app.get("/api/v1/channels").token(&app.read),
    ] {
        let response = request.send().await;
        response.assert_status(StatusCode::OK);
        texts.push(response.text());
    }
    // Sending the redacted URL back is refused instead of overwriting the real one.
    let response = app
        .patch(&format!("/api/v1/channels/{id}"))
        .token(&app.admin)
        .json(&json!({ "url": channel["url"] }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.problem("validation-failed")["errors"][0]["pointer"],
        "/url"
    );
    let response = app
        .patch(&format!("/api/v1/channels/{id}"))
        .token(&app.admin)
        .json(&json!({ "url": NEW_URL }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["url"], "https://other.example.com/hook?***");
    texts.push(response.text());
    app.delete(&format!("/api/v1/channels/{id}"))
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);

    let (actions, audit) = audit_text(&app).await;
    assert_eq!(
        actions,
        ["channel.delete", "channel.update", "channel.create"]
    );
    texts.push(audit);
    texts.push(String::from_utf8(logs.lock().unwrap().clone()).unwrap());
    for text in &texts {
        for secret in ["hookuser", "pa55word", "s3cr3t", "n3wt0ken"] {
            assert!(!text.contains(secret), "`{secret}` leaked: {text}");
        }
    }
    assert!(
        texts.last().unwrap().contains("request finished"),
        "logs were captured"
    );
}

#[tokio::test]
async fn slack_urls_are_secrets() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/channels")
        .token(&app.admin)
        .json(&json!({ "name": "Slack", "kind": "slack", "url": SLACK_URL }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    assert!(!response.text().contains("hooks.slack.com"));
    let channel = response.json();
    assert_eq!(channel["kind"], "slack");
    assert_eq!(channel["url"], "***");
    assert!(channel["secret"].is_null());
    assert_eq!(channel["digest"], true);
    let id = id_of(&channel);
    assert_eq!(unsealed(&app, id).await, SLACK_URL);

    let listed = app.get("/api/v1/channels").token(&app.read).send().await;
    assert!(!listed.text().contains("hooks.slack.com"));
    let (_, text) = audit_text(&app).await;
    assert!(!text.contains("hooks.slack.com"), "{text}");
}

#[tokio::test]
async fn email_channels_have_no_secret() {
    let app = TestApp::new().await;
    let channel = create(
        &app,
        &json!({
            "name": "Mail",
            "kind": "email",
            "to": ["ops@example.com", "noc@example.org"],
            "subject_prefix": "[blk]"
        }),
    )
    .await;
    assert_eq!(channel["to"], json!(["ops@example.com", "noc@example.org"]));
    assert_eq!(channel["subject_prefix"], "[blk]");
    assert!(channel["url"].is_null());
    assert!(channel["secret"].is_null());
    assert!(stored_secret(&app, id_of(&channel)).await.is_none());
}

/// Invalid creations and the pointer of their first error.
fn invalid_cases() -> Vec<(Value, &'static str)> {
    vec![
        (
            json!({ "name": "W", "kind": "webhook", "url": "http://hooks.example.com", "secret": WHSEC }),
            "/url",
        ),
        (
            json!({ "name": "W", "kind": "webhook", "url": "https://10.0.0.5/hook", "secret": WHSEC }),
            "/url",
        ),
        (
            json!({ "name": "W", "kind": "webhook", "url": "https://localhost/hook", "secret": WHSEC }),
            "/url",
        ),
        (
            json!({ "name": "W", "kind": "webhook", "url": "https://hooks.example.com" }),
            "/secret",
        ),
        (
            json!({ "name": "W", "kind": "webhook", "url": "https://hooks.example.com", "secret": "s3cret" }),
            "/secret",
        ),
        (
            json!({ "name": "W", "kind": "webhook", "url": "https://hooks.example.com",
                    "secret": "whsec_c2hvcnQ=" }),
            "/secret",
        ),
        (json!({ "name": "S", "kind": "slack" }), "/url"),
        (
            json!({ "name": "S", "kind": "slack", "url": "http://hooks.slack.com/x" }),
            "/url",
        ),
        (
            json!({ "name": "S", "kind": "slack", "url": SLACK_URL, "to": ["a@example.com"] }),
            "/to",
        ),
        (
            json!({ "name": "S", "kind": "slack", "url": SLACK_URL, "secret": WHSEC }),
            "/secret",
        ),
        (json!({ "name": "M", "kind": "email" }), "/to"),
        (json!({ "name": "M", "kind": "email", "to": [] }), "/to"),
        (
            json!({ "name": "M", "kind": "email", "to": ["ok@example.com", "nope"] }),
            "/to/1",
        ),
        (
            json!({ "name": "M", "kind": "email", "to": ["a@@example.com"] }),
            "/to/0",
        ),
        (
            json!({ "name": "M", "kind": "email", "to": ["a@example.com"], "subject_prefix": "x\r\nBcc: b@example.com" }),
            "/subject_prefix",
        ),
        (
            json!({ "name": "M", "kind": "email", "to": ["a@example.com"], "url": "https://x.example.com" }),
            "/url",
        ),
        (
            json!({ "name": " ", "kind": "email", "to": ["a@example.com"] }),
            "/name",
        ),
        (
            json!({ "name": "M", "kind": "email", "to": ["a@example.com"],
                    "filter": { "labels": ["ok", "not ok"] } }),
            "/filter/labels/1",
        ),
    ]
}

#[tokio::test]
async fn invalid_channels_point_at_the_field() {
    let app = TestApp::new().await;
    for (body, pointer) in invalid_cases() {
        let response = app
            .post("/api/v1/channels")
            .token(&app.admin)
            .json(&body)
            .send()
            .await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let problem = response.problem("validation-failed");
        assert_eq!(problem["errors"][0]["pointer"], pointer, "{body}");
        assert!(!response.text().contains(&WHSEC[6..]), "{body}");
    }
    for body in [
        json!({ "name": "X", "kind": "pigeon" }),
        json!({ "name": "M", "kind": "email", "to": ["a@example.com"], "colour": "red" }),
        json!({ "name": "M", "kind": "email", "to": ["a@example.com"],
                "filter": { "event_types": ["listing.maybe"] } }),
        json!({ "name": "M", "kind": "email", "to": ["a@example.com"],
                "filter": { "min_severity": "huge" } }),
    ] {
        app.post("/api/v1/channels")
            .token(&app.admin)
            .json(&body)
            .send()
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let listed = app
        .get("/api/v1/channels")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(listed["items"], json!([]));
}

#[tokio::test]
async fn internal_receivers_can_be_allowed() {
    let app = TestApp::new().await;
    let channel = create(
        &app,
        &json!({ "name": "W", "kind": "webhook", "url": "https://10.0.0.5:8443/hook",
                 "secret": format!("{WHSEC} {WHSEC_2}"), "allow_internal": true }),
    )
    .await;
    assert_eq!(channel["allow_internal"], true);
    assert_eq!(channel["secret"], "***");
    assert_eq!(
        unsealed(&app, id_of(&channel)).await,
        format!("{WHSEC} {WHSEC_2}")
    );
    // Turning the flag off re-checks the stored URL.
    app.patch(&format!(
        "/api/v1/channels/{}",
        channel["id"].as_str().unwrap()
    ))
    .token(&app.admin)
    .json(&json!({ "allow_internal": false }))
    .send()
    .await
    .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // Plain http is accepted for internal receivers only; delivery checks the allowlist.
    let plain = create(
        &app,
        &json!({ "name": "P", "kind": "webhook", "url": "http://receiver.internal:8080/hook",
                 "secret": WHSEC, "allow_internal": true }),
    )
    .await;
    assert_eq!(plain["allow_internal"], true);
    app.patch(&format!(
        "/api/v1/channels/{}",
        plain["id"].as_str().unwrap()
    ))
    .token(&app.admin)
    .json(&json!({ "allow_internal": false }))
    .send()
    .await
    .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn mutations_require_admin() {
    let app = TestApp::new().await;
    let channel = create(&app, &webhook()).await;
    let uri = format!("/api/v1/channels/{}", channel["id"].as_str().unwrap());
    for token in [&app.read, &app.write] {
        app.post("/api/v1/channels")
            .token(token)
            .json(&webhook())
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.patch(&uri)
            .token(token)
            .json(&json!({ "enabled": false }))
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.delete(&uri)
            .token(token)
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post(&format!("{uri}/test"))
            .token(token)
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    for path in ["/api/v1/channels", uri.as_str()] {
        app.get(path)
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn patch_keeps_reseals_and_refuses_to_clear_secrets() {
    let app = TestApp::new().await;
    let channel = create(&app, &webhook()).await;
    let id = id_of(&channel);
    let uri = format!("/api/v1/channels/{id}");
    let original = stored_secret(&app, id).await.unwrap();

    // Unchanged: the envelope is kept as is.
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "name": "Renamed", "enabled": false, "filter": { "min_severity": "critical" } }))
        .send()
        .await;
    updated.assert_status(StatusCode::OK);
    let updated = updated.json();
    assert_eq!(updated["name"], "Renamed");
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["secret"], "***");
    assert_eq!(updated["filter"]["min_severity"], "critical");
    assert_eq!(stored_secret(&app, id).await.unwrap(), original);

    // Set: re-sealed.
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "secret": WHSEC_2, "url": "https://other.example.com/hook" }))
        .send()
        .await;
    updated.assert_status(StatusCode::OK);
    assert!(!updated.text().contains("whsec_"));
    assert_eq!(updated.json()["url"], "https://other.example.com/hook");
    assert_eq!(unsealed(&app, id).await, WHSEC_2);

    // Clear: a webhook needs its secret.
    let response = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "secret": null }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.problem("validation-failed")["errors"][0]["pointer"],
        "/secret"
    );
    for (body, pointer) in [
        (json!({ "to": ["a@example.com"] }), "/to"),
        (json!({ "url": "http://other.example.com" }), "/url"),
        (json!({ "secret": "nope" }), "/secret"),
        (json!({ "filter": { "labels": [""] } }), "/filter/labels/0"),
    ] {
        let response = app.patch(&uri).token(&app.admin).json(&body).send().await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            response.problem("validation-failed")["errors"][0]["pointer"],
            pointer,
            "{body}"
        );
    }
    // The kind cannot be patched.
    app.patch(&uri)
        .token(&app.admin)
        .json(&json!({ "kind": "slack" }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unsealed(&app, id).await, WHSEC_2);

    let (actions, text) = audit_text(&app).await;
    assert_eq!(
        actions,
        ["channel.update", "channel.update", "channel.create"]
    );
    assert!(!text.contains("whsec_"), "{text}");
    assert!(text.contains("\"secret_changed\":true"), "{text}");

    app.patch("/api/v1/channels/0190a5b4-0000-7000-8000-000000000000")
        .token(&app.admin)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn patch_slack_and_email_channels() {
    let app = TestApp::new().await;
    let slack = create(
        &app,
        &json!({ "name": "Slack", "kind": "slack", "url": SLACK_URL }),
    )
    .await;
    let slack_id = id_of(&slack);
    let new_url = "https://hooks.slack.com/services/T000/B000/YYYYYYYYYYYY";
    let response = app
        .patch(&format!("/api/v1/channels/{slack_id}"))
        .token(&app.admin)
        .json(&json!({ "url": new_url }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert!(!response.text().contains("hooks.slack.com"));
    assert_eq!(unsealed(&app, slack_id).await, new_url);
    app.patch(&format!("/api/v1/channels/{slack_id}"))
        .token(&app.admin)
        .json(&json!({ "allow_internal": true }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    let email = create(
        &app,
        &json!({ "name": "Mail", "kind": "email", "to": ["a@example.com"], "subject_prefix": "[x]" }),
    )
    .await;
    let uri = format!("/api/v1/channels/{}", email["id"].as_str().unwrap());
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "subject_prefix": null }))
        .send()
        .await
        .json();
    assert!(updated["subject_prefix"].is_null());
    assert_eq!(updated["to"], json!(["a@example.com"]));
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "to": ["b@example.com"], "digest": false }))
        .send()
        .await
        .json();
    assert_eq!(updated["to"], json!(["b@example.com"]));
    assert_eq!(updated["digest"], false);
    let (_, text) = audit_text(&app).await;
    assert!(!text.contains("hooks.slack.com"), "{text}");
}

#[tokio::test]
async fn listing_filters_by_kind_and_enabled() {
    let app = TestApp::new().await;
    create(&app, &webhook()).await;
    create(
        &app,
        &json!({ "name": "Mail", "kind": "email", "to": ["a@example.com"], "enabled": false }),
    )
    .await;
    let names = |body: Value| -> Vec<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let all = app.get("/api/v1/channels").token(&app.read).send().await;
    all.assert_status(StatusCode::OK);
    let body = all.json();
    assert!(body["next_cursor"].is_null());
    assert_eq!(names(body), ["Ops webhook", "Mail"]);
    let email = app
        .get("/api/v1/channels?kind=email")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(names(email), ["Mail"]);
    let enabled = app
        .get("/api/v1/channels?enabled=true")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(names(enabled), ["Ops webhook"]);
}

#[tokio::test]
async fn delete_removes_the_channel() {
    let app = TestApp::new().await;
    let channel = create(&app, &webhook()).await;
    let uri = format!("/api/v1/channels/{}", channel["id"].as_str().unwrap());
    app.delete(&uri)
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    app.get(&uri)
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
    app.delete(&uri)
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let (actions, text) = audit_text(&app).await;
    assert_eq!(actions, ["channel.delete", "channel.create"]);
    assert!(!text.contains("whsec_"), "{text}");
}

#[tokio::test]
async fn test_requires_the_engine() {
    let app = TestApp::new().await;
    let channel = create(&app, &webhook()).await;
    let response = app
        .post(&format!(
            "/api/v1/channels/{}/test",
            channel["id"].as_str().unwrap()
        ))
        .token(&app.admin)
        .send()
        .await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    response.problem("unavailable");
}

#[tokio::test]
async fn test_sends_a_message() {
    let app = TestApp::with_engine().await;
    let channel = create(&app, &webhook()).await;
    let response = app
        .post(&format!(
            "/api/v1/channels/{}/test",
            channel["id"].as_str().unwrap()
        ))
        .token(&app.admin)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let outcome = response.json();
    assert_eq!(outcome["outcome"], "delivered");
    assert_eq!(outcome["delivered"], true);
    assert_eq!(app.deps.notifier.sent_count(), 1);

    app.post("/api/v1/channels/0190a5b4-0000-7000-8000-000000000000/test")
        .token(&app.admin)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn enabling_a_channel_wakes_the_outbox() {
    use std::time::Duration;

    use blacklister_core::{
        domain::{NotificationData, NotificationId, NotificationPayload, TestMessage},
        engine::{EngineConfig, OutboxConfig},
        storage::{NewNotification, OutboxRepo},
    };

    // The dispatcher would not poll again within the test: only a wake-up delivers.
    let app = TestApp::with_engine_config(EngineConfig {
        outbox: OutboxConfig {
            poll_interval: Duration::from_hours(1),
            ..OutboxConfig::default()
        },
        ..EngineConfig::default()
    })
    .await;
    let mut body = webhook();
    body["enabled"] = json!(false);
    let channel = create(&app, &body).await;
    let id = id_of(&channel);
    let now = app.state.now();
    app.store()
        .enqueue_notification(NewNotification {
            id: NotificationId::generate(),
            channel_id: id,
            dedupe_key: "event:1".to_owned(),
            payload: NotificationPayload {
                timestamp: now,
                data: NotificationData::Test(TestMessage {
                    channel_id: id,
                    message: "hello".to_owned(),
                }),
            },
            suppressed: false,
            created_at: now,
        })
        .await
        .unwrap();
    // Waking the dispatcher while the channel is disabled delivers nothing (paused)...
    app.state.engine().unwrap().wake_outbox();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(app.deps.notifier.sent_count(), 0);

    // ...enabling it delivers right away.
    app.patch(&format!("/api/v1/channels/{id}"))
        .token(&app.admin)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .assert_status(StatusCode::OK);
    for _ in 0..200 {
        if app.deps.notifier.sent_count() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the notification was not delivered after enabling the channel");
}
