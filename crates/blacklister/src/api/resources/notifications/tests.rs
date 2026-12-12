//! Tests of the notification routes.

use std::time::Duration;

use axum::http::StatusCode;
use blacklister_core::{
    domain::{
        ChannelId, NotificationData, NotificationFilter, NotificationId, NotificationPayload,
        TestMessage,
    },
    storage::{
        AttemptRecord, AuditFilter, AuditRepo, ChannelConfig, ChannelRepo, LEADER_LEASE, LeaseRepo,
        MarkOutcome, NewChannel, NewNotification, OutboxRepo, PageRequest, PausedKinds,
    },
};
use serde_json::json;

use crate::api::tests::{TestApp, redact};

async fn seed_channel(app: &TestApp, name: &str) -> ChannelId {
    let id = ChannelId::generate();
    app.store()
        .create_channel(
            NewChannel {
                id,
                name: name.to_owned(),
                config: ChannelConfig::Email {
                    to: vec!["ops@example.com".to_owned()],
                    subject_prefix: None,
                },
                secret: None,
                filter: NotificationFilter::default(),
                digest: true,
                enabled: true,
            },
            app.state.now(),
        )
        .await
        .unwrap();
    id
}

async fn enqueue(app: &TestApp, channel_id: ChannelId, key: &str) -> NotificationId {
    let id = NotificationId::generate();
    let now = app.state.now();
    let inserted = app
        .store()
        .enqueue_notification(NewNotification {
            id,
            channel_id,
            dedupe_key: key.to_owned(),
            payload: NotificationPayload {
                timestamp: now,
                data: NotificationData::Test(TestMessage {
                    channel_id,
                    message: "hello".to_owned(),
                }),
            },
            suppressed: false,
            created_at: now,
        })
        .await
        .unwrap();
    assert!(inserted);
    id
}

/// Claims every due notification and marks it dead after one failed attempt.
async fn kill_due(app: &TestApp) {
    let now = app.state.now();
    let lease = app
        .store()
        .try_acquire_lease(LEADER_LEASE, "test", now, Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap();
    let claimed = app
        .store()
        .claim_notifications(
            lease.epoch,
            100,
            now,
            Duration::from_secs(30),
            PausedKinds::NONE,
        )
        .await
        .unwrap();
    for notification in claimed {
        let recorded = app
            .store()
            .mark_dead(
                lease.epoch,
                notification.claim(),
                AttemptRecord {
                    started_at: now,
                    duration: Duration::from_millis(120),
                    http_status: Some(410),
                    error: Some("410 Gone".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(recorded, MarkOutcome::Recorded);
    }
}

#[tokio::test]
async fn listing_filters_and_paginates() {
    let app = TestApp::new().await;
    let a = seed_channel(&app, "A").await;
    let b = seed_channel(&app, "B").await;
    let dead = enqueue(&app, a, "event:1").await;
    kill_due(&app).await;
    enqueue(&app, a, "event:2").await;
    enqueue(&app, a, "event:3").await;
    enqueue(&app, b, "event:4").await;

    let first = app
        .get(&format!("/api/v1/notifications?channel_id={a}&limit=2"))
        .token(&app.read)
        .send()
        .await;
    first.assert_status(StatusCode::OK);
    let body = first.json();
    let keys: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["dedupe_key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["event:3", "event:2"]);
    let cursor = body["next_cursor"].as_str().unwrap();
    assert!(first.header("link").unwrap().contains("cursor="));
    let second = app
        .get(&format!(
            "/api/v1/notifications?channel_id={a}&limit=2&cursor={cursor}"
        ))
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(second["items"][0]["id"], dead.to_string());
    assert!(second["next_cursor"].is_null());

    let dead_only = app
        .get("/api/v1/notifications?status=dead")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(dead_only["items"].as_array().unwrap().len(), 1);
    assert_eq!(dead_only["items"][0]["status"], "dead");
    assert_eq!(dead_only["items"][0]["type"], "test");
    assert_eq!(dead_only["items"][0]["last_http_status"], 410);
    assert!(dead_only["items"][0].get("payload").is_none());

    let all = app
        .get("/api/v1/notifications")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(all["items"].as_array().unwrap().len(), 4);

    for query in ["status=lost", "channel_id=nope"] {
        app.get(&format!("/api/v1/notifications?{query}"))
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn detail_includes_payload_and_attempts() {
    let app = TestApp::new().await;
    let channel = seed_channel(&app, "A").await;
    let id = enqueue(&app, channel, "event:1").await;
    kill_due(&app).await;

    let response = app
        .get(&format!("/api/v1/notifications/{id}"))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let detail = response.json();
    assert_eq!(detail["channel_id"], channel.to_string());
    assert_eq!(detail["payload"]["data"]["channel_id"], channel.to_string());
    insta::assert_json_snapshot!(redact(
        detail,
        &[
            "id",
            "channel_id",
            "created_at",
            "next_attempt_at",
            "started_at",
            "timestamp",
            "locked_until",
        ]
    ));

    app.get("/api/v1/notifications/0190a5b4-0000-7000-8000-000000000000")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
    app.get("/api/v1/notifications/nope")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn retry_revives_dead_notifications_only() {
    let app = TestApp::new().await;
    let channel = seed_channel(&app, "A").await;
    let id = enqueue(&app, channel, "event:1").await;
    let uri = format!("/api/v1/notifications/{id}/retry");

    // Pending rows cannot be retried.
    let response = app.post(&uri).token(&app.write).send().await;
    response.assert_status(StatusCode::CONFLICT);
    assert!(
        response.problem("conflict")["detail"]
            .as_str()
            .unwrap()
            .contains("pending")
    );

    kill_due(&app).await;
    app.post(&uri)
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let response = app.post(&uri).token(&app.write).send().await;
    response.assert_status(StatusCode::OK);
    let revived = response.json();
    assert_eq!(revived["status"], "pending");
    assert_eq!(revived["attempts"], 0);
    assert!(revived["last_error"].is_null());
    assert!(revived["last_http_status"].is_null());

    // Once revived it is no longer dead.
    app.post(&uri)
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::CONFLICT);
    app.post("/api/v1/notifications/0190a5b4-0000-7000-8000-000000000000/retry")
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items.len(), 1);
    let entry = &audit.items[0];
    assert_eq!(entry.action, "notification.retry");
    assert_eq!(entry.resource, "notification");
    assert_eq!(entry.resource_id.as_deref(), Some(id.to_string().as_str()));
    let diff = entry.diff.as_ref().unwrap();
    assert_eq!(diff["before"]["status"], "dead");
    assert_eq!(diff["after"]["status"], json!("pending"));
}

#[tokio::test]
async fn discard_deletes_dead_notifications_only() {
    let app = TestApp::new().await;
    let channel = seed_channel(&app, "A").await;
    let id = enqueue(&app, channel, "event:1").await;
    let uri = format!("/api/v1/notifications/{id}");

    // Pending rows cannot be discarded.
    let response = app.delete(&uri).token(&app.write).send().await;
    response.assert_status(StatusCode::CONFLICT);
    assert!(
        response.problem("conflict")["detail"]
            .as_str()
            .unwrap()
            .contains("only dead notifications can be discarded; this one is pending")
    );

    kill_due(&app).await;
    app.delete(&uri)
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN);
    app.delete(&uri)
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    app.get(&uri)
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
    app.delete(&uri)
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
    assert_eq!(
        app.store()
            .outbox_counts(PausedKinds::NONE)
            .await
            .unwrap()
            .dead,
        0
    );

    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items.len(), 1);
    let entry = &audit.items[0];
    assert_eq!(entry.action, "notification.discard");
    assert_eq!(entry.resource, "notification");
    assert_eq!(entry.resource_id.as_deref(), Some(id.to_string().as_str()));
    let diff = entry.diff.as_ref().unwrap();
    assert_eq!(diff["before"]["status"], "dead");
    assert_eq!(diff["before"]["attempts"], 1);
}
