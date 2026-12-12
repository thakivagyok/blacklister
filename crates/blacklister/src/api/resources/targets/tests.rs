//! Tests of the target routes.

use axum::http::StatusCode;
use blacklister_core::storage::{AuditFilter, AuditRepo, PageRequest};
use serde_json::{Value, json};

use crate::api::{
    state::ApiConfig,
    tests::{TestApp, redact},
};

async fn create(app: &TestApp, body: &Value) -> Value {
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .json(body)
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    response.json()
}

#[tokio::test]
async fn create_get_and_audit() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .json(&json!({
            "cidr": "198.41.0.77/24",
            "labels": ["mail", "eu-1"],
            "description": "outbound relays"
        }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    let target = response.json();
    let id = target["id"].as_str().unwrap();
    assert_eq!(
        response.header("location"),
        Some(format!("/api/v1/targets/{id}").as_str())
    );
    insta::assert_json_snapshot!(redact(target.clone(), &["id", "created_at", "updated_at"]));

    let fetched = app
        .get(&format!("/api/v1/targets/{id}"))
        .token(&app.read)
        .send()
        .await;
    fetched.assert_status(StatusCode::OK);
    assert_eq!(fetched.json(), target);

    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items.len(), 1);
    assert_eq!(audit.items[0].action, "target.create");
    assert_eq!(audit.items[0].resource_id.as_deref(), Some(id));
    assert!(audit.items[0].actor_key_id.is_some());
}

#[tokio::test]
async fn single_addresses_and_mapped_addresses_are_canonical() {
    let app = TestApp::new().await;
    let target = create(&app, &json!({ "cidr": "::ffff:198.41.0.4" })).await;
    assert_eq!(target["cidr"], "198.41.0.4/32");
    assert_eq!(target["family"], "ipv4");
    assert_eq!(target["enabled"], true);
    let target = create(&app, &json!({ "cidr": "2606:4700::1", "enabled": false })).await;
    assert_eq!(target["cidr"], "2606:4700::1/128");
    assert_eq!(target["family"], "ipv6");
    assert_eq!(target["enabled"], false);
}

#[tokio::test]
async fn the_target_guard_rejects_non_global_space() {
    let app = TestApp::new().await;
    for cidr in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.0/24",
        "fc00::1",
    ] {
        let response = app
            .post("/api/v1/targets")
            .token(&app.write)
            .json(&json!({ "cidr": cidr }))
            .send()
            .await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let problem = response.problem("validation-failed");
        assert_eq!(problem["errors"][0]["pointer"], "/cidr", "{cidr}");
    }
}

#[tokio::test]
async fn private_targets_can_be_allowed_by_configuration() {
    let app = TestApp::with_config(ApiConfig {
        allow_private_targets: true,
        ..ApiConfig::default()
    })
    .await;
    create(&app, &json!({ "cidr": "10.1.2.0/24" })).await;
}

#[tokio::test]
async fn size_caps_and_syntax_are_validated() {
    let app = TestApp::new().await;
    for (cidr, needle) in [("198.41.0.0/16", "too large"), ("nonsense", "not an IP")] {
        let response = app
            .post("/api/v1/targets")
            .token(&app.write)
            .json(&json!({ "cidr": cidr }))
            .send()
            .await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let problem = response.problem("validation-failed");
        assert!(
            problem["errors"][0]["detail"]
                .as_str()
                .unwrap()
                .contains(needle),
            "{problem}"
        );
    }
    // Unknown fields are rejected.
    app.post("/api/v1/targets")
        .token(&app.write)
        .json(&json!({ "cidr": "198.41.0.1", "colour": "red" }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn duplicates_conflict() {
    let app = TestApp::new().await;
    create(&app, &json!({ "cidr": "198.41.0.0/24" })).await;
    let response = app
        .post("/api/v1/targets")
        .token(&app.write)
        .json(&json!({ "cidr": "198.41.0.9/24" }))
        .send()
        .await;
    response.assert_status(StatusCode::CONFLICT);
    response.problem("conflict");
}

#[tokio::test]
async fn listing_filters_and_paginates() {
    let app = TestApp::new().await;
    for (cidr, label) in [
        ("198.41.0.1", "web"),
        ("198.41.0.2", "mail"),
        ("198.41.0.3", "web"),
        ("198.41.0.4", "web"),
    ] {
        create(&app, &json!({ "cidr": cidr, "labels": [label] })).await;
    }
    let first = app
        .get("/api/v1/targets?label=web&limit=2")
        .token(&app.read)
        .send()
        .await;
    first.assert_status(StatusCode::OK);
    let body = first.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    let cursor = body["next_cursor"].as_str().unwrap();
    let link = first.header("link").unwrap();
    assert!(
        link.starts_with("</api/v1/targets?label=web&limit=2&cursor="),
        "{link}"
    );
    assert!(link.ends_with(">; rel=\"next\""));
    assert_eq!(first.header("cache-control"), Some("no-store"));

    let second = app
        .get(&format!(
            "/api/v1/targets?label=web&limit=2&cursor={cursor}"
        ))
        .token(&app.read)
        .send()
        .await;
    let body = second.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["cidr"], "198.41.0.4/32");
    assert!(body["next_cursor"].is_null());
    assert!(second.header("link").is_none());

    let contains = app
        .get("/api/v1/targets?contains_ip=198.41.0.2")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(contains["items"].as_array().unwrap().len(), 1);
    assert_eq!(contains["items"][0]["labels"], json!(["mail"]));

    app.get("/api/v1/targets?contains_ip=nope")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn patch_updates_and_clears_fields() {
    let app = TestApp::new().await;
    let target = create(
        &app,
        &json!({ "cidr": "198.41.0.1", "description": "x", "labels": ["a"] }),
    )
    .await;
    let other = create(&app, &json!({ "cidr": "198.41.0.2" })).await;
    let id = target["id"].as_str().unwrap();

    let response = app
        .patch(&format!("/api/v1/targets/{id}"))
        .token(&app.write)
        .json(&json!({ "description": null, "enabled": false }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let updated = response.json();
    assert!(updated["description"].is_null());
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["labels"], json!(["a"]));

    // Absent fields stay.
    let updated = app
        .patch(&format!("/api/v1/targets/{id}"))
        .token(&app.write)
        .json(&json!({ "labels": ["b", "c"] }))
        .send()
        .await
        .json();
    assert_eq!(updated["labels"], json!(["b", "c"]));
    assert_eq!(updated["enabled"], false);

    // Moving onto another target's block conflicts.
    app.patch(&format!("/api/v1/targets/{id}"))
        .token(&app.write)
        .json(&json!({ "cidr": other["cidr"] }))
        .send()
        .await
        .assert_status(StatusCode::CONFLICT);
    // The guard applies to updates too.
    app.patch(&format!("/api/v1/targets/{id}"))
        .token(&app.write)
        .json(&json!({ "cidr": "192.168.1.1" }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    app.patch("/api/v1/targets/0190a5b4-0000-7000-8000-000000000000")
        .token(&app.write)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_removes_the_target() {
    let app = TestApp::new().await;
    let target = create(&app, &json!({ "cidr": "198.41.0.1" })).await;
    let uri = format!("/api/v1/targets/{}", target["id"].as_str().unwrap());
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
    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items[0].action, "target.delete");
}

#[tokio::test]
async fn import_merges_and_reports_counts() {
    let app = TestApp::new().await;
    create(&app, &json!({ "cidr": "198.41.0.1" })).await;
    let response = app
        .post("/api/v1/targets/import")
        .token(&app.write)
        .json(&json!({ "targets": [
            { "cidr": "198.41.0.1" },
            { "cidr": "198.41.0.2", "labels": ["new"] },
            { "cidr": "198.41.0.2" },
            { "cidr": "2606:4700::/120" },
        ]}))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json(), json!({ "created": 2, "existing": 2 }));
}

#[tokio::test]
async fn import_validates_everything_before_writing() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/targets/import")
        .token(&app.write)
        .json(&json!({ "targets": [
            { "cidr": "198.41.0.1" },
            { "cidr": "10.0.0.1" },
            { "cidr": "198.41.0.3", "labels": [""] },
        ]}))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let problem = response.problem("validation-failed");
    let pointers: Vec<&str> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["pointer"].as_str().unwrap())
        .collect();
    assert_eq!(pointers, ["/targets/1/cidr", "/targets/2/labels/0"]);
    let listed = app
        .get("/api/v1/targets")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(listed["items"], json!([]));
}

#[tokio::test]
async fn import_accepts_bodies_above_the_default_limit() {
    let app = TestApp::new().await;
    // ~1.3 MiB: over the 1 MiB default, under the 10 MiB import limit.
    let padding = "x".repeat(1000);
    let targets: Vec<Value> = (0..1300)
        .map(|i| {
            json!({
                "cidr": format!("2606:4700:{:x}::1", i + 1),
                "description": padding,
            })
        })
        .collect();
    let response = app
        .post("/api/v1/targets/import")
        .token(&app.write)
        .json(&json!({ "targets": targets }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["created"], 1300);
}
