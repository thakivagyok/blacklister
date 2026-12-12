//! Tests of the RBL routes.

use std::num::{NonZeroU8, NonZeroU32};

use axum::http::StatusCode;
use blacklister_core::{
    domain::{DnsOutcome, Probe, ProbeKind, RblDefinition, RblHealthStatus, Severity},
    storage::{
        AuditFilter, AuditRepo, NewRbl, PageRequest, ProbeRecord, RblHealthUpdate, RblRepo,
        RblSource,
    },
};
use jiff::SignedDuration;
use serde_json::{Value, json};

use crate::api::{
    state::{ApiConfig, RblDefaults},
    tests::{TestApp, redact},
};

async fn create(app: &TestApp, body: &Value) -> Value {
    let response = app
        .post("/api/v1/rbls")
        .token(&app.admin)
        .json(body)
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    response.json()
}

async fn audit_actions(app: &TestApp) -> Vec<(String, Option<Value>)> {
    app.store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|entry| (entry.action, entry.diff))
        .collect()
}

#[tokio::test]
async fn create_get_and_audit() {
    let app = TestApp::new().await;
    let response = app
        .post("/api/v1/rbls")
        .token(&app.admin)
        .json(&json!({
            "zone": "BL.Example.org.",
            "name": "Example",
            "families": ["ipv4", "ipv6"],
            "listed_codes": {
                "127.0.0.2": { "meaning": "spam source", "severity": "high" },
                "127.0.0.0/24": { "meaning": "other", "severity": "low" }
            },
            "ignored_codes": ["127.0.1.1"],
            "confirm_cleared": 3,
            "health_overrides": { "skip_wildcard": true }
        }))
        .send()
        .await;
    response.assert_status(StatusCode::CREATED);
    let rbl = response.json();
    let id = rbl["id"].as_str().unwrap();
    assert_eq!(
        response.header("location"),
        Some(format!("/api/v1/rbls/{id}").as_str())
    );
    insta::assert_json_snapshot!(redact(rbl.clone(), &["id", "created_at", "updated_at"]));

    let fetched = app
        .get(&format!("/api/v1/rbls/{id}"))
        .token(&app.read)
        .send()
        .await;
    fetched.assert_status(StatusCode::OK);
    assert_eq!(fetched.json(), rbl);

    let audit = audit_actions(&app).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].0, "rbl.create");
    assert_eq!(audit[0].1.as_ref().unwrap()["after"], rbl);
}

#[tokio::test]
async fn defaults_make_a_simple_zone() {
    let app = TestApp::new().await;
    let rbl = create(
        &app,
        &json!({ "zone": "dnsbl.example.net", "name": "Simple" }),
    )
    .await;
    assert_eq!(rbl["families"], json!(["ipv4"]));
    assert_eq!(
        rbl["listed_codes"],
        json!({ "127.0.0.0/8": { "meaning": "listed", "severity": "medium" } })
    );
    assert_eq!(rbl["error_codes"]["127.255.255.0/24"]["reason"], "other");
    assert_eq!(rbl["confirm_listed"], 1);
    assert_eq!(rbl["confirm_cleared"], 2);
    assert_eq!(rbl["enabled"], true);
    assert_eq!(rbl["source"], "custom");
    assert_eq!(rbl["health"], "unknown");
}

#[tokio::test]
async fn mutations_require_admin() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    for token in [&app.read, &app.write] {
        app.post("/api/v1/rbls")
            .token(token)
            .json(&json!({ "zone": "x.example.org", "name": "X" }))
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.patch(&format!("/api/v1/rbls/{}", rbl.id))
            .token(token)
            .json(&json!({ "enabled": false }))
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.delete(&format!("/api/v1/rbls/{}", rbl.id))
            .token(token)
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post(&format!("/api/v1/rbls/{}/test", rbl.id))
            .token(token)
            .json(&json!({}))
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    for uri in [
        "/api/v1/rbls".to_owned(),
        format!("/api/v1/rbls/{}", rbl.id),
        format!("/api/v1/rbls/{}/health", rbl.id),
    ] {
        app.get(&uri)
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn invalid_definitions_point_at_the_field() {
    let app = TestApp::new().await;
    let cases = [
        (json!({ "zone": "nodots", "name": "X" }), "/zone"),
        (json!({ "zone": "a.example.org", "name": "  " }), "/name"),
        (
            json!({ "zone": "a.example.org", "name": "X", "families": [] }),
            "/families",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X",
                    "listed_codes": { "8.8.8.8": { "meaning": "m", "severity": "low" } } }),
            "/listed_codes/8.8.8.8",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X", "listed_codes": {} }),
            "/listed_codes",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X",
                    "error_codes": { "127.255.255.0/24": { "meaning": "", "reason": "other" } } }),
            "/error_codes/127.255.255.0~124/meaning",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X", "ignored_codes": ["127.0.0.0/8"] }),
            "/ignored_codes",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X", "ignored_codes": ["nope"] }),
            "/ignored_codes/0",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X", "confirm_listed": 0 }),
            "/confirm_listed",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X", "max_qps": 100_000 }),
            "/max_qps",
        ),
        (
            json!({ "zone": "a.example.org", "name": "X",
                    "health_overrides": { "extra_positive_codes": ["10.0.0.1"] } }),
            "/health_overrides/extra_positive_codes/0",
        ),
    ];
    for (body, pointer) in cases {
        let response = app
            .post("/api/v1/rbls")
            .token(&app.admin)
            .json(&body)
            .send()
            .await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let problem = response.problem("validation-failed");
        assert_eq!(problem["errors"][0]["pointer"], pointer, "{body}");
    }
    // Unknown fields and unknown severities are rejected by the schema.
    for body in [
        json!({ "zone": "a.example.org", "name": "X", "colour": "red" }),
        json!({ "zone": "a.example.org", "name": "X",
                "listed_codes": { "127.0.0.2": { "meaning": "m", "severity": "huge" } } }),
    ] {
        app.post("/api/v1/rbls")
            .token(&app.admin)
            .json(&body)
            .send()
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(audit_actions(&app).await, []);
}

#[tokio::test]
async fn duplicate_zones_conflict() {
    let app = TestApp::new().await;
    create(&app, &json!({ "zone": "bl.example.org", "name": "A" })).await;
    let response = app
        .post("/api/v1/rbls")
        .token(&app.admin)
        .json(&json!({ "zone": "BL.EXAMPLE.ORG.", "name": "B" }))
        .send()
        .await;
    response.assert_status(StatusCode::CONFLICT);
    response.problem("conflict");
}

#[tokio::test]
async fn listing_filters_by_source_and_enabled() {
    let app = TestApp::new().await;
    app.seed_rbl("b.example.org").await;
    create(
        &app,
        &json!({ "zone": "c.example.org", "name": "C", "enabled": false }),
    )
    .await;
    app.store()
        .create_rbl(
            NewRbl {
                definition: RblDefinition::simple(
                    "a.example.org".parse().unwrap(),
                    "A",
                    Severity::High,
                ),
                enabled: true,
                source: RblSource::Builtin,
            },
            app.state.now(),
        )
        .await
        .unwrap();

    let zones = |body: &Value| -> Vec<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rbl| rbl["zone"].as_str().unwrap().to_owned())
            .collect()
    };
    let all = app.get("/api/v1/rbls").token(&app.read).send().await;
    all.assert_status(StatusCode::OK);
    let body = all.json();
    assert_eq!(
        zones(&body),
        ["a.example.org", "b.example.org", "c.example.org"]
    );
    assert!(body["next_cursor"].is_null());

    let builtin = app
        .get("/api/v1/rbls?source=builtin")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(zones(&builtin), ["a.example.org"]);
    let disabled = app
        .get("/api/v1/rbls?enabled=false")
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(zones(&disabled), ["c.example.org"]);
    app.get("/api/v1/rbls?source=nope")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_default_refusal_range_is_always_merged() {
    let app = TestApp::new().await;
    let rbl = create(
        &app,
        &json!({
            "zone": "bl.example.org",
            "name": "Example",
            "error_codes": { "127.0.0.255": { "meaning": "quota exceeded", "reason": "rate_limited" } },
        }),
    )
    .await;
    let codes = &rbl["error_codes"];
    assert_eq!(codes["127.0.0.255"]["reason"], "rate_limited");
    assert_eq!(codes["127.255.255.0/24"]["reason"], "other");

    // Replacing the table, even with an empty one, keeps the refusal range...
    let uri = format!("/api/v1/rbls/{}", rbl["id"].as_str().unwrap());
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "error_codes": {} }))
        .send()
        .await;
    updated.assert_status(StatusCode::OK);
    let codes = updated.json()["error_codes"].clone();
    assert_eq!(codes.as_object().unwrap().len(), 1, "{codes}");
    assert_eq!(codes["127.255.255.0/24"]["reason"], "other");

    // ...and an explicit entry for it only changes its meaning.
    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "error_codes": {
            "127.255.255.0/24": { "meaning": "refused by policy", "reason": "public_resolver" },
        } }))
        .send()
        .await
        .json();
    assert_eq!(
        updated["error_codes"]["127.255.255.0/24"]["meaning"],
        "refused by policy"
    );
}

#[tokio::test]
async fn patch_updates_and_resets_health_only_for_definition_changes() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    app.seed_rbl("other.example.org").await;
    app.store()
        .set_rbl_health(RblHealthUpdate {
            rbl_id: rbl.id,
            status: RblHealthStatus::Up,
            reason: None,
            checked_at: app.state.now(),
        })
        .await
        .unwrap();
    let uri = format!("/api/v1/rbls/{}", rbl.id);

    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "enabled": false }))
        .send()
        .await;
    updated.assert_status(StatusCode::OK);
    let updated = updated.json();
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["health"], "up");

    let updated = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "name": "Renamed", "max_qps": 5, "families": ["ipv6"] }))
        .send()
        .await
        .json();
    assert_eq!(updated["name"], "Renamed");
    assert_eq!(updated["max_qps"], 5);
    assert_eq!(updated["families"], json!(["ipv6"]));
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["health"], "unknown");

    let audit = audit_actions(&app).await;
    assert_eq!(audit[0].0, "rbl.update");
    let diff = audit[0].1.as_ref().unwrap();
    assert_eq!(diff["before"]["name"], "bl.example.org");
    assert_eq!(diff["after"]["name"], "Renamed");

    app.patch(&uri)
        .token(&app.admin)
        .json(&json!({ "zone": "Other.example.org" }))
        .send()
        .await
        .assert_status(StatusCode::CONFLICT);
    let response = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "listed_codes": { "1.2.3.4": { "meaning": "x", "severity": "low" } } }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.problem("validation-failed")["errors"][0]["pointer"],
        "/listed_codes/1.2.3.4"
    );
    app.patch("/api/v1/rbls/0190a5b4-0000-7000-8000-000000000000")
        .token(&app.admin)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_removes_the_rbl() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let uri = format!("/api/v1/rbls/{}", rbl.id);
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
    let audit = audit_actions(&app).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].0, "rbl.delete");
    assert_eq!(
        audit[0].1.as_ref().unwrap()["before"]["zone"],
        "bl.example.org"
    );
}

#[tokio::test]
async fn builtin_rbls_cannot_be_deleted() {
    let app = TestApp::new().await;
    let rbl = app
        .store()
        .create_rbl(
            NewRbl {
                definition: RblDefinition::simple(
                    "zen.example.org".parse().unwrap(),
                    "Zen",
                    Severity::High,
                ),
                enabled: true,
                source: RblSource::Builtin,
            },
            app.state.now(),
        )
        .await
        .unwrap();
    let uri = format!("/api/v1/rbls/{}", rbl.id);
    let problem = app
        .delete(&uri)
        .token(&app.admin)
        .send()
        .await
        .problem("builtin-rbl");
    assert_eq!(problem["status"], 409);
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("disable it instead")
    );
    app.get(&uri)
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(audit_actions(&app).await.len(), 0);

    // Disabling is the way out.
    let disabled = app
        .patch(&uri)
        .token(&app.admin)
        .json(&json!({ "enabled": false }))
        .send()
        .await;
    disabled.assert_status(StatusCode::OK);
    assert_eq!(disabled.json()["enabled"], false);
}

#[tokio::test]
async fn health_shows_stored_state_and_recent_probes() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let now = app.state.now();
    let earlier = now - SignedDuration::from_mins(5);
    app.store()
        .record_probes(vec![
            ProbeRecord {
                rbl_id: rbl.id,
                probe: Probe {
                    kind: ProbeKind::PositiveV4,
                    ip: "127.0.0.2".parse().unwrap(),
                },
                outcome: DnsOutcome::answers(["127.0.0.2".parse().unwrap()]),
                passed: true,
                detail: None,
                duration_ms: 12,
                at: earlier,
            },
            ProbeRecord {
                rbl_id: rbl.id,
                probe: Probe {
                    kind: ProbeKind::NegativeV4,
                    ip: "127.0.0.1".parse().unwrap(),
                },
                outcome: DnsOutcome::answers(["127.0.0.2".parse().unwrap()]),
                passed: false,
                detail: Some("wildcard".to_owned()),
                duration_ms: 8,
                at: now,
            },
        ])
        .await
        .unwrap();
    app.store()
        .set_rbl_health(RblHealthUpdate {
            rbl_id: rbl.id,
            status: RblHealthStatus::Down,
            reason: Some("negative test point listed".to_owned()),
            checked_at: now,
        })
        .await
        .unwrap();

    let response = app
        .get(&format!("/api/v1/rbls/{}/health", rbl.id))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let health = response.json();
    assert_eq!(health["rbl"]["zone"], "bl.example.org");
    assert_eq!(health["status"], "down");
    assert_eq!(health["reason"], "negative test point listed");
    assert!(health["checked_at"].is_string());
    let probes = health["recent_probes"].as_array().unwrap();
    assert_eq!(probes.len(), 2);
    assert_eq!(probes[0]["kind"], "negative_v4");
    assert_eq!(probes[0]["passed"], false);
    assert_eq!(probes[0]["outcome"]["result"], "answers");
    assert_eq!(probes[1]["kind"], "positive_v4");

    app.get("/api/v1/rbls/0190a5b4-0000-7000-8000-000000000000/health")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_requires_the_engine() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let uri = format!("/api/v1/rbls/{}/test", rbl.id);
    let response = app
        .post(&uri)
        .token(&app.admin)
        .json(&json!({ "ip": "198.51.100.7" }))
        .send()
        .await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    response.problem("unavailable");

    let response = app
        .post(&uri)
        .token(&app.admin)
        .json(&json!({ "ip": "not-an-ip" }))
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.problem("validation-failed")["errors"][0]["pointer"],
        "/ip"
    );
}

#[tokio::test]
async fn test_probes_the_zone() {
    let app = TestApp::with_engine().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    app.deps.resolver.healthy_zone(&rbl.definition);
    let response = app
        .post(&format!("/api/v1/rbls/{}/test", rbl.id))
        .token(&app.admin)
        .json(&json!({ "ip": "198.51.100.7" }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let report = response.json();
    assert_eq!(report["rbl"]["zone"], "bl.example.org");
    assert_eq!(report["status"], "up");
    assert_ne!(report["probes"], json!([]));
    assert_eq!(report["check"]["observation"]["status"], "not_listed");
    // The stored health is untouched.
    let stored = app.store().get_rbl(rbl.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Unknown);

    app.post("/api/v1/rbls/0190a5b4-0000-7000-8000-000000000000/test")
        .token(&app.admin)
        .json(&json!({}))
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn omitted_limits_take_the_configured_defaults() {
    let app = TestApp::with_config(ApiConfig {
        rbl_defaults: RblDefaults {
            confirm_listed: NonZeroU8::new(2).unwrap(),
            max_qps: NonZeroU32::new(7).unwrap(),
            ..RblDefaults::default()
        },
        ..ApiConfig::default()
    })
    .await;
    let rbl = create(
        &app,
        &json!({ "zone": "a.example.org", "name": "A", "confirm_listed": 3 }),
    )
    .await;
    assert_eq!(rbl["confirm_listed"], 3);
    assert_eq!(rbl["confirm_cleared"], 2);
    assert_eq!(rbl["max_qps"], 7);
    assert_eq!(rbl["max_concurrency"], 8);
}
