//! Tests of the scan routes.

use std::{pin::pin, time::Duration};

use axum::http::StatusCode;
use blacklister_core::{
    domain::{
        RblId, RblRef, ScanCounters, ScanRunId, ScanStatus as DomainScanStatus,
        ScanTrigger as DomainScanTrigger,
    },
    engine::ScanStreamEvent,
    storage::{
        AuditFilter, AuditRepo, FinalizeRun, LeaseEpoch, NewScanRun, PageRequest, ScanRepo,
        ScanRun, ScanScope,
    },
    testkit::contract::{acquire_leader, ip, listing_event, scan_failed_event, write_events},
};
use futures::StreamExt as _;
use jiff::SignedDuration;
use serde_json::{Value, json};
use tokio::{sync::broadcast, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{live_events, throttle_progress};
use crate::api::tests::{TestApp, redact};

async fn epoch(app: &TestApp) -> LeaseEpoch {
    acquire_leader(app.store(), "test-leader", app.state.now()).await
}

/// Starts a run `offset` seconds after the fake start time and, unless `status` is
/// `Running`, finalizes it one minute later.
async fn seed_run(
    app: &TestApp,
    epoch: LeaseEpoch,
    trigger: DomainScanTrigger,
    status: DomainScanStatus,
    offset: i64,
) -> ScanRun {
    let started_at = app.state.now() + SignedDuration::from_secs(offset);
    let run = app
        .store()
        .start_run(
            epoch,
            NewScanRun {
                trigger,
                notify: true,
                requested_by: Some("writer".to_owned()),
                scope: ScanScope::default(),
            },
            started_at,
        )
        .await
        .unwrap();
    if status == DomainScanStatus::Running {
        return run;
    }
    app.store()
        .finalize_run(
            epoch,
            run.id,
            FinalizeRun {
                status,
                counters: ScanCounters {
                    ips_total: 2,
                    checks_total: 4,
                    checks_done: 4,
                    listed: 1,
                    not_listed: 3,
                    transitions: 1,
                    ..ScanCounters::default()
                },
                error: None,
                finished_at: started_at + SignedDuration::from_mins(1),
                events: Vec::new(),
                notifications: Vec::new(),
            },
        )
        .await
        .unwrap()
}

fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn list_filter_and_paginate() {
    let app = TestApp::new().await;
    let epoch = epoch(&app).await;
    let first = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Schedule,
        DomainScanStatus::Completed,
        0,
    )
    .await;
    let second = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Failed,
        100,
    )
    .await;
    let third = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Running,
        200,
    )
    .await;

    let all = app.get("/api/v1/scans").token(&app.read).send().await;
    all.assert_status(StatusCode::OK);
    assert_eq!(
        ids(&all.json()),
        [third.id, second.id, first.id].map(|id| id.to_string())
    );

    let running = app
        .get("/api/v1/scans?status=running")
        .token(&app.read)
        .send()
        .await;
    assert_eq!(ids(&running.json()), [third.id.to_string()]);

    let manual = app
        .get("/api/v1/scans?trigger=manual&limit=1")
        .token(&app.read)
        .send()
        .await;
    manual.assert_status(StatusCode::OK);
    let page = manual.json();
    assert_eq!(ids(&page), [third.id.to_string()]);
    let cursor = page["next_cursor"].as_str().unwrap();
    assert!(manual.header("link").unwrap().contains("trigger=manual"));
    let next = app
        .get(&format!(
            "/api/v1/scans?trigger=manual&limit=1&cursor={cursor}"
        ))
        .token(&app.read)
        .send()
        .await;
    let page = next.json();
    assert_eq!(ids(&page), [second.id.to_string()]);
    assert!(page["next_cursor"].is_null());

    app.get("/api/v1/scans?status=bogus")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .problem("bad-request");
}

#[tokio::test]
async fn get_one_run() {
    let app = TestApp::new().await;
    let epoch = epoch(&app).await;
    let run = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Completed,
        0,
    )
    .await;
    let response = app
        .get(&format!("/api/v1/scans/{}", run.id))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["id"], run.id.to_string());
    assert!(body.get("lease_epoch").is_none());
    insta::assert_json_snapshot!(redact(body, &["id", "started_at", "finished_at"]));

    app.get(&format!("/api/v1/scans/{}", ScanRunId::generate()))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .problem("not-found");
    let problem = app
        .get("/api/v1/scans/not-an-id")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .problem("bad-request");
    assert_eq!(problem["errors"][0]["parameter"], "id");
}

#[tokio::test]
async fn results_are_the_events_of_the_run() {
    let app = TestApp::new().await;
    let epoch = epoch(&app).await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let run = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Completed,
        0,
    )
    .await;
    let other = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Schedule,
        DomainScanStatus::Completed,
        100,
    )
    .await;
    let now = app.state.now();
    write_events(
        app.store(),
        epoch,
        vec![
            listing_event(Some(run.id), &rbl, ip("198.41.0.4"), true, now),
            listing_event(
                Some(run.id),
                &rbl,
                ip("198.41.0.5"),
                false,
                now + SignedDuration::from_secs(1),
            ),
            scan_failed_event(other.id, now),
        ],
    )
    .await;

    let response = app
        .get(&format!("/api/v1/scans/{}/results", run.id))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let page = response.json();
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|item| item["scan_id"] == run.id.to_string())
    );
    assert_eq!(items[0]["type"], "listing.cleared");
    assert_eq!(items[1]["type"], "listing.listed");
    assert_eq!(items[1]["ip"], "198.41.0.4");

    let filtered = app
        .get(&format!(
            "/api/v1/scans/{}/results?ip=198.41.0.4&rbl_id={}",
            run.id, rbl.id
        ))
        .token(&app.read)
        .send()
        .await
        .json();
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);

    let paged = app
        .get(&format!("/api/v1/scans/{}/results?limit=1", run.id))
        .token(&app.read)
        .send()
        .await;
    assert!(paged.json()["next_cursor"].is_string());
    assert!(paged.header("link").is_some());

    app.get(&format!("/api/v1/scans/{}/results", ScanRunId::generate()))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .problem("not-found");
}

#[tokio::test]
async fn scopes_are_enforced() {
    let app = TestApp::new().await;
    let id = ScanRunId::generate();
    app.get("/api/v1/scans")
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED)
        .problem("unauthorized");
    let problem = app
        .post("/api/v1/scans")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN)
        .problem("forbidden");
    assert_eq!(problem["required_scope"], "write");
    app.post(&format!("/api/v1/scans/{id}/cancel"))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN)
        .problem("forbidden");
    app.get(&format!("/api/v1/scans/{id}/stream"))
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn triggering_needs_the_engine() {
    let app = TestApp::new().await;
    for request in [
        app.post("/api/v1/scans").token(&app.write),
        app.post("/api/v1/scans")
            .token(&app.write)
            .raw_body("application/json", "  "),
        app.post("/api/v1/scans")
            .token(&app.admin)
            .json(&json!({ "baseline": true })),
    ] {
        request
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE)
            .problem("unavailable");
    }
}

#[tokio::test]
async fn baseline_scans_need_admin() {
    let app = TestApp::new().await;
    let problem = app
        .post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({ "baseline": true }))
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN)
        .problem("forbidden");
    assert_eq!(problem["required_scope"], "admin");
    // An explicit `false` is an ordinary scan.
    app.post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({ "baseline": false }))
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn trigger_bodies_are_validated() {
    let app = TestApp::new().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let target = app.seed_target("198.41.0.0/24").await;

    let problem = app
        .post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({ "rbl_ids": [], "target_ids": [] }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY)
        .problem("validation-failed");
    let pointers: Vec<&str> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["pointer"].as_str().unwrap())
        .collect();
    assert_eq!(pointers, ["/rbl_ids", "/target_ids"]);

    let unknown = ScanRunId::generate().to_string();
    let problem = app
        .post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({
            "rbl_ids": [rbl.id, unknown],
            "target_ids": [unknown, target.id],
        }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY)
        .problem("validation-failed");
    assert_eq!(problem["errors"][0]["pointer"], "/rbl_ids/1");
    assert_eq!(problem["errors"][1]["pointer"], "/target_ids/0");

    app.post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({ "rbl_ids": [rbl.id], "target_ids": [target.id] }))
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);

    app.post("/api/v1/scans")
        .token(&app.write)
        .json(&json!({ "scope": "all" }))
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY)
        .problem("validation-failed");
    app.post("/api/v1/scans")
        .token(&app.write)
        .raw_body("text/plain", "scan please")
        .send()
        .await
        .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        .problem("unsupported-media-type");
    app.post("/api/v1/scans")
        .token(&app.write)
        .raw_body("application/json", "{")
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .problem("bad-request");
}

#[tokio::test]
async fn cancel_checks_the_run_before_the_engine() {
    let app = TestApp::new().await;
    let epoch = epoch(&app).await;
    app.post(&format!("/api/v1/scans/{}/cancel", ScanRunId::generate()))
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .problem("not-found");
    let done = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Completed,
        0,
    )
    .await;
    app.post(&format!("/api/v1/scans/{}/cancel", done.id))
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::CONFLICT)
        .problem("scan-not-running");
    let running = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Running,
        100,
    )
    .await;
    app.post(&format!("/api/v1/scans/{}/cancel", running.id))
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE)
        .problem("unavailable");
}

/// The `data` of every event of a buffered SSE body, with its event name.
fn sse_events(body: &str) -> Vec<(String, Value)> {
    let mut events = Vec::new();
    for block in body.split("\n\n").filter(|block| !block.trim().is_empty()) {
        let mut name = String::new();
        let mut data = String::new();
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event:") {
                value.trim().clone_into(&mut name);
            } else if let Some(value) = line.strip_prefix("data:") {
                data.push_str(value.trim());
            }
        }
        if !data.is_empty() {
            events.push((name, serde_json::from_str(&data).unwrap()));
        }
    }
    events
}

#[tokio::test]
async fn the_stream_of_a_finished_run_is_its_completion() {
    let app = TestApp::new().await;
    let epoch = epoch(&app).await;
    let run = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Cancelled,
        0,
    )
    .await;
    let response = app
        .get(&format!("/api/v1/scans/{}/stream", run.id))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.header("content-type"), Some("text/event-stream"));
    let events = sse_events(&response.text());
    assert_eq!(events.len(), 1, "{}", response.text());
    let (name, data) = &events[0];
    assert_eq!(name, "completed");
    assert_eq!(data["scan_id"], run.id.to_string());
    assert_eq!(data["status"], "cancelled");
    assert_eq!(data["counters"]["checks_done"], 4);

    app.get(&format!("/api/v1/scans/{}/stream", ScanRunId::generate()))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .problem("not-found");
    let running = seed_run(
        &app,
        epoch,
        DomainScanTrigger::Manual,
        DomainScanStatus::Running,
        100,
    )
    .await;
    app.get(&format!("/api/v1/scans/{}/stream", running.id))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE)
        .problem("unavailable");
}

// ---------------------------------------------------------------------------------------------
// Progress throttling
// ---------------------------------------------------------------------------------------------

const INTERVAL: Duration = Duration::from_millis(500);

fn progress(scan_id: ScanRunId, done: u64) -> ScanStreamEvent {
    ScanStreamEvent::Progress {
        scan_id,
        counters: ScanCounters {
            checks_done: done,
            ..ScanCounters::default()
        },
    }
}

fn skipped(scan_id: ScanRunId) -> ScanStreamEvent {
    ScanStreamEvent::RblSkipped {
        scan_id,
        rbl: RblRef {
            id: RblId::generate(),
            zone: "bl.example.org".parse().unwrap(),
            name: "Example".to_owned(),
        },
        reason: "circuit breaker open".to_owned(),
    }
}

fn completed(scan_id: ScanRunId, done: u64) -> ScanStreamEvent {
    ScanStreamEvent::Completed {
        scan_id,
        status: DomainScanStatus::Completed,
        counters: ScanCounters {
            checks_done: done,
            ..ScanCounters::default()
        },
    }
}

#[tokio::test(start_paused = true)]
async fn progress_is_throttled_but_nothing_else_is_dropped() {
    let id = ScanRunId::generate();
    let (sender, receiver) = broadcast::channel(16);
    let mut stream = pin!(throttle_progress(receiver, INTERVAL));
    let start = Instant::now();

    sender.send(progress(id, 1)).unwrap();
    assert_eq!(stream.next().await, Some(progress(id, 1)));

    let skip = skipped(id);
    sender.send(progress(id, 2)).unwrap();
    sender.send(progress(id, 3)).unwrap();
    sender.send(skip.clone()).unwrap();
    // The skipped RBL is not held back by the throttled progress.
    assert_eq!(stream.next().await, Some(skip));
    assert_eq!(Instant::now(), start);
    // Progress 2 is dropped; the latest one arrives when the interval has passed.
    assert_eq!(stream.next().await, Some(progress(id, 3)));
    assert_eq!(Instant::now(), start + INTERVAL);

    // Within the next interval: held back, then flushed right before completion.
    sender.send(progress(id, 4)).unwrap();
    sender.send(completed(id, 4)).unwrap();
    assert_eq!(stream.next().await, Some(progress(id, 4)));
    assert_eq!(stream.next().await, Some(completed(id, 4)));
    assert_eq!(Instant::now(), start + INTERVAL);
    // The stream ends after completion even though the sender is alive.
    assert_eq!(stream.next().await, None);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn progress_after_a_quiet_interval_is_immediate() {
    let id = ScanRunId::generate();
    let (sender, receiver) = broadcast::channel(16);
    let mut stream = pin!(throttle_progress(receiver, INTERVAL));
    sender.send(progress(id, 1)).unwrap();
    assert_eq!(stream.next().await, Some(progress(id, 1)));
    tokio::time::sleep(INTERVAL * 2).await;
    let before = Instant::now();
    sender.send(progress(id, 2)).unwrap();
    assert_eq!(stream.next().await, Some(progress(id, 2)));
    assert_eq!(Instant::now(), before);
}

#[tokio::test(start_paused = true)]
async fn lagging_is_skipped_and_a_closed_channel_ends_the_stream() {
    let id = ScanRunId::generate();
    let (sender, receiver) = broadcast::channel(2);
    let mut stream = pin!(throttle_progress(receiver, INTERVAL));
    for _ in 0..3 {
        sender.send(skipped(id)).unwrap();
    }
    sender.send(progress(id, 7)).unwrap();
    // Two events were overwritten; the subscriber continues with the newest ones.
    assert!(matches!(
        stream.next().await,
        Some(ScanStreamEvent::RblSkipped { .. })
    ));
    assert_eq!(stream.next().await, Some(progress(id, 7)));

    sender.send(progress(id, 8)).unwrap();
    drop(sender);
    // The pending progress is flushed before the end.
    assert_eq!(stream.next().await, Some(progress(id, 8)));
    assert_eq!(stream.next().await, None);
}

#[tokio::test(start_paused = true)]
async fn a_live_stream_ends_when_shutdown_begins() {
    let id = ScanRunId::generate();
    let (sender, receiver) = broadcast::channel(16);
    let draining = CancellationToken::new();
    let mut stream = pin!(live_events(receiver, INTERVAL, draining.clone()));
    sender.send(skipped(id)).unwrap();
    assert!(matches!(
        stream.next().await,
        Some(ScanStreamEvent::RblSkipped { .. })
    ));
    // The scan is still running (the sender is alive), but the process is shutting down.
    draining.cancel();
    assert_eq!(stream.next().await, None);
    drop(sender);
}

#[test]
fn stream_events_have_snake_case_names_and_data() {
    let id = ScanRunId::generate();
    let (name, data) = super::ScanStreamData::from_engine(skipped(id));
    assert_eq!(name, "rbl_skipped");
    let data = serde_json::to_value(data).unwrap();
    assert_eq!(data["scan_id"], id.to_string());
    assert_eq!(data["rbl"]["zone"], "bl.example.org");
    assert_eq!(data["reason"], "circuit breaker open");
    let (name, data) = super::ScanStreamData::from_engine(progress(id, 3));
    assert_eq!(name, "progress");
    assert_eq!(
        serde_json::to_value(data).unwrap()["counters"]["checks_done"],
        3
    );
}

// ---------------------------------------------------------------------------------------------
// With the engine
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn trigger_answers_202_with_location_and_audits() {
    let app = TestApp::with_engine().await;
    app.seed_rbl("bl.example.org").await;
    app.seed_target("198.41.0.0/30").await;
    let response = app.post("/api/v1/scans").token(&app.write).send().await;
    response.assert_status(StatusCode::ACCEPTED);
    let run = response.json();
    let id = run["id"].as_str().unwrap();
    assert_eq!(
        response.header("location"),
        Some(format!("/api/v1/scans/{id}").as_str())
    );
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["requested_by"], "writer");
    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items[0].action, "scan.trigger");
    assert_eq!(audit.items[0].resource_id.as_deref(), Some(id));
}

#[tokio::test]
async fn an_admin_baseline_is_audited_as_such() {
    let app = TestApp::with_engine().await;
    app.seed_rbl("bl.example.org").await;
    app.seed_target("198.41.0.0/30").await;
    let response = app
        .post("/api/v1/scans")
        .token(&app.admin)
        .json(&json!({ "baseline": true }))
        .send()
        .await;
    response.assert_status(StatusCode::ACCEPTED);
    let run = response.json();
    assert_eq!(run["trigger"], "baseline");
    assert_eq!(run["notify"], false);
    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(audit.items[0].action, "scan.baseline");
    assert_eq!(audit.items[0].resource_id.as_deref(), run["id"].as_str());
}

#[tokio::test]
async fn a_second_trigger_conflicts_and_cancel_is_accepted() {
    let app = TestApp::with_engine().await;
    app.seed_rbl("bl.example.org").await;
    app.seed_target("198.41.0.0/24").await;
    let first = app.post("/api/v1/scans").token(&app.write).send().await;
    first.assert_status(StatusCode::ACCEPTED);
    let id = first.json()["id"].as_str().unwrap().to_owned();
    let problem = app
        .post("/api/v1/scans")
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::CONFLICT)
        .problem("scan-already-running");
    assert_eq!(problem["scan_id"], id);

    let cancelled = app
        .post(&format!("/api/v1/scans/{id}/cancel"))
        .token(&app.write)
        .send()
        .await;
    cancelled.assert_status(StatusCode::ACCEPTED);
    assert_eq!(cancelled.json()["id"], id);
    let audit = app
        .store()
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert!(
        audit
            .items
            .iter()
            .any(|entry| entry.action == "scan.cancel")
    );
}

#[tokio::test]
async fn a_live_stream_ends_with_completed() {
    let app = TestApp::with_engine().await;
    app.seed_rbl("bl.example.org").await;
    app.seed_target("198.41.0.0/30").await;
    let started = app.post("/api/v1/scans").token(&app.write).send().await;
    started.assert_status(StatusCode::ACCEPTED);
    let id = started.json()["id"].as_str().unwrap().to_owned();
    let response = app
        .get(&format!("/api/v1/scans/{id}/stream"))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let events = sse_events(&response.text());
    let (name, data) = events.last().unwrap();
    assert_eq!(name, "completed");
    assert_eq!(data["scan_id"], id);
    assert!(events.iter().all(|(name, _)| {
        ["progress", "transition", "rbl_skipped", "completed"].contains(&name.as_str())
    }));
}
