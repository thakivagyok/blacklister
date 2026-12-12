//! Tests of the event routes.

use axum::http::StatusCode;
use blacklister_core::{
    domain::ScanRunId,
    storage::Rbl,
    testkit::contract::{
        at, health_event, ip, leader, listing_event, scan_failed_event, write_events,
    },
};
use serde_json::Value;

use crate::api::tests::{TestApp, redact};

/// Two RBLs and five events:
///
/// | at  | type               | ip          | rbl |
/// |-----|--------------------|-------------|-----|
/// | 100 | listing.listed     | 203.0.113.1 | a   |
/// | 200 | listing.cleared    | 203.0.113.1 | a   |
/// | 300 | listing.listed     | 2001:db8::5 | b   |
/// | 400 | rbl.health_changed |             | a   |
/// | 500 | scan.failed        |             |     |
async fn fixture() -> (TestApp, Rbl, Rbl) {
    let app = TestApp::new().await;
    let a = app.seed_rbl("bl.example.org").await;
    let b = app.seed_rbl("dnsbl.example.net").await;
    let epoch = leader(app.store()).await;
    write_events(
        app.store(),
        epoch,
        vec![
            listing_event(None, &a, ip("203.0.113.1"), true, at(100)),
            listing_event(None, &a, ip("203.0.113.1"), false, at(200)),
            listing_event(None, &b, ip("2001:db8::5"), true, at(300)),
            health_event(&a, at(400)),
            scan_failed_event(ScanRunId::generate(), at(500)),
        ],
    )
    .await;
    (app, a, b)
}

/// `GET` with the read token; asserts `200` and returns the `occurred_at` of each item in
/// seconds after the test epoch.
async fn times(app: &TestApp, uri: &str) -> Vec<i64> {
    let response = app.get(uri).token(&app.read).send().await;
    response.assert_status(StatusCode::OK);
    response.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            let occurred_at: jiff::Timestamp =
                event["occurred_at"].as_str().unwrap().parse().unwrap();
            occurred_at.as_second() - at(0).as_second()
        })
        .collect()
}

#[tokio::test]
async fn events_are_listed_newest_first() {
    let (app, a, _) = fixture().await;
    let response = app.get("/api/v1/events").token(&app.read).send().await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["next_cursor"], Value::Null);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(items[0]["type"], "scan.failed");
    assert_eq!(items[0]["source"], "scan");
    assert_eq!(items[1]["type"], "rbl.health_changed");
    assert_eq!(items[1]["rbl_id"], a.id.to_string());
    assert_eq!(items[1]["ip"], Value::Null);
    insta::assert_json_snapshot!(redact(items[2].clone(), &["id", "event_id", "rbl_id"]));
}

#[tokio::test]
async fn events_filter() {
    let (app, a, b) = fixture().await;
    assert_eq!(
        times(&app, "/api/v1/events?type=listing.listed").await,
        [300, 100]
    );
    assert_eq!(times(&app, "/api/v1/events?type=scan.failed").await, [500]);
    assert_eq!(
        times(&app, "/api/v1/events?ip=::ffff:203.0.113.1").await,
        [200, 100]
    );
    assert_eq!(
        times(&app, &format!("/api/v1/events?rbl={}", a.id)).await,
        [400, 200, 100]
    );
    assert_eq!(
        times(&app, &format!("/api/v1/events?rbl={}", b.id)).await,
        [300]
    );
    // `since` is inclusive, `until` exclusive.
    assert_eq!(
        times(
            &app,
            &format!("/api/v1/events?since={}&until={}", at(200), at(400))
        )
        .await,
        [300, 200]
    );
    assert_eq!(
        times(
            &app,
            &format!("/api/v1/events?type=listing.cleared&since={}", at(300))
        )
        .await,
        Vec::<i64>::new()
    );
}

#[tokio::test]
async fn events_paginate_with_link_headers() {
    let (app, ..) = fixture().await;
    let response = app
        .get("/api/v1/events?limit=3&type=listing.listed")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.header("link"), None);

    let response = app
        .get("/api/v1/events?limit=3")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 3);
    assert!(body["next_cursor"].is_string());
    let link = response.header("link").unwrap();
    assert!(
        link.starts_with("</api/v1/events?limit=3&cursor="),
        "{link}"
    );
    assert!(link.ends_with(">; rel=\"next\""));
    let next = link.trim_start_matches('<').split('>').next().unwrap();
    assert_eq!(times(&app, next).await, [200, 100]);

    let response = app.get(next).token(&app.read).send().await;
    assert_eq!(response.json()["next_cursor"], Value::Null);
    assert_eq!(response.header("link"), None);
}

#[tokio::test]
async fn event_filters_are_validated() {
    let app = TestApp::new().await;
    for (query, parameter) in [
        ("type=listing.flapped", "type"),
        ("ip=nonsense", "ip"),
        ("rbl=42", "rbl"),
        ("since=last-week", "since"),
        ("until=2026-13-01T00:00:00Z", "until"),
        ("limit=501", "limit"),
    ] {
        let response = app
            .get(&format!("/api/v1/events?{query}"))
            .token(&app.read)
            .send()
            .await;
        response.assert_status(StatusCode::BAD_REQUEST);
        let problem = response.problem("bad-request");
        assert_eq!(problem["errors"][0]["parameter"], parameter, "{problem}");
    }

    let response = app
        .get(&format!(
            "/api/v1/events?since={}&until={}",
            at(200),
            at(100)
        ))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let problem = response.problem("validation-failed");
    assert_eq!(problem["errors"][0]["parameter"], "until");

    // An empty window is not an error.
    let response = app
        .get(&format!(
            "/api/v1/events?since={}&until={}",
            at(100),
            at(100)
        ))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
}

#[tokio::test]
async fn events_require_a_token() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/events").send().await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    response.problem("unauthorized");
}
