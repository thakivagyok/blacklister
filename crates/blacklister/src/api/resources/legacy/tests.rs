//! Tests of the legacy routes.

use std::{net::Ipv4Addr, time::Duration};

use axum::http::StatusCode;
use blacklister_core::{
    domain::{
        ListingStatus, NotListedReason, Observation, ObservationError, RblHealthStatus, RblId,
        RblRef, ScanTrigger,
    },
    engine::{IpCheck, RblCheck},
    storage::{RblHealthUpdate, RblRepo as _, ScanRepo},
    testkit::contract::{at, leader, new_scan_run},
};
use jiff::Timestamp;
use serde_json::json;

use super::{format_uptime, legacy_response};
use crate::api::{
    state::{ApiConfig, LegacyConfig},
    tests::{LEGACY_KEY, TestApp},
};

fn rbl_check(zone: &str, observation: Observation) -> RblCheck {
    RblCheck {
        rbl: RblRef {
            id: RblId::generate(),
            zone: zone.parse().unwrap(),
            name: zone.to_owned(),
        },
        observation,
        severity: None,
        meanings: Vec::new(),
        duration_ms: 12,
    }
}

fn not_listed() -> Observation {
    Observation::NotListed {
        reason: NotListedReason::NxDomain,
    }
}

fn ip_check(results: Vec<RblCheck>) -> IpCheck {
    IpCheck {
        ip: "198.41.0.4".parse().unwrap(),
        status: ListingStatus::Listed,
        results,
    }
}

#[test]
fn response_keeps_the_old_shape() {
    let check = ip_check(vec![
        rbl_check(
            "bl.example.org",
            Observation::Listed {
                codes: vec![Ipv4Addr::new(127, 0, 0, 2)],
                unknown_extra_codes: Vec::new(),
                txt: Some(vec!["see https://bl.example.org".to_owned()]),
            },
        ),
        rbl_check("clean.example.org", not_listed()),
        rbl_check(
            "slow.example.org",
            Observation::Error {
                error: ObservationError::Timeout,
            },
        ),
        rbl_check(
            "odd.example.org",
            Observation::Error {
                error: ObservationError::UnknownCode {
                    codes: vec![Ipv4Addr::new(127, 0, 0, 99)],
                },
            },
        ),
        rbl_check(
            "sick.example.org",
            Observation::Error {
                error: ObservationError::RblUnhealthy,
            },
        ),
    ]);
    let response = legacy_response(check, Timestamp::constant(1_800_000_000, 0)).unwrap();
    insta::assert_json_snapshot!(response);
}

#[test]
fn overall_status() {
    let now = Timestamp::UNIX_EPOCH;
    let clean = legacy_response(
        ip_check(vec![rbl_check("a.example.org", not_listed())]),
        now,
    );
    assert_eq!(
        serde_json::to_value(clean.unwrap()).unwrap()["overallStatus"],
        "not_listed"
    );
    let partial = legacy_response(
        ip_check(vec![
            rbl_check("a.example.org", not_listed()),
            rbl_check(
                "b.example.org",
                Observation::Error {
                    error: ObservationError::ServFail,
                },
            ),
        ]),
        now,
    );
    assert_eq!(
        serde_json::to_value(partial.unwrap()).unwrap()["overallStatus"],
        "partial_error"
    );
    let failed = legacy_response(
        ip_check(vec![rbl_check(
            "b.example.org",
            Observation::Error {
                error: ObservationError::ServFail,
            },
        )]),
        now,
    );
    assert!(failed.is_none());
}

#[test]
fn uptime_like_the_old_service() {
    assert_eq!(format_uptime(Duration::from_secs(7)), "7 second(s)");
    assert_eq!(
        format_uptime(Duration::from_secs(3_600 + 5)),
        "1 hour(s), 0 minute(s), 5 second(s)"
    );
    assert_eq!(
        format_uptime(Duration::from_secs(2 * 86_400 + 61)),
        "2 day(s), 0 hour(s), 1 minute(s), 1 second(s)"
    );
}

#[tokio::test]
async fn status_page_is_public_and_deprecated() {
    let app = TestApp::new().await;
    let epoch = leader(app.store()).await;
    let run = app
        .store()
        .start_run(epoch, new_scan_run(ScanTrigger::Schedule), at(10))
        .await
        .unwrap();

    let response = app.get("/").send().await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["status"], "OK");
    assert!(body["uptime"].as_str().unwrap().ends_with("second(s)"));
    assert_eq!(body["lastScheduledScan"], json!(run.started_at.to_string()));
    assert_eq!(response.header("deprecation"), Some("@1798761600"));
    assert_eq!(
        response.header("sunset"),
        Some("Thu, 01 Jul 2027 00:00:00 GMT")
    );
    assert_eq!(
        response.header("link"),
        Some("</readyz>; rel=\"successor-version\"")
    );
}

#[tokio::test]
async fn status_page_without_scans() {
    let app = TestApp::new().await;
    let body = app.get("/").send().await.json();
    assert!(body["lastScheduledScan"].is_null());
}

#[tokio::test]
async fn check_validates_the_address() {
    let app = TestApp::new().await;
    let missing = app
        .get("/api/v1/check")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("bad-request");
    assert_eq!(missing["errors"][0]["parameter"], "ip");
    app.get("/api/v1/check?ip=1.2.3")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("bad-request");
    app.get("/api/v1/check?ip=10.0.0.1")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("bad-request");
}

#[tokio::test]
async fn check_requires_a_key() {
    let app = TestApp::new().await;
    app.get("/api/v1/check?ip=198.41.0.4")
        .send()
        .await
        .problem("unauthorized");
    app.get("/api/v1/check?ip=198.41.0.4")
        .header("x-api-key", "wrong")
        .send()
        .await
        .problem("unauthorized");
}

#[tokio::test]
async fn check_without_engine_is_unavailable() {
    let app = TestApp::new().await;
    app.get("/api/v1/check?ip=198.41.0.4")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("unavailable");
    // Any generated key may use it as well.
    app.get("/api/v1/check?ip=198.41.0.4")
        .token(&app.read)
        .send()
        .await
        .problem("unavailable");
}

#[tokio::test]
async fn private_addresses_allowed_by_config() {
    let app = TestApp::with_config(ApiConfig {
        allow_private_targets: true,
        ..ApiConfig::default()
    })
    .await;
    app.get("/api/v1/check?ip=10.0.0.1")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("unavailable");
}

#[tokio::test]
async fn disabled_legacy_serves_nothing_and_rejects_the_key() {
    let app = TestApp::with_config(ApiConfig {
        legacy: LegacyConfig {
            enabled: false,
            ..LegacyConfig::default()
        },
        ..ApiConfig::default()
    })
    .await;
    app.get("/").send().await.problem("route-not-found");
    app.get("/api/v1/check?ip=198.41.0.4")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("route-not-found");
    app.get("/api/v1/checks/198.41.0.4")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await
        .problem("unauthorized");
}

#[tokio::test]
async fn check_with_engine() {
    let app = TestApp::with_engine().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    // The engine ignores answers of zones that are not known to be healthy.
    app.store()
        .set_rbl_health(RblHealthUpdate {
            rbl_id: rbl.id,
            status: RblHealthStatus::Up,
            reason: None,
            checked_at: app.state.now(),
        })
        .await
        .unwrap();
    let response = app
        .get("/api/v1/check?ip=198.41.0.4")
        .header("x-api-key", LEGACY_KEY)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["queriedIp"], "198.41.0.4");
    assert_eq!(body["summary"]["totalRblsChecked"], 1);
    assert_eq!(body["overallStatus"], "not_listed");
    assert_eq!(response.header("deprecation"), Some("@1798761600"));
    assert_eq!(
        response.header("link"),
        Some("</api/v1/checks/198.41.0.4>; rel=\"successor-version\"")
    );
}
