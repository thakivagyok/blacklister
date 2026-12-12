//! Tests of the check routes.

use std::{net::Ipv4Addr, time::Duration};

use axum::{http::StatusCode, response::IntoResponse as _};
use blacklister_core::{
    domain::{
        ListingStatus, NotListedReason, Observation, ObservationError, RblId, RblRef, Severity,
    },
    engine::{EngineError, IpCheck, RblCheck},
    storage::Scope,
};
use serde_json::{Value, json};

use super::IpCheckDto;
use crate::api::{
    error::ApiError,
    state::ApiConfig,
    tests::{TestApp, redact},
};

#[tokio::test]
async fn any_scope_may_check_but_the_engine_is_required() {
    let app = TestApp::new().await;
    let checker = app.create_key("checker", &[Scope::ChecksRun]).await;
    for token in [&checker, &app.read, &app.write, &app.admin] {
        app.get("/api/v1/checks/198.41.0.4")
            .token(token)
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE)
            .problem("unavailable");
        app.post("/api/v1/checks")
            .token(token)
            .json(&json!({ "ips": ["198.41.0.4"] }))
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE)
            .problem("unavailable");
    }
    app.get("/api/v1/checks/198.41.0.4")
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED)
        .problem("unauthorized");
}

#[tokio::test]
async fn path_addresses_are_validated() {
    let app = TestApp::new().await;
    for (ip, fragment) in [
        ("not-an-ip", "is not an IPv4 or IPv6 address"),
        ("198.41.0.0%2F24", "is not an IPv4 or IPv6 address"),
        ("10.0.0.1", "(private)"),
        (
            "::ffff:127.0.0.1",
            "127.0.0.1 is not a global address (loopback)",
        ),
        ("fe80::1", "(link_local)"),
    ] {
        let problem = app
            .get(&format!("/api/v1/checks/{ip}"))
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY)
            .problem("validation-failed");
        assert_eq!(problem["errors"][0]["parameter"], "ip", "{problem}");
        let detail = problem["errors"][0]["detail"].as_str().unwrap();
        assert!(detail.contains(fragment), "{ip}: {detail}");
    }
}

#[tokio::test]
async fn the_rbls_parameter_is_validated() {
    let app = TestApp::new().await;
    let problem = app
        .get(&format!(
            "/api/v1/checks/198.41.0.4?rbls={},nope",
            RblId::generate()
        ))
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY)
        .problem("validation-failed");
    assert_eq!(problem["errors"][0]["parameter"], "rbls");
    // Well-formed ids (and an empty list) get as far as the engine.
    for query in [
        format!("rbls={},%20{}", RblId::generate(), RblId::generate()),
        "rbls=&include_txt=true".to_owned(),
    ] {
        app.get(&format!("/api/v1/checks/2606:4700::1?{query}"))
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE);
    }
    app.get("/api/v1/checks/198.41.0.4?include_txt=maybe")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .problem("bad-request");
}

#[tokio::test]
async fn private_addresses_pass_when_allowed() {
    let app = TestApp::with_config(ApiConfig {
        allow_private_targets: true,
        ..ApiConfig::default()
    })
    .await;
    app.get("/api/v1/checks/10.0.0.1")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
    app.post("/api/v1/checks")
        .token(&app.read)
        .json(&json!({ "ips": ["127.0.0.2", "::1"] }))
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
}

fn pointers(problem: &Value) -> Vec<String> {
    problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["pointer"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn batches_are_validated() {
    let app = TestApp::new().await;
    let post = |body: Value| {
        let app = &app;
        async move {
            let response = app
                .post("/api/v1/checks")
                .token(&app.read)
                .json(&body)
                .send()
                .await;
            response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
            response.problem("validation-failed")
        }
    };

    let problem = post(json!({ "ips": [] })).await;
    assert_eq!(pointers(&problem), ["/ips"]);
    let many: Vec<String> = (0..21).map(|n| format!("198.41.0.{n}")).collect();
    let problem = post(json!({ "ips": many })).await;
    assert_eq!(pointers(&problem), ["/ips"]);

    let problem = post(json!({
        "ips": ["198.41.0.4", "2606:4700::1", "198.41.0.4", "garbage", "192.168.1.1"],
        "rbls": [],
    }))
    .await;
    assert_eq!(pointers(&problem), ["/ips/3", "/ips/4", "/rbls"]);

    let problem = post(json!({ "ips": ["198.41.0.4"], "rbls": ["nope"] })).await;
    assert_eq!(pointers(&problem), ["/rbls/0"]);
    post(json!({ "ips": ["198.41.0.4"], "txt": true })).await;
    post(json!({ "rbls": [RblId::generate()] })).await;
}

#[tokio::test]
async fn twenty_addresses_with_duplicates_are_accepted() {
    let app = TestApp::new().await;
    let mut ips: Vec<String> = (0..19).map(|n| format!("198.41.0.{n}")).collect();
    ips.push("::ffff:198.41.0.0".to_owned());
    app.post("/api/v1/checks")
        .token(&app.read)
        .json(&json!({ "ips": ips, "rbls": [RblId::generate()], "include_txt": true }))
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn saturation_is_503_with_retry_after() {
    let response = ApiError::from(EngineError::Saturated {
        retry_after: Duration::from_millis(1500),
    })
    .into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "2");
    let problem = ApiError::from(EngineError::Saturated {
        retry_after: Duration::from_secs(3),
    })
    .to_problem();
    assert_eq!(problem.kind, "urn:blacklister:problem:checks-saturated");
    assert_eq!(problem.retry_after, Some(3));
}

fn rbl(zone: &str) -> RblRef {
    RblRef {
        id: RblId::generate(),
        zone: zone.parse().unwrap(),
        name: zone.to_owned(),
    }
}

#[test]
fn results_render_every_observation_kind() {
    let check = IpCheck {
        ip: "198.41.0.4".parse().unwrap(),
        status: ListingStatus::Listed,
        results: vec![
            RblCheck {
                rbl: rbl("a.example.org"),
                observation: Observation::Listed {
                    codes: vec![Ipv4Addr::new(127, 0, 0, 4), Ipv4Addr::new(127, 0, 0, 2)],
                    unknown_extra_codes: vec![Ipv4Addr::new(127, 0, 0, 99)],
                    txt: Some(vec!["https://example.org/lookup".to_owned()]),
                },
                severity: Some(Severity::High),
                meanings: vec!["spam source".to_owned(), "exploited host".to_owned()],
                duration_ms: 31,
            },
            RblCheck {
                rbl: rbl("b.example.org"),
                observation: Observation::NotListed {
                    reason: NotListedReason::NxDomain,
                },
                severity: None,
                meanings: Vec::new(),
                duration_ms: 12,
            },
            RblCheck {
                rbl: rbl("c.example.org"),
                observation: Observation::Error {
                    error: ObservationError::Hijacked {
                        answers: vec![Ipv4Addr::new(203, 0, 113, 9)],
                    },
                },
                severity: None,
                meanings: Vec::new(),
                duration_ms: 8,
            },
            RblCheck {
                rbl: rbl("d.example.org"),
                observation: Observation::Error {
                    error: ObservationError::Timeout,
                },
                severity: None,
                meanings: Vec::new(),
                duration_ms: 2000,
            },
        ],
    };
    let value = serde_json::to_value(IpCheckDto::from(check)).unwrap();
    insta::assert_json_snapshot!(redact(value, &["id"]));
}

#[tokio::test]
#[ignore = "requires engine implementation"]
async fn checks_run_against_the_engine() {
    let app = TestApp::with_engine().await;
    let rbl = app.seed_rbl("bl.example.org").await;
    let response = app
        .get(&format!(
            "/api/v1/checks/::ffff:198.41.0.4?rbls={}&include_txt=true",
            rbl.id
        ))
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let check = response.json();
    assert_eq!(check["ip"], "198.41.0.4");
    assert_eq!(check["results"][0]["rbl"]["id"], rbl.id.to_string());

    let response = app
        .post("/api/v1/checks")
        .token(&app.read)
        .json(&json!({ "ips": ["198.41.0.4", "::ffff:198.41.0.4", "2606:4700::1"] }))
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let checks = response.json()["checks"].as_array().unwrap().clone();
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0]["ip"], "198.41.0.4");
    assert_eq!(checks[1]["ip"], "2606:4700::1");
}
