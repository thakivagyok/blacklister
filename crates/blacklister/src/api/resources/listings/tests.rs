//! Tests of the listing and per-address routes.

use axum::http::StatusCode;
use blacklister_core::{
    domain::{ListingStatus, Observation, ObservationError, Severity},
    storage::{Rbl, Target, TargetRepo},
    testkit::contract::{
        at, ip, labelled_target, leader, listed_state, listing_event, listing_state, write_events,
        write_states,
    },
};
use serde_json::Value;

use crate::api::tests::{TestApp, redact};

/// The seeded fixture.
struct Fixture {
    app: TestApp,
    /// First RBL (`bl.example.org`).
    a: Rbl,
    /// Second RBL (`dnsbl.example.net`).
    b: Rbl,
    /// `203.0.113.0/28`, label `mail`.
    mail: Target,
    /// `2001:db8::/120`, label `web`.
    web: Target,
}

/// Two RBLs, two targets and five listing rows:
///
/// | ip           | rbl | status     | severity | since |
/// |--------------|-----|------------|----------|-------|
/// | 203.0.113.1  | a   | listed     | high     | 100   |
/// | 203.0.113.1  | b   | not_listed |          | 50    |
/// | 203.0.113.2  | a   | listed     | low      | 200   |
/// | 2001:db8::5  | b   | listed     | critical | 300   |
/// | 198.18.0.9   | a   | listed     | medium   | 400   | (orphan: in no target)
async fn fixture() -> Fixture {
    let app = TestApp::new().await;
    let a = app.seed_rbl("bl.example.org").await;
    let b = app.seed_rbl("dnsbl.example.net").await;
    let mail = app
        .store()
        .create_target(
            labelled_target("203.0.113.0/28", &["mail"]),
            app.state.now(),
        )
        .await
        .unwrap();
    let web = app
        .store()
        .create_target(labelled_target("2001:db8::/120", &["web"]), app.state.now())
        .await
        .unwrap();
    let mut first = listed_state(ip("203.0.113.1"), a.id, Severity::High, at(100));
    first.last_answer = Some(Observation::Listed {
        codes: vec![[127, 0, 0, 2].into()],
        unknown_extra_codes: vec![[127, 0, 0, 9].into()],
        txt: Some(vec!["see https://bl.example.org/lookup".to_owned()]),
    });
    let mut cleared = listing_state(ip("203.0.113.1"), b.id, ListingStatus::NotListed, at(50));
    cleared.state.consecutive_errors = 2;
    cleared.last_error = Some(ObservationError::ServFail);
    let epoch = leader(app.store()).await;
    write_states(
        app.store(),
        epoch,
        vec![
            first,
            cleared,
            listed_state(ip("203.0.113.2"), a.id, Severity::Low, at(200)),
            listed_state(ip("2001:db8::5"), b.id, Severity::Critical, at(300)),
            listed_state(ip("198.18.0.9"), a.id, Severity::Medium, at(400)),
        ],
    )
    .await;
    Fixture {
        app,
        a,
        b,
        mail,
        web,
    }
}

impl Fixture {
    /// `GET` with the read token; asserts `200` and returns the `(ip, rbl zone)` pairs.
    async fn pairs(&self, uri: &str) -> Vec<(String, String)> {
        let response = self.app.get(uri).token(&self.app.read).send().await;
        response.assert_status(StatusCode::OK);
        response.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["ip"].as_str().unwrap().to_owned(),
                    row["rbl"]["zone"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|&(ip, zone)| (ip.to_owned(), zone.to_owned()))
        .collect()
}

const A: &str = "bl.example.org";
const B: &str = "dnsbl.example.net";

#[tokio::test]
async fn listings_exclude_orphans_and_sort_by_address() {
    let f = fixture().await;
    let response = f
        .app
        .get("/api/v1/listings")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["next_cursor"], Value::Null);
    assert_eq!(response.header("link"), None);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "{body}");
    let first = &items[0];
    assert_eq!(first["ip"], "203.0.113.1");
    assert_eq!(first["rbl"]["id"], f.a.id.to_string());
    assert_eq!(first["rbl"]["name"], A);
    assert_eq!(first["status"], "listed");
    assert_eq!(first["severity"], "high");
    assert_eq!(first["since"], at(100).to_string());
    assert_eq!(
        first["a_records"],
        serde_json::json!(["127.0.0.2", "127.0.0.9"])
    );
    assert_eq!(
        first["txt"],
        serde_json::json!(["see https://bl.example.org/lookup"])
    );
    assert_eq!(first["pending"], Value::Null);
    let second = &items[1];
    assert_eq!(second["status"], "not_listed");
    assert_eq!(second["a_records"], serde_json::json!([]));
    assert_eq!(second["consecutive_errors"], 2);
    assert!(second["last_error"].as_str().unwrap().contains("SERVFAIL"));
    assert_eq!(
        f.pairs("/api/v1/listings").await,
        pairs(&[
            ("203.0.113.1", A),
            ("203.0.113.1", B),
            ("203.0.113.2", A),
            ("2001:db8::5", B),
        ])
    );
}

#[tokio::test]
async fn listings_filter() {
    let f = fixture().await;
    assert_eq!(
        f.pairs("/api/v1/listings?state=not_listed").await,
        pairs(&[("203.0.113.1", B)])
    );
    assert_eq!(
        f.pairs(&format!("/api/v1/listings?rbl={}", f.b.id)).await,
        pairs(&[("203.0.113.1", B), ("2001:db8::5", B)])
    );
    assert_eq!(
        f.pairs("/api/v1/listings?severity=high").await,
        pairs(&[("203.0.113.1", A), ("2001:db8::5", B)])
    );
    assert_eq!(
        f.pairs(&format!("/api/v1/listings?target_id={}", f.web.id))
            .await,
        pairs(&[("2001:db8::5", B)])
    );
    assert_eq!(
        f.pairs(&format!(
            "/api/v1/listings?target_id={}&state=listed",
            f.mail.id
        ))
        .await,
        pairs(&[("203.0.113.1", A), ("203.0.113.2", A)])
    );
    assert_eq!(
        f.pairs("/api/v1/listings?label=web").await,
        pairs(&[("2001:db8::5", B)])
    );
    // IPv4-mapped IPv6 addresses are unmapped.
    assert_eq!(
        f.pairs("/api/v1/listings?ip=::ffff:203.0.113.1").await,
        pairs(&[("203.0.113.1", A), ("203.0.113.1", B)])
    );
    assert_eq!(
        f.pairs(&format!("/api/v1/listings?changed_since={}", at(200)))
            .await,
        pairs(&[("203.0.113.2", A), ("2001:db8::5", B)])
    );
    assert_eq!(
        f.pairs("/api/v1/listings?sort=recent").await,
        pairs(&[
            ("2001:db8::5", B),
            ("203.0.113.2", A),
            ("203.0.113.1", A),
            ("203.0.113.1", B),
        ])
    );
    assert_eq!(f.pairs("/api/v1/listings?label=unknown").await, Vec::new());
}

#[tokio::test]
async fn listings_paginate_with_link_headers() {
    let f = fixture().await;
    let response = f
        .app
        .get("/api/v1/listings?state=listed&limit=2")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    let cursor = body["next_cursor"].as_str().unwrap();
    let link = response.header("link").unwrap();
    assert!(link.starts_with("</api/v1/listings?state=listed&limit=2&cursor="));
    assert!(link.ends_with(">; rel=\"next\""));
    assert_ne!(cursor, "");
    let next = link.trim_start_matches('<').split('>').next().unwrap();

    let response = f.app.get(next).token(&f.app.read).send().await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["ip"], "2001:db8::5");
    assert_eq!(body["next_cursor"], Value::Null);
    assert_eq!(response.header("link"), None);
}

#[tokio::test]
async fn listing_filters_are_validated() {
    let app = TestApp::new().await;
    for (query, parameter) in [
        ("state=gone", "state"),
        ("severity=extreme", "severity"),
        ("sort=random", "sort"),
        ("rbl=not-a-uuid", "rbl"),
        ("target_id=42", "target_id"),
        ("ip=203.0.113", "ip"),
        ("changed_since=yesterday", "changed_since"),
        ("limit=0", "limit"),
    ] {
        let response = app
            .get(&format!("/api/v1/listings?{query}"))
            .token(&app.read)
            .send()
            .await;
        response.assert_status(StatusCode::BAD_REQUEST);
        let problem = response.problem("bad-request");
        assert_eq!(problem["errors"][0]["parameter"], parameter, "{problem}");
    }
    let response = app
        .get("/api/v1/listings?label=")
        .token(&app.read)
        .send()
        .await;
    response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let problem = response.problem("validation-failed");
    assert_eq!(problem["errors"][0]["parameter"], "label");
}

#[tokio::test]
async fn reads_require_a_token() {
    let app = TestApp::new().await;
    for uri in [
        "/api/v1/listings",
        "/api/v1/ips/203.0.113.1",
        "/api/v1/ips/203.0.113.1/events",
    ] {
        let response = app.get(uri).send().await;
        response.assert_status(StatusCode::UNAUTHORIZED);
        response.problem("unauthorized");
    }
}

#[tokio::test]
async fn an_address_summary_has_listings_and_targets() {
    let f = fixture().await;
    let response = f
        .app
        .get("/api/v1/ips/203.0.113.1")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["targets"][0]["id"], f.mail.id.to_string());
    insta::assert_json_snapshot!(redact(body, &["id", "created_at", "updated_at"]));

    // Mapped addresses are unmapped.
    let response = f
        .app
        .get("/api/v1/ips/::ffff:203.0.113.2")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["ip"], "203.0.113.2");
    assert_eq!(body["status"], "listed");
    assert_eq!(body["listed_count"], 1);

    // In a target but never checked.
    let response = f
        .app
        .get("/api/v1/ips/203.0.113.9")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["status"], "unknown");
    assert_eq!(body["listed_count"], 0);
    assert_eq!(body["listings"], serde_json::json!([]));
    assert_eq!(body["targets"].as_array().unwrap().len(), 1);

    // State left behind by a removed target.
    let response = f
        .app
        .get("/api/v1/ips/198.18.0.9")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    assert_eq!(body["status"], "listed");
    assert_eq!(body["targets"], serde_json::json!([]));
}

#[tokio::test]
async fn unknown_and_invalid_addresses() {
    let f = fixture().await;
    let response = f
        .app
        .get("/api/v1/ips/192.0.2.1")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::NOT_FOUND);
    response.problem("not-found");

    for uri in ["/api/v1/ips/not-an-ip", "/api/v1/ips/203.0.113/events"] {
        let response = f.app.get(uri).token(&f.app.read).send().await;
        response.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let problem = response.problem("validation-failed");
        assert_eq!(problem["errors"][0]["parameter"], "ip", "{problem}");
    }
}

#[tokio::test]
async fn address_events_are_paginated_newest_first() {
    let f = fixture().await;
    let epoch = leader(f.app.store()).await;
    let target = ip("203.0.113.1");
    let events = vec![
        listing_event(None, &f.a, target, true, at(100)),
        listing_event(None, &f.a, target, false, at(200)),
        listing_event(None, &f.b, target, true, at(300)),
        listing_event(None, &f.a, ip("203.0.113.2"), true, at(400)),
    ];
    write_events(f.app.store(), epoch, events).await;

    let response = f
        .app
        .get("/api/v1/ips/::ffff:203.0.113.1/events?limit=2")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["occurred_at"], at(300).to_string());
    assert_eq!(items[0]["type"], "listing.listed");
    assert_eq!(items[0]["ip"], "203.0.113.1");
    assert_eq!(items[0]["rbl_id"], f.b.id.to_string());
    assert_eq!(items[1]["type"], "listing.cleared");
    let link = response.header("link").unwrap();
    assert!(link.starts_with("</api/v1/ips/::ffff:203.0.113.1/events?limit=2&cursor="));
    let next = link.trim_start_matches('<').split('>').next().unwrap();

    let response = f.app.get(next).token(&f.app.read).send().await;
    response.assert_status(StatusCode::OK);
    let body = response.json();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["occurred_at"], at(100).to_string());
    assert_eq!(body["next_cursor"], Value::Null);
    assert_eq!(response.header("link"), None);

    // An address without events has an empty history.
    let response = f
        .app
        .get("/api/v1/ips/192.0.2.1/events")
        .token(&f.app.read)
        .send()
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.json()["items"], serde_json::json!([]));
}
