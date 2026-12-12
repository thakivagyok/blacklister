//! Rate limiting: buckets, ordering with authentication, proxy trust.

use std::{num::NonZeroU32, time::Duration};

use axum::http::StatusCode;

use super::TestApp;
use crate::api::{
    ratelimit::{RateLimitConfig, RateQuota},
    state::ApiConfig,
};

fn quota(burst: u32) -> RateQuota {
    RateQuota::new(NonZeroU32::new(burst).unwrap(), Duration::from_mins(1))
}

fn config(per_ip: u32, auth_failures: u32, per_key: u32) -> ApiConfig {
    ApiConfig {
        rate_limits: RateLimitConfig {
            per_ip: quota(per_ip),
            auth_failures: quota(auth_failures),
            per_key: quota(per_key),
            ..RateLimitConfig::default()
        },
        ..ApiConfig::default()
    }
}

#[tokio::test]
async fn successful_responses_carry_ietf_headers() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/targets").token(&app.read).send().await;
    response.assert_status(StatusCode::OK);
    let policies: Vec<&str> = response
        .headers
        .get_all("ratelimit-policy")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(policies, ["\"key\";q=600;w=60", "\"ip\";q=300;w=60"]);
    let states: Vec<&str> = response
        .headers
        .get_all("ratelimit")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(states, ["\"key\";r=599;t=1", "\"ip\";r=299;t=1"]);
}

#[tokio::test]
async fn the_per_ip_bucket_limits_before_authentication() {
    let app = TestApp::with_config(config(2, 100, 100)).await;
    // Unauthenticated requests are charged too: 401, 401, then 429 without reaching auth.
    for _ in 0..2 {
        app.get("/api/v1/targets")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    let response = app.get("/api/v1/targets").token(&app.read).send().await;
    response.assert_status(StatusCode::TOO_MANY_REQUESTS);
    let problem = response.problem("rate-limited");
    assert!(problem["retry_after"].as_u64().unwrap() >= 1);
    assert!(response.header("retry-after").is_some());
    assert!(
        response
            .header("ratelimit")
            .unwrap()
            .starts_with("\"ip\";r=0;")
    );
    // Another client is unaffected.
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("198.51.100.99")
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn bad_keys_get_429_after_the_failure_threshold() {
    let app = TestApp::with_config(config(100, 3, 100)).await;
    for _ in 0..3 {
        app.get("/api/v1/targets")
            .token("blk_guessing")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    let response = app
        .get("/api/v1/targets")
        .token("blk_guessing")
        .send()
        .await;
    response.assert_status(StatusCode::TOO_MANY_REQUESTS);
    response.problem("rate-limited");
    assert!(
        response
            .header("ratelimit")
            .unwrap()
            .starts_with("\"auth\";r=0;")
    );

    // While in the penalty box a legacy key is refused even if right (guessing right does
    // not help)...
    app.get("/api/v1/me")
        .header("x-api-key", super::LEGACY_KEY)
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    // ...but a valid, well-formed key from the same (possibly shared) address works: its
    // failures are accounted per key id.
    app.get("/api/v1/targets")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::OK);
    // Other addresses are not affected.
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("198.51.100.77")
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn wrong_secrets_for_a_key_id_box_only_that_key_id_from_that_client() {
    let app = TestApp::with_config(config(100, 2, 100)).await;
    // Same key id as the real `read` key, wrong secret (well-formed, valid checksum).
    let key_id = app.read.split('_').nth(1).unwrap().to_owned();
    let wrong = crate::crypto::apikey::assemble(&key_id, &"x".repeat(43));
    for _ in 0..2 {
        app.get("/api/v1/targets")
            .token(&wrong)
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    app.get("/api/v1/targets")
        .token(&wrong)
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    // That key id is boxed for this client, even with the right secret...
    app.get("/api/v1/targets")
        .token(&app.read)
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    // ...but other keys from the same client, and the same key elsewhere, are fine.
    app.get("/api/v1/targets")
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::OK);
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("198.51.100.77")
        .send()
        .await
        .assert_status(StatusCode::OK);
    // A legacy client behind the same address is not penalised by those failures either.
    app.get("/api/v1/me")
        .header("x-api-key", super::LEGACY_KEY)
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn legacy_key_guessing_has_a_global_budget() {
    let app = TestApp::with_config(ApiConfig {
        rate_limits: RateLimitConfig {
            legacy_failures: quota(3),
            ..config(100, 100, 100).rate_limits
        },
        ..ApiConfig::default()
    })
    .await;
    // Guesses spread over many addresses...
    for last in 1..=3 {
        app.get("/api/v1/me")
            .header("x-api-key", "guess")
            .peer(&format!("203.0.113.{last}"))
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    let response = app
        .get("/api/v1/me")
        .header("x-api-key", "guess")
        .peer("203.0.113.4")
        .send()
        .await;
    response.assert_status(StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response
            .header("ratelimit")
            .unwrap()
            .starts_with("\"legacy-auth\";r=0;")
    );
    // ...exhaust the legacy budget: even the right legacy key waits...
    app.get("/api/v1/me")
        .header("x-api-key", super::LEGACY_KEY)
        .peer("198.51.100.200")
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    // ...while generated keys are unaffected.
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("198.51.100.200")
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn ipv6_clients_share_the_bucket_of_their_64() {
    let app = TestApp::with_config(config(2, 100, 100)).await;
    for peer in ["2001:db8:0:1::1", "2001:db8:0:1::2"] {
        app.get("/api/v1/targets")
            .token(&app.read)
            .peer(peer)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("2001:db8:0:1:dead:beef:0:3")
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("2001:db8:0:2::1")
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn successful_authentication_does_not_drain_the_failure_budget() {
    let app = TestApp::with_config(config(100, 2, 100)).await;
    for _ in 0..10 {
        app.get("/api/v1/targets")
            .token(&app.read)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn the_per_key_bucket_follows_the_key_across_addresses() {
    let app = TestApp::with_config(config(100, 100, 2)).await;
    for peer in ["198.51.100.1", "198.51.100.2"] {
        app.get("/api/v1/targets")
            .token(&app.read)
            .peer(peer)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    let response = app
        .get("/api/v1/targets")
        .token(&app.read)
        .peer("198.51.100.3")
        .send()
        .await;
    response.assert_status(StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response
            .header("ratelimit")
            .unwrap()
            .starts_with("\"key\";r=0;")
    );
    // Another key still works.
    app.get("/api/v1/targets")
        .token(&app.write)
        .send()
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn spoofed_forwarded_for_is_ignored_without_trusted_proxies() {
    let app = TestApp::with_config(config(2, 100, 100)).await;
    for spoof in ["203.0.113.1", "203.0.113.2"] {
        app.get("/api/v1/targets")
            .token(&app.read)
            .header("x-forwarded-for", spoof)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    app.get("/api/v1/targets")
        .token(&app.read)
        .header("x-forwarded-for", "203.0.113.3")
        .header("forwarded", "for=203.0.113.4")
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn forwarded_for_is_honoured_from_trusted_proxies() {
    let app = TestApp::with_config(ApiConfig {
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        ..config(2, 100, 100)
    })
    .await;
    // Behind the proxy every client gets its own bucket...
    for client in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        app.get("/api/v1/targets")
            .token(&app.read)
            .peer("10.0.0.1")
            .header("x-forwarded-for", &format!("{client}, 10.0.0.2"))
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    // ...and a client cannot escape its bucket by prepending addresses.
    for spoof in ["1.1.1.1"] {
        app.get("/api/v1/targets")
            .token(&app.read)
            .peer("10.0.0.1")
            .header("x-forwarded-for", &format!("{spoof}, 203.0.113.1"))
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
    app.get("/api/v1/targets")
        .token(&app.read)
        .peer("10.0.0.1")
        .header("x-forwarded-for", "9.9.9.9, 203.0.113.1")
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_client_supplied_forwarded_header_does_not_escape_the_bucket() {
    // The proxy appends the real client to X-Forwarded-For and passes the client's own
    // `Forwarded` header through untouched (nginx, Traefik and HAProxy all do).
    let app = TestApp::with_config(ApiConfig {
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        ..config(2, 100, 100)
    })
    .await;
    for spoof in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        let response = app
            .get("/api/v1/targets")
            .token(&app.read)
            .peer("10.0.0.1")
            .header("forwarded", &format!("for={spoof}"))
            .header("x-forwarded-for", "203.0.113.1")
            .send()
            .await;
        if spoof == "192.0.2.3" {
            response.assert_status(StatusCode::TOO_MANY_REQUESTS);
        } else {
            response.assert_status(StatusCode::OK);
        }
    }
}

#[tokio::test]
async fn health_probes_are_not_rate_limited() {
    let app = TestApp::with_config(config(1, 100, 100)).await;
    for _ in 0..5 {
        app.get("/livez").send().await.assert_status(StatusCode::OK);
    }
}
