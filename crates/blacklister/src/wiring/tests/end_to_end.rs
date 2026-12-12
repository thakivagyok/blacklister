//! The whole path through the running server: an admin key from `keys create`, a target, an
//! RBL and a webhook channel created through the HTTP API, a scan triggered with
//! `POST /api/v1/scans`, resolved by hickory against the fake DNS server, committed with an
//! outbox row, and delivered as a signed Standard Webhook to an HTTP receiver.

use std::{collections::BTreeSet, net::Ipv4Addr, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blacklister_core::{
    domain::{ChannelId, RblZone},
    storage::{ChannelConfig, ChannelPatch, ChannelRepo as _, Scope},
};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::{Value, json};
use standardwebhooks::Webhook;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use super::{keyrings_toml, load_config, wait_until};
use crate::{
    cli::keys::NewKeyRequest,
    config::Config,
    dns::testing::DnsScript,
    wiring::{
        commands::{self, ServeOptions},
        serve::{Listeners, run_with},
        store::open_existing_store,
        telemetry,
    },
};

/// The listed address. A documentation address, so the API must allow private targets.
const LISTED: &str = "192.0.2.99";

/// The webhook signing secret of the test channel.
fn signing_secret() -> String {
    format!("whsec_{}", STANDARD.encode([5_u8; 32]))
}

/// A configuration for the fake DNS server at `dns` and the database in `dir`, without a
/// startup scan, accepting private targets and loopback webhooks.
fn config(dns: std::net::SocketAddr, dir: &std::path::Path) -> Config {
    let mut config = load_config(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\nshutdown_timeout_secs = 24\n\
         [database]\nurl = \"sqlite://{}\"\n\
         [dns]\nresolvers = [\"{dns}\"]\ntimeout_ms = 500\nattempts = 1\n\
         [scan]\nstartup_scan = false\ncatch_up = false\n\
         [notify]\nallowed_internal_hosts = [\"127.0.0.1\"]\n\
         [observability]\nmetrics_listen = \"127.0.0.1:0\"\nlog_format = \"pretty\"\n{}",
        dir.join("e2e.db").display(),
        keyrings_toml()
    ));
    config.security.allow_private_targets = true;
    config
}

/// A client of the API with an admin token.
struct Api {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Api {
    /// `POST`s `body` and returns the response body, asserting `expected`.
    async fn post(&self, uri: &str, body: &Value, expected: StatusCode) -> Value {
        let response = self
            .http
            .post(format!("{}{uri}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, expected, "POST {uri}: {body}");
        body
    }
}

/// Creates the target, the RBL and the webhook channel through the API and triggers a scan
/// of exactly them.
///
/// The API accepts only `https` webhook URLs, and the receiver speaks plain HTTP, so the
/// test points the stored channel at the receiver afterwards; its secret stays the one the
/// API sealed.
async fn set_up_and_scan(api: &Api, config: &Config, zone: &RblZone, receiver: &str) {
    let target = api
        .post(
            "/api/v1/targets",
            &json!({ "cidr": LISTED }),
            StatusCode::CREATED,
        )
        .await;
    let rbl = api
        .post(
            "/api/v1/rbls",
            &json!({ "zone": zone.to_string(), "name": "Test BL" }),
            StatusCode::CREATED,
        )
        .await;
    let channel = api
        .post(
            "/api/v1/channels",
            &json!({
                "name": "receiver",
                "kind": "webhook",
                "url": "https://127.0.0.1/hook",
                "allow_internal": true,
                "secret": signing_secret(),
                "digest": false,
            }),
            StatusCode::CREATED,
        )
        .await;
    let channel_id: ChannelId = channel["id"].as_str().unwrap().parse().unwrap();

    let store = open_existing_store(&config.database).await.unwrap();
    let patch = ChannelPatch {
        config: Some(ChannelConfig::Webhook {
            url: format!("{receiver}/hook"),
            allow_internal: true,
        }),
        ..ChannelPatch::default()
    };
    store
        .update_channel(channel_id, patch, Timestamp::now())
        .await
        .unwrap();
    store.close().await;

    let scan = api
        .post(
            "/api/v1/scans",
            &json!({ "rbl_ids": [rbl["id"]], "target_ids": [target["id"]] }),
            StatusCode::ACCEPTED,
        )
        .await;
    assert!(scan["id"].is_string(), "{scan}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_triggered_through_the_api_delivers_a_signed_webhook() {
    telemetry::install_tls_provider();
    let zone = RblZone::new("bl.test").unwrap();
    let dns = DnsScript::new()
        .rbl_test_points(&zone)
        .listed(
            &zone,
            LISTED.parse().unwrap(),
            [Ipv4Addr::new(127, 0, 0, 2)],
        )
        .start()
        .await
        .unwrap();
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let config = config(dns.addr(), dir.path());

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_url = format!("http://{}/metrics", metrics.local_addr().unwrap());
    let base = format!("http://{}", api_listener.local_addr().unwrap());
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with(
        config.clone(),
        ServeOptions { migrate: true },
        Listeners {
            api: api_listener,
            metrics,
        },
        shutdown.clone(),
    ));
    let http = reqwest::Client::new();
    wait_until("readiness", Duration::from_secs(20), || async {
        http.get(format!("{base}/readyz"))
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
    })
    .await;
    // The leader gauge is set once, when the lease is first acquired; it must still reach
    // the exporter (the `BlacklisterNoLeader` alert depends on it).
    wait_until("the leader gauge", Duration::from_secs(20), || async {
        match http.get(&metrics_url).send().await {
            Ok(response) => response.text().await.is_ok_and(|body| {
                body.lines()
                    .any(|line| line.starts_with("blacklister_leader{") && line.ends_with(" 1"))
            }),
            Err(_) => false,
        }
    })
    .await;

    let key = commands::create_key(
        &config,
        NewKeyRequest {
            name: "e2e".to_owned(),
            scopes: BTreeSet::from([Scope::Admin]),
            expires_in: None,
        },
    )
    .await
    .unwrap();
    let api = Api {
        http,
        base,
        token: key.token.expose().to_owned(),
    };
    set_up_and_scan(&api, &config, &zone, &receiver.uri()).await;

    // Other deliveries can arrive first (health changes of catalog zones the fake DNS does
    // not serve), so look for the listing.
    let is_listing = |request: &wiremock::Request| {
        serde_json::from_slice::<Value>(&request.body)
            .is_ok_and(|body| body["type"] == "listing.listed")
    };
    wait_until("the webhook delivery", Duration::from_secs(30), || async {
        receiver
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(is_listing)
    })
    .await;
    let requests = receiver.received_requests().await.unwrap();
    let request = requests.iter().find(|request| is_listing(request)).unwrap();
    Webhook::new(&signing_secret())
        .unwrap()
        .verify(&request.body, &request.headers)
        .unwrap();
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    let data = body["data"].to_string();
    assert!(data.contains(LISTED), "{body}");
    assert!(data.contains("bl.test"), "{body}");

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("serve did not return")
        .unwrap()
        .unwrap();
}
