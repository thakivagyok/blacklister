//! The whole notification path with real adapters: a scan through the hickory resolver
//! (against the fake DNS server) finds a new listing, the state writer commits it with an
//! outbox row, and the dispatcher delivers a signed Standard Webhook to an HTTP receiver.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blacklister_core::{
    domain::{ChannelId, Cidr, NotificationFilter, RblDefinition, RblZone, Severity},
    engine::{Engine, EngineConfig, OutboxConfig, ScanRequest},
    storage::{
        ChannelConfig, ChannelRepo as _, MaintenanceRepo as _, NewChannel, NewRbl, NewTarget,
        RblRepo as _, RblSource, TargetRepo as _,
    },
};
use jiff::Timestamp;
use standardwebhooks::Webhook;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use super::wait_until;
use crate::{
    crypto::keyring::{EncryptionKey, EncryptionKeyring, KeyId, Keyring},
    dns::testing::DnsScript,
    notify::{
        ChannelNotifier, NotifyConfig,
        http::{Allowlist, HttpConfig},
    },
    wiring::{
        deps::{ProdDeps, ProdNotifier},
        store::{AnyStore, open_store},
        telemetry,
        tests::database_config,
    },
};

/// The webhook signing secret of the test channel.
fn signing_secret() -> String {
    format!("whsec_{}", STANDARD.encode([5_u8; 32]))
}

/// The keyring that encrypts the channel secret.
fn keyring() -> EncryptionKeyring {
    let key_id = KeyId::parse("k1").unwrap();
    Keyring::new(
        key_id.clone(),
        BTreeMap::from([(key_id, EncryptionKey::from_bytes([9; 32]))]),
    )
    .unwrap()
}

/// A migrated store with one target, one RBL and one per-event webhook channel to
/// `webhook_url` whose secret is encrypted with [`keyring`].
async fn populated_store(
    url: &str,
    zone: &RblZone,
    target: IpAddr,
    webhook_url: String,
) -> AnyStore {
    let store = open_store(&database_config(url)).await.unwrap();
    store.migrate().await.unwrap();
    let now = Timestamp::now();
    store
        .create_target(NewTarget::new(Cidr::from(target)), now)
        .await
        .unwrap();
    store
        .create_rbl(
            NewRbl {
                definition: RblDefinition::simple(zone.clone(), "Test BL", Severity::High),
                enabled: true,
                source: RblSource::Custom,
            },
            now,
        )
        .await
        .unwrap();
    let channel_id = ChannelId::generate();
    let secret = keyring()
        .encrypt(channel_id, signing_secret().as_bytes())
        .unwrap();
    store
        .create_channel(
            NewChannel {
                id: channel_id,
                name: "receiver".to_owned(),
                config: ChannelConfig::Webhook {
                    url: webhook_url,
                    allow_internal: true,
                },
                secret: Some(secret),
                filter: NotificationFilter::default(),
                digest: false,
                enabled: true,
            },
            now,
        )
        .await
        .unwrap();
    store
}

/// The production notifier, allowed to reach the loopback receiver.
fn notifier() -> ProdNotifier {
    let http = HttpConfig {
        allowlist: Allowlist {
            cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            hosts: Vec::new(),
        },
        ..HttpConfig::default()
    };
    ChannelNotifier::new(NotifyConfig { smtp: None, http }, keyring()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_delivers_a_signed_webhook_for_a_new_listing() {
    telemetry::install_tls_provider();
    let zone = RblZone::new("bl.test").unwrap();
    let listed: IpAddr = "192.0.2.99".parse().unwrap();
    let dns = DnsScript::new()
        .rbl_test_points(&zone)
        .listed(&zone, listed, [Ipv4Addr::new(127, 0, 0, 2)])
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
    let url = format!("sqlite://{}", dir.path().join("e2e.db").display());
    let store = populated_store(&url, &zone, listed, format!("{}/hook", receiver.uri())).await;

    let deps = Arc::new(ProdDeps::new(
        store.clone(),
        dns.resolver().unwrap(),
        notifier(),
    ));
    let config = EngineConfig {
        startup_scan: false,
        catch_up: false,
        outbox: OutboxConfig {
            poll_interval: Duration::from_millis(200),
            ..OutboxConfig::default()
        },
        ..EngineConfig::default()
    };
    let cancel = CancellationToken::new();
    let tracker = TaskTracker::new();
    let engine = Engine::start(deps, config, cancel.clone(), tracker.clone());

    wait_until("leadership", Duration::from_secs(20), || async {
        engine.status().is_leader
    })
    .await;
    engine
        .trigger_scan(ScanRequest::manual(Some("e2e".to_owned())))
        .await
        .unwrap();
    wait_until("the webhook delivery", Duration::from_secs(30), || async {
        !receiver
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    })
    .await;

    let requests = receiver.received_requests().await.unwrap();
    let request = &requests[0];
    Webhook::new(&signing_secret())
        .unwrap()
        .verify(&request.body, &request.headers)
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["type"], "listing.listed", "{body}");
    let data = body["data"].to_string();
    assert!(data.contains("192.0.2.99"), "{body}");
    assert!(data.contains("bl.test"), "{body}");

    cancel.cancel();
    tracker.close();
    tokio::time::timeout(Duration::from_secs(30), tracker.wait())
        .await
        .expect("the engine did not stop");
    store.close().await;
}
