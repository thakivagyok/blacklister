//! `serve` starts every part, answers the ops endpoints and shuts down within its budget.

use std::time::Duration;

use blacklister_core::storage::{LEADER_LEASE, LeaseRepo as _};
use jiff::Timestamp;
use tokio::{net::TcpListener, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{keyrings_toml, load_config, wait_until};
use crate::{
    dns::testing::DnsScript,
    wiring::{
        commands::ServeOptions,
        serve::{Listeners, READINESS_GRACE, run_with},
        store::open_existing_store,
        telemetry,
    },
};

/// Budget of the test configuration.
/// The smallest budget the configuration accepts with a 500 ms DNS deadline:
/// 5 s HTTP drain + 0.5 s DNS + 10 s writer + 5 s outbox + 2 s lease release + 1 s closing,
/// rounded up.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(24);

async fn get(client: &reqwest::Client, url: &str) -> Option<u16> {
    client
        .get(url)
        .send()
        .await
        .ok()
        .map(|response| response.status().as_u16())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_answers_ops_endpoints_and_shuts_down_within_its_budget() {
    telemetry::install_tls_provider();
    // Every catalog zone answers NXDOMAIN, so the startup scan's health probes finish fast.
    let dns = DnsScript::new().start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = load_config(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\nshutdown_timeout_secs = {}\n\
         [database]\nurl = \"sqlite://{}\"\n\
         [dns]\nresolvers = [\"{}\"]\ntimeout_ms = 500\nattempts = 1\n\
         [observability]\nmetrics_listen = \"127.0.0.1:0\"\nlog_format = \"pretty\"\n{}",
        SHUTDOWN_TIMEOUT.as_secs(),
        dir.path().join("blacklister.db").display(),
        dns.addr(),
        keyrings_toml()
    ));
    let database = config.database.clone();

    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (api_addr, metrics_addr) = (api.local_addr().unwrap(), metrics.local_addr().unwrap());
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with(
        config,
        ServeOptions { migrate: true },
        Listeners { api, metrics },
        shutdown.clone(),
    ));

    let client = reqwest::Client::new();
    // Ready means the database answers and the leader lease is fresh.
    let readyz = format!("http://{api_addr}/readyz");
    wait_until("readiness", Duration::from_secs(20), || async {
        get(&client, &readyz).await == Some(200)
    })
    .await;
    assert_eq!(
        get(&client, &format!("http://{api_addr}/livez")).await,
        Some(200)
    );
    assert_eq!(
        get(&client, &format!("http://{api_addr}/api/v1/openapi.json")).await,
        Some(200)
    );
    assert_eq!(
        get(&client, &format!("http://{api_addr}/api/v1/targets")).await,
        Some(401)
    );
    assert_eq!(
        get(&client, &format!("http://{metrics_addr}/metrics")).await,
        Some(200)
    );
    // The engine takes the leader lease shortly after start.
    let store = open_existing_store(&database).await.unwrap();
    wait_until("the leader lease", Duration::from_secs(20), || async {
        store
            .get_lease(LEADER_LEASE)
            .await
            .unwrap()
            .is_some_and(|lease| lease.expires_at > Timestamp::now())
    })
    .await;

    let started = Instant::now();
    shutdown.cancel();
    // Readiness flips first, while the listener still accepts connections and serves.
    wait_until("readiness to flip", READINESS_GRACE / 2, || async {
        get(&client, &readyz).await == Some(503)
    })
    .await;
    assert_eq!(
        get(&client, &format!("http://{api_addr}/livez")).await,
        Some(200)
    );
    let result = tokio::time::timeout(SHUTDOWN_TIMEOUT + Duration::from_secs(5), server)
        .await
        .expect("serve did not return")
        .unwrap();
    let took = started.elapsed();
    result.unwrap();
    assert!(took < SHUTDOWN_TIMEOUT, "shutdown took {took:?}");

    // The listeners are closed and the lease was released for the next replica.
    assert_eq!(get(&client, &readyz).await, None);
    let lease = store.get_lease(LEADER_LEASE).await.unwrap().unwrap();
    assert!(lease.expires_at <= Timestamp::now(), "{lease:?}");
    store.close().await;
}
