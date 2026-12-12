//! Import tests against a fixture database built from the legacy Prisma migrations.

use std::{collections::BTreeMap, path::Path, time::Duration};

use blacklister_core::{
    domain::{
        CatalogOptions, CidrLimits, EventBody, EventSource, ListingStatus, Severity,
        builtin_catalog,
    },
    storage::{
        EventFilter, EventRepo as _, KeyRepo as _, LEADER_LEASE, LeaseRepo as _, NewRbl,
        PageRequest, RblRepo as _, RblSource, Scope, StateRepo as _, TargetFilter, TargetRepo as _,
    },
    testkit::MemoryStore,
};
use jiff::Timestamp;
use sqlx::{
    Connection as _,
    sqlite::{SqliteConnectOptions, SqliteConnection},
};

use super::{
    import::{ImportError, KeyOutcome},
    plan::SkipReason,
    reader::ReadError,
    *,
};
use crate::{
    config::SecretString,
    crypto::{
        apikey_local as apikey,
        keyring::{KeyId, Keyring, Pepper, PepperRing},
    },
};

const MONITORED_IPS: &str = "81.2.69.0/28, 10.0.0.1, not-an-ip, 81.0.0.0/8, 81.2.69.0/28";
const RBLS: &str = "zen.spamhaus.org, dnsbl.sorbs.net, b.barracudacentral.org";

fn ms(timestamp: &str) -> i64 {
    timestamp.parse::<Timestamp>().unwrap().as_millisecond()
}

/// One `blacklist_history` row of the fixture. `at: None` stores a SQLite text timestamp
/// (`2025-06-03 10:00:00`), as `DEFAULT CURRENT_TIMESTAMP` would.
struct Row {
    id: &'static str,
    ip: &'static str,
    zone: &'static str,
    at: Option<&'static str>,
    status: &'static str,
    a_records: Option<&'static str>,
    txt: Option<&'static str>,
}

const fn row(
    id: &'static str,
    ip: &'static str,
    zone: &'static str,
    at: Option<&'static str>,
    status: &'static str,
) -> Row {
    Row {
        id,
        ip,
        zone,
        at,
        status,
        a_records: None,
        txt: None,
    }
}

/// Transitions, errors, unmonitored addresses, unselected and dropped zones.
const ROWS: [Row; 8] = [
    Row {
        a_records: Some(r#"["127.0.0.2","127.0.0.10"]"#),
        txt: Some(r"https://www.spamhaus.org/sbl/query/SBL1\nsecond record"),
        ..row(
            "h1",
            "81.2.69.10",
            "zen.spamhaus.org",
            Some("2025-06-01T00:00:00Z"),
            "listed",
        )
    },
    row(
        "h2",
        "81.2.69.10",
        "zen.spamhaus.org",
        Some("2025-06-02T00:00:00Z"),
        "not_listed",
    ),
    Row {
        a_records: Some(r#"["127.0.0.4"]"#),
        ..row("h3", "81.2.69.10", "zen.spamhaus.org", None, "listed")
    },
    Row {
        a_records: Some(r#"["127.0.0.10"]"#),
        ..row(
            "h4",
            "81.2.69.11",
            "dnsbl.sorbs.net",
            Some("2025-06-01T00:00:00Z"),
            "listed",
        )
    },
    row(
        "h5",
        "81.2.70.5",
        "zen.spamhaus.org",
        Some("2025-06-01T00:00:00Z"),
        "listed",
    ),
    row(
        "h6",
        "81.2.69.12",
        "bl.spamcop.net",
        Some("2025-06-01T00:00:00Z"),
        "error_resolver",
    ),
    Row {
        a_records: Some(r#"["127.0.0.2"]"#),
        ..row(
            "h7",
            "81.2.69.12",
            "bl.spamcop.net",
            Some("2025-06-01T01:00:00Z"),
            "listed",
        )
    },
    Row {
        a_records: Some(r#"["127.0.0.2"]"#),
        ..row(
            "h8",
            "81.2.69.13",
            "b.barracudacentral.org",
            Some("2025-06-04T00:00:00Z"),
            "listed",
        )
    },
];

/// Builds a legacy database with the original schema and [`ROWS`]; Prisma timestamps are
/// integer milliseconds.
async fn fixture(path: &Path) {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&mut connection)
        .await
        .unwrap();
    for row in &ROWS {
        let query = sqlx::query(
            r#"INSERT INTO "blacklist_history"
               ("id", "ipAddress", "rblDomain", "checkTimestamp", "status", "aRecords",
                "txtRecords", "errorMessage")
               VALUES (?, ?, ?, ?, ?, ?, ?, NULL)"#,
        )
        .bind(row.id)
        .bind(row.ip)
        .bind(row.zone);
        let query = match row.at {
            Some(at) => query.bind(ms(at)),
            None => query.bind("2025-06-03 10:00:00"),
        };
        query
            .bind(row.status)
            .bind(row.a_records)
            .bind(row.txt)
            .execute(&mut connection)
            .await
            .unwrap();
    }
    sqlx::query(
        r#"INSERT INTO "blacklist_status" ("ipAddress", "isListed", "lastCheckedAt")
           VALUES ('81.2.69.10', true, 0)"#,
    )
    .execute(&mut connection)
    .await
    .unwrap();
    connection.close().await.unwrap();
}

fn peppers() -> PepperRing {
    let id = KeyId::parse("p1").unwrap();
    Keyring::new(
        id.clone(),
        BTreeMap::from([(id, Pepper::from_bytes(vec![7; 32]))]),
    )
    .unwrap()
}

async fn seeded_store() -> MemoryStore {
    let store = MemoryStore::new();
    let entries = builtin_catalog(&CatalogOptions::default())
        .unwrap()
        .into_iter()
        .map(|entry| NewRbl {
            definition: entry.definition,
            enabled: entry.enabled,
            source: RblSource::Builtin,
        })
        .collect();
    store
        .seed_rbls(entries, Timestamp::UNIX_EPOCH)
        .await
        .unwrap();
    store
}

async fn plan(path: &Path, api_key: Option<&str>) -> ImportPlan {
    let data = read_database(path).await.unwrap();
    ImportPlan::build(
        &data,
        &PlanInput {
            monitored_ips: MONITORED_IPS,
            rbls: RBLS,
            api_key: api_key.map(|key| SecretString::new(key.to_owned())),
            limits: CidrLimits::default(),
            allow_private_targets: false,
        },
    )
}

fn now() -> Timestamp {
    "2026-12-12T12:00:00Z".parse().unwrap()
}

#[tokio::test]
async fn plan_from_the_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    fixture(&path).await;
    let plan = plan(&path, Some("old-key")).await;

    let targets: Vec<String> = plan.targets.iter().map(|t| t.cidr.to_string()).collect();
    assert_eq!(targets, ["81.2.69.0/28"]);
    let rejected: Vec<&str> = plan
        .rejected_targets
        .iter()
        .map(|(e, _)| e.as_str())
        .collect();
    assert_eq!(rejected, ["10.0.0.1", "not-an-ip", "81.0.0.0/8"]);

    let ids: Vec<&str> = plan
        .transitions
        .iter()
        .map(|t| t.legacy_id.as_str())
        .collect();
    assert_eq!(ids, ["h1", "h4", "h2", "h3", "h8"]);
    let h3 = &plan.transitions[3];
    assert_eq!(h3.at, "2025-06-03T10:00:00Z".parse().unwrap());
    assert_eq!(h3.from, ListingStatus::NotListed);
    assert_eq!(plan.transitions[0].txt.len(), 2);
    assert_eq!(
        plan.skipped,
        BTreeMap::from([
            (SkipReason::ErrorStatus, 1),
            (SkipReason::NotMonitored, 1),
            (SkipReason::ZoneNotSelected, 1),
        ])
    );
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    fixture(&path).await;
    let store = seeded_store().await;
    let plan = plan(&path, Some("old-key")).await;

    let report = import(
        &store,
        &plan,
        &peppers(),
        ImportOptions { dry_run: true },
        now(),
    )
    .await
    .unwrap();
    assert_eq!((report.targets_created, report.targets_existing), (1, 0));
    assert_eq!(report.events_imported, 4);
    assert_eq!(report.api_key, KeyOutcome::Created);
    assert_eq!(
        report.unknown_zones,
        BTreeMap::from([("dnsbl.sorbs.net".to_owned(), 1)])
    );
    insta::assert_snapshot!(report.to_string());

    let targets = store
        .list_targets(&TargetFilter::default(), &PageRequest::first(10))
        .await
        .unwrap();
    assert_eq!(targets.items.len(), 0);
    assert!(
        store
            .find_api_key(apikey::LEGACY_KEY_ID)
            .await
            .unwrap()
            .is_none()
    );
    let events = store
        .list_events(&EventFilter::default(), &PageRequest::first(10))
        .await
        .unwrap();
    assert_eq!(events.items.len(), 0);
    assert!(store.get_lease(LEADER_LEASE).await.unwrap().is_none());
}

/// Events: legacy source, no scan, chronological transitions with codes and severities.
async fn assert_imported_events(store: &MemoryStore) -> Vec<blacklister_core::domain::Event> {
    let events = store
        .list_events(&EventFilter::default(), &PageRequest::first(10))
        .await
        .unwrap()
        .items;
    assert_eq!(events.len(), 4);
    assert!(
        events
            .iter()
            .all(|event| event.source == EventSource::Legacy)
    );
    assert!(events.iter().all(|event| event.scan_id.is_none()));
    let mut oldest_first = events.clone();
    oldest_first.reverse();
    let summary: Vec<(String, &str, ListingStatus, Option<Severity>)> = oldest_first
        .iter()
        .map(|event| match &event.body {
            EventBody::ListingListed(change) | EventBody::ListingCleared(change) => (
                change.ip.to_string(),
                change.rbl.zone.as_str(),
                change.from,
                change.severity,
            ),
            other => panic!("unexpected event {other:?}"),
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "81.2.69.10".to_owned(),
                "zen.spamhaus.org",
                ListingStatus::Unknown,
                Some(Severity::Critical)
            ),
            (
                "81.2.69.10".to_owned(),
                "zen.spamhaus.org",
                ListingStatus::Listed,
                Some(Severity::Critical)
            ),
            (
                "81.2.69.10".to_owned(),
                "zen.spamhaus.org",
                ListingStatus::NotListed,
                Some(Severity::Critical)
            ),
            (
                "81.2.69.13".to_owned(),
                "b.barracudacentral.org",
                ListingStatus::Unknown,
                Some(Severity::High)
            ),
        ]
    );
    let EventBody::ListingListed(first_listing) = &oldest_first[0].body else {
        panic!("expected a listing");
    };
    assert_eq!(first_listing.codes.len(), 2);
    assert_ne!(first_listing.meanings.len(), 0);
    assert_eq!(first_listing.txt[1], "second record");
    events
}

#[tokio::test]
async fn import_is_complete_and_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    fixture(&path).await;
    let store = seeded_store().await;
    let plan = plan(&path, Some("old-key")).await;
    let options = ImportOptions { dry_run: false };

    let first = import(&store, &plan, &peppers(), options, now())
        .await
        .unwrap();
    assert_eq!((first.targets_created, first.targets_existing), (1, 0));
    assert_eq!((first.events_imported, first.events_existing), (4, 0));
    assert_eq!(first.api_key, KeyOutcome::Created);
    insta::assert_snapshot!(first.to_string());

    let events = assert_imported_events(&store).await;

    // The legacy key: checks:run only, hash of the old key under the active pepper.
    let key = store
        .find_api_key(apikey::LEGACY_KEY_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(key.scopes, [Scope::ChecksRun].into());
    assert_eq!(key.pepper_id, "p1");
    assert_eq!(
        key.hash,
        apikey::hash_secret(&Pepper::from_bytes(vec![7; 32]), "old-key").to_vec()
    );

    // Listing state is never imported, and the lease is free again.
    assert_eq!(store.listing_stats().await.unwrap().tracked_ips, 0);
    assert!(
        store
            .try_acquire_lease(LEADER_LEASE, "server", now(), Duration::from_secs(30))
            .await
            .unwrap()
            .is_some()
    );
    store
        .release_lease(
            LEADER_LEASE,
            "server",
            store.get_lease(LEADER_LEASE).await.unwrap().unwrap().epoch,
            now(),
        )
        .await
        .unwrap();

    // Second run: nothing new.
    let second = import(&store, &plan, &peppers(), options, now())
        .await
        .unwrap();
    assert_eq!((second.targets_created, second.targets_existing), (0, 1));
    assert_eq!((second.events_imported, second.events_existing), (0, 4));
    assert_eq!(second.api_key, KeyOutcome::Unchanged);
    let events_after = store
        .list_events(&EventFilter::default(), &PageRequest::first(10))
        .await
        .unwrap()
        .items;
    assert_eq!(events_after, events);

    // A different old key is reported, never overwritten.
    let other = plan_with_key(&path, "another-key").await;
    let third = import(&store, &other, &peppers(), options, now())
        .await
        .unwrap();
    assert_eq!(third.api_key, KeyOutcome::Conflict);
}

async fn plan_with_key(path: &Path, key: &str) -> ImportPlan {
    plan(path, Some(key)).await
}

#[tokio::test]
async fn a_running_server_blocks_the_import() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    fixture(&path).await;
    let store = seeded_store().await;
    store
        .try_acquire_lease(LEADER_LEASE, "server", now(), Duration::from_secs(30))
        .await
        .unwrap()
        .unwrap();
    let plan = plan(&path, None).await;

    let error = import(&store, &plan, &peppers(), ImportOptions::default(), now())
        .await
        .unwrap_err();
    assert!(matches!(error, ImportError::LeaseHeld), "{error}");
    let targets = store
        .list_targets(&TargetFilter::default(), &PageRequest::first(10))
        .await
        .unwrap();
    assert_eq!(targets.items.len(), 0);
}

#[tokio::test]
async fn other_databases_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("other.db");
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true);
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::query("CREATE TABLE unrelated (id INTEGER)")
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert!(matches!(
        read_database(&path).await,
        Err(ReadError::NotLegacy)
    ));
    assert!(read_database(&dir.path().join("missing.db")).await.is_err());
}
