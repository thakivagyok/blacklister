//! Behaviour specific to the SQLite backend: connection settings, migrations, backups, the
//! reader/writer split and concurrent outbox claiming.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` functions; a failed unwrap is a test failure"
)]

use std::{collections::HashSet, path::Path, time::Duration};

use blacklister_core::{
    domain::{ChannelId, Cidr, NotificationId},
    storage::{
        ChannelRepo, LEADER_LEASE, LeaseRepo, MaintenanceRepo, NewTarget, OutboxRepo, PageRequest,
        PausedKinds, StoreError, TargetFilter, TargetRepo,
    },
    testkit::{
        contract::{at, new_channel, new_notification},
        test_epoch,
    },
};
use sqlx::{Connection, SqliteConnection, SqlitePool};
use storage_sqlite::{SqliteOptions, SqliteStore};
use tempfile::TempDir;

fn url(path: &Path) -> String {
    format!("sqlite://{}", path.display())
}

/// A migrated store on `dir/blacklister.db`.
async fn store_in(dir: &TempDir) -> SqliteStore {
    let store = SqliteStore::connect(
        &url(&dir.path().join("blacklister.db")),
        &SqliteOptions::default(),
    )
    .await
    .unwrap();
    store.migrate().await.unwrap();
    store
}

/// `(journal_mode, foreign_keys, synchronous, busy_timeout)` of one pooled connection.
async fn pragmas(pool: &SqlitePool) -> (String, i64, i64, i64) {
    let mut conn = pool.acquire().await.unwrap();
    let journal_mode = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let foreign_keys = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let synchronous = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let busy_timeout = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    (journal_mode, foreign_keys, synchronous, busy_timeout)
}

async fn target_count(store: &SqliteStore) -> usize {
    store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await
        .unwrap()
        .items
        .len()
}

fn target(text: &str) -> NewTarget {
    NewTarget::new(Cidr::parse(text).unwrap())
}

#[tokio::test]
async fn connections_use_wal_and_the_documented_pragmas() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    for pool in [store.writer_pool(), store.reader_pool()] {
        // WAL, foreign keys on, synchronous NORMAL (1), 5 s busy timeout.
        assert_eq!(pragmas(pool).await, ("wal".to_owned(), 1, 1, 5000));
    }
    // A single writer connection.
    assert_eq!(store.writer_pool().options().get_max_connections(), 1);
    store.close().await;
}

#[tokio::test]
async fn migrations_are_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    store
        .create_target(target("192.0.2.0/24"), test_epoch())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap();
    assert_eq!(target_count(&store).await, 1);
    store.close().await;

    // Reopening an existing database and migrating again changes nothing either.
    let reopened = store_in(&dir).await;
    assert_eq!(target_count(&reopened).await, 1);
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(reopened.reader_pool())
        .await
        .unwrap();
    let embedded = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
        .unwrap()
        .count();
    assert_eq!(applied.len(), embedded);
    reopened.close().await;
}

#[tokio::test]
async fn timestamps_are_stored_as_fixed_width_utc_text() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    store
        .create_target(target("192.0.2.0/24"), test_epoch())
        .await
        .unwrap();
    let (created_at, family, net_start): (String, i64, Vec<u8>) =
        sqlx::query_as("SELECT created_at, family, net_start FROM targets")
            .fetch_one(store.reader_pool())
            .await
            .unwrap();
    assert_eq!(created_at, "2026-12-12T00:00:00.000000000Z");
    assert_eq!(family, 4);
    assert_eq!(
        net_start,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 0]
    );
    store.close().await;
}

#[tokio::test]
async fn backup_is_a_consistent_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    store
        .create_target(target("192.0.2.0/24"), test_epoch())
        .await
        .unwrap();
    let path = dir.path().join("backup.db");
    store.backup_to(&path).await.unwrap();

    // Writes after the backup are not in it.
    store
        .create_target(target("198.51.100.0/24"), test_epoch())
        .await
        .unwrap();
    let backup = SqliteStore::connect(&url(&path), &SqliteOptions::default())
        .await
        .unwrap();
    backup.migrate().await.unwrap();
    assert_eq!(target_count(&backup).await, 1);
    assert_eq!(target_count(&store).await, 2);

    // An existing file is never overwritten.
    assert!(matches!(
        store.backup_to(&path).await,
        Err(StoreError::Conflict(_))
    ));
    backup.close().await;
    store.close().await;
}

#[tokio::test]
async fn reads_proceed_while_another_connection_holds_the_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    store
        .create_target(target("192.0.2.0/24"), test_epoch())
        .await
        .unwrap();

    // Another process takes the write lock and keeps it.
    let mut other = SqliteConnection::connect(&url(&dir.path().join("blacklister.db")))
        .await
        .unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut other)
        .await
        .unwrap();

    // WAL: readers are not blocked.
    store.ping().await.unwrap();
    assert_eq!(target_count(&store).await, 1);

    // A writer waits for the lock (busy_timeout) and proceeds once it is released.
    let writer = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .create_target(target("198.51.100.0/24"), test_epoch())
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!writer.is_finished());
    sqlx::query("ROLLBACK").execute(&mut other).await.unwrap();
    writer.await.unwrap().unwrap();
    assert_eq!(target_count(&store).await, 2);
    store.close().await;
}

#[tokio::test]
async fn in_memory_databases_work() {
    let store = SqliteStore::connect("sqlite::memory:", &SqliteOptions::default())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store
        .create_target(target("192.0.2.0/24"), test_epoch())
        .await
        .unwrap();
    assert_eq!(target_count(&store).await, 1);
    store.close().await;
}

#[tokio::test]
async fn invalid_urls_are_validation_errors() {
    let result = SqliteStore::connect("postgres://localhost/db", &SqliteOptions::default()).await;
    assert!(matches!(result, Err(StoreError::Validation(_))));
}

/// Several dispatchers, in this process and in a second one on the same file, claim from one
/// outbox at the same time: every row is claimed exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_never_return_the_same_row() {
    const ROWS: usize = 120;
    let dir = tempfile::tempdir().unwrap();
    let first = store_in(&dir).await;
    let second = store_in(&dir).await;

    let epoch = first
        .try_acquire_lease(LEADER_LEASE, "holder-a", at(0), Duration::from_secs(3600))
        .await
        .unwrap()
        .unwrap()
        .epoch;
    let channel = first
        .create_channel(new_channel("hook"), at(0))
        .await
        .unwrap();
    for n in 0..ROWS {
        let key = format!("event:{n}");
        assert!(
            first
                .enqueue_notification(new_notification(channel.id, &key, at(0)))
                .await
                .unwrap()
        );
    }

    let mut tasks = tokio::task::JoinSet::new();
    for worker in 0..8 {
        let store = if worker % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        tasks.spawn(async move {
            let mut claimed: Vec<NotificationId> = Vec::new();
            loop {
                let batch = store
                    .claim_notifications(
                        epoch,
                        3,
                        at(1),
                        Duration::from_secs(60),
                        PausedKinds::NONE,
                    )
                    .await
                    .unwrap();
                if batch.is_empty() {
                    return claimed;
                }
                claimed.extend(batch.iter().map(|row| row.notification.id));
            }
        });
    }
    let mut all = Vec::new();
    while let Some(claimed) = tasks.join_next().await {
        all.extend(claimed.unwrap());
    }
    let distinct: HashSet<NotificationId> = all.iter().copied().collect();
    assert_eq!(all.len(), ROWS, "rows claimed more than once or lost");
    assert_eq!(distinct.len(), ROWS);

    let counts = first.outbox_counts(PausedKinds::NONE).await.unwrap();
    assert_eq!((counts.pending, counts.sending), (0, 120));
    first.close().await;
    second.close().await;
}

#[tokio::test]
async fn deleting_a_channel_cascades_through_foreign_keys() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).await;
    let channel = store
        .create_channel(new_channel("hook"), at(0))
        .await
        .unwrap();
    store
        .enqueue_notification(new_notification(channel.id, "event:1", at(0)))
        .await
        .unwrap();
    store.delete_channel(channel.id).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notifications")
        .fetch_one(store.reader_pool())
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert!(
        store
            .get_channel(ChannelId::generate())
            .await
            .unwrap_err()
            .is_not_found()
    );
    store.close().await;
}
