//! Behaviour under concurrency, with several connection pools on one database (like several
//! replicas).

use std::{collections::HashSet, time::Duration};

use blacklister_core::{
    domain::{NotificationId, ScanTrigger},
    storage::{
        ChannelRepo as _, LEADER_LEASE, LeaseEpoch, LeaseRepo as _, MaintenanceRepo as _,
        OutboxRepo as _, PausedKinds, ScanRepo as _, StoreError, WriteBatch,
    },
    testkit::contract::{
        LEASE_TTL, acquire_leader, at, new_channel, new_notification, new_scan_run,
    },
};
use sqlx::Connection as _;
use storage_postgres::PgStore;
use tokio::task::JoinSet;

use crate::harness::{TestDatabase, connect, fresh_database};

/// `count` stores (connection pools) on one fresh, migrated database, like `count` replicas.
async fn replicas(count: usize) -> (TestDatabase, Vec<PgStore>) {
    let database = fresh_database().await;
    let mut stores = vec![connect(&database.url, true).await];
    for _ in 1..count {
        stores.push(connect(&database.url, false).await);
    }
    (database, stores)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_never_return_the_same_row() {
    const ROWS: usize = 300;
    let (_database, stores) = replicas(3).await;
    let store = &stores[0];
    let epoch = acquire_leader(store, "holder-a", at(0)).await;
    let channel = store
        .create_channel(new_channel("hook"), at(0))
        .await
        .unwrap();
    let notifications = (0..ROWS)
        .map(|n| new_notification(channel.id, &format!("event:{n}"), at(0)))
        .collect();
    let outcome = store
        .apply_batch(
            epoch,
            WriteBatch {
                notifications,
                ..WriteBatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.notifications_enqueued, ROWS as u64);

    // Six dispatchers over three pools claim small batches until nothing is left.
    let mut dispatchers = JoinSet::new();
    for worker in 0..6 {
        let store = stores[worker % stores.len()].clone();
        dispatchers.spawn(async move {
            let mut claimed: Vec<NotificationId> = Vec::new();
            loop {
                let batch = store
                    .claim_notifications(epoch, 7, at(1), Duration::from_mins(5), PausedKinds::NONE)
                    .await
                    .unwrap();
                if batch.is_empty() {
                    return claimed;
                }
                assert!(batch.iter().all(|row| row.notification.attempts == 1));
                claimed.extend(batch.iter().map(|row| row.notification.id));
            }
        });
    }
    let mut seen = HashSet::new();
    while let Some(claimed) = dispatchers.join_next().await {
        for id in claimed.unwrap() {
            assert!(seen.insert(id), "notification {id} was claimed twice");
        }
    }
    assert_eq!(seen.len(), ROWS);
    assert_eq!(
        store
            .outbox_counts(PausedKinds::NONE)
            .await
            .unwrap()
            .sending,
        ROWS as u64
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lease_acquisition_yields_exactly_one_leader() {
    let (_database, stores) = replicas(4).await;
    // Round 0 races for a lease that does not exist yet; every later round races for one that
    // just expired. Each round must produce exactly one leader with the next epoch.
    for round in 0..5_i64 {
        let now = at(round * 100);
        let mut racers = JoinSet::new();
        for (replica, store) in stores.iter().enumerate() {
            for attempt in 0..4 {
                let store = store.clone();
                let holder = format!("replica-{replica}-{attempt}-round-{round}");
                racers.spawn(async move {
                    store
                        .try_acquire_lease(LEADER_LEASE, &holder, now, LEASE_TTL)
                        .await
                        .unwrap()
                });
            }
        }
        let winners: Vec<_> = racers.join_all().await.into_iter().flatten().collect();
        assert_eq!(winners.len(), 1, "round {round}: {winners:?}");
        let expected_epoch = LeaseEpoch(u64::try_from(round).unwrap() + 1);
        assert_eq!(winners[0].epoch, expected_epoch);
        let lease = stores[0].get_lease(LEADER_LEASE).await.unwrap().unwrap();
        assert_eq!(lease, winners[0]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_of_a_deposed_leader_are_fenced() {
    let (_database, stores) = replicas(2).await;
    let (old, new) = (&stores[0], &stores[1]);
    let old_epoch = acquire_leader(old, "holder-a", at(0)).await;
    let run = old
        .start_run(old_epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();

    // The old leader stops renewing; after expiry another replica takes over.
    let new_epoch = acquire_leader(new, "holder-b", at(31)).await;
    assert_eq!(new_epoch, old_epoch.next());
    let fenced = Err(StoreError::Fenced {
        presented: old_epoch,
        current: Some(new_epoch),
    });
    assert_eq!(
        old.apply_batch(old_epoch, WriteBatch::default())
            .await
            .map(|_| ()),
        fenced.clone()
    );
    assert_eq!(
        old.claim_notifications(old_epoch, 10, at(32), LEASE_TTL, PausedKinds::NONE)
            .await
            .map(|_| ()),
        fenced.clone()
    );
    assert_eq!(
        old.renew_lease(LEADER_LEASE, "holder-a", old_epoch, at(32), LEASE_TTL)
            .await
            .map(|_| ()),
        fenced
    );
    // The new leader may finalize the run its predecessor left behind.
    let finalized = new
        .finalize_run(
            new_epoch,
            run.id,
            blacklister_core::storage::FinalizeRun {
                status: blacklister_core::domain::ScanStatus::Interrupted,
                counters: run.counters,
                error: None,
                finished_at: at(33),
                events: Vec::new(),
                notifications: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(finalized.lease_epoch, old_epoch);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeover_waits_for_an_in_flight_fenced_transaction() {
    let database = fresh_database().await;
    let url = database.url.clone();
    let store = connect(&url, true).await;
    let epoch = acquire_leader(&store, "holder-a", at(0)).await;

    // Hold the lock a fenced write takes on the lease row, as an in-flight `apply_batch`
    // under the old epoch would.
    let mut writer = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut tx = writer.begin().await.unwrap();
    let locked: i64 = sqlx::query_scalar("SELECT epoch FROM leases WHERE name = $1 FOR SHARE")
        .bind(LEADER_LEASE)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(u64::try_from(locked).unwrap(), epoch.0);

    let contender = store.clone();
    let takeover = tokio::spawn(async move {
        contender
            .try_acquire_lease(LEADER_LEASE, "holder-b", at(31), LEASE_TTL)
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !takeover.is_finished(),
        "the takeover must wait for the fenced transaction"
    );
    tx.commit().await.unwrap();
    let lease = takeover.await.unwrap().unwrap().unwrap();
    assert_eq!(
        (lease.holder_id.as_str(), lease.epoch),
        ("holder-b", epoch.next())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_scan_starts_allow_one_running_run() {
    let (_database, stores) = replicas(2).await;
    let epoch = acquire_leader(&stores[0], "holder-a", at(0)).await;
    let mut starts = JoinSet::new();
    for n in 0..8 {
        let store = stores[n % stores.len()].clone();
        starts.spawn(async move {
            store
                .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
                .await
        });
    }
    let results = starts.join_all().await;
    let started: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .collect();
    assert_eq!(started.len(), 1, "{results:?}");
    for result in &results {
        if let Err(error) = result {
            assert_eq!(
                *error,
                StoreError::AlreadyRunning {
                    run_id: started[0].id
                }
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_migrations_are_serialized() {
    let database = fresh_database().await;
    let url = database.url.clone();
    let mut migrations = JoinSet::new();
    for _ in 0..4 {
        let url = url.clone();
        migrations.spawn(async move { connect(&url, false).await.migrate().await });
    }
    for result in migrations.join_all().await {
        result.unwrap();
    }
    connect(&url, false).await.ping().await.unwrap();
}
