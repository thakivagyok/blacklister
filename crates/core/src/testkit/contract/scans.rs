//! Contract tests for listing state, scan runs, fencing, the scan write path and events.

use std::{assert_matches, net::IpAddr};

use jiff::Timestamp;

use super::{
    LEASE_TTL, acquire_leader, assert_empty, at, attempt, collect_pages, health_event, ip,
    labelled_target, leader, listed_state, listing_event, listing_state, new_channel,
    new_notification, new_rbl, new_scan_run, new_target, scan_failed_event, write_events,
    write_states,
};
use crate::{
    domain::{
        Event, EventBody, EventId, EventSource, EventType, ListingStatus, NotListedReason,
        NotificationId, Observation, ObservationError, PairState, PendingChange, RblHealthStatus,
        RblId, ScanCounters, ScanRunId, ScanStatus, ScanTrigger, Severity, TargetId,
        digest_dedupe_key,
    },
    storage::{
        BatchOutcome, ClaimToken, EventFilter, FinalizeRun, LeaseEpoch, ListingCount,
        ListingFilter, ListingSort, ListingState, ListingStats, MarkOutcome, NewNotification,
        NewTarget, NotificationClaim, NotificationListFilter, NotificationStatus, PageRequest,
        PausedKinds, RblHealthUpdate, ScanFilter, ScanRun, Store, StoreError, TargetPatch,
        WriteBatch,
    },
};

type Key = (IpAddr, RblId);

fn keys(rows: &[ListingState]) -> Vec<Key> {
    rows.iter().map(|row| (row.ip, row.rbl_id)).collect()
}

async fn listed_keys<S: Store>(store: &S, filter: ListingFilter) -> Vec<Key> {
    keys(
        &store
            .list_listings(&filter, &PageRequest::default())
            .await
            .unwrap()
            .items,
    )
}

fn finalize(status: ScanStatus, finished_at: Timestamp) -> FinalizeRun {
    FinalizeRun {
        status,
        counters: ScanCounters::default(),
        error: None,
        finished_at,
        events: Vec::new(),
        notifications: Vec::new(),
    }
}

/// Starts a run at `started_at` and, unless `status` is `Running`, finalizes it one second
/// later.
async fn run_with<S: Store>(
    store: &S,
    epoch: LeaseEpoch,
    trigger: ScanTrigger,
    status: ScanStatus,
    started_at: i64,
) -> ScanRun {
    let run = store
        .start_run(epoch, new_scan_run(trigger), at(started_at))
        .await
        .unwrap();
    if status == ScanStatus::Running {
        return run;
    }
    store
        .finalize_run(epoch, run.id, finalize(status, at(started_at + 1)))
        .await
        .unwrap()
}

async fn events_matching<S: Store>(store: &S, filter: EventFilter) -> Vec<Event> {
    store
        .list_events(&filter, &PageRequest::default())
        .await
        .unwrap()
        .items
}

// ---------------------------------------------------------------------------------------------
// Listing state
// ---------------------------------------------------------------------------------------------

/// Point lookups return rows whether orphaned or not, ordered by address (numerically, IPv4
/// first) and RBL id.
pub async fn listings_get_and_for_ips<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let b = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (nine, ten, v6) = (ip("192.0.2.9"), ip("192.0.2.10"), ip("2001:db8::1"));
    let rows = vec![
        listing_state(v6, a, ListingStatus::Listed, at(1)),
        listing_state(ten, b, ListingStatus::NotListed, at(2)),
        listing_state(ten, a, ListingStatus::Listed, at(3)),
        listing_state(nine, a, ListingStatus::Listed, at(4)),
    ];
    write_states(store, epoch, rows.clone()).await;

    assert_eq!(
        store.get_listing_state(ten, b).await.unwrap(),
        Some(rows[1].clone())
    );
    assert_eq!(store.get_listing_state(nine, b).await.unwrap(), None);
    assert_eq!(
        store.get_listing_state(ip("192.0.2.11"), a).await.unwrap(),
        None
    );

    let of_ten = store.listing_states_for_ip(ten).await.unwrap();
    assert_eq!(of_ten, vec![rows[2].clone(), rows[1].clone()]);
    assert_empty(store.listing_states_for_ip(ip("192.0.2.11")).await.unwrap());

    let several = store
        .listing_states_for_ips(&[v6, ten, ip("192.0.2.11"), nine])
        .await
        .unwrap();
    assert_eq!(keys(&several), vec![(nine, a), (ten, a), (ten, b), (v6, a)]);
    assert_eq!(
        keys(&store.listing_states_for_ips(&[ten]).await.unwrap()),
        vec![(ten, a), (ten, b)]
    );
    assert_empty(store.listing_states_for_ips(&[]).await.unwrap());
}

/// The listings listing filters by status, RBL, minimum severity, address and change time.
pub async fn listings_filters<S: Store>(store: &S) {
    let epoch = leader(store).await;
    store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    store
        .create_target(new_target("2001:db8::/120"), at(0))
        .await
        .unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let b = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (one, two, v6) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("2001:db8::1"));
    let never_observed = ListingState::new(two, b);
    let rows = vec![
        listed_state(one, a, Severity::High, at(10)),
        listing_state(one, b, ListingStatus::NotListed, at(20)),
        listed_state(two, a, Severity::Low, at(30)),
        never_observed,
        listed_state(v6, b, Severity::Critical, at(40)),
    ];
    write_states(store, epoch, rows).await;
    let (r1, r2, r3, r4, r5) = ((one, a), (one, b), (two, a), (two, b), (v6, b));

    assert_eq!(
        listed_keys(store, ListingFilter::default()).await,
        vec![r1, r2, r3, r4, r5]
    );
    let status = |status| ListingFilter {
        status: Some(status),
        ..ListingFilter::default()
    };
    assert_eq!(
        listed_keys(store, status(ListingStatus::Listed)).await,
        vec![r1, r3, r5]
    );
    assert_eq!(
        listed_keys(store, status(ListingStatus::NotListed)).await,
        vec![r2]
    );
    assert_eq!(
        listed_keys(store, status(ListingStatus::Unknown)).await,
        vec![r4]
    );
    let on_b = ListingFilter {
        rbl_id: Some(b),
        ..ListingFilter::default()
    };
    assert_eq!(listed_keys(store, on_b).await, vec![r2, r4, r5]);
    // Rows without a severity never match a severity filter.
    let min = |severity| ListingFilter {
        min_severity: Some(severity),
        ..ListingFilter::default()
    };
    assert_eq!(
        listed_keys(store, min(Severity::Medium)).await,
        vec![r1, r5]
    );
    assert_eq!(
        listed_keys(store, min(Severity::Info)).await,
        vec![r1, r3, r5]
    );
    let of_two = ListingFilter {
        ip: Some(two),
        ..ListingFilter::default()
    };
    assert_eq!(listed_keys(store, of_two).await, vec![r3, r4]);
    // `changed_since` is inclusive; rows that never changed do not match.
    let since = ListingFilter {
        changed_since: Some(at(30)),
        ..ListingFilter::default()
    };
    assert_eq!(listed_keys(store, since).await, vec![r3, r5]);
    let combined = ListingFilter {
        rbl_id: Some(a),
        min_severity: Some(Severity::High),
        ..status(ListingStatus::Listed)
    };
    assert_eq!(listed_keys(store, combined).await, vec![r1]);
    let nothing = ListingFilter {
        rbl_id: Some(a),
        ..status(ListingStatus::NotListed)
    };
    assert_empty(listed_keys(store, nothing).await);
}

/// `target_id` selects the rows inside one target's block, `label` the rows covered by an
/// enabled target carrying the label.
pub async fn listings_target_and_label_filters<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let lower = store
        .create_target(labelled_target("192.0.2.0/25", &["mail"]), at(0))
        .await
        .unwrap();
    let upper = labelled_target("192.0.2.128/25", &["web", "prod"]);
    let upper = store.create_target(upper, at(0)).await.unwrap();
    let whole = NewTarget {
        enabled: false,
        ..labelled_target("192.0.2.0/24", &["all"])
    };
    let whole = store.create_target(whole, at(0)).await.unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (low, high, orphan) = (ip("192.0.2.1"), ip("192.0.2.200"), ip("198.51.100.1"));
    let rows = [low, high, orphan].map(|addr| listing_state(addr, a, ListingStatus::Listed, at(1)));
    write_states(store, epoch, rows.to_vec()).await;

    let target = |id| ListingFilter {
        target_id: Some(id),
        ..ListingFilter::default()
    };
    assert_eq!(listed_keys(store, target(lower.id)).await, vec![(low, a)]);
    assert_eq!(listed_keys(store, target(upper.id)).await, vec![(high, a)]);
    // The block of a disabled target still selects rows other enabled targets cover.
    assert_eq!(
        listed_keys(store, target(whole.id)).await,
        vec![(low, a), (high, a)]
    );
    assert_empty(listed_keys(store, target(TargetId::generate())).await);

    let label = |label: &str| ListingFilter {
        label: Some(label.to_owned()),
        ..Default::default()
    };
    assert_eq!(listed_keys(store, label("mail")).await, vec![(low, a)]);
    assert_eq!(listed_keys(store, label("prod")).await, vec![(high, a)]);
    assert_empty(listed_keys(store, label("all")).await);
    assert_empty(listed_keys(store, label("nope")).await);
    let both = ListingFilter {
        target_id: Some(lower.id),
        ..label("prod")
    };
    assert_empty(listed_keys(store, both).await);
}

/// Rows not covered by an enabled target are hidden from the listing unless asked for, and
/// reappear as soon as a target covers them again.
pub async fn listings_orphans<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let target = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (covered, orphan) = (ip("192.0.2.1"), ip("198.51.100.1"));
    let rows = [covered, orphan].map(|addr| listing_state(addr, a, ListingStatus::Listed, at(1)));
    write_states(store, epoch, rows.to_vec()).await;
    let with_orphans = || ListingFilter {
        include_orphans: true,
        ..ListingFilter::default()
    };

    assert_eq!(
        listed_keys(store, ListingFilter::default()).await,
        vec![(covered, a)]
    );
    assert_eq!(
        listed_keys(store, with_orphans()).await,
        vec![(covered, a), (orphan, a)]
    );
    // Point lookups do not care.
    assert!(store.get_listing_state(orphan, a).await.unwrap().is_some());
    assert_eq!(store.listing_states_for_ip(orphan).await.unwrap().len(), 1);

    let disable = TargetPatch {
        enabled: Some(false),
        ..TargetPatch::default()
    };
    store
        .update_target(target.id, disable, at(2))
        .await
        .unwrap();
    assert_empty(listed_keys(store, ListingFilter::default()).await);
    assert_eq!(listed_keys(store, with_orphans()).await.len(), 2);

    let adopter = store
        .create_target(new_target("198.51.100.0/24"), at(3))
        .await
        .unwrap();
    assert_eq!(
        listed_keys(store, ListingFilter::default()).await,
        vec![(orphan, a)]
    );
    store.delete_target(adopter.id).await.unwrap();
    assert_empty(listed_keys(store, ListingFilter::default()).await);

    let enable = TargetPatch {
        enabled: Some(true),
        ..TargetPatch::default()
    };
    store.update_target(target.id, enable, at(4)).await.unwrap();
    assert_eq!(
        listed_keys(store, ListingFilter::default()).await,
        vec![(covered, a)]
    );
}

/// Both sort orders are total and stable across pages.
pub async fn listings_sorts_and_pagination<S: Store>(store: &S) {
    let epoch = leader(store).await;
    store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let b = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (two, three, ten) = (ip("192.0.2.2"), ip("192.0.2.3"), ip("192.0.2.10"));
    let rows = vec![
        listing_state(three, b, ListingStatus::NotListed, at(10)),
        listing_state(ten, a, ListingStatus::Listed, at(50)),
        listing_state(three, a, ListingStatus::Listed, at(40)),
        listing_state(two, b, ListingStatus::Listed, at(40)),
        listing_state(two, a, ListingStatus::Listed, at(40)),
    ];
    write_states(store, epoch, rows).await;

    // Addresses sort numerically: 192.0.2.10 comes after 192.0.2.3.
    let by_ip = vec![(two, a), (two, b), (three, a), (three, b), (ten, a)];
    let filter = ListingFilter::default();
    assert_eq!(listed_keys(store, filter.clone()).await, by_ip);
    let walked = collect_pages(2, async |page| store.list_listings(&filter, &page).await).await;
    assert_eq!(keys(&walked), by_ip);

    // Most recently changed first; ties broken by address, then RBL id.
    let recent = vec![(ten, a), (two, a), (two, b), (three, a), (three, b)];
    let filter = ListingFilter {
        sort: ListingSort::Recent,
        ..ListingFilter::default()
    };
    assert_eq!(listed_keys(store, filter.clone()).await, recent);
    let walked = collect_pages(2, async |page| store.list_listings(&filter, &page).await).await;
    assert_eq!(keys(&walked), recent);
    let walked = collect_pages(1, async |page| store.list_listings(&filter, &page).await).await;
    assert_eq!(keys(&walked), recent);

    // Filters and pagination combine.
    let filter = ListingFilter {
        status: Some(ListingStatus::Listed),
        ..filter
    };
    let walked = collect_pages(3, async |page| store.list_listings(&filter, &page).await).await;
    assert_eq!(keys(&walked), recent[..4]);
}

/// Stats and the per-RBL listed count ignore orphans.
pub async fn listings_stats_and_counts<S: Store>(store: &S) {
    assert_eq!(
        store.listing_stats().await.unwrap(),
        ListingStats::default()
    );
    let epoch = leader(store).await;
    let target = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let b = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let (one, two, three, four) = (
        ip("192.0.2.1"),
        ip("192.0.2.2"),
        ip("192.0.2.3"),
        ip("192.0.2.4"),
    );
    let rows = vec![
        listed_state(one, a, Severity::High, at(1)),
        listed_state(one, b, Severity::Low, at(1)),
        listed_state(two, a, Severity::High, at(1)),
        listing_state(two, b, ListingStatus::NotListed, at(1)),
        listing_state(three, a, ListingStatus::NotListed, at(1)),
        listed_state(four, a, Severity::Low, at(1)),
        listed_state(ip("198.51.100.1"), a, Severity::Critical, at(1)),
    ];
    write_states(store, epoch, rows).await;

    let count = |rbl_id, severity, count| ListingCount {
        rbl_id,
        severity: Some(severity),
        count,
    };
    let stats = store.listing_stats().await.unwrap();
    assert_eq!(
        stats,
        ListingStats {
            tracked_ips: 4,
            listed_ips: 3,
            listed_pairs: 4,
            by_rbl: vec![
                count(a, Severity::Low, 1),
                count(a, Severity::High, 2),
                count(b, Severity::Low, 1)
            ],
        }
    );
    assert_eq!(store.listed_count(a).await.unwrap(), 3);
    assert_eq!(store.listed_count(b).await.unwrap(), 1);
    assert_eq!(store.listed_count(RblId::generate()).await.unwrap(), 0);

    store.delete_target(target.id).await.unwrap();
    assert_eq!(
        store.listing_stats().await.unwrap(),
        ListingStats::default()
    );
    assert_eq!(store.listed_count(a).await.unwrap(), 0);
}

/// Pruning deletes orphans last checked before the cutoff (or never) and nothing else.
pub async fn listings_prune_orphans<S: Store>(store: &S) {
    let epoch = leader(store).await;
    store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let covered = ip("192.0.2.1");
    let (stale, fresh, never) = (ip("198.51.100.1"), ip("198.51.100.2"), ip("198.51.100.3"));
    let rows = vec![
        listing_state(covered, a, ListingStatus::Listed, at(10)),
        listing_state(stale, a, ListingStatus::Listed, at(10)),
        listing_state(fresh, a, ListingStatus::Listed, at(100)),
        ListingState::new(never, a),
    ];
    write_states(store, epoch, rows).await;

    assert_eq!(store.prune_orphaned_states(at(50)).await.unwrap(), 2);
    assert_eq!(store.get_listing_state(stale, a).await.unwrap(), None);
    assert_eq!(store.get_listing_state(never, a).await.unwrap(), None);
    assert!(store.get_listing_state(fresh, a).await.unwrap().is_some());
    assert!(store.get_listing_state(covered, a).await.unwrap().is_some());
    assert_eq!(store.prune_orphaned_states(at(50)).await.unwrap(), 0);

    // "Before" is strict: a row checked exactly at the cutoff stays.
    assert_eq!(store.prune_orphaned_states(at(100)).await.unwrap(), 0);
    assert_eq!(store.prune_orphaned_states(at(101)).await.unwrap(), 1);
    assert!(store.get_listing_state(covered, a).await.unwrap().is_some());
}

// ---------------------------------------------------------------------------------------------
// Scan runs
// ---------------------------------------------------------------------------------------------

/// A run starts `running` with zero counters; a second run cannot start until it ended.
pub async fn scans_start_and_single_running<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let new = new_scan_run(ScanTrigger::Manual);
    let run = store.start_run(epoch, new.clone(), at(1)).await.unwrap();
    assert_eq!(run.trigger, ScanTrigger::Manual);
    assert_eq!(run.status, ScanStatus::Running);
    assert_eq!(
        (run.notify, run.requested_by.clone()),
        (new.notify, new.requested_by.clone())
    );
    assert_eq!(run.scope, new.scope);
    assert_eq!(run.lease_epoch, epoch);
    assert_eq!((run.started_at, run.finished_at), (at(1), None));
    assert_eq!(
        (run.counters, run.error.clone()),
        (ScanCounters::default(), None)
    );
    assert_eq!(store.get_run(run.id).await.unwrap(), run);
    assert_matches!(
        store.get_run(ScanRunId::generate()).await,
        Err(StoreError::NotFound { .. })
    );

    let second = store
        .start_run(epoch, new_scan_run(ScanTrigger::Schedule), at(2))
        .await;
    assert_eq!(second, Err(StoreError::AlreadyRunning { run_id: run.id }));

    store
        .finalize_run(epoch, run.id, finalize(ScanStatus::Completed, at(3)))
        .await
        .unwrap();
    let next = store
        .start_run(epoch, new_scan_run(ScanTrigger::Schedule), at(4))
        .await
        .unwrap();
    assert_ne!(next.id, run.id);
    assert_eq!(next.status, ScanStatus::Running);
}

/// Progress overwrites the counters of a running run only.
pub async fn scans_progress<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let counters = ScanCounters {
        ips_total: 256,
        checks_total: 512,
        checks_done: 100,
        listed: 3,
        not_listed: 90,
        errors: 7,
        skipped: 2,
        transitions: 1,
    };
    store
        .update_progress(epoch, run.id, counters)
        .await
        .unwrap();
    let stored = store.get_run(run.id).await.unwrap();
    assert_eq!(
        stored,
        ScanRun {
            counters,
            ..run.clone()
        }
    );

    store
        .finalize_run(epoch, run.id, finalize(ScanStatus::Cancelled, at(3)))
        .await
        .unwrap();
    assert_matches!(
        store
            .update_progress(
                epoch,
                run.id,
                ScanCounters {
                    checks_done: 1,
                    ..counters
                }
            )
            .await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(
        store.get_run(run.id).await.unwrap().counters,
        ScanCounters::default()
    );
}

/// Finalizing sets the final fields and inserts the given events and outbox rows.
pub async fn scans_finalize_sets_fields_and_inserts<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let transition = listing_event(Some(run.id), &rbl, ip("192.0.2.1"), true, at(2));
    write_events(store, epoch, vec![transition.clone()]).await;

    let failure = scan_failed_event(run.id, at(50));
    let digest = new_notification(channel, &digest_dedupe_key(run.id), at(50));
    let counters = ScanCounters {
        checks_total: 10,
        checks_done: 4,
        errors: 4,
        ..Default::default()
    };
    let input = FinalizeRun {
        status: ScanStatus::Failed,
        counters,
        error: Some("resolver unreachable".to_owned()),
        finished_at: at(50),
        events: vec![failure.clone()],
        notifications: vec![digest.clone()],
    };
    let finished = store.finalize_run(epoch, run.id, input).await.unwrap();
    assert_eq!(
        finished,
        ScanRun {
            status: ScanStatus::Failed,
            counters,
            error: Some("resolver unreachable".to_owned()),
            finished_at: Some(at(50)),
            ..run.clone()
        }
    );
    assert_eq!(store.get_run(run.id).await.unwrap(), finished);
    assert_eq!(
        store.events_for_scan(run.id).await.unwrap(),
        vec![transition, failure]
    );

    let queued = store
        .get_notification(digest.id)
        .await
        .unwrap()
        .notification;
    assert_eq!(queued.channel_id, channel);
    assert_eq!(queued.dedupe_key, digest_dedupe_key(run.id));
    assert_eq!(queued.payload, digest.payload);
    assert_eq!(queued.status, NotificationStatus::Pending);
    assert_eq!(
        (queued.created_at, queued.next_attempt_at, queued.attempts),
        (at(50), at(50), 0)
    );
}

/// Finalizing needs a running run and a terminal status; a rejected call writes nothing.
pub async fn scans_finalize_conflicts<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let with_rows = |status, second: i64| FinalizeRun {
        events: vec![scan_failed_event(run.id, at(second))],
        notifications: vec![new_notification(
            channel,
            &digest_dedupe_key(run.id),
            at(second),
        )],
        ..finalize(status, at(second))
    };
    let notifications = async || {
        let filter = NotificationListFilter::default();
        store
            .list_notifications(&filter, &PageRequest::default())
            .await
            .unwrap()
            .items
            .len()
    };

    // `running` is not a final status.
    assert_matches!(
        store
            .finalize_run(epoch, run.id, with_rows(ScanStatus::Running, 5))
            .await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(store.get_run(run.id).await.unwrap(), run);
    assert_empty(store.events_for_scan(run.id).await.unwrap());
    assert_eq!(notifications().await, 0);

    let done = store
        .finalize_run(epoch, run.id, finalize(ScanStatus::Completed, at(6)))
        .await
        .unwrap();

    // A finished run cannot be finalized again.
    assert_matches!(
        store
            .finalize_run(epoch, run.id, with_rows(ScanStatus::Cancelled, 7))
            .await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(store.get_run(run.id).await.unwrap(), done);
    assert_empty(store.events_for_scan(run.id).await.unwrap());
    assert_eq!(notifications().await, 0);
}

/// The run listing is newest first, filters by status and trigger, and paginates.
pub async fn scans_list_filter_pagination<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let plan = [
        (ScanTrigger::Schedule, ScanStatus::Completed),
        (ScanTrigger::Manual, ScanStatus::Failed),
        (ScanTrigger::Schedule, ScanStatus::Completed),
        (ScanTrigger::Startup, ScanStatus::Cancelled),
        (ScanTrigger::Manual, ScanStatus::Running),
    ];
    let mut runs = Vec::new();
    for (started_at, (trigger, status)) in (10..).step_by(10).zip(plan) {
        runs.push(run_with(store, epoch, trigger, status, started_at).await);
    }
    let pick =
        |indexes: &[usize]| -> Vec<ScanRun> { indexes.iter().map(|&n| runs[n].clone()).collect() };
    let list = async |filter: ScanFilter| {
        store
            .list_runs(&filter, &PageRequest::default())
            .await
            .unwrap()
            .items
    };

    assert_eq!(list(ScanFilter::default()).await, pick(&[4, 3, 2, 1, 0]));
    let completed = ScanFilter {
        status: Some(ScanStatus::Completed),
        trigger: None,
    };
    assert_eq!(list(completed).await, pick(&[2, 0]));
    let manual = ScanFilter {
        status: None,
        trigger: Some(ScanTrigger::Manual),
    };
    assert_eq!(list(manual).await, pick(&[4, 1]));
    let failed_manual = ScanFilter {
        status: Some(ScanStatus::Failed),
        trigger: Some(ScanTrigger::Manual),
    };
    assert_eq!(list(failed_manual).await, pick(&[1]));
    let none = ScanFilter {
        status: Some(ScanStatus::Interrupted),
        trigger: None,
    };
    assert_empty(list(none).await);

    let filter = ScanFilter::default();
    let walked = collect_pages(2, async |page| store.list_runs(&filter, &page).await).await;
    assert_eq!(walked, pick(&[4, 3, 2, 1, 0]));
}

/// `running_runs` and `last_completed_run` follow the lifecycle of runs.
pub async fn scans_running_and_last_completed<S: Store>(store: &S) {
    let epoch = leader(store).await;
    assert_empty(store.running_runs().await.unwrap());
    assert_eq!(store.last_completed_run().await.unwrap(), None);

    let first = store
        .start_run(epoch, new_scan_run(ScanTrigger::Startup), at(10))
        .await
        .unwrap();
    assert_eq!(store.running_runs().await.unwrap(), vec![first.clone()]);
    assert_eq!(store.last_completed_run().await.unwrap(), None);
    let first = store
        .finalize_run(epoch, first.id, finalize(ScanStatus::Completed, at(11)))
        .await
        .unwrap();
    assert_empty(store.running_runs().await.unwrap());
    assert_eq!(
        store.last_completed_run().await.unwrap(),
        Some(first.clone())
    );

    run_with(store, epoch, ScanTrigger::Schedule, ScanStatus::Failed, 20).await;
    assert_eq!(store.last_completed_run().await.unwrap(), Some(first));
    let third = run_with(
        store,
        epoch,
        ScanTrigger::Schedule,
        ScanStatus::Completed,
        30,
    )
    .await;
    let fourth = run_with(store, epoch, ScanTrigger::Manual, ScanStatus::Running, 40).await;
    assert_eq!(store.running_runs().await.unwrap(), vec![fourth]);
    assert_eq!(store.last_completed_run().await.unwrap(), Some(third));
}

/// `events_for_scan` returns the events of one scan in the order they occurred.
pub async fn scans_events_for_scan_order<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let addr = ip("192.0.2.1");
    let late = listing_event(Some(run.id), &rbl, addr, false, at(30));
    let early = listing_event(Some(run.id), &rbl, addr, true, at(10));
    let early_too = listing_event(Some(run.id), &rbl, ip("192.0.2.2"), true, at(10));
    let unrelated = listing_event(None, &rbl, addr, true, at(5));
    let other_scan = listing_event(Some(ScanRunId::generate()), &rbl, addr, true, at(6));
    let batch = vec![
        late.clone(),
        other_scan,
        early_too.clone(),
        unrelated,
        early.clone(),
    ];
    write_events(store, epoch, batch).await;

    // Time first, then id (`early` was generated before `early_too`).
    assert_eq!(
        store.events_for_scan(run.id).await.unwrap(),
        vec![early, early_too, late]
    );
    assert_empty(store.events_for_scan(ScanRunId::generate()).await.unwrap());
}

/// A new leader finalizes the run its predecessor left behind and can then start its own.
pub async fn scans_new_leader_finalizes_old_run<S: Store>(store: &S) {
    let old = acquire_leader(store, "holder-a", at(0)).await;
    let orphaned = store
        .start_run(old, new_scan_run(ScanTrigger::Schedule), at(1))
        .await
        .unwrap();

    let new = acquire_leader(store, "holder-b", at(100)).await;
    assert!(new > old);
    assert_eq!(store.running_runs().await.unwrap(), vec![orphaned.clone()]);

    let interrupted = finalize(ScanStatus::Interrupted, at(101));
    assert_matches!(
        store
            .finalize_run(old, orphaned.id, interrupted.clone())
            .await,
        Err(StoreError::Fenced { .. })
    );
    let finished = store
        .finalize_run(new, orphaned.id, interrupted)
        .await
        .unwrap();
    assert_eq!(finished.status, ScanStatus::Interrupted);
    assert_eq!(finished.finished_at, Some(at(101)));
    // The run keeps the epoch it was started under.
    assert_eq!(finished.lease_epoch, old);

    let next = store
        .start_run(new, new_scan_run(ScanTrigger::Catchup), at(102))
        .await
        .unwrap();
    assert_eq!(next.lease_epoch, new);
}

// ---------------------------------------------------------------------------------------------
// Fencing
// ---------------------------------------------------------------------------------------------

/// Without a leader lease every fenced method is rejected, whatever epoch is presented.
pub async fn fencing_without_lease<S: Store>(store: &S) {
    // A lease with another name does not make anyone the leader.
    store
        .try_acquire_lease("not-the-leader", "holder-a", at(0), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();
    let epoch = LeaseEpoch(1);
    let run = ScanRunId::generate();
    let notification = NotificationClaim {
        id: NotificationId::generate(),
        token: ClaimToken(1),
    };
    let fenced = |result: Result<(), StoreError>| {
        assert_eq!(
            result,
            Err(StoreError::Fenced {
                presented: epoch,
                current: None
            })
        );
    };

    fenced(
        store
            .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
            .await
            .map(drop),
    );
    fenced(
        store
            .update_progress(epoch, run, ScanCounters::default())
            .await,
    );
    fenced(
        store
            .apply_batch(epoch, WriteBatch::default())
            .await
            .map(drop),
    );
    fenced(
        store
            .finalize_run(epoch, run, finalize(ScanStatus::Completed, at(1)))
            .await
            .map(drop),
    );
    fenced(
        store
            .claim_notifications(epoch, 10, at(1), LEASE_TTL, PausedKinds::NONE)
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_delivered(epoch, notification, attempt(at(1), None), at(1))
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_retry(epoch, notification, at(9), attempt(at(1), Some("x")))
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_dead(epoch, notification, attempt(at(1), Some("x")))
            .await
            .map(drop),
    );
    fenced(
        store
            .release_notifications(epoch, &[notification])
            .await
            .map(drop),
    );
    assert_empty(store.running_runs().await.unwrap());
}

/// After another holder took the lease over, scan writes with the old epoch are rejected and
/// change nothing.
pub async fn fencing_stale_epoch_scan_writes<S: Store>(store: &S) {
    let old = acquire_leader(store, "holder-a", at(0)).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let run = store
        .start_run(old, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let new = acquire_leader(store, "holder-b", at(100)).await;
    let fenced = |result: Result<(), StoreError>| {
        assert_eq!(
            result,
            Err(StoreError::Fenced {
                presented: old,
                current: Some(new)
            })
        );
    };

    // Fencing is checked before anything else, including the single running scan.
    fenced(
        store
            .start_run(old, new_scan_run(ScanTrigger::Manual), at(101))
            .await
            .map(drop),
    );
    let counters = ScanCounters {
        checks_done: 5,
        ..ScanCounters::default()
    };
    fenced(store.update_progress(old, run.id, counters).await);
    let addr = ip("192.0.2.1");
    let batch = WriteBatch {
        states: vec![listing_state(addr, rbl.id, ListingStatus::Listed, at(101))],
        events: vec![listing_event(Some(run.id), &rbl, addr, true, at(101))],
        rbl_health: vec![RblHealthUpdate {
            rbl_id: rbl.id,
            status: RblHealthStatus::Down,
            reason: None,
            checked_at: at(101),
        }],
        ..WriteBatch::default()
    };
    fenced(store.apply_batch(old, batch).await.map(drop));
    fenced(
        store
            .finalize_run(old, run.id, finalize(ScanStatus::Completed, at(102)))
            .await
            .map(drop),
    );

    assert_eq!(store.get_run(run.id).await.unwrap(), run);
    assert_eq!(store.get_listing_state(addr, rbl.id).await.unwrap(), None);
    assert_empty(store.events_for_scan(run.id).await.unwrap());
    assert_eq!(
        store.get_rbl(rbl.id).await.unwrap().health,
        RblHealthStatus::Unknown
    );

    // An epoch from the future is just as wrong.
    assert_matches!(
        store.apply_batch(new.next(), WriteBatch::default()).await,
        Err(StoreError::Fenced { .. })
    );
    store.update_progress(new, run.id, counters).await.unwrap();
}

/// After another holder took the lease over, outbox writes with the old epoch are rejected
/// and change nothing.
pub async fn fencing_stale_epoch_outbox<S: Store>(store: &S) {
    let old = acquire_leader(store, "holder-a", at(0)).await;
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let first = new_notification(channel, "k1", at(1));
    let second = new_notification(channel, "k2", at(200));
    store.enqueue_notification(first.clone()).await.unwrap();
    store.enqueue_notification(second.clone()).await.unwrap();
    let claimed = store
        .claim_notifications(old, 10, at(2), LEASE_TTL, PausedKinds::NONE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let sending = claimed[0].clone();
    let claim = sending.claim();

    let new = acquire_leader(store, "holder-b", at(100)).await;
    let fenced = |result: Result<(), StoreError>| {
        assert_eq!(
            result,
            Err(StoreError::Fenced {
                presented: old,
                current: Some(new)
            })
        );
    };
    fenced(
        store
            .claim_notifications(old, 10, at(300), LEASE_TTL, PausedKinds::NONE)
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_delivered(old, claim, attempt(at(2), None), at(3))
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_retry(old, claim, at(400), attempt(at(2), Some("x")))
            .await
            .map(drop),
    );
    fenced(
        store
            .mark_dead(old, claim, attempt(at(2), Some("x")))
            .await
            .map(drop),
    );
    fenced(store.release_notifications(old, &[claim]).await.map(drop));

    let detail = store.get_notification(first.id).await.unwrap();
    assert_eq!(detail.notification, sending.notification);
    assert_empty(detail.attempts);
    let untouched = store
        .get_notification(second.id)
        .await
        .unwrap()
        .notification;
    assert_eq!(untouched.status, NotificationStatus::Pending);

    // The new leader can finish the delivery its predecessor claimed.
    assert_eq!(
        store
            .mark_delivered(new, claim, attempt(at(2), None), at(101))
            .await
            .unwrap(),
        MarkOutcome::Recorded
    );
}

// ---------------------------------------------------------------------------------------------
// The scan write path
// ---------------------------------------------------------------------------------------------

/// Listing rows are upserted as a whole, keyed by `(ip, rbl_id)`, and round-trip exactly.
pub async fn batch_upserts_states<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap()
        .id;
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap();
    let addr = ip("192.0.2.1");
    assert_eq!(
        store
            .apply_batch(epoch, WriteBatch::default())
            .await
            .unwrap(),
        BatchOutcome::default()
    );

    let first = ListingState {
        last_answer: Some(Observation::Listed {
            codes: vec![[127, 0, 0, 2].into(), [127, 0, 0, 4].into()],
            unknown_extra_codes: vec![[127, 0, 0, 99].into()],
            txt: Some(vec![
                "listed, see https://example.org/?ip=192.0.2.1".to_owned(),
            ]),
        }),
        last_scan_id: Some(run.id),
        ..listed_state(addr, rbl, Severity::Critical, at(2))
    };
    let batch = WriteBatch {
        states: vec![first.clone()],
        ..WriteBatch::default()
    };
    let outcome = store.apply_batch(epoch, batch).await.unwrap();
    assert_eq!(
        outcome,
        BatchOutcome {
            states_written: 1,
            events_written: 0,
            notifications_enqueued: 0
        }
    );
    assert_eq!(
        store.get_listing_state(addr, rbl).await.unwrap(),
        Some(first)
    );

    let second = ListingState {
        ip: addr,
        rbl_id: rbl,
        state: PairState {
            status: ListingStatus::Listed,
            since: Some(at(2)),
            pending: Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 1,
                since: at(8),
            }),
            consecutive_errors: 2,
        },
        severity: Some(Severity::Critical),
        last_checked_at: Some(at(9)),
        last_success_at: Some(at(8)),
        last_answer: Some(Observation::NotListed {
            reason: NotListedReason::NxDomain,
        }),
        last_error: Some(ObservationError::Timeout),
        last_scan_id: None,
    };
    let other = listing_state(ip("2001:db8::1"), rbl, ListingStatus::NotListed, at(9));
    write_states(store, epoch, vec![second.clone(), other.clone()]).await;
    assert_eq!(
        store.listing_states_for_ip(addr).await.unwrap(),
        vec![second]
    );
    assert_eq!(
        store.get_listing_state(other.ip, rbl).await.unwrap(),
        Some(other)
    );
}

/// An event whose id already exists is skipped, within and across batches.
pub async fn batch_skips_duplicate_events<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let addr = ip("192.0.2.1");
    let first = listing_event(None, &rbl, addr, true, at(1));
    let second = listing_event(None, &rbl, addr, false, at(2));
    let third = health_event(&rbl, at(3));
    let fourth = listing_event(None, &rbl, addr, true, at(4));
    let write = async |events: Vec<Event>| {
        let batch = WriteBatch {
            events,
            ..WriteBatch::default()
        };
        store
            .apply_batch(epoch, batch)
            .await
            .unwrap()
            .events_written
    };

    assert_eq!(write(vec![first.clone(), second.clone()]).await, 2);
    assert_eq!(write(vec![second.clone(), third.clone()]).await, 1);
    assert_eq!(write(vec![fourth.clone(), fourth.clone()]).await, 1);
    assert_eq!(write(vec![first.clone()]).await, 0);
    assert_eq!(
        events_matching(store, EventFilter::default()).await,
        vec![fourth, third, second, first]
    );
}

/// Batch notifications are deduplicated per channel, skipped for unknown channels and
/// stored as `pending` or `suppressed`.
pub async fn batch_notification_rules<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let ops = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let dev = store
        .create_channel(new_channel("dev"), at(0))
        .await
        .unwrap()
        .id;
    let gone = new_channel("gone").id;

    let for_ops = new_notification(ops, "event:x", at(5));
    let for_dev = new_notification(dev, "event:x", at(5));
    let duplicate = new_notification(ops, "event:x", at(5));
    let orphaned = new_notification(gone, "event:x", at(5));
    let suppressed = NewNotification {
        suppressed: true,
        ..new_notification(ops, "event:y", at(5))
    };
    let batch = WriteBatch {
        notifications: vec![
            for_ops.clone(),
            for_dev.clone(),
            duplicate.clone(),
            orphaned.clone(),
            suppressed.clone(),
        ],
        ..WriteBatch::default()
    };
    let outcome = store.apply_batch(epoch, batch).await.unwrap();
    assert_eq!(
        outcome,
        BatchOutcome {
            states_written: 0,
            events_written: 0,
            notifications_enqueued: 3
        }
    );

    let stored = store.get_notification(for_ops.id).await.unwrap();
    assert_empty(stored.attempts);
    let stored = stored.notification;
    assert_eq!(
        (stored.channel_id, stored.dedupe_key.as_str()),
        (ops, "event:x")
    );
    assert_eq!(stored.payload, for_ops.payload);
    assert_eq!(stored.status, NotificationStatus::Pending);
    assert_eq!(
        (stored.attempts, stored.locked_until, stored.delivered_at),
        (0, None, None)
    );
    assert_eq!((stored.created_at, stored.next_attempt_at), (at(5), at(5)));
    assert_eq!((stored.last_error, stored.last_http_status), (None, None));
    assert_eq!(
        store
            .get_notification(for_dev.id)
            .await
            .unwrap()
            .notification
            .channel_id,
        dev
    );
    let stored = store
        .get_notification(suppressed.id)
        .await
        .unwrap()
        .notification;
    assert_eq!(stored.status, NotificationStatus::Suppressed);
    for skipped in [duplicate.id, orphaned.id] {
        assert_matches!(
            store.get_notification(skipped).await,
            Err(StoreError::NotFound { .. })
        );
    }

    // The key stays taken in later batches, whatever happened to the row since.
    let later = WriteBatch {
        notifications: vec![
            new_notification(ops, "event:x", at(9)),
            new_notification(ops, "event:y", at(9)),
        ],
        ..WriteBatch::default()
    };
    assert_eq!(
        store
            .apply_batch(epoch, later)
            .await
            .unwrap()
            .notifications_enqueued,
        0
    );
}

/// RBL health changes of a batch are applied together with their events.
pub async fn batch_applies_rbl_health<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let untouched = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap();
    let event = health_event(&rbl, at(7));
    let batch = WriteBatch {
        events: vec![event.clone()],
        rbl_health: vec![RblHealthUpdate {
            rbl_id: rbl.id,
            status: RblHealthStatus::Down,
            reason: Some("positive test point not listed".to_owned()),
            checked_at: at(7),
        }],
        ..WriteBatch::default()
    };
    let outcome = store.apply_batch(epoch, batch).await.unwrap();
    assert_eq!(
        outcome,
        BatchOutcome {
            states_written: 0,
            events_written: 1,
            notifications_enqueued: 0
        }
    );

    let stored = store.get_rbl(rbl.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    assert_eq!(
        stored.health_reason.as_deref(),
        Some("positive test point not listed")
    );
    assert_eq!(stored.health_checked_at, Some(at(7)));
    assert_eq!(stored.updated_at, rbl.updated_at);
    assert_eq!(store.get_rbl(untouched.id).await.unwrap(), untouched);
    assert_eq!(
        events_matching(store, EventFilter::default()).await,
        vec![event]
    );
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The event listing filters by type, address, RBL, scan and time window.
pub async fn events_filters<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let a = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let b = store
        .create_rbl(new_rbl("b.example.org"), at(0))
        .await
        .unwrap();
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap()
        .id;
    let (one, two) = (ip("192.0.2.1"), ip("2001:db8::2"));
    let e1 = listing_event(Some(run), &a, one, true, at(10));
    let e2 = listing_event(Some(run), &a, one, false, at(20));
    let e3 = listing_event(None, &b, two, true, at(30));
    let e4 = health_event(&b, at(40));
    let e5 = scan_failed_event(run, at(50));
    let all = [&e1, &e2, &e3, &e4, &e5].map(Clone::clone);
    write_events(store, epoch, all.to_vec()).await;
    let pick = |events: &[&Event]| -> Vec<Event> { events.iter().map(|&e| e.clone()).collect() };

    assert_eq!(
        events_matching(store, EventFilter::default()).await,
        pick(&[&e5, &e4, &e3, &e2, &e1])
    );
    let kind = |kind| EventFilter {
        kind: Some(kind),
        ..EventFilter::default()
    };
    assert_eq!(
        events_matching(store, kind(EventType::ListingListed)).await,
        pick(&[&e3, &e1])
    );
    assert_eq!(
        events_matching(store, kind(EventType::ListingCleared)).await,
        pick(&[&e2])
    );
    assert_eq!(
        events_matching(store, kind(EventType::RblHealthChanged)).await,
        pick(&[&e4])
    );
    assert_eq!(
        events_matching(store, kind(EventType::ScanFailed)).await,
        pick(&[&e5])
    );
    let of_ip = |addr| EventFilter {
        ip: Some(addr),
        ..EventFilter::default()
    };
    assert_eq!(events_matching(store, of_ip(one)).await, pick(&[&e2, &e1]));
    assert_eq!(events_matching(store, of_ip(two)).await, pick(&[&e3]));
    let of_b = EventFilter {
        rbl_id: Some(b.id),
        ..EventFilter::default()
    };
    assert_eq!(events_matching(store, of_b).await, pick(&[&e4, &e3]));
    let of_scan = EventFilter {
        scan_id: Some(run),
        ..EventFilter::default()
    };
    assert_eq!(
        events_matching(store, of_scan).await,
        pick(&[&e5, &e2, &e1])
    );
    // `since` is inclusive, `until` exclusive.
    let since = EventFilter {
        since: Some(at(30)),
        ..EventFilter::default()
    };
    assert_eq!(events_matching(store, since).await, pick(&[&e5, &e4, &e3]));
    let until = EventFilter {
        until: Some(at(30)),
        ..EventFilter::default()
    };
    assert_eq!(events_matching(store, until).await, pick(&[&e2, &e1]));
    let window = EventFilter {
        since: Some(at(20)),
        until: Some(at(40)),
        ..EventFilter::default()
    };
    assert_eq!(events_matching(store, window).await, pick(&[&e3, &e2]));
    let combined = EventFilter {
        rbl_id: Some(a.id),
        ..kind(EventType::ListingListed)
    };
    assert_eq!(events_matching(store, combined).await, pick(&[&e1]));
    let nothing = EventFilter {
        ip: Some(two),
        ..kind(EventType::ListingCleared)
    };
    assert_empty(events_matching(store, nothing).await);
}

/// A `listing.changed` event (stays listed, codes and severity changed) round-trips with its
/// previous codes and severity, and is found by its type, address, RBL and scan.
pub async fn events_listing_changed<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("zen.example.org"), at(0))
        .await
        .unwrap();
    let run = store
        .start_run(epoch, new_scan_run(ScanTrigger::Manual), at(1))
        .await
        .unwrap()
        .id;
    let addr = ip("192.0.2.1");
    let listed = listing_event(Some(run), &rbl, addr, true, at(10));
    let EventBody::ListingListed(mut change) = listed.body.clone() else {
        unreachable!("listing_event(.., true, ..) is a listing")
    };
    change.event_id = EventId::generate();
    change.occurred_at = at(20);
    change.from = ListingStatus::Listed;
    change.previous_codes = Some(change.codes.clone());
    change.previous_severity = change.severity;
    change.codes = vec![[127, 0, 0, 2].into(), [127, 0, 0, 4].into()];
    change.severity = Some(Severity::Critical);
    let changed = Event {
        scan_id: Some(run),
        source: EventSource::Scan,
        body: EventBody::ListingChanged(change),
    };
    write_events(store, epoch, vec![listed.clone(), changed.clone()]).await;

    let kind = EventFilter {
        kind: Some(EventType::ListingChanged),
        ..EventFilter::default()
    };
    assert_eq!(
        events_matching(store, kind).await,
        std::slice::from_ref(&changed)
    );
    let of_ip = EventFilter {
        ip: Some(addr),
        rbl_id: Some(rbl.id),
        ..EventFilter::default()
    };
    assert_eq!(
        events_matching(store, of_ip).await,
        [changed.clone(), listed.clone()]
    );
    assert_eq!(
        store.events_for_scan(run).await.unwrap(),
        [listed, changed.clone()]
    );
    assert_eq!(changed.severity(), Some(Severity::Critical));
}

/// The event listing is newest first (time, then id) and paginates.
pub async fn events_order_and_pagination<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let addr = ip("192.0.2.1");
    let events: Vec<Event> = [10, 20, 20, 30, 5]
        .into_iter()
        .map(|second| listing_event(None, &rbl, addr, second != 30, at(second)))
        .collect();
    // Written in two batches and not in time order.
    write_events(store, epoch, vec![events[3].clone(), events[0].clone()]).await;
    write_events(
        store,
        epoch,
        vec![events[2].clone(), events[4].clone(), events[1].clone()],
    )
    .await;

    // Times 30, 20 (the later id first), 20, 10, 5.
    let expected: Vec<Event> = [3, 2, 1, 0, 4]
        .into_iter()
        .map(|n: usize| events[n].clone())
        .collect();
    let filter = EventFilter::default();
    assert_eq!(events_matching(store, filter.clone()).await, expected);
    let walked = collect_pages(2, async |page| store.list_events(&filter, &page).await).await;
    assert_eq!(walked, expected);

    let filter = EventFilter {
        kind: Some(EventType::ListingListed),
        ..EventFilter::default()
    };
    let walked = collect_pages(1, async |page| store.list_events(&filter, &page).await).await;
    assert_eq!(
        walked,
        [2, 1, 0, 4]
            .into_iter()
            .map(|n: usize| events[n].clone())
            .collect::<Vec<_>>()
    );
}
