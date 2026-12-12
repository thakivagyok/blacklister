//! The storage contract test suite: the behaviour every [`Store`] backend must have.
//!
//! Every `pub async fn` in this module (apart from the fixture builders below) is one test
//! body. It takes a fresh, empty, migrated store and talks to it through the storage traits
//! only, so the same suite runs against the in-memory store, SQLite and Postgres.
//! [`storage_contract_tests!`](crate::storage_contract_tests) turns the bodies into
//! `#[tokio::test]` functions for one backend.
//!
//! Conventions of the suite:
//!
//! - Time never comes from a clock. All timestamps are whole seconds after
//!   [`test_epoch`] (see [`at`] and [`day`]), so backends that store microseconds or coarser
//!   round-trip them exactly.
//! - Fenced methods are called with the epoch of a real leader lease (see [`leader`]).
//! - Rows whose relative order matters are created one after the other; ids generated in
//!   sequence are `UUIDv7` and sort by creation time.

#![expect(
    clippy::unwrap_used,
    reason = "contract test bodies; a failed unwrap is a test failure"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "contract test bodies panic to fail the test"
)]

mod catalog;
mod outbox;
mod scans;

use std::{collections::BTreeSet, fmt::Debug, net::IpAddr, time::Duration};

use jiff::Timestamp;

pub use self::{catalog::*, outbox::*, scans::*};
use super::test_epoch;
use crate::{
    domain::{
        ChannelId, Cidr, DnsOutcome, Event, EventBody, EventId, EventSource, ListingChange,
        ListingStatus, NotificationData, NotificationFilter, NotificationId, NotificationPayload,
        PairState, Probe, ProbeKind, RblDefinition, RblHealthChange, RblHealthStatus, RblId,
        RblRef, ScanFailure, ScanRunId, ScanTrigger, Severity, TestMessage,
    },
    storage::{
        AttemptRecord, ChannelConfig, LEADER_LEASE, LeaseEpoch, ListingState, NewApiKey,
        NewChannel, NewNotification, NewRbl, NewScanRun, NewTarget, Page, PageRequest, ProbeRecord,
        Rbl, RblSource, ScanScope, Scope, Store, StoreError, WriteBatch,
    },
};

/// Generates one `#[tokio::test]` per storage contract test for a backend.
///
/// The argument is an expression that evaluates to a future yielding a fresh, empty, migrated
/// store. It is evaluated once per test, so every test gets its own store:
///
/// ```ignore
/// blacklister_core::storage_contract_tests!(async {
///     blacklister_core::testkit::MemoryStore::new()
/// });
/// // or, with an `async fn make_store() -> SqliteStore`:
/// blacklister_core::storage_contract_tests!(make_store());
/// ```
///
/// The invoking crate needs `blacklister-core` with the `testkit` feature and `tokio` with
/// the `macros` and `rt` features as dev-dependencies. Invoke the macro at most once per
/// module: the generated functions are named after the test bodies in
/// [`testkit::contract`](crate::testkit::contract).
#[macro_export]
macro_rules! storage_contract_tests {
    ($factory:expr) => {
        $crate::storage_contract_tests! { @tests $factory;
            // Targets
            targets_crud,
            targets_duplicate_cidr_conflicts,
            targets_patch_semantics,
            targets_filters,
            targets_pagination,
            targets_import_is_merge_only,
            targets_enabled_cidrs,
            targets_covering,
            invalid_cursor_is_validation_error,
            // RBLs
            rbls_create_get_conflict,
            rbls_update_resets_health,
            rbls_delete_cascades,
            rbls_seed_is_idempotent,
            rbls_health_returns_previous,
            rbls_probes_newest_first,
            rbls_list_filter_and_order,
            // Channels
            channels_crud,
            channels_conflicts,
            channels_secret_patch,
            channels_list_enabled_filter,
            channels_delete_cascades,
            // API keys
            keys_create_find_conflict,
            keys_list_pagination,
            keys_update_patch,
            keys_revoke_idempotent,
            keys_touch,
            // Audit log
            audit_append_and_filters,
            audit_order_pagination,
            // Listing state
            listings_get_and_for_ips,
            listings_filters,
            listings_target_and_label_filters,
            listings_orphans,
            listings_sorts_and_pagination,
            listings_stats_and_counts,
            listings_prune_orphans,
            // Scan runs
            scans_start_and_single_running,
            scans_progress,
            scans_finalize_sets_fields_and_inserts,
            scans_finalize_conflicts,
            scans_list_filter_pagination,
            scans_running_and_last_completed,
            scans_events_for_scan_order,
            scans_new_leader_finalizes_old_run,
            // Fencing
            fencing_without_lease,
            fencing_stale_epoch_scan_writes,
            fencing_stale_epoch_outbox,
            // Scan write path
            batch_upserts_states,
            batch_skips_duplicate_events,
            batch_notification_rules,
            batch_applies_rbl_health,
            // Events
            events_filters,
            events_listing_changed,
            events_order_and_pagination,
            // Outbox
            outbox_enqueue_and_dedupe,
            outbox_claim_due_and_order,
            outbox_claim_locks,
            outbox_expired_lock_reclaimed,
            outbox_mark_delivered,
            outbox_mark_retry,
            outbox_mark_dead_and_revive,
            outbox_discard_dead,
            outbox_mark_requires_current_claim,
            outbox_stale_claim_cannot_overwrite,
            outbox_release,
            outbox_claim_skips_disabled_channels,
            outbox_claim_skips_paused_kinds,
            outbox_suppressed_never_claimed,
            outbox_counts,
            outbox_list_filters_pagination,
            // Leases
            leases_acquire_and_block,
            leases_takeover_after_expiry,
            leases_renew,
            leases_release,
            // Maintenance
            maintenance_migrate_and_ping,
            retention_events_probes_audit,
            retention_scan_runs,
            retention_notifications,
            retention_orphaned_states,
        }
    };
    (@tests $factory:expr; $($name:ident),+ $(,)?) => {
        $(
            #[::tokio::test]
            async fn $name() {
                let store = $factory.await;
                $crate::testkit::contract::$name(&store).await;
            }
        )+
    };
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Time to live of the leases the suite acquires.
pub const LEASE_TTL: Duration = Duration::from_secs(30);

/// The instant `seconds` whole seconds after [`test_epoch`].
pub fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(test_epoch().as_second() + seconds).unwrap()
}

/// The instant `days` whole days after [`test_epoch`].
pub fn day(days: i64) -> Timestamp {
    at(days * 86_400)
}

/// Parses an IP address.
pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Parses a CIDR block.
pub fn cidr(text: &str) -> Cidr {
    Cidr::parse(text).unwrap()
}

/// An enabled target for `block` without labels or description.
pub fn new_target(block: &str) -> NewTarget {
    NewTarget::new(cidr(block))
}

/// An enabled target for `block` with the given labels.
pub fn labelled_target(block: &str, labels: &[&str]) -> NewTarget {
    NewTarget {
        labels: labels.iter().map(|&label| label.to_owned()).collect(),
        ..new_target(block)
    }
}

/// An enabled custom RBL for `zone`, built with [`RblDefinition::simple`] at medium severity.
pub fn new_rbl(zone: &str) -> NewRbl {
    NewRbl {
        definition: RblDefinition::simple(zone.parse().unwrap(), zone, Severity::Medium),
        enabled: true,
        source: RblSource::Custom,
    }
}

/// An enabled per-event webhook channel with a fresh id, no secret and no filter.
pub fn new_channel(name: &str) -> NewChannel {
    NewChannel {
        id: ChannelId::generate(),
        name: name.to_owned(),
        config: ChannelConfig::Webhook {
            url: format!("https://hooks.example.org/{name}"),
            allow_internal: false,
        },
        secret: None,
        filter: NotificationFilter::default(),
        digest: false,
        enabled: true,
    }
}

/// A listing row with the given confirmed status, entered and last checked at `since`.
/// Listed rows get medium severity.
pub fn listing_state(
    ip: IpAddr,
    rbl_id: RblId,
    status: ListingStatus,
    since: Timestamp,
) -> ListingState {
    ListingState {
        state: PairState {
            status,
            since: Some(since),
            pending: None,
            consecutive_errors: 0,
        },
        severity: (status == ListingStatus::Listed).then_some(Severity::Medium),
        last_checked_at: Some(since),
        last_success_at: Some(since),
        ..ListingState::new(ip, rbl_id)
    }
}

/// A listed row with an explicit severity.
pub fn listed_state(
    ip: IpAddr,
    rbl_id: RblId,
    severity: Severity,
    since: Timestamp,
) -> ListingState {
    ListingState {
        severity: Some(severity),
        ..listing_state(ip, rbl_id, ListingStatus::Listed, since)
    }
}

/// A `listing.listed` (or, with `listed == false`, `listing.cleared`) event with a fresh id.
pub fn listing_event(
    scan_id: Option<ScanRunId>,
    rbl: &Rbl,
    ip: IpAddr,
    listed: bool,
    occurred_at: Timestamp,
) -> Event {
    let (from, to) = if listed {
        (ListingStatus::NotListed, ListingStatus::Listed)
    } else {
        (ListingStatus::Listed, ListingStatus::NotListed)
    };
    let change = ListingChange {
        event_id: EventId::generate(),
        occurred_at,
        ip,
        rbl: rbl_ref(rbl),
        from,
        to,
        severity: Some(Severity::Medium),
        codes: if listed {
            vec![[127, 0, 0, 2].into()]
        } else {
            Vec::new()
        },
        meanings: if listed {
            vec!["listed".to_owned()]
        } else {
            Vec::new()
        },
        txt: Vec::new(),
        previous_codes: None,
        previous_severity: None,
        labels: vec!["mail".to_owned()],
    };
    let body = if listed {
        EventBody::ListingListed(change)
    } else {
        EventBody::ListingCleared(change)
    };
    Event {
        scan_id,
        source: EventSource::Scan,
        body,
    }
}

/// An `rbl.health_changed` event (up to down) with a fresh id.
pub fn health_event(rbl: &Rbl, occurred_at: Timestamp) -> Event {
    Event {
        scan_id: None,
        source: EventSource::Health,
        body: EventBody::RblHealthChanged(RblHealthChange {
            event_id: EventId::generate(),
            occurred_at,
            rbl: rbl_ref(rbl),
            from: RblHealthStatus::Up,
            to: RblHealthStatus::Down,
            reason: Some("positive test point not listed".to_owned()),
        }),
    }
}

/// A `scan.failed` event of the given run with a fresh id.
pub fn scan_failed_event(scan_id: ScanRunId, occurred_at: Timestamp) -> Event {
    Event {
        scan_id: Some(scan_id),
        source: EventSource::Scan,
        body: EventBody::ScanFailed(ScanFailure {
            event_id: EventId::generate(),
            occurred_at,
            scan_id,
            trigger: ScanTrigger::Manual,
            error: "resolver unreachable".to_owned(),
        }),
    }
}

fn rbl_ref(rbl: &Rbl) -> RblRef {
    RblRef {
        id: rbl.id,
        zone: rbl.definition.zone.clone(),
        name: rbl.definition.name.clone(),
    }
}

/// A small notification payload (a channel test message) created at `timestamp`.
pub fn test_payload(channel_id: ChannelId, timestamp: Timestamp) -> NotificationPayload {
    NotificationPayload {
        timestamp,
        data: NotificationData::Test(TestMessage {
            channel_id,
            message: "hello".to_owned(),
        }),
    }
}

/// A pending outbox row with a fresh id for `channel_id`, created (and first due) at
/// `created_at`.
pub fn new_notification(
    channel_id: ChannelId,
    dedupe_key: &str,
    created_at: Timestamp,
) -> NewNotification {
    NewNotification {
        id: NotificationId::generate(),
        channel_id,
        dedupe_key: dedupe_key.to_owned(),
        payload: test_payload(channel_id, created_at),
        suppressed: false,
        created_at,
    }
}

/// A manual, notifying, unscoped scan run requested by `cli`.
pub fn new_scan_run(trigger: ScanTrigger) -> NewScanRun {
    NewScanRun {
        trigger,
        notify: true,
        requested_by: Some("cli".to_owned()),
        scope: ScanScope::default(),
    }
}

/// The report of a delivery attempt that started at `started_at` and took 250 ms. With an
/// `error` it is a failed HTTP attempt (503), otherwise a successful one (200).
pub fn attempt(started_at: Timestamp, error: Option<&str>) -> AttemptRecord {
    AttemptRecord {
        started_at,
        duration: Duration::from_millis(250),
        http_status: Some(if error.is_some() { 503 } else { 200 }),
        error: error.map(str::to_owned),
    }
}

/// A read-only API key that does not expire.
pub fn new_api_key(key_id: &str) -> NewApiKey {
    NewApiKey {
        key_id: key_id.to_owned(),
        hash: vec![0xAB; 32],
        pepper_id: "p1".to_owned(),
        scopes: BTreeSet::from([Scope::Read]),
        name: format!("key {key_id}"),
        expires_at: None,
    }
}

/// A passed (or failed) positive IPv4 health probe of `rbl_id` at `at`.
pub fn probe_record(rbl_id: RblId, at: Timestamp, passed: bool) -> ProbeRecord {
    ProbeRecord {
        rbl_id,
        probe: Probe {
            kind: ProbeKind::PositiveV4,
            ip: ip("127.0.0.2"),
        },
        outcome: if passed {
            DnsOutcome::answers([[127, 0, 0, 2].into()])
        } else {
            DnsOutcome::NxDomain
        },
        passed,
        detail: (!passed).then(|| "not listed".to_owned()),
        duration_ms: 12,
        at,
    }
}

/// Acquires the leader lease for `holder-a` at [`at(0)`](at) for [`LEASE_TTL`] and returns
/// its epoch, which fenced methods need.
pub async fn leader<S: Store>(store: &S) -> LeaseEpoch {
    acquire_leader(store, "holder-a", at(0)).await
}

/// Acquires the leader lease for `holder` at `now` for [`LEASE_TTL`] and returns its epoch.
/// Panics if someone else holds a live lease.
pub async fn acquire_leader<S: Store>(store: &S, holder: &str, now: Timestamp) -> LeaseEpoch {
    store
        .try_acquire_lease(LEADER_LEASE, holder, now, LEASE_TTL)
        .await
        .unwrap()
        .unwrap()
        .epoch
}

/// Upserts listing rows through [`ScanRepo::apply_batch`](crate::storage::ScanRepo::apply_batch).
pub async fn write_states<S: Store>(store: &S, epoch: LeaseEpoch, states: Vec<ListingState>) {
    let written = u64::try_from(states.len()).unwrap();
    let outcome = store
        .apply_batch(
            epoch,
            WriteBatch {
                states,
                ..WriteBatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.states_written, written);
}

/// Inserts events through [`ScanRepo::apply_batch`](crate::storage::ScanRepo::apply_batch).
pub async fn write_events<S: Store>(store: &S, epoch: LeaseEpoch, events: Vec<Event>) {
    store
        .apply_batch(
            epoch,
            WriteBatch {
                events,
                ..WriteBatch::default()
            },
        )
        .await
        .unwrap();
}

/// Asserts that a listing came back empty, showing the unexpected rows otherwise.
pub fn assert_empty<T: Debug + PartialEq>(items: impl AsRef<[T]>) {
    assert_eq!(items.as_ref(), &[] as &[T]);
}

/// Walks a listing page by page with the given page size and returns all items in order.
///
/// Checks on the way that no page is larger than `limit` and that a cursor is only handed
/// out when more items follow.
pub async fn collect_pages<T>(
    limit: u32,
    mut fetch: impl AsyncFnMut(PageRequest) -> Result<Page<T>, StoreError>,
) -> Vec<T> {
    let mut items = Vec::new();
    let mut request = PageRequest::first(limit);
    loop {
        let continued = request.cursor.is_some();
        let page = fetch(request.clone()).await.unwrap();
        assert!(
            page.items.len() <= usize::try_from(limit).unwrap(),
            "page larger than the limit"
        );
        assert!(
            !continued || !page.items.is_empty(),
            "a cursor must not lead to an empty page"
        );
        items.extend(page.items);
        match page.next_cursor {
            Some(cursor) => request = request.after(cursor),
            None => return items,
        }
    }
}
