//! Contract tests for the outbox, leases and maintenance.

use std::{assert_matches, time::Duration};

use super::{
    LEASE_TTL, assert_empty, at, attempt, collect_pages, day, health_event, ip, leader,
    listing_event, listing_state, new_channel, new_notification, new_rbl, new_scan_run, new_target,
    probe_record, write_events, write_states,
};
use crate::{
    domain::{ChannelId, ListingStatus, NotificationId, ScanCounters, ScanStatus, ScanTrigger},
    storage::{
        AttemptOutcome, AuditFilter, ChannelConfig, ChannelPatch, ClaimToken, ClaimedNotification,
        DeliveryAttempt, EventFilter, FinalizeRun, LEADER_LEASE, Lease, LeaseEpoch, MarkOutcome,
        NewAuditEntry, NewNotification, Notification, NotificationClaim, NotificationListFilter,
        NotificationStatus, OutboxCounts, PageRequest, PausedKinds, RetentionPolicy,
        RetentionReport, ScanFilter, Store, StoreError, TargetFilter,
    },
};

/// How long the suite locks claimed rows.
const LOCK: Duration = Duration::from_secs(60);

fn ids(rows: &[Notification]) -> Vec<NotificationId> {
    rows.iter().map(|row| row.id).collect()
}

fn ids_of(rows: &[NewNotification]) -> Vec<NotificationId> {
    rows.iter().map(|row| row.id).collect()
}

fn claimed_ids(rows: &[ClaimedNotification]) -> Vec<NotificationId> {
    rows.iter().map(|row| row.notification.id).collect()
}

/// A claim token no backend hands out to a fresh row.
fn foreign(id: NotificationId) -> NotificationClaim {
    NotificationClaim {
        id,
        token: ClaimToken(u64::MAX),
    }
}

#[track_caller]
fn recorded(result: Result<MarkOutcome, StoreError>) {
    assert_eq!(result.unwrap(), MarkOutcome::Recorded);
}

#[track_caller]
fn stale(result: Result<MarkOutcome, StoreError>) {
    assert_eq!(result.unwrap(), MarkOutcome::Stale);
}

/// Creates a channel and enqueues one pending row per entry of `created_at`, with dedupe
/// keys `k0`, `k1`, ...
async fn enqueue_all<S: Store>(store: &S, created_at: &[i64]) -> (ChannelId, Vec<NewNotification>) {
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let mut rows = Vec::new();
    for (n, &second) in created_at.iter().enumerate() {
        let new = new_notification(channel, &format!("k{n}"), at(second));
        assert!(store.enqueue_notification(new.clone()).await.unwrap());
        rows.push(new);
    }
    (channel, rows)
}

async fn row<S: Store>(store: &S, id: NotificationId) -> Notification {
    store.get_notification(id).await.unwrap().notification
}

async fn claim<S: Store>(
    store: &S,
    epoch: LeaseEpoch,
    limit: u32,
    now: i64,
) -> Vec<ClaimedNotification> {
    store
        .claim_notifications(epoch, limit, at(now), LOCK, PausedKinds::NONE)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------------------------

/// Enqueueing stores a pending row once per `(channel, dedupe key)`.
pub async fn outbox_enqueue_and_dedupe<S: Store>(store: &S) {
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
    let new = new_notification(ops, "k1", at(1));
    assert!(store.enqueue_notification(new.clone()).await.unwrap());

    let detail = store.get_notification(new.id).await.unwrap();
    assert_empty(detail.attempts);
    assert_eq!(
        detail.notification,
        Notification {
            id: new.id,
            channel_id: ops,
            dedupe_key: "k1".to_owned(),
            payload: new.payload.clone(),
            status: NotificationStatus::Pending,
            attempts: 0,
            next_attempt_at: at(1),
            locked_until: None,
            last_error: None,
            last_http_status: None,
            created_at: at(1),
            delivered_at: None,
        }
    );

    let duplicate = new_notification(ops, "k1", at(2));
    assert!(!store.enqueue_notification(duplicate.clone()).await.unwrap());
    assert_matches!(
        store.get_notification(duplicate.id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_eq!(row(store, new.id).await, detail.notification);

    // The key is per channel.
    assert!(
        store
            .enqueue_notification(new_notification(dev, "k1", at(2)))
            .await
            .unwrap()
    );
    let suppressed = NewNotification {
        suppressed: true,
        ..new_notification(ops, "k2", at(3))
    };
    assert!(
        store
            .enqueue_notification(suppressed.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        row(store, suppressed.id).await.status,
        NotificationStatus::Suppressed
    );

    let unknown = new_notification(new_channel("gone").id, "k1", at(4));
    assert_matches!(
        store.enqueue_notification(unknown).await,
        Err(StoreError::NotFound { .. })
    );
    assert_matches!(
        store.get_notification(NotificationId::generate()).await,
        Err(StoreError::NotFound { .. })
    );
}

/// Only due rows are claimed, oldest `next_attempt_at` first.
pub async fn outbox_claim_due_and_order<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[30, 10, 20, 100]).await;

    assert_empty(claim(store, epoch, 10, 9).await);
    let claimed = claim(store, epoch, 10, 50).await;
    assert_eq!(
        claimed_ids(&claimed),
        vec![rows[1].id, rows[2].id, rows[0].id]
    );
    assert_eq!(
        row(store, rows[3].id).await.status,
        NotificationStatus::Pending
    );

    // A row is due at exactly `next_attempt_at`.
    assert_empty(claim(store, epoch, 10, 99).await);
    assert_eq!(
        claimed_ids(&claim(store, epoch, 10, 100).await),
        vec![rows[3].id]
    );
}

/// Claimed rows become `sending`, locked and counted, and are not handed out twice.
pub async fn outbox_claim_locks<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1, 2, 3]).await;

    let claimed = claim(store, epoch, 2, 10).await;
    assert_eq!(claimed_ids(&claimed), vec![rows[0].id, rows[1].id]);
    for ClaimedNotification {
        notification: sending,
        ..
    } in &claimed
    {
        assert_eq!(sending.status, NotificationStatus::Sending);
        assert_eq!(sending.attempts, 1);
        assert_eq!(sending.locked_until, Some(at(70)));
        assert_eq!(&row(store, sending.id).await, sending);
    }
    let waiting = row(store, rows[2].id).await;
    assert_eq!(
        (waiting.status, waiting.attempts),
        (NotificationStatus::Pending, 0)
    );

    assert_eq!(
        claimed_ids(&claim(store, epoch, 10, 11).await),
        vec![rows[2].id]
    );
    assert_empty(claim(store, epoch, 10, 12).await);
}

/// A claim whose lock expired (a crashed dispatcher) is taken over, consuming an attempt.
pub async fn outbox_expired_lock_reclaimed<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1]).await;
    let first = claim(store, epoch, 10, 10).await;
    assert_eq!(first.len(), 1);

    assert_empty(claim(store, epoch, 10, 69).await);
    // The lock ends at exactly `locked_until`.
    let reclaimed = claim(store, epoch, 10, 70).await;
    assert_eq!(claimed_ids(&reclaimed), vec![rows[0].id]);
    let row = &reclaimed[0].notification;
    assert_eq!(row.status, NotificationStatus::Sending);
    assert_eq!(row.attempts, 2);
    assert_eq!(row.locked_until, Some(at(130)));
    assert_ne!(
        reclaimed[0].token, first[0].token,
        "a reclaim is a new claim"
    );
    assert_empty(claim(store, epoch, 10, 71).await);
}

/// `mark_delivered` ends a row for good and records the attempt.
pub async fn outbox_mark_delivered<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1]).await;
    let id = rows[0].id;
    let claimed = claim(store, epoch, 10, 10).await[0].claim();

    recorded(
        store
            .mark_delivered(epoch, claimed, attempt(at(10), None), at(11))
            .await,
    );
    let detail = store.get_notification(id).await.unwrap();
    let delivered = detail.notification;
    assert_eq!(delivered.status, NotificationStatus::Delivered);
    assert_eq!(delivered.delivered_at, Some(at(11)));
    assert_eq!((delivered.attempts, delivered.locked_until), (1, None));
    assert_eq!(delivered.last_error, None);
    assert_eq!(
        detail.attempts,
        vec![DeliveryAttempt {
            notification_id: id,
            attempt: 1,
            started_at: at(10),
            duration_ms: 250,
            outcome: AttemptOutcome::Delivered,
            http_status: Some(200),
            error: None,
        }]
    );
    assert_empty(claim(store, epoch, 10, 1000).await);
}

/// `mark_retry` reschedules a row, keeps the error and records every attempt in order.
pub async fn outbox_mark_retry<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1]).await;
    let id = rows[0].id;
    let first = claim(store, epoch, 10, 10).await[0].claim();

    recorded(
        store
            .mark_retry(epoch, first, at(100), attempt(at(10), Some("boom")))
            .await,
    );
    let retrying = row(store, id).await;
    assert_eq!(retrying.status, NotificationStatus::Pending);
    assert_eq!(retrying.next_attempt_at, at(100));
    assert_eq!((retrying.attempts, retrying.locked_until), (1, None));
    assert_eq!(retrying.last_error.as_deref(), Some("boom"));
    assert_eq!(retrying.last_http_status, Some(503));
    assert_eq!(retrying.delivered_at, None);

    assert_empty(claim(store, epoch, 10, 99).await);
    let again = claim(store, epoch, 10, 100).await;
    assert_eq!(claimed_ids(&again), vec![id]);
    assert_eq!(again[0].notification.attempts, 2);
    recorded(
        store
            .mark_retry(
                epoch,
                again[0].claim(),
                at(300),
                attempt(at(100), Some("still down")),
            )
            .await,
    );

    let detail = store.get_notification(id).await.unwrap();
    assert_eq!(
        detail.notification.last_error.as_deref(),
        Some("still down")
    );
    let summary: Vec<_> = detail
        .attempts
        .iter()
        .map(|a| {
            (
                a.attempt,
                a.started_at,
                a.outcome,
                a.http_status,
                a.error.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                1,
                at(10),
                AttemptOutcome::Retryable,
                Some(503),
                Some("boom")
            ),
            (
                2,
                at(100),
                AttemptOutcome::Retryable,
                Some(503),
                Some("still down")
            ),
        ]
    );
}

/// `mark_dead` parks a row until it is revived; only dead rows can be revived.
pub async fn outbox_mark_dead_and_revive<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1, 500]).await;
    let (id, pending) = (rows[0].id, rows[1].id);
    let claimed = claim(store, epoch, 10, 10).await[0].claim();

    recorded(
        store
            .mark_dead(epoch, claimed, attempt(at(10), Some("gone")))
            .await,
    );
    let detail = store.get_notification(id).await.unwrap();
    let dead = detail.notification;
    assert_eq!(dead.status, NotificationStatus::Dead);
    assert_eq!((dead.attempts, dead.locked_until), (1, None));
    assert_eq!(
        (dead.last_error.as_deref(), dead.last_http_status),
        (Some("gone"), Some(503))
    );
    assert_eq!(detail.attempts.len(), 1);
    assert_eq!(detail.attempts[0].outcome, AttemptOutcome::Permanent);
    assert_empty(claim(store, epoch, 10, 400).await);

    let revived = store.revive_notification(id, at(200)).await.unwrap();
    assert_eq!(revived.status, NotificationStatus::Pending);
    assert_eq!((revived.attempts, revived.next_attempt_at), (0, at(200)));
    assert_eq!(
        (revived.last_error.clone(), revived.locked_until),
        (None, None)
    );
    assert_eq!(row(store, id).await, revived);

    // Pending and sending rows are not dead.
    assert_matches!(
        store.revive_notification(id, at(201)).await,
        Err(StoreError::Conflict(_))
    );
    assert_matches!(
        store.revive_notification(pending, at(201)).await,
        Err(StoreError::Conflict(_))
    );
    let claimed = claim(store, epoch, 10, 200).await;
    assert_eq!(claimed_ids(&claimed), vec![id]);
    assert_eq!(claimed[0].notification.attempts, 1);
    assert_matches!(
        store.revive_notification(id, at(201)).await,
        Err(StoreError::Conflict(_))
    );
    assert_matches!(
        store
            .revive_notification(NotificationId::generate(), at(201))
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// Discarding deletes a dead row with its attempts; other rows cannot be discarded.
pub async fn outbox_discard_dead<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1, 500]).await;
    let (id, pending) = (rows[0].id, rows[1].id);
    let claimed = claim(store, epoch, 10, 10).await[0].claim();
    recorded(
        store
            .mark_dead(epoch, claimed, attempt(at(10), Some("gone")))
            .await,
    );
    let dead = row(store, id).await;

    assert_eq!(store.discard_notification(id).await.unwrap(), dead);
    assert_matches!(
        store.get_notification(id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_matches!(
        store.discard_notification(id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap().dead,
        0
    );

    // Pending and sending rows are not dead.
    assert_matches!(
        store.discard_notification(pending).await,
        Err(StoreError::Conflict(_))
    );
    let claimed = claim(store, epoch, 10, 600).await;
    assert_eq!(claimed_ids(&claimed), vec![pending]);
    assert_matches!(
        store.discard_notification(pending).await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(
        row(store, pending).await.status,
        NotificationStatus::Sending
    );
}

/// The `mark_*` methods only act on a row that is `sending` under the presented claim; any
/// other claim is stale and changes nothing.
pub async fn outbox_mark_requires_current_claim<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1]).await;
    let id = rows[0].id;
    let before = store.get_notification(id).await.unwrap();

    // Not claimed at all.
    let unclaimed = foreign(id);
    stale(
        store
            .mark_delivered(epoch, unclaimed, attempt(at(1), None), at(2))
            .await,
    );
    stale(
        store
            .mark_retry(epoch, unclaimed, at(50), attempt(at(1), Some("x")))
            .await,
    );
    stale(
        store
            .mark_dead(epoch, unclaimed, attempt(at(1), Some("x")))
            .await,
    );
    assert_eq!(store.get_notification(id).await.unwrap(), before);

    // Claimed, but under another token.
    let claimed = claim(store, epoch, 10, 10).await[0].claim();
    let sending = store.get_notification(id).await.unwrap();
    stale(
        store
            .mark_delivered(epoch, foreign(id), attempt(at(10), None), at(11))
            .await,
    );
    assert_eq!(store.get_notification(id).await.unwrap(), sending);

    // Finished: the same claim cannot record a second result.
    recorded(
        store
            .mark_delivered(epoch, claimed, attempt(at(10), None), at(11))
            .await,
    );
    let delivered = store.get_notification(id).await.unwrap();
    stale(
        store
            .mark_delivered(epoch, claimed, attempt(at(12), None), at(13))
            .await,
    );
    stale(
        store
            .mark_retry(epoch, claimed, at(50), attempt(at(12), Some("x")))
            .await,
    );
    stale(
        store
            .mark_dead(epoch, claimed, attempt(at(12), Some("x")))
            .await,
    );
    assert_eq!(store.release_notifications(epoch, &[claimed]).await, Ok(0));
    assert_eq!(store.get_notification(id).await.unwrap(), delivered);

    assert_matches!(
        store
            .mark_dead(
                epoch,
                foreign(NotificationId::generate()),
                attempt(at(12), None)
            )
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// A send that outlived its claim cannot overwrite the outcome of the newer claim that took
/// the row over, not even after the row was revived and claimed afresh.
pub async fn outbox_stale_claim_cannot_overwrite<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1]).await;
    let id = rows[0].id;
    let late = claim(store, epoch, 10, 10).await[0].claim();
    // The first send is still running when its lock expires; the row is reclaimed.
    let newer = claim(store, epoch, 10, 70).await[0].claim();
    assert_eq!(newer.id, id);
    let sending = store.get_notification(id).await.unwrap();

    // The late result of the first send changes nothing.
    stale(
        store
            .mark_dead(epoch, late, attempt(at(80), Some("410 Gone")))
            .await,
    );
    stale(
        store
            .mark_retry(epoch, late, at(500), attempt(at(80), Some("503")))
            .await,
    );
    stale(
        store
            .mark_delivered(epoch, late, attempt(at(80), None), at(81))
            .await,
    );
    assert_eq!(store.release_notifications(epoch, &[late]).await, Ok(0));
    assert_eq!(store.get_notification(id).await.unwrap(), sending);

    // The newer claim records its own outcome.
    recorded(
        store
            .mark_dead(epoch, newer, attempt(at(90), Some("gone")))
            .await,
    );
    let detail = store.get_notification(id).await.unwrap();
    assert_eq!(detail.notification.status, NotificationStatus::Dead);
    assert_eq!(detail.attempts.len(), 1);
    assert_eq!(detail.attempts[0].attempt, 2);

    // Revived and claimed again (attempts start over): the old claims stay stale.
    store.revive_notification(id, at(100)).await.unwrap();
    let revived = claim(store, epoch, 10, 100).await;
    assert_eq!(revived[0].notification.attempts, 1);
    let current = revived[0].claim();
    assert_ne!(current.token, late.token);
    assert_ne!(current.token, newer.token);
    for old in [late, newer] {
        stale(
            store
                .mark_delivered(epoch, old, attempt(at(101), None), at(101))
                .await,
        );
    }
    assert_eq!(
        store.release_notifications(epoch, &[late, newer]).await,
        Ok(0)
    );
    assert_eq!(row(store, id).await.status, NotificationStatus::Sending);
    recorded(
        store
            .mark_delivered(epoch, current, attempt(at(102), None), at(103))
            .await,
    );
    assert_eq!(row(store, id).await.status, NotificationStatus::Delivered);
}

/// Releasing gives claimed rows back without consuming an attempt.
pub async fn outbox_release<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (_, rows) = enqueue_all(store, &[1, 2, 3]).await;
    let (first, second, third) = (rows[0].id, rows[1].id, rows[2].id);
    let claimed = claim(store, epoch, 2, 10).await;
    assert_eq!(claimed_ids(&claimed), vec![first, second]);

    let unknown = foreign(NotificationId::generate());
    assert_eq!(
        store
            .release_notifications(epoch, &[claimed[0].claim(), foreign(third), unknown])
            .await
            .unwrap(),
        1
    );
    assert_eq!(store.release_notifications(epoch, &[]).await.unwrap(), 0);

    let released = row(store, first).await;
    assert_eq!(released.status, NotificationStatus::Pending);
    assert_eq!((released.attempts, released.locked_until), (0, None));
    assert_eq!(released.next_attempt_at, at(1));
    assert_eq!(row(store, second).await.status, NotificationStatus::Sending);
    let untouched = row(store, third).await;
    assert_eq!(
        (untouched.status, untouched.attempts),
        (NotificationStatus::Pending, 0)
    );

    // Released rows are due at once.
    let claimed = claim(store, epoch, 10, 11).await;
    assert_eq!(claimed_ids(&claimed), vec![first, third]);
    assert_eq!(claimed[0].notification.attempts, 1);
}

/// Rows of a disabled channel are not claimed and keep their attempts; they are claimed
/// again once the channel is re-enabled. An expired claim of a disabled channel waits too.
/// The gauges count such rows as paused.
pub async fn outbox_claim_skips_disabled_channels<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let (paused, rows) = enqueue_all(store, &[1, 2]).await;
    let live = store
        .create_channel(new_channel("live"), at(0))
        .await
        .unwrap()
        .id;
    let other = new_notification(live, "k0", at(3));
    assert!(store.enqueue_notification(other.clone()).await.unwrap());

    // Claimed while enabled, then the channel is disabled and the claim expires.
    assert_eq!(
        claimed_ids(&claim(store, epoch, 1, 10).await),
        vec![rows[0].id]
    );
    let disable = ChannelPatch {
        enabled: Some(false),
        ..ChannelPatch::default()
    };
    store.update_channel(paused, disable, at(11)).await.unwrap();

    let live_claim = claim(store, epoch, 10, 100).await;
    assert_eq!(claimed_ids(&live_claim), vec![other.id]);
    // Within the lock of `other`, long after the expired claim of `rows[0]`.
    assert_empty(claim(store, epoch, 10, 150).await);
    let waiting = row(store, rows[1].id).await;
    assert_eq!(
        (waiting.status, waiting.attempts),
        (NotificationStatus::Pending, 0)
    );
    let expired = row(store, rows[0].id).await;
    assert_eq!(
        (expired.status, expired.attempts),
        (NotificationStatus::Sending, 1)
    );
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts {
            pending: 1,
            sending: 2,
            dead: 0,
            paused: 2,
        }
    );
    recorded(
        store
            .mark_delivered(
                epoch,
                live_claim[0].claim(),
                attempt(at(150), None),
                at(151),
            )
            .await,
    );

    let enable = ChannelPatch {
        enabled: Some(true),
        ..ChannelPatch::default()
    };
    store.update_channel(paused, enable, at(300)).await.unwrap();
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap().paused,
        0
    );
    let resumed = claim(store, epoch, 10, 300).await;
    assert_eq!(claimed_ids(&resumed), vec![rows[0].id, rows[1].id]);
    assert_eq!(
        resumed
            .iter()
            .map(|row| row.notification.attempts)
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
}

/// Rows of a paused kind (email without an SMTP relay) are not claimed and count as paused,
/// like rows of a disabled channel; other kinds are unaffected. Without the pause they are
/// claimed with their attempts untouched.
pub async fn outbox_claim_skips_paused_kinds<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let mut email = new_channel("mail");
    email.config = ChannelConfig::Email {
        to: vec!["ops@example.org".to_owned()],
        subject_prefix: None,
    };
    let email = store.create_channel(email, at(0)).await.unwrap().id;
    let webhook = store
        .create_channel(new_channel("hook"), at(0))
        .await
        .unwrap()
        .id;
    let mail = new_notification(email, "k0", at(1));
    let hook = new_notification(webhook, "k0", at(2));
    assert!(store.enqueue_notification(mail.clone()).await.unwrap());
    assert!(store.enqueue_notification(hook.clone()).await.unwrap());

    let paused = PausedKinds { email: true };
    let claimed = store
        .claim_notifications(epoch, 10, at(10), LOCK, paused)
        .await
        .unwrap();
    assert_eq!(claimed_ids(&claimed), vec![hook.id]);
    let counts = store.outbox_counts(paused).await.unwrap();
    assert_eq!((counts.pending, counts.paused), (1, 1));
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap().paused,
        0
    );
    let waiting = row(store, mail.id).await;
    assert_eq!(
        (waiting.status, waiting.attempts),
        (NotificationStatus::Pending, 0)
    );

    let resumed = claim(store, epoch, 10, 20).await;
    assert_eq!(claimed_ids(&resumed), vec![mail.id]);
    assert_eq!(resumed[0].notification.attempts, 1);
}

/// Suppressed rows never move.
pub async fn outbox_suppressed_never_claimed<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let new = NewNotification {
        suppressed: true,
        ..new_notification(channel, "k1", at(1))
    };
    assert!(store.enqueue_notification(new.clone()).await.unwrap());
    let before = store.get_notification(new.id).await.unwrap();
    assert_eq!(before.notification.status, NotificationStatus::Suppressed);

    assert_empty(claim(store, epoch, 10, 1000).await);
    assert_matches!(
        store.revive_notification(new.id, at(2)).await,
        Err(StoreError::Conflict(_))
    );
    stale(
        store
            .mark_delivered(epoch, foreign(new.id), attempt(at(2), None), at(3))
            .await,
    );
    assert_eq!(
        store
            .release_notifications(epoch, &[foreign(new.id)])
            .await
            .unwrap(),
        0
    );
    assert_eq!(store.get_notification(new.id).await.unwrap(), before);
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts::default()
    );
}

/// The gauges count pending, sending and dead rows.
pub async fn outbox_counts<S: Store>(store: &S) {
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts::default()
    );
    let epoch = leader(store).await;
    let (channel, rows) = enqueue_all(store, &[1, 2, 3, 4]).await;
    let suppressed = NewNotification {
        suppressed: true,
        ..new_notification(channel, "s", at(5))
    };
    store.enqueue_notification(suppressed).await.unwrap();
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts {
            pending: 4,
            sending: 0,
            dead: 0,
            paused: 0,
        }
    );

    let claimed = claim(store, epoch, 3, 10).await;
    assert_eq!(claimed_ids(&claimed), ids_of(&rows[..3]));
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts {
            pending: 1,
            sending: 3,
            dead: 0,
            paused: 0,
        }
    );

    recorded(
        store
            .mark_delivered(epoch, claimed[0].claim(), attempt(at(10), None), at(11))
            .await,
    );
    recorded(
        store
            .mark_dead(epoch, claimed[1].claim(), attempt(at(10), Some("gone")))
            .await,
    );
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts {
            pending: 1,
            sending: 1,
            dead: 1,
            paused: 0,
        }
    );

    recorded(
        store
            .mark_retry(
                epoch,
                claimed[2].claim(),
                at(99),
                attempt(at(10), Some("x")),
            )
            .await,
    );
    assert_eq!(
        store.outbox_counts(PausedKinds::NONE).await.unwrap(),
        OutboxCounts {
            pending: 2,
            sending: 0,
            dead: 1,
            paused: 0,
        }
    );
}

/// The notification listing is newest first, filters by status and channel, and paginates.
pub async fn outbox_list_filters_pagination<S: Store>(store: &S) {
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
    let n1 = new_notification(ops, "k1", at(1));
    let n2 = new_notification(dev, "k2", at(2));
    let n3 = new_notification(ops, "k3", at(3));
    let n4 = new_notification(ops, "k4", at(3));
    let n5 = NewNotification {
        suppressed: true,
        ..new_notification(dev, "k5", at(5))
    };
    for new in [&n3, &n1, &n5, &n2, &n4] {
        assert!(store.enqueue_notification(new.clone()).await.unwrap());
    }
    let list = async |filter: NotificationListFilter| {
        ids(&store
            .list_notifications(&filter, &PageRequest::default())
            .await
            .unwrap()
            .items)
    };

    // Creation time descending, then id descending (`n4` was generated after `n3`).
    let newest_first = vec![n5.id, n4.id, n3.id, n2.id, n1.id];
    assert_eq!(list(NotificationListFilter::default()).await, newest_first);
    let of_ops = NotificationListFilter {
        status: None,
        channel_id: Some(ops),
    };
    assert_eq!(list(of_ops).await, vec![n4.id, n3.id, n1.id]);
    let suppressed = NotificationListFilter {
        status: Some(NotificationStatus::Suppressed),
        channel_id: None,
    };
    assert_eq!(list(suppressed).await, vec![n5.id]);
    let pending_dev = NotificationListFilter {
        status: Some(NotificationStatus::Pending),
        channel_id: Some(dev),
    };
    assert_eq!(list(pending_dev).await, vec![n2.id]);
    let dead = NotificationListFilter {
        status: Some(NotificationStatus::Dead),
        channel_id: None,
    };
    assert_empty(list(dead).await);

    let filter = NotificationListFilter::default();
    let walked = collect_pages(2, async |page| {
        store.list_notifications(&filter, &page).await
    })
    .await;
    assert_eq!(ids(&walked), newest_first);
    let walked = collect_pages(2, async |page| {
        store.list_notifications(&of_ops, &page).await
    })
    .await;
    assert_eq!(ids(&walked), vec![n4.id, n3.id, n1.id]);
}

// ---------------------------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------------------------

const NAME: &str = "contract-lease";

fn lease(holder: &str, epoch: u64, expires_at: i64) -> Lease {
    Lease {
        name: NAME.to_owned(),
        holder_id: holder.to_owned(),
        epoch: LeaseEpoch(epoch),
        expires_at: at(expires_at),
    }
}

/// A new lease starts at epoch 1, blocks other holders while live and is extended by its
/// holder without changing the epoch.
pub async fn leases_acquire_and_block<S: Store>(store: &S) {
    assert_eq!(store.get_lease(NAME).await.unwrap(), None);

    let acquired = store
        .try_acquire_lease(NAME, "a", at(0), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(acquired, Some(lease("a", 1, 30)));
    assert!(lease("a", 1, 30).is_live(at(29)));
    assert_eq!(store.get_lease(NAME).await.unwrap(), acquired);

    assert_eq!(
        store
            .try_acquire_lease(NAME, "b", at(10), LEASE_TTL)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .try_acquire_lease(NAME, "b", at(29), LEASE_TTL)
            .await
            .unwrap(),
        None
    );
    assert_eq!(store.get_lease(NAME).await.unwrap(), acquired);

    let extended = store
        .try_acquire_lease(NAME, "a", at(10), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(extended, Some(lease("a", 1, 40)));
    assert_eq!(store.get_lease(NAME).await.unwrap(), extended);

    // Leases with different names are independent.
    let other = store
        .try_acquire_lease(LEADER_LEASE, "b", at(10), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (other.holder_id.as_str(), other.epoch),
        ("b", LeaseEpoch(1))
    );
    assert_eq!(store.get_lease(NAME).await.unwrap(), extended);
}

/// Acquiring an expired lease increments the epoch, even for the previous holder.
pub async fn leases_takeover_after_expiry<S: Store>(store: &S) {
    store
        .try_acquire_lease(NAME, "a", at(0), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();

    // A lease is expired at exactly `expires_at`.
    let taken = store
        .try_acquire_lease(NAME, "b", at(30), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(taken, Some(lease("b", 2, 60)));
    assert_eq!(
        store
            .try_acquire_lease(NAME, "a", at(40), LEASE_TTL)
            .await
            .unwrap(),
        None
    );

    let again = store
        .try_acquire_lease(NAME, "b", at(100), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(again, Some(lease("b", 3, 130)));
    assert_eq!(store.get_lease(NAME).await.unwrap(), again);
}

/// Renewal extends a held lease and reports lost leadership as `Fenced`.
pub async fn leases_renew<S: Store>(store: &S) {
    let one = LeaseEpoch(1);
    assert_eq!(
        store.renew_lease(NAME, "a", one, at(0), LEASE_TTL).await,
        Err(StoreError::Fenced {
            presented: one,
            current: None
        })
    );
    store
        .try_acquire_lease(NAME, "a", at(0), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();

    let renewed = store
        .renew_lease(NAME, "a", one, at(20), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(renewed, lease("a", 1, 50));
    assert_eq!(store.get_lease(NAME).await.unwrap(), Some(renewed.clone()));

    assert_matches!(
        store.renew_lease(NAME, "b", one, at(21), LEASE_TTL).await,
        Err(StoreError::Fenced { .. })
    );
    assert_matches!(
        store
            .renew_lease(NAME, "a", LeaseEpoch(2), at(21), LEASE_TTL)
            .await,
        Err(StoreError::Fenced { .. })
    );
    assert_eq!(store.get_lease(NAME).await.unwrap(), Some(renewed.clone()));

    // Too late: the lease expired at 50, so the holder must re-acquire (and gets a new epoch).
    assert_matches!(
        store.renew_lease(NAME, "a", one, at(50), LEASE_TTL).await,
        Err(StoreError::Fenced { .. })
    );
    assert_eq!(store.get_lease(NAME).await.unwrap(), Some(renewed));

    store
        .try_acquire_lease(NAME, "b", at(60), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store.renew_lease(NAME, "a", one, at(61), LEASE_TTL).await,
        Err(StoreError::Fenced {
            presented: one,
            current: Some(LeaseEpoch(2))
        })
    );
    let renewed = store
        .renew_lease(NAME, "b", LeaseEpoch(2), at(70), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(renewed, lease("b", 2, 100));
}

/// Releasing expires the lease at once; a release by anyone but the holder is a no-op.
pub async fn leases_release<S: Store>(store: &S) {
    store
        .release_lease(NAME, "a", LeaseEpoch(1), at(0))
        .await
        .unwrap();
    assert_eq!(store.get_lease(NAME).await.unwrap(), None);
    store
        .try_acquire_lease(NAME, "a", at(0), LEASE_TTL)
        .await
        .unwrap()
        .unwrap();

    store
        .release_lease(NAME, "a", LeaseEpoch(5), at(5))
        .await
        .unwrap();
    store
        .release_lease(NAME, "b", LeaseEpoch(1), at(5))
        .await
        .unwrap();
    assert_eq!(
        store.get_lease(NAME).await.unwrap(),
        Some(lease("a", 1, 30))
    );
    assert_eq!(
        store
            .try_acquire_lease(NAME, "b", at(5), LEASE_TTL)
            .await
            .unwrap(),
        None
    );

    store
        .release_lease(NAME, "a", LeaseEpoch(1), at(10))
        .await
        .unwrap();
    // The row stays, so the epoch keeps growing.
    assert_eq!(
        store.get_lease(NAME).await.unwrap(),
        Some(lease("a", 1, 10))
    );
    let taken = store
        .try_acquire_lease(NAME, "b", at(10), LEASE_TTL)
        .await
        .unwrap();
    assert_eq!(taken, Some(lease("b", 2, 40)));
}

// ---------------------------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------------------------

/// Periods chosen so that every cutoff is a different day before `day(100)`.
fn policy() -> RetentionPolicy {
    let days = |n: u64| Duration::from_secs(n * 86_400);
    RetentionPolicy {
        events: days(10),
        probes: days(2),
        scan_runs: days(5),
        notifications: days(5),
        dead_notifications: days(6),
        delivery_attempts: days(3),
        audit_log: days(10),
        orphaned_states: days(4),
    }
}

/// Migrating is idempotent and the store answers pings.
pub async fn maintenance_migrate_and_ping<S: Store>(store: &S) {
    store.migrate().await.unwrap();
    store.ping().await.unwrap();
    let target = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap();
    store.ping().await.unwrap();
    assert_eq!(store.get_target(target.id).await.unwrap(), target);

    // Retention on a store with nothing to delete reports nothing.
    let report = store
        .apply_retention(&RetentionPolicy::default(), day(100))
        .await
        .unwrap();
    assert_eq!(report, RetentionReport::default());
    let all = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(all.items, vec![target]);
}

/// Retention deletes events, probes and audit entries past their period and keeps the rest.
pub async fn retention_events_probes_audit<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let rbl = store
        .create_rbl(new_rbl("a.example.org"), at(0))
        .await
        .unwrap();
    let old_event = listing_event(None, &rbl, ip("192.0.2.1"), true, day(89));
    let old_health = health_event(&rbl, day(80));
    let fresh_event = listing_event(None, &rbl, ip("192.0.2.1"), false, day(91));
    write_events(
        store,
        epoch,
        vec![old_event, fresh_event.clone(), old_health],
    )
    .await;
    let fresh_probe = probe_record(rbl.id, day(99), true);
    store
        .record_probes(vec![
            probe_record(rbl.id, day(97), false),
            fresh_probe.clone(),
        ])
        .await
        .unwrap();
    let entry = |id: &str| NewAuditEntry {
        actor_key_id: None,
        action: "target.create".to_owned(),
        resource: "target".to_owned(),
        resource_id: Some(id.to_owned()),
        diff: None,
    };
    store.append_audit(entry("old"), day(89)).await.unwrap();
    let fresh_entry = store.append_audit(entry("fresh"), day(91)).await.unwrap();

    let report = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(
        report,
        RetentionReport {
            events: 2,
            probes: 1,
            audit_entries: 1,
            ..RetentionReport::default()
        }
    );
    let page = PageRequest::default();
    let events = store
        .list_events(&EventFilter::default(), &page)
        .await
        .unwrap();
    assert_eq!(events.items, vec![fresh_event]);
    assert_eq!(
        store.list_probes(rbl.id, &page).await.unwrap().items,
        vec![fresh_probe]
    );
    let audit = store
        .list_audit(&AuditFilter::default(), &page)
        .await
        .unwrap();
    assert_eq!(audit.items, vec![fresh_entry]);

    let again = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(again, RetentionReport::default());
}

/// Retention deletes finished runs past their period, by end time, and never a running one.
pub async fn retention_scan_runs<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let finished = |status, finished_at| FinalizeRun {
        status,
        counters: ScanCounters::default(),
        error: None,
        finished_at,
        events: Vec::new(),
        notifications: Vec::new(),
    };
    let mut runs = Vec::new();
    let plan = [
        (day(93), Some((ScanStatus::Completed, day(94)))),
        (day(93), Some((ScanStatus::Failed, day(94)))),
        // Started before the cutoff (day 95) but finished after it.
        (day(94), Some((ScanStatus::Completed, day(96)))),
        (day(1), None),
    ];
    for (started_at, end) in plan {
        let run = store
            .start_run(epoch, new_scan_run(ScanTrigger::Schedule), started_at)
            .await
            .unwrap();
        if let Some((status, finished_at)) = end {
            store
                .finalize_run(epoch, run.id, finished(status, finished_at))
                .await
                .unwrap();
        }
        runs.push(run.id);
    }

    let report = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(
        report,
        RetentionReport {
            scan_runs: 2,
            ..RetentionReport::default()
        }
    );
    for gone in &runs[..2] {
        assert_matches!(store.get_run(*gone).await, Err(StoreError::NotFound { .. }));
    }
    assert_eq!(
        store.get_run(runs[2]).await.unwrap().status,
        ScanStatus::Completed
    );
    assert_eq!(
        store.get_run(runs[3]).await.unwrap().status,
        ScanStatus::Running
    );
    let left = store
        .list_runs(&ScanFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(left.items.len(), 2);
}

/// Retention deletes delivered and suppressed notifications past their period, and dead ones
/// whose last attempt is past theirs, together with their attempts; old attempts of kept rows
/// go too, and a pending or sending notification never does.
pub async fn retention_notifications<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let channel = store
        .create_channel(new_channel("ops"), at(0))
        .await
        .unwrap()
        .id;
    let mut keys = 0..;
    let mut enqueue = async |created_at, suppressed| {
        let key = format!("k{}", keys.next().unwrap());
        let new = NewNotification {
            suppressed,
            ..new_notification(channel, &key, created_at)
        };
        assert!(store.enqueue_notification(new.clone()).await.unwrap());
        new.id
    };
    let claim_one = async |now| {
        let claimed = store
            .claim_notifications(epoch, 10, now, LOCK, PausedKinds::NONE)
            .await
            .unwrap();
        assert_eq!(claimed.len(), 1);
        claimed[0].claim()
    };

    let dead = enqueue(day(50), false).await;
    let claimed = claim_one(day(50)).await;
    recorded(
        store
            .mark_dead(epoch, claimed, attempt(day(50), Some("gone")))
            .await,
    );
    let dead_fresh = enqueue(day(96), false).await;
    let claimed = claim_one(day(96)).await;
    recorded(
        store
            .mark_dead(epoch, claimed, attempt(day(96), Some("gone")))
            .await,
    );
    let delivered_old = enqueue(day(94), false).await;
    let claimed = claim_one(day(94)).await;
    recorded(
        store
            .mark_delivered(epoch, claimed, attempt(day(94), None), day(94))
            .await,
    );
    let delivered_fresh = enqueue(day(98), false).await;
    let claimed = claim_one(day(98)).await;
    recorded(
        store
            .mark_delivered(epoch, claimed, attempt(day(98), None), day(98))
            .await,
    );
    let sending = enqueue(day(60), false).await;
    claim_one(day(99)).await;
    let suppressed_old = enqueue(day(94), true).await;
    let suppressed_fresh = enqueue(day(98), true).await;
    let pending = enqueue(day(60), false).await;

    // Resolved notifications older than day 95, dead ones last tried before day 94, attempts
    // older than day 97.
    let report = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(
        report,
        RetentionReport {
            notifications: 3,
            delivery_attempts: 3,
            ..RetentionReport::default()
        }
    );
    for gone in [dead, delivered_old, suppressed_old] {
        assert_matches!(
            store.get_notification(gone).await,
            Err(StoreError::NotFound { .. })
        );
    }
    let status = async |id| {
        store
            .get_notification(id)
            .await
            .unwrap()
            .notification
            .status
    };
    assert_eq!(status(dead_fresh).await, NotificationStatus::Dead);
    assert_eq!(status(sending).await, NotificationStatus::Sending);
    assert_eq!(status(pending).await, NotificationStatus::Pending);
    assert_eq!(
        status(suppressed_fresh).await,
        NotificationStatus::Suppressed
    );
    assert_empty(store.get_notification(dead_fresh).await.unwrap().attempts);
    let kept = store.get_notification(delivered_fresh).await.unwrap();
    assert_eq!(kept.notification.status, NotificationStatus::Delivered);
    assert_eq!(kept.attempts.len(), 1);

    let again = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(again, RetentionReport::default());
}

/// Retention prunes orphaned listing rows last checked before their period.
pub async fn retention_orphaned_states<S: Store>(store: &S) {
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
    let (covered, stale, fresh) = (ip("192.0.2.1"), ip("198.51.100.1"), ip("198.51.100.2"));
    let rows = vec![
        listing_state(covered, a, ListingStatus::Listed, day(1)),
        listing_state(stale, a, ListingStatus::Listed, day(95)),
        listing_state(fresh, a, ListingStatus::Listed, day(97)),
    ];
    write_states(store, epoch, rows).await;

    // Orphans last checked before day 96.
    let report = store.apply_retention(&policy(), day(100)).await.unwrap();
    assert_eq!(
        report,
        RetentionReport {
            orphaned_states: 1,
            ..RetentionReport::default()
        }
    );
    assert_eq!(store.get_listing_state(stale, a).await.unwrap(), None);
    assert!(store.get_listing_state(fresh, a).await.unwrap().is_some());
    assert!(store.get_listing_state(covered, a).await.unwrap().is_some());
}
