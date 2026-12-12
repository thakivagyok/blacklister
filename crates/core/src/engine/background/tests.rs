//! Scenario tests of the background tasks on the in-memory store, with paused tokio time and
//! a wall clock that follows it.

use std::{sync::Arc, time::Duration};

use jiff::Timestamp;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{janitor, lease, outbox};
use crate::{
    domain::{
        ChannelId, NotificationData, NotificationFilter, NotificationId, NotificationPayload,
        TestMessage,
    },
    engine::{
        config::EngineConfig,
        context::{COMMAND_CAPACITY, EngineContext, LeaderSession},
        types::EngineError,
    },
    ports::{Clock, DeliveryOutcome},
    storage::{
        AttemptOutcome, AttemptRecord, AuditFilter, AuditRepo, ChannelConfig, ChannelPatch,
        ChannelRepo, LEADER_LEASE, Lease, LeaseEpoch, LeaseRepo, MarkOutcome, NewAuditEntry,
        NewChannel, NewNotification, Notification, NotificationDetail, NotificationStatus,
        OutboxRepo, PageRequest, PausedKinds, StoreError,
    },
    testkit::TestDeps,
};

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// An engine context over `deps` (shared with the test) with the given holder id.
fn context(
    deps: &TestDeps,
    holder: &str,
    configure: impl FnOnce(&mut EngineConfig),
) -> Arc<EngineContext<TestDeps>> {
    let mut config = EngineConfig::default();
    config.lease.holder_id = holder.to_owned();
    configure(&mut config);
    let (commands, _) = mpsc::channel(COMMAND_CAPACITY);
    Arc::new(EngineContext::new(
        Arc::new(deps.clone()),
        config,
        CancellationToken::new(),
        TaskTracker::new(),
        commands,
    ))
}

/// Polls `condition` every 250 ms of (paused) tokio time until it holds; fails after `limit`.
async fn wait_until(limit: Duration, mut condition: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !condition().await {
        assert!(
            Instant::now() < deadline,
            "condition not met within {limit:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A replica running only the lease loop.
struct Replica {
    ctx: Arc<EngineContext<TestDeps>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Replica {
    /// Starts the lease loop of `holder`. The leader channel has no receiver, so shutdown
    /// releases the lease without waiting; observe leadership through the status.
    fn start(deps: &TestDeps, holder: &str) -> Self {
        let ctx = context(deps, holder, |_| {});
        let cancel = CancellationToken::new();
        let (leader_tx, _) = watch::channel(None);
        let task = tokio::spawn(lease::run(Arc::clone(&ctx), leader_tx, cancel.clone()));
        Self { ctx, cancel, task }
    }

    fn is_leader(&self) -> bool {
        self.ctx.status.borrow().is_leader
    }

    fn epoch(&self) -> Option<LeaseEpoch> {
        self.ctx.status.borrow().lease_epoch
    }

    async fn wait_leader(&self, limit: Duration) {
        wait_until(limit, async || self.is_leader()).await;
    }
}

async fn leader_lease(deps: &TestDeps) -> Lease {
    deps.store.get_lease(LEADER_LEASE).await.unwrap().unwrap()
}

/// An outbox dispatcher running under a lease this test holds (TTL far beyond the test, so
/// nothing needs renewing).
struct Outbox {
    deps: TestDeps,
    ctx: Arc<EngineContext<TestDeps>>,
    session_tx: watch::Sender<Option<LeaderSession>>,
    session: LeaderSession,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Outbox {
    async fn start(configure: impl FnOnce(&mut EngineConfig)) -> Self {
        let deps = TestDeps::following_tokio();
        let ctx = context(&deps, "a", configure);
        let lease = deps
            .store
            .try_acquire_lease(
                LEADER_LEASE,
                "a",
                deps.clock.now(),
                Duration::from_hours(10_000),
            )
            .await
            .unwrap()
            .unwrap();
        let session = LeaderSession {
            epoch: lease.epoch,
            cancel: CancellationToken::new(),
        };
        let (session_tx, session_rx) = watch::channel(Some(session.clone()));
        let cancel = CancellationToken::new();
        let task = tokio::spawn(outbox::run(Arc::clone(&ctx), session_rx, cancel.clone()));
        Self {
            deps,
            ctx,
            session_tx,
            session,
            cancel,
            task,
        }
    }

    async fn channel(&self, enabled: bool) -> ChannelId {
        let id = ChannelId::generate();
        self.deps
            .store
            .create_channel(
                NewChannel {
                    id,
                    name: "ops".to_owned(),
                    config: ChannelConfig::Webhook {
                        url: "https://hooks.example.com/blacklister".to_owned(),
                        allow_internal: false,
                    },
                    secret: None,
                    filter: NotificationFilter::default(),
                    digest: false,
                    enabled,
                },
                self.deps.clock.now(),
            )
            .await
            .unwrap();
        id
    }

    /// Enqueues a notification and wakes the dispatcher.
    async fn enqueue(&self, channel_id: ChannelId) -> NotificationId {
        let id = NotificationId::generate();
        let now = self.deps.clock.now();
        let inserted = self
            .deps
            .store
            .enqueue_notification(NewNotification {
                id,
                channel_id,
                dedupe_key: format!("test:{id}"),
                payload: NotificationPayload {
                    timestamp: now,
                    data: NotificationData::Test(TestMessage {
                        channel_id,
                        message: "hello".to_owned(),
                    }),
                },
                suppressed: false,
                created_at: now,
            })
            .await
            .unwrap();
        assert!(inserted);
        self.ctx.outbox_wake.notify_one();
        id
    }

    async fn detail(&self, id: NotificationId) -> NotificationDetail {
        self.deps.store.get_notification(id).await.unwrap()
    }

    async fn row(&self, id: NotificationId) -> Notification {
        self.detail(id).await.notification
    }

    async fn wait_status(&self, id: NotificationId, status: NotificationStatus, limit: Duration) {
        wait_until(limit, async || self.row(id).await.status == status).await;
    }

    /// Takes the lease over as replica `b`, as a new leader would after this one stalled.
    async fn take_over(&self) -> LeaseEpoch {
        let now = self.deps.clock.now();
        self.deps
            .store
            .release_lease(LEADER_LEASE, "a", self.session.epoch, now)
            .await
            .unwrap();
        let lease = self
            .deps
            .store
            .try_acquire_lease(LEADER_LEASE, "b", now, Duration::from_hours(10_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.epoch, self.session.epoch.next());
        lease.epoch
    }
}

fn throttled(retry_after: Duration) -> DeliveryOutcome {
    DeliveryOutcome::Retryable {
        error: "429 Too Many Requests".to_owned(),
        http_status: Some(429),
        retry_after: Some(retry_after),
    }
}

// ---------------------------------------------------------------------------------------------
// Lease
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn two_replicas_elect_exactly_one_leader() {
    let deps = TestDeps::following_tokio();
    let a = Replica::start(&deps, "a");
    let b = Replica::start(&deps, "b");
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !(a.is_leader() && b.is_leader()),
            "two leaders at the same time"
        );
    }
    assert!(a.is_leader() ^ b.is_leader(), "no leader after a minute");
    let (leader, follower) = if a.is_leader() { (a, b) } else { (b, a) };
    let lease = leader_lease(&deps).await;
    assert_eq!(leader.epoch(), Some(lease.epoch));
    assert_eq!(lease.epoch, LeaseEpoch(1), "renewals keep the epoch");
    assert_eq!(lease.holder_id, leader.ctx.config.lease.holder_id);

    // A graceful shutdown hands over within one try interval, long before the TTL.
    leader.cancel.cancel();
    let leader_ctx = Arc::clone(&leader.ctx);
    leader.task.await.unwrap();
    assert!(!leader_ctx.status.borrow().is_leader);
    follower
        .wait_leader(follower.ctx.config.lease.renew_interval + Duration::from_secs(1))
        .await;
    assert_eq!(follower.epoch(), Some(LeaseEpoch(2)));
}

#[tokio::test(start_paused = true)]
async fn follower_takes_over_after_the_leader_crashes() {
    let deps = TestDeps::following_tokio();
    let a = Replica::start(&deps, "a");
    a.wait_leader(Duration::from_secs(1)).await;
    let b = Replica::start(&deps, "b");
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(!b.is_leader());

    // Crash: the task dies without releasing the lease.
    a.task.abort();
    let _ = a.task.await;
    let expires_at = leader_lease(&deps).await.expires_at;

    while !b.is_leader() {
        assert!(
            deps.clock.now() < expires_at + Duration::from_secs(11),
            "the follower did not take over"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        deps.clock.now() >= expires_at,
        "took over before the lease expired"
    );
    assert_eq!(b.epoch(), Some(LeaseEpoch(2)));
}

#[tokio::test(start_paused = true)]
async fn persistent_renewal_failure_steps_down_before_expiry() {
    let deps = TestDeps::following_tokio();
    let (leader_tx, mut leader_rx) = watch::channel(None);
    let ctx = context(&deps, "a", |_| {});
    let cancel = CancellationToken::new();
    let task = tokio::spawn(lease::run(Arc::clone(&ctx), leader_tx, cancel.clone()));

    leader_rx.wait_for(Option::is_some).await.unwrap();
    let session = leader_rx.borrow().clone().unwrap();
    let expires_at = leader_lease(&deps).await.expires_at;
    deps.store.fail_next(usize::MAX);

    leader_rx.wait_for(Option::is_none).await.unwrap();
    let stepped_down_at = deps.clock.now();
    assert!(session.cancel.is_cancelled());
    assert!(!ctx.status.borrow().is_leader);
    assert!(
        stepped_down_at + lease::step_down_margin(&ctx.config.lease) <= expires_at,
        "stepped down at {stepped_down_at}, lease expires at {expires_at}"
    );
    assert!(
        stepped_down_at > expires_at - Duration::from_secs(10),
        "renewal failures were not retried"
    );

    // Once the store recovers, the replica leads again.
    deps.store.fail_next(0);
    leader_rx.wait_for(Option::is_some).await.unwrap();
    cancel.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_transient_renewal_failure_keeps_leadership() {
    let deps = TestDeps::following_tokio();
    let a = Replica::start(&deps, "a");
    a.wait_leader(Duration::from_secs(1)).await;
    deps.store.fail_next(1);
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(a.is_leader());
    }
    assert_eq!(a.epoch(), Some(LeaseEpoch(1)));
}

#[tokio::test(start_paused = true)]
async fn a_fenced_renewal_steps_down_at_the_next_renewal() {
    let deps = TestDeps::following_tokio();
    let a = Replica::start(&deps, "a");
    a.wait_leader(Duration::from_secs(1)).await;
    let now = deps.clock.now();
    deps.store
        .release_lease(LEADER_LEASE, "a", LeaseEpoch(1), now)
        .await
        .unwrap();
    deps.store
        .try_acquire_lease(LEADER_LEASE, "b", now, Duration::from_hours(1))
        .await
        .unwrap()
        .unwrap();
    let start = Instant::now();
    wait_until(Duration::from_secs(11), async || !a.is_leader()).await;
    assert!(start.elapsed() <= a.ctx.config.lease.renew_interval + Duration::from_secs(1));
    assert_eq!(a.epoch(), None);
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_loses_the_lease_stops_exporting_leader_gauges() {
    use crate::engine::gauges::LeaderGauge;

    let deps = TestDeps::following_tokio();
    let a = Replica::start(&deps, "a");
    a.ctx.gauges.set(LeaderGauge::OutboxDead, 1.0);
    assert!(
        a.ctx.gauges.snapshot().is_empty(),
        "a follower exports no leader gauges"
    );

    a.wait_leader(Duration::from_secs(1)).await;
    a.ctx.gauges.set(LeaderGauge::OutboxDead, 1.0);
    assert_eq!(a.ctx.gauges.snapshot().len(), 1);

    let now = deps.clock.now();
    deps.store
        .release_lease(LEADER_LEASE, "a", LeaseEpoch(1), now)
        .await
        .unwrap();
    deps.store
        .try_acquire_lease(LEADER_LEASE, "b", now, Duration::from_hours(1))
        .await
        .unwrap()
        .unwrap();
    wait_until(Duration::from_secs(11), async || !a.is_leader()).await;
    assert!(a.ctx.gauges.snapshot().is_empty());
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_for_leader_tasks_then_releases_the_lease() {
    let deps = TestDeps::following_tokio();
    let ctx = context(&deps, "a", |_| {});
    let cancel = CancellationToken::new();
    let (leader_tx, mut leader_rx) = watch::channel(None);
    let task = tokio::spawn(lease::run(Arc::clone(&ctx), leader_tx, cancel.clone()));
    leader_rx.wait_for(Option::is_some).await.unwrap();
    let b = Replica::start(&deps, "b");

    // A leader task that needs 3 s to wind down after the session ends.
    let session = leader_rx.borrow().clone().unwrap();
    let leader_task = tokio::spawn(async move {
        session.cancel.cancelled().await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(leader_rx);
    });

    tokio::time::sleep(Duration::from_secs(20)).await;
    let shutdown_at = deps.clock.now();
    cancel.cancel();
    task.await.unwrap();
    leader_task.await.unwrap();

    let lease = leader_lease(&deps).await;
    assert_eq!(lease.holder_id, "a");
    assert_eq!(lease.expires_at, shutdown_at + Duration::from_secs(3));
    assert!(!ctx.status.borrow().is_leader);

    // The follower does not have to wait for the TTL.
    b.wait_leader(ctx.config.lease.renew_interval + Duration::from_secs(1))
        .await;
    assert_eq!(b.epoch(), Some(LeaseEpoch(2)));
}

// ---------------------------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn delivers_due_notifications_when_woken() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(true).await;
    // Let the dispatcher go idle first, so delivery below is due to the wake-up.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let start = Instant::now();
    let mut ids = Vec::new();
    for _ in 0..6 {
        ids.push(outbox.enqueue(channel).await);
    }
    for id in &ids {
        outbox
            .wait_status(*id, NotificationStatus::Delivered, Duration::from_secs(1))
            .await;
        let detail = outbox.detail(*id).await;
        assert_eq!(detail.notification.attempts, 1);
        assert_eq!(detail.attempts.len(), 1);
        assert_eq!(detail.attempts[0].outcome, AttemptOutcome::Delivered);
    }
    assert!(start.elapsed() < outbox.ctx.config.outbox.poll_interval);
    assert_eq!(outbox.deps.notifier.sent_count(), 6);
}

#[tokio::test(start_paused = true)]
async fn deliveries_respect_the_concurrency_limit() {
    let outbox = Outbox::start(|config| config.outbox.max_concurrency = 2).await;
    outbox.deps.notifier.set_latency(Duration::from_secs(10));
    let channel = outbox.channel(true).await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(outbox.enqueue(channel).await);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let counts = outbox
        .deps
        .store
        .outbox_counts(PausedKinds::NONE)
        .await
        .unwrap();
    assert_eq!((counts.sending, counts.pending), (2, 3));
    for id in ids {
        outbox
            .wait_status(id, NotificationStatus::Delivered, Duration::from_secs(40))
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn retries_with_backoff_and_honours_retry_after() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(true).await;
    outbox
        .deps
        .notifier
        .push_outcome(throttled(Duration::from_mins(10)));
    outbox
        .deps
        .notifier
        .push_outcome(DeliveryOutcome::retryable("connection reset"));
    let id = outbox.enqueue(channel).await;

    // First attempt: 429 with Retry-After 10 min.
    wait_until(Duration::from_secs(1), async || {
        outbox.detail(id).await.attempts.len() == 1
    })
    .await;
    let detail = outbox.detail(id).await;
    let row = detail.notification;
    assert_eq!(row.status, NotificationStatus::Pending);
    assert_eq!(row.attempts, 1);
    assert_eq!(row.last_http_status, Some(429));
    assert_eq!(row.last_error.as_deref(), Some("429 Too Many Requests"));
    assert_eq!(detail.attempts[0].outcome, AttemptOutcome::Retryable);
    let first = detail.attempts[0].started_at;
    assert_eq!(row.next_attempt_at, first + Duration::from_mins(10));

    // Second attempt (network error) only after the hint, then full-jitter backoff.
    wait_until(Duration::from_mins(11), async || {
        outbox.detail(id).await.attempts.len() == 2
    })
    .await;
    let detail = outbox.detail(id).await;
    let second = detail.attempts[1].started_at;
    assert!(second >= first + Duration::from_mins(10));
    let row = detail.notification;
    assert_eq!(row.attempts, 2);
    let base = outbox.ctx.config.outbox.backoff.base;
    assert!(row.next_attempt_at >= second);
    assert!(row.next_attempt_at <= second + base * 2);

    // Third attempt is delivered.
    outbox
        .wait_status(id, NotificationStatus::Delivered, Duration::from_mins(2))
        .await;
    let detail = outbox.detail(id).await;
    assert_eq!(detail.notification.attempts, 3);
    assert!(detail.attempts[2].started_at >= row.next_attempt_at);
    assert_eq!(outbox.deps.notifier.sent_count(), 3);
}

#[tokio::test(start_paused = true)]
async fn goes_dead_after_max_attempts_and_revive_redelivers() {
    let outbox = Outbox::start(|config| {
        config.outbox.backoff.base = Duration::from_secs(1);
        config.outbox.backoff.max_attempts = 3;
    })
    .await;
    outbox
        .deps
        .notifier
        .set_default_outcome(DeliveryOutcome::retryable("503 Service Unavailable"));
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;

    outbox
        .wait_status(id, NotificationStatus::Dead, Duration::from_mins(1))
        .await;
    let detail = outbox.detail(id).await;
    assert_eq!(detail.notification.attempts, 3);
    assert_eq!(
        detail
            .attempts
            .iter()
            .map(|attempt| attempt.outcome)
            .collect::<Vec<_>>(),
        [
            AttemptOutcome::Retryable,
            AttemptOutcome::Retryable,
            AttemptOutcome::Permanent
        ]
    );
    tokio::time::sleep(Duration::from_mins(5)).await;
    assert_eq!(
        outbox.deps.notifier.sent_count(),
        3,
        "dead rows are not retried"
    );

    // POST /notifications/{id}/retry
    outbox
        .deps
        .notifier
        .set_default_outcome(DeliveryOutcome::delivered());
    outbox
        .deps
        .store
        .revive_notification(id, outbox.deps.clock.now())
        .await
        .unwrap();
    outbox.ctx.outbox_wake.notify_one();
    outbox
        .wait_status(id, NotificationStatus::Delivered, Duration::from_secs(1))
        .await;
    assert_eq!(outbox.row(id).await.attempts, 1);
}

#[tokio::test(start_paused = true)]
async fn permanent_failures_go_dead_at_once() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(true).await;
    outbox
        .deps
        .notifier
        .push_outcome(DeliveryOutcome::Permanent {
            error: "404 Not Found".to_owned(),
            http_status: Some(404),
        });
    let rejected = outbox.enqueue(channel).await;

    outbox
        .wait_status(rejected, NotificationStatus::Dead, Duration::from_secs(1))
        .await;
    let row = outbox.row(rejected).await;
    assert_eq!((row.attempts, row.last_http_status), (1, Some(404)));
    assert_eq!(outbox.deps.notifier.sent_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn disabled_channels_keep_their_notifications_until_re_enabled() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(false).await;
    let queued = outbox.enqueue(channel).await;

    tokio::time::sleep(Duration::from_mins(10)).await;
    let row = outbox.row(queued).await;
    assert_eq!(
        (row.status, row.attempts, row.last_error),
        (NotificationStatus::Pending, 0, None)
    );
    assert_eq!(outbox.deps.notifier.sent_count(), 0);
    let counts = outbox
        .deps
        .store
        .outbox_counts(PausedKinds::NONE)
        .await
        .unwrap();
    assert_eq!((counts.pending, counts.paused, counts.dead), (1, 1, 0));

    let enable = ChannelPatch {
        enabled: Some(true),
        ..ChannelPatch::default()
    };
    outbox
        .deps
        .store
        .update_channel(channel, enable, outbox.deps.clock.now())
        .await
        .unwrap();
    // Picked up by the next poll, without a wake-up.
    outbox
        .wait_status(
            queued,
            NotificationStatus::Delivered,
            outbox.ctx.config.outbox.poll_interval * 2,
        )
        .await;
    assert_eq!(outbox.row(queued).await.attempts, 1);
    assert_eq!(outbox.deps.notifier.sent_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_channel_disabled_after_the_claim_gets_its_row_back() {
    let outbox = Outbox::start(|_| {}).await;
    outbox.session.cancel.cancel(); // keep the dispatcher out of the way while staging
    tokio::task::yield_now().await;
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;

    // The row is claimed while the channel is enabled; it is disabled before the send.
    let mut claimed = outbox
        .deps
        .store
        .claim_notifications(
            outbox.session.epoch,
            10,
            outbox.deps.clock.now(),
            outbox.ctx.config.outbox.claim_lease,
            PausedKinds::NONE,
        )
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let disable = ChannelPatch {
        enabled: Some(false),
        ..ChannelPatch::default()
    };
    outbox
        .deps
        .store
        .update_channel(channel, disable, outbox.deps.clock.now())
        .await
        .unwrap();

    outbox::deliver(
        Arc::clone(&outbox.ctx),
        outbox.session.epoch,
        claimed.remove(0),
    )
    .await;
    let detail = outbox.detail(id).await;
    let row = detail.notification;
    assert_eq!(
        (row.status, row.attempts, row.locked_until, row.last_error),
        (NotificationStatus::Pending, 0, None, None)
    );
    assert!(detail.attempts.is_empty(), "a release records no attempt");
    assert_eq!(outbox.deps.notifier.sent_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_late_result_does_not_overwrite_a_newer_claim() {
    // Polls rarely, so that only the test reclaims the row while the slow send runs.
    let outbox = Outbox::start(|config| {
        config.outbox.poll_interval = Duration::from_hours(1);
        config.outbox.claim_lease = Duration::from_secs(10);
    })
    .await;
    outbox.deps.notifier.set_latency(Duration::from_secs(60));
    outbox
        .deps
        .notifier
        .push_outcome(DeliveryOutcome::permanent("410 Gone"));
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;
    outbox
        .wait_status(id, NotificationStatus::Sending, Duration::from_secs(1))
        .await;

    // The send outlives its claim; another dispatcher reclaims the row and is still sending.
    tokio::time::sleep(Duration::from_secs(15)).await;
    let newer = outbox
        .deps
        .store
        .claim_notifications(
            outbox.session.epoch,
            10,
            outbox.deps.clock.now(),
            Duration::from_hours(1),
            PausedKinds::NONE,
        )
        .await
        .unwrap();
    assert_eq!(newer.len(), 1);

    // The late result of the first send is not recorded.
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert_eq!(outbox.deps.notifier.sent_count(), 1);
    let detail = outbox.detail(id).await;
    assert_eq!(detail.notification.status, NotificationStatus::Sending);
    assert_eq!(detail.notification.attempts, 2);
    assert!(
        detail.attempts.is_empty(),
        "the stale attempt left no trace"
    );

    // The newer claim still owns the outcome.
    let recorded = outbox
        .deps
        .store
        .mark_delivered(
            outbox.session.epoch,
            newer[0].claim(),
            AttemptRecord {
                started_at: outbox.deps.clock.now(),
                duration: Duration::from_millis(5),
                http_status: Some(204),
                error: None,
            },
            outbox.deps.clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(recorded, MarkOutcome::Recorded);
    assert_eq!(outbox.row(id).await.status, NotificationStatus::Delivered);
}

#[tokio::test(start_paused = true)]
async fn an_expired_claim_of_a_crashed_dispatcher_is_reclaimed() {
    let outbox = Outbox::start(|_| {}).await;
    outbox.session.cancel.cancel(); // keep the dispatcher out of the way while staging
    tokio::task::yield_now().await;
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;

    // A dispatcher claims the row and crashes.
    let claim_lease = outbox.ctx.config.outbox.claim_lease;
    let claimed_at = outbox.deps.clock.now();
    let claimed = outbox
        .deps
        .store
        .claim_notifications(
            outbox.session.epoch,
            10,
            claimed_at,
            claim_lease,
            PausedKinds::NONE,
        )
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);

    // A new session of the dispatcher.
    outbox.session_tx.send_replace(Some(LeaderSession {
        epoch: outbox.session.epoch,
        cancel: CancellationToken::new(),
    }));
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert_eq!(outbox.row(id).await.status, NotificationStatus::Sending);
    assert_eq!(outbox.deps.notifier.sent_count(), 0);

    outbox
        .wait_status(id, NotificationStatus::Delivered, Duration::from_mins(2))
        .await;
    let detail = outbox.detail(id).await;
    assert_eq!(detail.notification.attempts, 2);
    assert!(detail.attempts[0].started_at >= claimed_at + claim_lease);
}

#[tokio::test(start_paused = true)]
async fn a_fenced_claim_sends_nothing() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(true).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    outbox.take_over().await;
    let id = outbox.enqueue(channel).await;
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert_eq!(outbox.row(id).await.status, NotificationStatus::Pending);
    assert_eq!(outbox.deps.notifier.sent_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_fenced_dispatcher_stops_after_a_takeover() {
    // One slot: the dispatcher does not claim (and get fenced) while the send is in flight.
    let outbox = Outbox::start(|config| config.outbox.max_concurrency = 1).await;
    outbox.deps.notifier.set_latency(Duration::from_secs(30));
    let channel = outbox.channel(true).await;
    let first = outbox.enqueue(channel).await;
    outbox
        .wait_status(first, NotificationStatus::Sending, Duration::from_secs(1))
        .await;

    // Another replica takes over while the send is in flight; recording it is fenced.
    let new_epoch = outbox.take_over().await;
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(outbox.deps.notifier.sent_count(), 1);
    let detail = outbox.detail(first).await;
    assert_eq!(detail.notification.status, NotificationStatus::Sending);
    assert!(detail.attempts.is_empty(), "a fenced write left no trace");

    // The old dispatcher stepped back: it claims nothing any more.
    let second = outbox.enqueue(channel).await;
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert_eq!(outbox.row(second).await.status, NotificationStatus::Pending);
    assert_eq!(outbox.deps.notifier.sent_count(), 1);

    // The lease loop ends the session; the next one (here: the new epoch) delivers both, the
    // first once its claim expires.
    outbox.session.cancel.cancel();
    outbox.deps.notifier.set_latency(Duration::ZERO);
    outbox.session_tx.send_replace(Some(LeaderSession {
        epoch: new_epoch,
        cancel: CancellationToken::new(),
    }));
    outbox
        .wait_status(
            second,
            NotificationStatus::Delivered,
            Duration::from_secs(6),
        )
        .await;
    outbox
        .wait_status(first, NotificationStatus::Delivered, Duration::from_mins(2))
        .await;
    assert_eq!(outbox.row(first).await.attempts, 2);
}

#[tokio::test(start_paused = true)]
async fn shutdown_aborts_in_flight_sends_and_releases_claims() {
    let mut outbox = Outbox::start(|_| {}).await;
    outbox.deps.notifier.set_latency(Duration::from_hours(1));
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;
    outbox
        .wait_status(id, NotificationStatus::Sending, Duration::from_secs(1))
        .await;

    let start = Instant::now();
    outbox.cancel.cancel();
    (&mut outbox.task).await.unwrap();
    assert!(start.elapsed() < outbox.ctx.config.shutdown.outbox);

    let row = outbox.row(id).await;
    assert_eq!(row.status, NotificationStatus::Pending);
    assert_eq!(row.attempts, 0, "a released claim costs no attempt");
    assert_eq!(row.locked_until, None);
    assert_eq!(outbox.deps.notifier.sent_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn losing_leadership_releases_claims_and_pauses_dispatch() {
    let outbox = Outbox::start(|_| {}).await;
    outbox.deps.notifier.set_latency(Duration::from_hours(1));
    let channel = outbox.channel(true).await;
    let id = outbox.enqueue(channel).await;
    outbox
        .wait_status(id, NotificationStatus::Sending, Duration::from_secs(1))
        .await;

    outbox.session.cancel.cancel();
    outbox.session_tx.send_replace(None);
    outbox
        .wait_status(id, NotificationStatus::Pending, Duration::from_secs(1))
        .await;
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert_eq!(outbox.row(id).await.status, NotificationStatus::Pending);
    assert!(!outbox.task.is_finished());

    outbox.deps.notifier.set_latency(Duration::ZERO);
    outbox.session_tx.send_replace(Some(LeaderSession {
        epoch: outbox.session.epoch,
        cancel: CancellationToken::new(),
    }));
    outbox
        .wait_status(id, NotificationStatus::Delivered, Duration::from_secs(1))
        .await;
    assert_eq!(outbox.row(id).await.attempts, 1);
}

#[tokio::test(start_paused = true)]
async fn test_channel_sends_directly() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(false).await;
    outbox
        .deps
        .notifier
        .push_outcome(DeliveryOutcome::Delivered {
            http_status: Some(204),
        });
    let outcome = crate::engine::scan::ondemand::test_channel(&outbox.ctx, channel)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Delivered {
            http_status: Some(204)
        }
    );
    let sent = outbox.deps.notifier.sent();
    assert_eq!(sent.len(), 1);
    assert!(matches!(
        &sent[0].notification.payload.data,
        NotificationData::Test(message) if message.channel_id == channel
    ));
    let counts = outbox
        .deps
        .store
        .outbox_counts(PausedKinds::NONE)
        .await
        .unwrap();
    assert_eq!((counts.pending, counts.sending, counts.dead), (0, 0, 0));

    let unknown =
        crate::engine::scan::ondemand::test_channel(&outbox.ctx, ChannelId::generate()).await;
    assert!(matches!(
        unknown,
        Err(EngineError::NotFound {
            entity: "channel",
            ..
        })
    ));
}

// ---------------------------------------------------------------------------------------------
// Janitor
// ---------------------------------------------------------------------------------------------

async fn audit_at(deps: &TestDeps, at: Timestamp) {
    deps.store
        .append_audit(
            NewAuditEntry {
                actor_key_id: None,
                action: "target.create".to_owned(),
                resource: "target".to_owned(),
                resource_id: None,
                diff: None,
            },
            at,
        )
        .await
        .unwrap();
}

async fn audit_count(deps: &TestDeps) -> usize {
    deps.store
        .list_audit(&AuditFilter::default(), &PageRequest::default())
        .await
        .unwrap()
        .items
        .len()
}

/// A dead notification waits for a manual retry for `retention.dead_notifications` after its
/// last attempt, then a janitor pass deletes it.
#[tokio::test(start_paused = true)]
async fn janitor_drops_dead_notifications_after_their_retention() {
    let outbox = Outbox::start(|_| {}).await;
    let channel = outbox.channel(true).await;
    outbox
        .deps
        .notifier
        .push_outcome(DeliveryOutcome::Permanent {
            error: "404 Not Found".to_owned(),
            http_status: Some(404),
        });
    let id = outbox.enqueue(channel).await;
    outbox
        .wait_status(id, NotificationStatus::Dead, Duration::from_secs(1))
        .await;

    // Weeks of polling would only slow the test down.
    outbox.cancel.cancel();
    let retention = outbox.ctx.config.retention.dead_notifications;
    tokio::time::sleep(retention.saturating_sub(Duration::from_hours(1))).await;
    janitor::tick(&outbox.ctx).await.unwrap();
    assert_eq!(outbox.row(id).await.status, NotificationStatus::Dead);

    tokio::time::sleep(Duration::from_hours(2)).await;
    let report = janitor::tick(&outbox.ctx).await.unwrap();
    assert_eq!(report.notifications, 1);
    assert!(matches!(
        outbox.deps.store.get_notification(id).await,
        Err(StoreError::NotFound { .. })
    ));
    assert_eq!(
        outbox
            .deps
            .store
            .outbox_counts(PausedKinds::NONE)
            .await
            .unwrap()
            .dead,
        0
    );
}

#[tokio::test(start_paused = true)]
async fn janitor_deletes_expired_rows_only_while_leader() {
    let deps = TestDeps::following_tokio();
    let ctx = context(&deps, "a", |_| {});
    let retention = ctx.config.retention.audit_log;
    let now = deps.clock.now();
    audit_at(&deps, now - retention - Duration::from_hours(1)).await;
    audit_at(&deps, now - retention + Duration::from_mins(150)).await;
    audit_at(&deps, now).await;

    let (session_tx, session_rx) = watch::channel(None);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(janitor::run(Arc::clone(&ctx), session_rx, cancel.clone()));

    // Follower: nothing happens.
    tokio::time::sleep(Duration::from_hours(2)).await;
    assert_eq!(audit_count(&deps).await, 3);

    // Leader: the first pass runs at once and deletes only the expired entry...
    let session = LeaderSession {
        epoch: LeaseEpoch(1),
        cancel: CancellationToken::new(),
    };
    session_tx.send_replace(Some(session.clone()));
    wait_until(Duration::from_secs(1), async || {
        audit_count(&deps).await == 2
    })
    .await;
    // ...and the hourly pass deletes the next one once it expires.
    wait_until(Duration::from_mins(61), async || {
        audit_count(&deps).await == 1
    })
    .await;

    // Stepped down: expired rows stay.
    session.cancel.cancel();
    session_tx.send_replace(None);
    audit_at(
        &deps,
        deps.clock.now() - retention - Duration::from_hours(1),
    )
    .await;
    tokio::time::sleep(Duration::from_hours(3)).await;
    assert_eq!(audit_count(&deps).await, 2);

    cancel.cancel();
    task.await.unwrap();
}
