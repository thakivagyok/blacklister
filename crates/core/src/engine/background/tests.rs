//! Scenario tests of the background tasks on the in-memory store, with paused tokio time and
//! a wall clock that follows it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::lease;
use crate::{
    engine::{
        config::EngineConfig,
        context::{COMMAND_CAPACITY, EngineContext},
        types::EngineStatus,
    },
    ports::Clock,
    storage::{LEADER_LEASE, Lease, LeaseEpoch, LeaseRepo},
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
    let (status, _) = watch::channel(EngineStatus::default());
    Arc::new(EngineContext {
        deps: Arc::new(deps.clone()),
        config,
        cancel: CancellationToken::new(),
        tracker: TaskTracker::new(),
        commands,
        status,
        streams: Mutex::new(HashMap::new()),
        outbox_wake: Notify::new(),
    })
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
