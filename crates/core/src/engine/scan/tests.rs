//! Engine scenarios with the testkit fakes: fake resolver, recording
//! notifier, in-memory store and a clock that follows paused tokio time. Leadership is driven
//! directly through the watch channel the lease loop would publish to.

use std::{
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroU8, NonZeroU32},
    sync::Arc,
    time::Duration,
};

use tokio::sync::{broadcast::error::RecvError, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    domain::{
        Cidr, DnsOutcome, Event, EventBody, EventSource, EventType, ListingStatus,
        NotificationData, NotificationFilter, Observation, ObservationError, PairState,
        PendingChange, RblDefinition, RblHealthStatus, ScanRunId, ScanStatus, ScanTrigger,
        Severity, spamhaus_zen,
    },
    engine::{
        Engine, EngineConfig, EngineError, EngineHandle, LeaseConfig, ScanRequest, ScanSchedule,
        ScanStreamEvent, context::LeaderSession,
    },
    ports::{Clock, DeliveryOutcome},
    storage::{
        Channel, ChannelConfig, ChannelRepo, EventFilter, EventRepo, FinalizeRun, LEADER_LEASE,
        LeaseEpoch, LeaseRepo, ListingFilter, ListingState, NewChannel, NewRbl, NewScanRun,
        NewTarget, Notification, NotificationListFilter, OutboxRepo, PageRequest, Rbl, RblRepo,
        RblSource, ScanFilter, ScanRepo, ScanRun, ScanScope, StateRepo, TargetRepo, WriteBatch,
    },
    testkit::{Fault, TestDeps},
};

const ZONE_A: &str = "a.example.org";
const ZONE_B: &str = "b.example.org";
const HOLDER: &str = "test-replica";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn code(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

/// A configuration without startup scan, catch-up or schedule, so each test opts in.
fn config() -> EngineConfig {
    EngineConfig {
        startup_scan: false,
        catch_up: false,
        lease: LeaseConfig {
            holder_id: HOLDER.to_owned(),
            ..LeaseConfig::default()
        },
        ..EngineConfig::default()
    }
}

fn simple(zone: &str) -> RblDefinition {
    RblDefinition::simple(zone.parse().unwrap(), zone, Severity::High)
}

/// Adds an enabled RBL whose test points answer like a healthy zone.
async fn add_rbl(deps: &TestDeps, definition: RblDefinition) -> Rbl {
    deps.resolver.healthy_zone(&definition);
    deps.store
        .create_rbl(
            NewRbl {
                definition,
                enabled: true,
                source: RblSource::Custom,
            },
            deps.clock.now(),
        )
        .await
        .unwrap()
}

async fn add_target(deps: &TestDeps, cidr: &str, labels: &[&str]) {
    deps.store
        .create_target(
            NewTarget {
                labels: labels.iter().map(|label| (*label).to_owned()).collect(),
                ..NewTarget::new(Cidr::parse(cidr).unwrap())
            },
            deps.clock.now(),
        )
        .await
        .unwrap();
}

async fn add_channel(deps: &TestDeps, digest: bool) -> Channel {
    deps.store
        .create_channel(
            NewChannel {
                id: crate::domain::ChannelId::generate(),
                name: if digest { "digest" } else { "per-event" }.to_owned(),
                config: ChannelConfig::Webhook {
                    url: "https://hooks.example.org/blacklister".to_owned(),
                    allow_internal: false,
                },
                secret: None,
                filter: NotificationFilter::default(),
                digest,
                enabled: true,
            },
            deps.clock.now(),
        )
        .await
        .unwrap()
}

/// Takes the leader lease directly in the store (the lease loop is not part of these tests).
async fn acquire_lease(deps: &TestDeps, holder: &str) -> LeaseEpoch {
    deps.store
        .try_acquire_lease(
            LEADER_LEASE,
            holder,
            deps.clock.now(),
            Duration::from_hours(100_000),
        )
        .await
        .unwrap()
        .unwrap()
        .epoch
}

/// Stores a confirmed listing of `ip` on `rbl`, as an earlier scan would have.
async fn set_listed(deps: &TestDeps, epoch: LeaseEpoch, ip: IpAddr, rbl: &Rbl) {
    set_state(deps, epoch, ip, rbl, |state| state).await;
}

async fn set_state(
    deps: &TestDeps,
    epoch: LeaseEpoch,
    ip: IpAddr,
    rbl: &Rbl,
    adjust: impl FnOnce(PairState) -> PairState,
) {
    let mut row = ListingState::new(ip, rbl.id);
    row.state = adjust(PairState {
        status: ListingStatus::Listed,
        since: Some(deps.clock.now() - Duration::from_hours(24)),
        pending: None,
        consecutive_errors: 0,
    });
    row.severity = Some(Severity::High);
    deps.store
        .apply_batch(
            epoch,
            WriteBatch {
                states: vec![row],
                ..WriteBatch::default()
            },
        )
        .await
        .unwrap();
}

struct Harness {
    deps: TestDeps,
    handle: EngineHandle<TestDeps>,
    leader: watch::Sender<Option<LeaderSession>>,
    root: CancellationToken,
    tracker: TaskTracker,
    epoch: LeaseEpoch,
}

impl Harness {
    /// Fresh fakes with a clock that follows paused tokio time and a held leader lease.
    async fn deps() -> (TestDeps, LeaseEpoch) {
        let deps = TestDeps::following_tokio();
        let epoch = acquire_lease(&deps, HOLDER).await;
        (deps, epoch)
    }

    /// Starts the scan side of the engine (without leadership).
    fn start(deps: TestDeps, epoch: LeaseEpoch, config: EngineConfig) -> Self {
        let root = CancellationToken::new();
        let tracker = TaskTracker::new();
        let (handle, leader) = Engine::start_scan_side_for_test(
            Arc::new(deps.clone()),
            config,
            root.clone(),
            tracker.clone(),
        );
        Self {
            deps,
            handle,
            leader,
            root,
            tracker,
            epoch,
        }
    }

    /// Publishes leadership under `epoch`, as the lease loop would.
    fn lead_with(&self, epoch: LeaseEpoch) {
        self.leader.send_replace(Some(LeaderSession {
            epoch,
            cancel: self.root.child_token(),
        }));
    }

    fn lead(&self) {
        self.lead_with(self.epoch);
    }

    async fn trigger(&self) -> ScanRunId {
        self.handle
            .trigger_scan(ScanRequest::manual(Some("test".to_owned())))
            .await
            .unwrap()
    }

    /// Waits (in virtual time) until the run has ended.
    async fn wait_run(&self, id: ScanRunId) -> ScanRun {
        for _ in 0..100_000 {
            let run = self.deps.store.get_run(id).await.unwrap();
            if run.status.is_terminal() {
                return run;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("scan {id} did not end");
    }

    /// Waits until a run with `trigger` exists and has ended.
    async fn wait_trigger(&self, trigger: ScanTrigger) -> ScanRun {
        for _ in 0..100_000 {
            let runs = self.runs().await;
            if let Some(run) = runs
                .into_iter()
                .find(|run| run.trigger == trigger && run.status.is_terminal())
            {
                return run;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no {trigger:?} scan ended");
    }

    async fn runs(&self) -> Vec<ScanRun> {
        self.deps
            .store
            .list_runs(&ScanFilter::default(), &PageRequest::first(500))
            .await
            .unwrap()
            .items
    }

    async fn scan(&self) -> ScanRun {
        let id = self.trigger().await;
        self.wait_run(id).await
    }

    async fn state(&self, ip: IpAddr, rbl: &Rbl) -> Option<ListingState> {
        self.deps.store.get_listing_state(ip, rbl.id).await.unwrap()
    }

    async fn events(&self, id: ScanRunId) -> Vec<Event> {
        self.deps.store.events_for_scan(id).await.unwrap()
    }

    async fn notifications(&self) -> Vec<Notification> {
        self.deps
            .store
            .list_notifications(&NotificationListFilter::default(), &PageRequest::first(500))
            .await
            .unwrap()
            .items
    }

    async fn shutdown(self) {
        self.root.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

fn kinds(events: &[Event]) -> Vec<EventType> {
    events.iter().map(Event::kind).collect()
}

// -------------------------------------------------------------------------------------------
// Scheduling
// -------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_follower_rejects_scans_and_reports_no_leadership() {
    let (deps, epoch) = Harness::deps().await;
    let h = Harness::start(deps, epoch, config());
    assert_eq!(
        h.handle.trigger_scan(ScanRequest::manual(None)).await,
        Err(EngineError::NotLeader)
    );
    assert_eq!(
        h.handle.cancel_scan(ScanRunId::generate()).await,
        Err(EngineError::NotLeader)
    );
    assert!(!h.handle.status().is_leader);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn startup_scan_runs_when_leadership_is_first_acquired() {
    let (deps, epoch) = Harness::deps().await;
    let rbl = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver
        .list(ip("198.41.0.4"), &rbl.definition.zone, [code(2)]);
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            startup_scan: true,
            ..config()
        },
    );
    h.lead();

    let run = h.wait_trigger(ScanTrigger::Startup).await;
    assert_eq!(run.status, ScanStatus::Completed);
    assert_eq!(run.counters.checks_done, 1);
    assert_eq!(
        h.state(ip("198.41.0.4"), &rbl).await.unwrap().state.status,
        ListingStatus::Listed
    );
    let status = h.handle.status();
    assert!(status.is_leader);
    assert_eq!(status.lease_epoch, Some(epoch));
    assert_eq!(status.last_success_at, run.finished_at);
    assert!(status.current_scan.is_none());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn catch_up_scan_runs_after_downtime() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    // The last completed scan started three hours ago; an hourly schedule missed two runs.
    let three_hours_ago = deps.clock.now() - Duration::from_hours(3);
    let old = deps
        .store
        .start_run(
            epoch,
            NewScanRun {
                trigger: ScanTrigger::Schedule,
                notify: true,
                requested_by: None,
                scope: ScanScope::default(),
            },
            three_hours_ago,
        )
        .await
        .unwrap();
    deps.store
        .finalize_run(
            epoch,
            old.id,
            FinalizeRun {
                status: ScanStatus::Completed,
                counters: old.counters,
                error: None,
                finished_at: three_hours_ago + Duration::from_mins(1),
                events: Vec::new(),
                notifications: Vec::new(),
            },
        )
        .await
        .unwrap();
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            catch_up: true,
            schedule: Some(ScanSchedule::parse("0 * * * *", "UTC").unwrap()),
            ..config()
        },
    );
    h.lead();

    let run = h.wait_trigger(ScanTrigger::Catchup).await;
    assert_eq!(run.status, ScanStatus::Completed);
    // The next scheduled time is published.
    assert_eq!(
        h.handle.status().next_scheduled_at,
        Some("2026-12-12T01:00:00Z".parse().unwrap())
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn no_second_catch_up_once_the_missed_scan_ran() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            catch_up: true,
            schedule: Some(ScanSchedule::parse("0 * * * *", "UTC").unwrap()),
            ..config()
        },
    );
    // Never scanned: the scheduled time 00:00 was missed.
    h.lead();
    let catch_up = h.wait_trigger(ScanTrigger::Catchup).await;
    assert_eq!(catch_up.status, ScanStatus::Completed);
    // Losing and regaining leadership starts a new term, which checks for a missed scan
    // again; the catch-up run covers 00:00, so nothing is due.
    h.leader.send_replace(None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!h.handle.status().is_leader);
    h.lead();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(h.handle.status().is_leader);
    assert_eq!(h.runs().await.len(), 1);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scheduled_scan_fires_at_the_cron_time() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            schedule: Some(ScanSchedule::parse("*/5 * * * *", "UTC").unwrap()),
            ..config()
        },
    );
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(h.runs().await, Vec::new());
    assert_eq!(
        h.handle.status().next_scheduled_at,
        Some("2026-12-12T00:05:00Z".parse().unwrap())
    );

    let run = h.wait_trigger(ScanTrigger::Schedule).await;
    assert_eq!(run.started_at, "2026-12-12T00:05:00Z".parse().unwrap());
    assert_eq!(run.status, ScanStatus::Completed);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scans_never_overlap() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.set_latency(Duration::from_secs(2));
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let first = h.trigger().await;
    assert_eq!(
        h.handle.trigger_scan(ScanRequest::manual(None)).await,
        Err(EngineError::AlreadyRunning { run_id: first })
    );
    let status = h.handle.status();
    assert_eq!(status.current_scan.map(|scan| scan.id), Some(first));
    h.wait_run(first).await;
    // Once it ended, a new scan may start.
    let second = h.trigger().await;
    assert_ne!(first, second);
    assert_eq!(h.wait_run(second).await.status, ScanStatus::Completed);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn invalid_scopes_are_rejected_before_a_run_exists() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    // No targets at all.
    assert!(matches!(
        h.handle.trigger_scan(ScanRequest::manual(None)).await,
        Err(EngineError::Invalid(_))
    ));
    add_target(&h.deps, "198.41.0.4", &[]).await;
    let unknown = ScanRequest {
        rbls: Some(vec![crate::domain::RblId::generate()]),
        ..ScanRequest::manual(None)
    };
    assert!(matches!(
        h.handle.trigger_scan(unknown).await,
        Err(EngineError::Invalid(_))
    ));
    assert_eq!(h.runs().await, Vec::new());
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// State machine through the pipeline
// -------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn error_on_an_unrelated_rbl_does_not_block_a_clear() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let b = add_rbl(&deps, simple(ZONE_B)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    set_listed(&deps, epoch, target, &a).await;
    set_listed(&deps, epoch, target, &b).await;
    // A no longer lists the address; B fails for it.
    deps.resolver
        .set_answer(target, &b.definition.zone, DnsOutcome::ServFail);
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    let on_a = h.state(target, &a).await.unwrap();
    assert_eq!(on_a.state.status, ListingStatus::NotListed);
    let on_b = h.state(target, &b).await.unwrap();
    assert_eq!(on_b.state.status, ListingStatus::Listed);
    assert!(on_b.state.consecutive_errors >= 1);
    assert_eq!(on_b.last_error, Some(ObservationError::ServFail));

    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingCleared]);
    assert_eq!(events[0].rbl_id(), Some(a.id));
    // The clear needed two clean answers: the scan's and the targeted re-check 60 s later.
    assert_eq!(h.deps.resolver.a_query_count(target, &a.definition.zone), 2);
    assert!(events[0].occurred_at() >= run.started_at + Duration::from_mins(1));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn errors_never_change_state() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4/31", &[]).await;
    let (listed, unknown) = (ip("198.41.0.4"), ip("198.41.0.5"));
    set_listed(&deps, epoch, listed, &a).await;
    let zone = &a.definition.zone;
    deps.resolver.set_answer(listed, zone, DnsOutcome::Timeout);
    // A refusal code of the zone (127.255.255.0/24) is an error, never "not listed".
    deps.resolver
        .list(unknown, zone, [Ipv4Addr::new(127, 255, 255, 254)]);
    let h = Harness::start(deps, epoch, config());
    h.lead();

    for round in 1..=2 {
        let run = h.scan().await;
        assert_eq!(run.counters.errors, 2);
        assert_eq!(h.events(run.id).await, Vec::new());
        let row = h.state(listed, &a).await.unwrap();
        assert_eq!(row.state.status, ListingStatus::Listed);
        assert_eq!(row.state.consecutive_errors, round);
        assert_eq!(row.last_error, Some(ObservationError::Timeout));
        let row = h.state(unknown, &a).await.unwrap();
        assert_eq!(row.state.status, ListingStatus::Unknown);
        assert!(matches!(
            row.last_error,
            Some(ObservationError::Refused { .. })
        ));
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn fast_recheck_confirms_a_listing_within_the_scan() {
    let (deps, epoch) = Harness::deps().await;
    let mut definition = simple(ZONE_A);
    definition.confirm_listed = NonZeroU8::new(2).unwrap();
    let a = add_rbl(&deps, definition).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.list(target, &a.definition.zone, [code(2)]);
    let digest = add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    assert_eq!(h.deps.resolver.a_query_count(target, &a.definition.zone), 2);
    assert_eq!(
        run.counters.checks_total, 2,
        "the re-check is a planned check"
    );
    assert_eq!(run.counters.checks_done, 2);
    assert_eq!(run.counters.transitions, 1);
    let row = h.state(target, &a).await.unwrap();
    assert_eq!(row.state.status, ListingStatus::Listed);
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingListed]);
    let confirmed = events[0].occurred_at();
    assert!(confirmed >= run.started_at + Duration::from_mins(1));
    assert!(confirmed < run.started_at + Duration::from_mins(2));
    // The confirmed listing is part of this scan's digest.
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, digest.id);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn expired_pending_change_needs_fresh_confirmation() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4/31", &[]).await;
    let (stale, fresh) = (ip("198.41.0.4"), ip("198.41.0.5"));
    let now = deps.clock.now();
    // One clean answer is pending for both; for `stale` it is older than twice the scan
    // interval (fallback: 1 h).
    for (target, age) in [
        (stale, Duration::from_hours(3)),
        (fresh, Duration::from_mins(10)),
    ] {
        set_state(&deps, epoch, target, &a, |state| PairState {
            pending: Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 1,
                since: now - age,
            }),
            ..state
        })
        .await;
    }
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    let zone = &a.definition.zone;
    // The fresh pending change is confirmed by this scan's answer; the expired one starts
    // over and needs the targeted re-check.
    assert_eq!(h.deps.resolver.a_query_count(fresh, zone), 1);
    assert_eq!(h.deps.resolver.a_query_count(stale, zone), 2);
    for target in [stale, fresh] {
        assert_eq!(
            h.state(target, &a).await.unwrap().state.status,
            ListingStatus::NotListed
        );
    }
    assert_eq!(run.counters.transitions, 2);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn overlapping_cidrs_are_checked_once() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    for cidr in ["198.41.0.0/30", "198.41.0.2/32", "198.41.0.0/31"] {
        add_target(&deps, cidr, &[]).await;
    }
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.counters.ips_total, 4);
    assert_eq!(run.counters.checks_total, 4);
    assert_eq!(run.counters.checks_done, 4);
    for last in 0..4 {
        let target = IpAddr::V4(Ipv4Addr::new(198, 41, 0, last));
        assert_eq!(
            h.deps.resolver.a_query_count(target, &a.definition.zone),
            1,
            "{target}"
        );
    }
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Notifications
// -------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn first_seen_listing_alerts_in_a_normal_scan() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &["prod"]).await;
    deps.resolver.list(target, &a.definition.zone, [code(2)]);
    deps.resolver.set_txt(
        target,
        &a.definition.zone,
        ["see https://a.example.org".to_owned()],
    );
    let per_event = add_channel(&deps, false).await;
    let digest = add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingListed]);
    assert_eq!(events[0].source, EventSource::Scan);
    let EventBody::ListingListed(change) = &events[0].body else {
        panic!("not a listing");
    };
    assert_eq!(change.from, ListingStatus::Unknown);
    assert_eq!(change.codes, [code(2)]);
    assert_eq!(change.labels, ["prod"]);
    assert_eq!(change.txt, ["see https://a.example.org"]);
    assert_eq!(change.severity, Some(Severity::High));

    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 2);
    let event_row = notifications
        .iter()
        .find(|n| n.channel_id == per_event.id)
        .unwrap();
    assert_eq!(event_row.dedupe_key, format!("event:{}", change.event_id));
    assert!(matches!(
        event_row.payload.data,
        NotificationData::ListingListed(_)
    ));
    let digest_row = notifications
        .iter()
        .find(|n| n.channel_id == digest.id)
        .unwrap();
    assert_eq!(digest_row.dedupe_key, format!("scan:{}", run.id));
    let NotificationData::ScanDigest(content) = &digest_row.payload.data else {
        panic!("not a digest");
    };
    assert_eq!(content.listed.len(), 1);
    assert_eq!(content.scan.status, ScanStatus::Completed);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn worsening_listing_is_reported_as_changed_to_severity_filtered_channels() {
    let (deps, epoch) = Harness::deps().await;
    let zen = add_rbl(&deps, spamhaus_zen(false).unwrap()).await;
    let zone = zen.definition.zone.clone();
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &["mail"]).await;
    // A channel that only wants high and critical listings.
    let severe = deps
        .store
        .create_channel(
            NewChannel {
                id: crate::domain::ChannelId::generate(),
                name: "severe".to_owned(),
                config: ChannelConfig::Webhook {
                    url: "https://hooks.example.org/severe".to_owned(),
                    allow_internal: false,
                },
                secret: None,
                filter: NotificationFilter {
                    min_severity: Some(Severity::High),
                    ..NotificationFilter::default()
                },
                digest: false,
                enabled: true,
            },
            deps.clock.now(),
        )
        .await
        .unwrap();
    // First only on the PBL (127.0.0.10, info).
    deps.resolver.list(target, &zone, [code(10)]);
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(kinds(&h.events(run.id).await), [EventType::ListingListed]);
    assert_eq!(
        h.notifications().await,
        Vec::new(),
        "info is below the filter"
    );

    // Now also on the SBL and XBL (critical): still listed, but much worse.
    resolver.list(target, &zone, [code(2), code(4), code(10)]);
    let run = h.scan().await;
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingChanged]);
    let EventBody::ListingChanged(change) = &events[0].body else {
        panic!("not a listing change");
    };
    assert_eq!(
        (change.from, change.to),
        (ListingStatus::Listed, ListingStatus::Listed)
    );
    assert_eq!(change.codes, [code(2), code(4), code(10)]);
    assert_eq!(change.previous_codes.as_deref(), Some(&[code(10)][..]));
    assert_eq!(
        (change.previous_severity, change.severity),
        (Some(Severity::Info), Some(Severity::Critical))
    );
    assert_eq!(change.labels, ["mail"]);
    assert_eq!(run.counters.transitions, 0, "no status transition");
    let row = h.state(target, &zen).await.unwrap();
    assert_eq!(row.severity, Some(Severity::Critical));
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, severe.id);
    assert_eq!(
        notifications[0].dedupe_key,
        format!("event:{}", change.event_id)
    );
    assert!(matches!(
        notifications[0].payload.data,
        NotificationData::ListingChanged(_)
    ));

    // The same codes again (only the TXT differs): nothing.
    resolver.set_txt(target, &zone, ["new text".to_owned()]);
    let run = h.scan().await;
    assert_eq!(h.events(run.id).await, Vec::new());

    // The SBL and XBL entries expire: reported as a change too, but the new severity (info)
    // is below the channel's filter.
    resolver.list(target, &zone, [code(10)]);
    let run = h.scan().await;
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingChanged]);
    assert_eq!(events[0].severity(), Some(Severity::Info));
    assert_eq!(h.notifications().await.len(), 1);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn listing_changes_are_part_of_the_digest() {
    let (deps, epoch) = Harness::deps().await;
    let zen = add_rbl(&deps, spamhaus_zen(false).unwrap()).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    set_listed(&deps, epoch, target, &zen).await;
    // The stored listing has no answer yet (codes unknown) and severity high; the SBL is
    // critical, so the rise in severity alone is reported.
    deps.resolver.list(target, &zen.definition.zone, [code(2)]);
    let digest = add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingChanged]);
    let EventBody::ListingChanged(change) = &events[0].body else {
        panic!("not a listing change");
    };
    assert_eq!(change.previous_codes, None);
    assert_eq!(change.previous_severity, Some(Severity::High));
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, digest.id);
    let NotificationData::ScanDigest(content) = &notifications[0].payload.data else {
        panic!("not a digest");
    };
    assert_eq!(content.changed.len(), 1);
    assert_eq!((content.listed.len(), content.cleared.len()), (0, 0));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn baseline_scan_records_first_seen_listings_silently() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.list(target, &a.definition.zone, [code(2)]);
    add_channel(&deps, false).await;
    add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let id = h
        .handle
        .trigger_scan(ScanRequest::baseline(Some("import".to_owned())))
        .await
        .unwrap();
    let run = h.wait_run(id).await;
    assert_eq!(run.trigger, ScanTrigger::Baseline);
    assert!(!run.notify);
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::ListingListed]);
    assert_eq!(events[0].source, EventSource::Baseline);
    assert_eq!(
        h.state(target, &a).await.unwrap().state.status,
        ListingStatus::Listed
    );
    assert_eq!(h.notifications().await, Vec::new());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn crash_after_a_committed_batch_still_produces_the_digest() {
    let (deps, old_epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let digest = add_channel(&deps, true).await;
    // The previous leader started a run and committed one transition, then crashed.
    let crashed = deps
        .store
        .start_run(
            old_epoch,
            NewScanRun {
                trigger: ScanTrigger::Schedule,
                notify: true,
                requested_by: None,
                scope: ScanScope::default(),
            },
            deps.clock.now(),
        )
        .await
        .unwrap();
    let now = deps.clock.now();
    let change = crate::domain::ListingChange {
        event_id: crate::domain::EventId::generate(),
        occurred_at: now,
        ip: ip("198.41.0.4"),
        rbl: super::prober::rbl_ref(&a),
        from: ListingStatus::Unknown,
        to: ListingStatus::Listed,
        severity: Some(Severity::High),
        codes: vec![code(2)],
        meanings: vec!["listed".to_owned()],
        txt: Vec::new(),
        previous_codes: None,
        previous_severity: None,
        labels: Vec::new(),
    };
    deps.store
        .apply_batch(
            old_epoch,
            WriteBatch {
                events: vec![Event {
                    scan_id: Some(crashed.id),
                    source: EventSource::Scan,
                    body: EventBody::ListingListed(change),
                }],
                ..WriteBatch::default()
            },
        )
        .await
        .unwrap();
    // The lease expired; this replica takes over with a newer epoch.
    deps.store
        .release_lease(LEADER_LEASE, HOLDER, old_epoch, now)
        .await
        .unwrap();
    let epoch = acquire_lease(&deps, "new-leader").await;
    assert!(epoch > old_epoch);
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.wait_run(crashed.id).await;
    assert_eq!(run.status, ScanStatus::Interrupted);
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, digest.id);
    let NotificationData::ScanDigest(content) = &notifications[0].payload.data else {
        panic!("not a digest");
    };
    assert_eq!(content.scan.status, ScanStatus::Interrupted);
    assert_eq!(content.listed.len(), 1);
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Health, guard and circuit breaker
// -------------------------------------------------------------------------------------------

async fn storm_setup() -> (TestDeps, LeaseEpoch, Rbl, Vec<IpAddr>) {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.0/29", &[]).await;
    let targets: Vec<IpAddr> = (0..8)
        .map(|last| IpAddr::V4(Ipv4Addr::new(198, 41, 0, last)))
        .collect();
    for target in &targets {
        set_listed(&deps, epoch, *target, &a).await;
    }
    (deps, epoch, a, targets)
}

#[tokio::test(start_paused = true)]
async fn nxdomain_storm_is_held_by_the_mass_clear_guard() {
    let (deps, epoch, a, targets) = storm_setup().await;
    // Every listed address suddenly answers NXDOMAIN (the resolver default) while the test
    // points still pass the pre-scan probe ...
    add_channel(&deps, true).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();
    let id = h.trigger().await;
    // ... and by the time the clears would be committed, the zone answers NXDOMAIN for its
    // test points too.
    tokio::time::sleep(Duration::from_secs(30)).await;
    resolver.override_zone(&a.definition.zone, DnsOutcome::NxDomain);

    let run = h.wait_run(id).await;
    assert_eq!(run.status, ScanStatus::Completed);
    for target in &targets {
        let row = h.state(*target, &a).await.unwrap();
        assert_eq!(row.state.status, ListingStatus::Listed, "{target}");
        assert_eq!(row.last_error, Some(ObservationError::RblUnhealthy));
    }
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::RblHealthChanged]);
    assert_eq!(run.counters.transitions, 0);
    assert_eq!(run.counters.errors, 8);
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    // The digest reports the health change, not a single clear.
    let notifications = h.notifications().await;
    let NotificationData::ScanDigest(content) = &notifications[0].payload.data else {
        panic!("not a digest");
    };
    assert_eq!(content.cleared, Vec::new());
    assert_eq!(content.health_changes.len(), 1);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn genuine_mass_clear_is_committed_after_a_healthy_reprobe() {
    let (deps, epoch, a, targets) = storm_setup().await;
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    for target in &targets {
        assert_eq!(
            h.state(*target, &a).await.unwrap().state.status,
            ListingStatus::NotListed
        );
    }
    let events = h.events(run.id).await;
    assert_eq!(events.len(), 8);
    assert!(
        events
            .iter()
            .all(|event| event.kind() == EventType::ListingCleared)
    );
    assert_eq!(run.counters.transitions, 8);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spamhaus_refusal_is_an_error_and_marks_zen_down() {
    let (deps, epoch) = Harness::deps().await;
    let zen = add_rbl(&deps, spamhaus_zen(false).unwrap()).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    // A public resolver gets 127.255.255.254 for every Spamhaus query, test points included.
    deps.resolver.override_zone(
        &zen.definition.zone,
        DnsOutcome::answers([Ipv4Addr::new(127, 255, 255, 254)]),
    );
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    assert_eq!(run.counters.errors, 1);
    assert_eq!(run.counters.skipped, 1);
    assert_eq!(run.counters.not_listed, 0);
    let stored = h.deps.store.get_rbl(zen.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    assert!(stored.health_reason.is_some());
    // Reported once, by whichever probe round saw it first.
    let health_events = h
        .deps
        .store
        .list_events(
            &EventFilter {
                kind: Some(EventType::RblHealthChanged),
                ..EventFilter::default()
            },
            &PageRequest::first(10),
        )
        .await
        .unwrap()
        .items;
    assert_eq!(health_events.len(), 1);
    let row = h.state(target, &zen).await.unwrap();
    assert_eq!(row.state.status, ListingStatus::Unknown);
    assert_eq!(row.last_error, Some(ObservationError::RblUnhealthy));
    // Not a single scan lookup was sent to the zone that is down.
    assert_eq!(
        h.deps.resolver.a_query_count(target, &zen.definition.zone),
        0
    );

    // An on-demand check reports the refusal as an error, never as clean.
    let checks = h.handle.check_now(vec![target], None, false).await.unwrap();
    assert_eq!(checks[0].status, ListingStatus::Unknown);
    assert!(matches!(
        checks[0].results[0].observation,
        Observation::Error {
            error: ObservationError::Refused { .. }
        }
    ));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn circuit_breaker_skips_a_failing_rbl() {
    let (deps, epoch) = Harness::deps().await;
    let mut definition = simple(ZONE_A);
    // Everything but the test points fails; the wildcard probe would fail too.
    definition.health_overrides.skip_wildcard = true;
    let a = add_rbl(&deps, definition).await;
    deps.resolver.set_answer(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &a.definition.zone,
        DnsOutcome::NxDomain,
    );
    deps.resolver
        .set_zone_default(&a.definition.zone, DnsOutcome::ServFail);
    add_target(&deps, "198.41.0.0/26", &[]).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let id = h.trigger().await;
    let mut stream = h.handle.subscribe(id).unwrap();
    let run = h.wait_run(id).await;
    assert_eq!(run.counters.errors, 64);
    assert!(run.counters.skipped > 0);
    let queried = resolver
        .a_queries()
        .iter()
        .filter(|name| name.starts_with(char::is_numeric) && name.contains(".0.41.198."))
        .count();
    assert!(queried < 64, "{queried} lookups despite the open breaker");
    assert!(queried >= 50);
    let mut skipped = false;
    loop {
        match stream.recv().await {
            Ok(ScanStreamEvent::RblSkipped { reason, .. }) => {
                assert!(reason.contains("circuit breaker"));
                skipped = true;
            }
            Ok(ScanStreamEvent::Completed { .. }) | Err(RecvError::Closed) => break,
            Ok(_) | Err(RecvError::Lagged(_)) => {}
        }
    }
    assert!(skipped);
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Concurrency and rate limits
// -------------------------------------------------------------------------------------------

/// An RBL with the given per-RBL limits whose scan lookups (not its health probes) the
/// resolver tracks under the zone name.
async fn limited_rbl(deps: &TestDeps, zone: &'static str, qps: u32, concurrency: u32) -> Rbl {
    let mut definition = simple(zone);
    definition.fetch_txt = false;
    definition.max_qps = NonZeroU32::new(qps).unwrap();
    definition.max_concurrency = NonZeroU32::new(concurrency).unwrap();
    let rbl = add_rbl(deps, definition).await;
    let suffix = format!(".{zone}.");
    deps.resolver.track_in_flight(zone, move |name| {
        name.contains(".0.41.198.") && name.ends_with(&suffix)
    });
    rbl
}

#[tokio::test(start_paused = true)]
async fn scan_lookups_never_exceed_the_global_concurrency() {
    let (deps, epoch) = Harness::deps().await;
    limited_rbl(&deps, ZONE_A, 1000, 8).await;
    limited_rbl(&deps, ZONE_B, 1000, 8).await;
    deps.resolver
        .track_in_flight("all", |name| name.contains(".0.41.198."));
    deps.resolver.set_latency(Duration::from_secs(1));
    add_target(&deps, "198.41.0.0/28", &[]).await;
    let resolver = deps.resolver.clone();
    let mut config = config();
    config.dns.max_concurrency = 3;
    let h = Harness::start(deps, epoch, config);
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    assert_eq!(run.counters.checks_done, 32);
    assert_eq!(resolver.peak_in_flight("all"), Some(3));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scan_lookups_never_exceed_the_concurrency_of_their_rbl() {
    let (deps, epoch) = Harness::deps().await;
    limited_rbl(&deps, ZONE_A, 1000, 2).await;
    limited_rbl(&deps, ZONE_B, 1000, 8).await;
    deps.resolver.set_latency(Duration::from_secs(1));
    add_target(&deps, "198.41.0.0/28", &[]).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    assert_eq!(resolver.peak_in_flight(ZONE_A), Some(2));
    // The other RBL is not held back by the slow one.
    assert_eq!(resolver.peak_in_flight(ZONE_B), Some(8));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scan_lookups_are_spaced_by_the_rate_of_their_rbl() {
    let (deps, epoch) = Harness::deps().await;
    limited_rbl(&deps, ZONE_A, 4, 8).await;
    add_target(&deps, "198.41.0.0/29", &[]).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    let starts = resolver.lookup_starts(ZONE_A).unwrap();
    assert_eq!(starts.len(), 8);
    for pair in starts.windows(2) {
        assert!(
            pair[1] - pair[0] >= Duration::from_millis(250),
            "lookups {:?} apart at 4 per second",
            pair[1] - pair[0]
        );
    }
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Cancellation, shutdown and leadership
// -------------------------------------------------------------------------------------------

/// Sixteen addresses, all listed on A, with 1 s lookups: a scan that takes a few seconds.
async fn slow_setup() -> (TestDeps, LeaseEpoch, Rbl) {
    let (deps, epoch) = Harness::deps().await;
    let mut definition = simple(ZONE_A);
    definition.fetch_txt = false;
    let a = add_rbl(&deps, definition).await;
    add_target(&deps, "198.41.0.0/28", &[]).await;
    for last in 0..16 {
        deps.resolver.list(
            IpAddr::V4(Ipv4Addr::new(198, 41, 0, last)),
            &a.definition.zone,
            [code(2)],
        );
    }
    add_channel(&deps, true).await;
    (deps, epoch, a)
}

#[tokio::test(start_paused = true)]
async fn cancelling_mid_scan_commits_what_was_seen_and_finalizes_with_a_digest() {
    let (deps, epoch, _) = slow_setup().await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    // Let the periodic prober finish, then make every lookup slow.
    tokio::time::sleep(Duration::from_secs(1)).await;
    h.deps.resolver.set_latency(Duration::from_secs(1));

    let id = h.trigger().await;
    assert!(matches!(
        h.handle.cancel_scan(ScanRunId::generate()).await,
        Err(EngineError::ScanNotRunning(_))
    ));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    h.handle.cancel_scan(id).await.unwrap();

    let run = h.wait_run(id).await;
    assert_eq!(run.status, ScanStatus::Cancelled);
    let events = h.events(id).await;
    assert!(
        !events.is_empty() && events.len() < 16,
        "{} events",
        events.len()
    );
    assert_eq!(
        run.counters.transitions,
        u64::try_from(events.len()).unwrap()
    );
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    let NotificationData::ScanDigest(content) = &notifications[0].payload.data else {
        panic!("not a digest");
    };
    assert_eq!(content.scan.status, ScanStatus::Cancelled);
    assert_eq!(content.listed.len(), events.len());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_mid_scan_finalizes_as_interrupted() {
    let (deps, epoch, _) = slow_setup().await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    h.deps.resolver.set_latency(Duration::from_secs(1));
    let id = h.trigger().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;

    let deps = h.deps.clone();
    let started = tokio::time::Instant::now();
    h.shutdown().await;
    assert!(started.elapsed() <= Duration::from_secs(10));
    let run = deps.store.get_run(id).await.unwrap();
    assert_eq!(run.status, ScanStatus::Interrupted);
    let events = deps.store.events_for_scan(id).await.unwrap();
    assert!(!events.is_empty() && events.len() < 16);
    let notifications = deps
        .store
        .list_notifications(&NotificationListFilter::default(), &PageRequest::first(10))
        .await
        .unwrap()
        .items;
    assert_eq!(notifications.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn losing_leadership_stops_scanning_and_the_next_leader_recovers_the_run() {
    let (deps, epoch, _) = slow_setup().await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    h.deps.resolver.set_latency(Duration::from_secs(1));
    let id = h.trigger().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Another replica took the lease over; this one learns it lost leadership.
    let store = h.deps.store.clone();
    store
        .release_lease(LEADER_LEASE, HOLDER, epoch, h.deps.clock.now())
        .await
        .unwrap();
    let other = acquire_lease(&h.deps, "other-replica").await;
    h.leader.send_replace(None);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let queries = h.deps.resolver.a_queries().len();
    assert!(!h.handle.status().is_leader);
    tokio::time::sleep(Duration::from_mins(5)).await;
    assert_eq!(h.deps.resolver.a_queries().len(), queries, "still scanning");
    // Its writes were fenced: the run is still `running` for the new leader to recover.
    assert_eq!(store.get_run(id).await.unwrap().status, ScanStatus::Running);
    assert_eq!(
        h.handle.trigger_scan(ScanRequest::manual(None)).await,
        Err(EngineError::NotLeader)
    );

    // The new leader (here: this replica again, under the other epoch) recovers it.
    h.lead_with(other);
    let run = h.wait_run(id).await;
    assert_eq!(run.status, ScanStatus::Interrupted);
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Handle API
// -------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn subscribe_streams_transitions_progress_and_completion() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver
        .list(ip("198.41.0.4"), &a.definition.zone, [code(2)]);
    let h = Harness::start(deps, epoch, config());
    h.lead();
    assert!(matches!(
        h.handle.subscribe(ScanRunId::generate()),
        Err(EngineError::ScanNotRunning(_))
    ));

    let id = h.trigger().await;
    let mut stream = h.handle.subscribe(id).unwrap();
    let mut seen = Vec::new();
    loop {
        match stream.recv().await {
            Ok(event) => seen.push(event),
            Err(RecvError::Closed) => break,
            Err(RecvError::Lagged(_)) => {}
        }
    }
    assert!(
        seen.iter()
            .any(|event| matches!(event, ScanStreamEvent::Transition { .. }))
    );
    assert!(
        seen.iter()
            .any(|event| matches!(event, ScanStreamEvent::Progress { .. }))
    );
    let Some(ScanStreamEvent::Completed {
        scan_id,
        status,
        counters,
    }) = seen.last()
    else {
        panic!("the stream did not end with completion: {seen:?}");
    };
    assert_eq!(*scan_id, id);
    assert_eq!(*status, ScanStatus::Completed);
    assert_eq!(counters.listed, 1);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn check_now_never_mutates_state() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let b = add_rbl(&deps, simple(ZONE_B)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.list(target, &a.definition.zone, [code(2)]);
    deps.resolver
        .set_txt(target, &a.definition.zone, ["why".to_owned()]);
    // Works without leadership.
    let h = Harness::start(deps, epoch, config());
    let calls_before = h.deps.store.call_count();

    let checks = h
        .handle
        .check_now(vec![target, target], None, true)
        .await
        .unwrap();
    assert_eq!(checks.len(), 1, "duplicates are checked once");
    assert_eq!(checks[0].status, ListingStatus::Listed);
    assert_eq!(checks[0].results.len(), 2);
    assert_eq!(checks[0].results[0].rbl.id, a.id, "ordered by zone");
    assert!(matches!(
        &checks[0].results[0].observation,
        Observation::Listed { txt: Some(txt), .. } if txt == &["why".to_owned()]
    ));
    assert_eq!(checks[0].results[0].severity, Some(Severity::High));
    // B was never probed, so its NXDOMAIN cannot be trusted yet.
    assert_eq!(checks[0].results[1].rbl.id, b.id);
    assert!(checks[0].results[1].observation.is_error());

    // Only reads happened: no listing rows, events, runs or health changes.
    let store = &h.deps.store;
    assert!(
        store
            .get_listing_state(target, a.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .list_listings(&ListingFilter::default(), &PageRequest::first(10))
            .await
            .unwrap()
            .items,
        Vec::new()
    );
    assert_eq!(
        store
            .list_events(&EventFilter::default(), &PageRequest::first(10))
            .await
            .unwrap()
            .items,
        Vec::new()
    );
    assert_eq!(h.runs().await, Vec::new());
    assert_eq!(
        store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Unknown
    );
    assert!(store.call_count() > calls_before);

    // Validation.
    let too_many: Vec<IpAddr> = (0..21)
        .map(|last| IpAddr::V4(Ipv4Addr::new(198, 41, 0, last)))
        .collect();
    assert!(matches!(
        h.handle.check_now(too_many, None, false).await,
        Err(EngineError::Invalid(_))
    ));
    assert!(matches!(
        h.handle.check_now(Vec::new(), None, false).await,
        Err(EngineError::Invalid(_))
    ));
    assert!(matches!(
        h.handle
            .check_now(
                vec![target],
                Some(vec![crate::domain::RblId::generate()]),
                false
            )
            .await,
        Err(EngineError::Invalid(_))
    ));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn check_now_uses_its_own_budget_and_reports_saturation() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    let mut config = config();
    config.on_demand.max_concurrency = 1;
    config.on_demand.max_wait = Duration::from_millis(100);
    deps.resolver.set_latency(Duration::from_secs(1));
    let h = Harness::start(deps, epoch, config);
    let first = {
        let handle = h.handle.clone();
        tokio::spawn(async move { handle.check_now(vec![ip("198.41.0.4")], None, false).await })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(matches!(
        h.handle
            .check_now(vec![ip("198.41.0.5")], None, false)
            .await,
        Err(EngineError::Saturated { .. })
    ));
    assert!(first.await.unwrap().is_ok());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn test_rbl_reports_health_without_storing_it() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    deps.resolver
        .list(ip("198.41.0.4"), &a.definition.zone, [code(2)]);
    let h = Harness::start(deps, epoch, config());

    let report = h
        .handle
        .test_rbl(a.id, Some(ip("198.41.0.4")))
        .await
        .unwrap();
    assert_eq!(report.health.status, RblHealthStatus::Up);
    assert_eq!(report.probes.len(), 3);
    assert!(matches!(
        report.check.unwrap().observation,
        Observation::Listed { .. }
    ));
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Unknown);
    assert_eq!(
        h.deps
            .store
            .list_probes(a.id, &PageRequest::first(10))
            .await
            .unwrap()
            .items,
        Vec::new()
    );
    assert!(matches!(
        h.handle
            .test_rbl(crate::domain::RblId::generate(), None)
            .await,
        Err(EngineError::NotFound { entity: "rbl", .. })
    ));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn test_channel_sends_directly_through_the_notifier() {
    let (deps, epoch) = Harness::deps().await;
    let channel = add_channel(&deps, false).await;
    deps.notifier.push_outcome(DeliveryOutcome::Retryable {
        error: "503".to_owned(),
        http_status: Some(503),
        retry_after: None,
    });
    let h = Harness::start(deps, epoch, config());

    let outcome = h.handle.test_channel(channel.id).await.unwrap();
    assert_eq!(outcome.http_status(), Some(503));
    let sent = h.deps.notifier.sent();
    assert_eq!(sent.len(), 1);
    assert!(matches!(
        sent[0].notification.payload.data,
        NotificationData::Test(_)
    ));
    // Nothing was enqueued.
    assert_eq!(h.notifications().await, Vec::new());
    assert!(matches!(
        h.handle
            .test_channel(crate::domain::ChannelId::generate())
            .await,
        Err(EngineError::NotFound {
            entity: "channel",
            ..
        })
    ));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn health_changes_are_probed_periodically_and_notified() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let per_event = add_channel(&deps, false).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        h.deps.store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Up
    );
    // Unknown -> up is not an event.
    assert_eq!(h.notifications().await, Vec::new());

    resolver.override_zone(&a.definition.zone, DnsOutcome::NxDomain);
    tokio::time::sleep(Duration::from_mins(10)).await;
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, per_event.id);
    let NotificationData::RblHealthChanged(change) = &notifications[0].payload.data else {
        panic!("not a health change");
    };
    assert_eq!(change.from, RblHealthStatus::Up);
    assert_eq!(change.to, RblHealthStatus::Down);
    let probes = h
        .deps
        .store
        .list_probes(a.id, &PageRequest::first(50))
        .await
        .unwrap()
        .items;
    assert_ne!(probes, Vec::new());
    h.shutdown().await;
}

/// Health events stored so far.
async fn health_events(deps: &TestDeps) -> Vec<Event> {
    deps.store
        .list_events(
            &EventFilter {
                kind: Some(EventType::RblHealthChanged),
                ..EventFilter::default()
            },
            &PageRequest::first(50),
        )
        .await
        .unwrap()
        .items
}

#[tokio::test(start_paused = true)]
async fn one_timed_out_probe_is_retried_and_keeps_the_rbl_in_the_scan() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.list(target, &a.definition.zone, [code(2)]);
    add_channel(&deps, false).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        h.deps.store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Up
    );

    // The next lookup, a probe of the pre-scan round, times out once.
    resolver.inject(1, &DnsOutcome::Timeout);
    let run = h.scan().await;
    assert_eq!(run.counters.skipped, 0);
    assert_eq!(resolver.a_query_count(target, &a.definition.zone), 1);
    assert_eq!(kinds(&h.events(run.id).await), [EventType::ListingListed]);
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(
        (stored.health, stored.health_reason),
        (RblHealthStatus::Up, None)
    );
    assert_eq!(health_events(&h.deps).await, Vec::new());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn persistent_probe_timeouts_take_two_rounds_to_mark_the_zone_down() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    let target = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    let per_event = add_channel(&deps, false).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;

    // The positive test point stops answering; regular lookups still work.
    resolver.set_answer(
        IpAddr::V4(crate::domain::POSITIVE_TEST_V4),
        &a.definition.zone,
        DnsOutcome::Timeout,
    );
    let run = h.scan().await;
    // First inconclusive round: the zone stays up and is scanned.
    assert_eq!(run.counters.skipped, 0);
    assert_eq!(resolver.a_query_count(target, &a.definition.zone), 1);
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Up);
    assert!(
        stored
            .health_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("inconclusive")),
        "{stored:?}"
    );
    assert_eq!(health_events(&h.deps).await, Vec::new());
    // Every attempt of the probe was a real lookup.
    assert_eq!(
        resolver.a_query_count(
            IpAddr::V4(crate::domain::POSITIVE_TEST_V4),
            &a.definition.zone
        ),
        1 + usize::try_from(super::prober::PROBE_ATTEMPTS).unwrap()
    );

    // The next (periodic) round fails the same way: now the zone is down, once.
    tokio::time::sleep(Duration::from_mins(10)).await;
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    let events = health_events(&h.deps).await;
    assert_eq!(events.len(), 1);
    let EventBody::RblHealthChanged(change) = &events[0].body else {
        panic!("not a health change");
    };
    assert_eq!(
        (change.from, change.to),
        (RblHealthStatus::Up, RblHealthStatus::Down)
    );
    assert!(
        h.notifications()
            .await
            .iter()
            .any(|n| n.channel_id == per_event.id)
    );

    // One clean round brings it back.
    resolver.unlist(
        IpAddr::V4(crate::domain::POSITIVE_TEST_V4),
        &a.definition.zone,
    );
    resolver.healthy_zone(&a.definition);
    tokio::time::sleep(Duration::from_mins(10)).await;
    let stored = h.deps.store.get_rbl(a.id).await.unwrap();
    assert_eq!(
        (stored.health, stored.health_reason),
        (RblHealthStatus::Up, None)
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn health_changes_notify_during_baseline_scans() {
    let (deps, epoch) = Harness::deps().await;
    let a = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let per_event = add_channel(&deps, false).await;
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps, epoch, config());
    h.lead();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        h.deps.store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Up
    );

    // The zone breaks right before a baseline scan, whose pre-scan round sees it first.
    resolver.override_zone(&a.definition.zone, DnsOutcome::NxDomain);
    let id = h
        .handle
        .trigger_scan(ScanRequest::baseline(None))
        .await
        .unwrap();
    let run = h.wait_run(id).await;
    assert!(!run.notify);
    let events = h.events(run.id).await;
    assert_eq!(kinds(&events), [EventType::RblHealthChanged]);
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].channel_id, per_event.id);
    assert!(matches!(
        notifications[0].payload.data,
        NotificationData::RblHealthChanged(_)
    ));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn ipv6_test_points_are_probed_only_with_ipv6_targets() {
    let (deps, epoch) = Harness::deps().await;
    let mut definition = simple(ZONE_A);
    definition.families = crate::domain::Families::BOTH;
    let a = add_rbl(&deps, definition).await;
    // The zone does not implement the IPv6 test point.
    deps.resolver.unlist(
        IpAddr::V6(crate::domain::POSITIVE_TEST_V6),
        &a.definition.zone,
    );
    let v4 = ip("198.41.0.4");
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver.list(v4, &a.definition.zone, [code(2)]);
    let resolver = deps.resolver.clone();
    let h = Harness::start(deps.clone(), epoch, config());
    h.lead();

    // IPv4 targets only: the IPv6 test points do not matter.
    let run = h.scan().await;
    assert_eq!(run.counters.skipped, 0);
    assert_eq!(
        h.deps.store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Up
    );
    assert_eq!(
        resolver.a_query_count(
            IpAddr::V6(crate::domain::POSITIVE_TEST_V6),
            &a.definition.zone
        ),
        0
    );
    assert_eq!(
        h.state(v4, &a).await.unwrap().state.status,
        ListingStatus::Listed
    );

    // With an IPv6 target the broken IPv6 test point marks the zone down, but only IPv6
    // lookups are skipped.
    let v6 = ip("2001:db8:1::1");
    add_target(&deps, "2001:db8:1::1", &[]).await;
    resolver.unlist(v4, &a.definition.zone);
    // Slow lookups, so the subscription below sees the scan's first events.
    resolver.set_latency(Duration::from_secs(1));
    let id = h.trigger().await;
    let mut stream = h.handle.subscribe(id).unwrap();
    let run = h.wait_run(id).await;
    assert_eq!(run.counters.skipped, 1);
    assert_eq!(
        h.deps.store.get_rbl(a.id).await.unwrap().health,
        RblHealthStatus::Down
    );
    assert_eq!(resolver.a_query_count(v4, &a.definition.zone), 3);
    assert_eq!(resolver.a_query_count(v6, &a.definition.zone), 0);
    assert_eq!(
        h.state(v4, &a).await.unwrap().state.status,
        ListingStatus::NotListed,
        "IPv4 lookups are still trusted and clear the listing"
    );
    assert_eq!(
        h.state(v6, &a).await.unwrap().last_error,
        Some(ObservationError::RblUnhealthy)
    );
    let mut reasons = Vec::new();
    loop {
        match stream.recv().await {
            Ok(ScanStreamEvent::RblSkipped { reason, .. }) => reasons.push(reason),
            Ok(ScanStreamEvent::Completed { .. }) | Err(RecvError::Closed) => break,
            Ok(_) | Err(RecvError::Lagged(_)) => {}
        }
    }
    assert_eq!(reasons, ["IPv6 health is down"]);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_scan_records_and_notifies_the_failure() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.0/30", &[]).await;
    let per_event = add_channel(&deps, false).await;
    let digest = add_channel(&deps, true).await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            max_scan_addresses: 2,
            ..config()
        },
    );
    h.lead();

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Failed);
    assert!(run.error.unwrap().contains("more than the limit"));
    assert_eq!(kinds(&h.events(run.id).await), [EventType::ScanFailed]);
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 2);
    assert!(notifications.iter().any(|n| n.channel_id == per_event.id
        && matches!(n.payload.data, NotificationData::ScanFailed(_))));
    assert!(notifications.iter().any(|n| n.channel_id == digest.id
        && matches!(&n.payload.data, NotificationData::ScanDigest(d) if d.failure.is_some())));
    h.shutdown().await;
}

// -------------------------------------------------------------------------------------------
// Scheduler resilience
// -------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_transient_finalization_failure_is_retried() {
    let (deps, epoch) = Harness::deps().await;
    let rbl = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver
        .list(ip("198.41.0.4"), &rbl.definition.zone, [code(2)]);
    add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    h.deps.store.inject("finalize_run", Fault::Error, 2);

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Completed);
    let notifications = h.notifications().await;
    assert_eq!(notifications.len(), 1);
    assert!(matches!(
        notifications[0].payload.data,
        NotificationData::ScanDigest(_)
    ));
    let status = h.handle.status();
    assert!(status.current_scan.is_none());
    assert_eq!(status.last_success_at, run.finished_at);
    // Nothing is wedged: the next scan starts.
    assert_eq!(h.scan().await.status, ScanStatus::Completed);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_run_whose_finalization_kept_failing_is_recovered_by_the_next_start() {
    let (deps, epoch) = Harness::deps().await;
    let rbl = add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    deps.resolver
        .list(ip("198.41.0.4"), &rbl.definition.zone, [code(2)]);
    add_channel(&deps, true).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    h.deps
        .store
        .inject("finalize_run", Fault::Error, usize::MAX);

    let stuck = h.trigger().await;
    // The scan ends, but every finalization attempt fails: the row stays `running`.
    for _ in 0..1000 {
        if h.handle.status().current_scan.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(h.handle.status().current_scan.is_none());
    assert_eq!(
        h.deps.store.get_run(stuck).await.unwrap().status,
        ScanStatus::Running
    );
    h.deps.store.inject("finalize_run", Fault::Error, 0);

    // The next start recovers the orphan instead of failing with `AlreadyRunning`.
    let next = h.trigger().await;
    assert_ne!(next, stuck);
    let recovered = h.wait_run(stuck).await;
    assert_eq!(recovered.status, ScanStatus::Interrupted);
    assert_eq!(h.wait_run(next).await.status, ScanStatus::Completed);
    let digests = h
        .notifications()
        .await
        .into_iter()
        .filter_map(|n| match n.payload.data {
            NotificationData::ScanDigest(digest) => Some(digest.scan.id),
            _ => None,
        })
        .collect::<Vec<_>>();
    // The listing the stuck run committed is reported in its digest.
    assert_eq!(digests, [stuck]);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_panicking_scan_is_finalized_as_failed_and_alerted() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let per_event = add_channel(&deps, false).await;
    let h = Harness::start(deps, epoch, config());
    h.lead();
    // `events_for_scan` runs inside the scan task, during finalization.
    h.deps.store.inject("events_for_scan", Fault::Panic, 1);

    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Failed);
    assert!(run.error.as_deref().unwrap().contains("panic"), "{run:?}");
    assert_eq!(kinds(&h.events(run.id).await), [EventType::ScanFailed]);
    let notifications = h.notifications().await;
    assert!(notifications.iter().any(|n| n.channel_id == per_event.id
        && matches!(n.payload.data, NotificationData::ScanFailed(_))));
    assert!(h.handle.status().current_scan.is_none());
    // The live stream of the run was closed.
    assert!(h.handle.subscribe(run.id).is_err());
    assert_eq!(h.scan().await.status, ScanStatus::Completed);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_scheduled_start_is_retried_soon() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.4", &[]).await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            schedule: Some(ScanSchedule::parse("*/5 * * * *", "UTC").unwrap()),
            ..config()
        },
    );
    h.lead();
    h.deps.store.inject("start_run", Fault::Error, 1);

    let run = h.wait_trigger(ScanTrigger::Schedule).await;
    assert_eq!(run.status, ScanStatus::Completed);
    let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
    assert!(
        run.started_at > at("2026-12-12T00:05:00Z"),
        "{}",
        run.started_at
    );
    assert!(
        run.started_at < at("2026-12-12T00:06:00Z"),
        "{}",
        run.started_at
    );
    assert_eq!(h.runs().await.len(), 1);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_tick_missed_by_a_long_scan_runs_when_the_scan_ends() {
    let (deps, epoch, _) = slow_setup().await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            schedule: Some(ScanSchedule::parse("*/5 * * * *", "UTC").unwrap()),
            ..config()
        },
    );
    h.lead();
    // A manual scan that is still running at the scheduled time 00:05.
    tokio::time::sleep(Duration::from_secs(298)).await;
    h.deps.resolver.set_latency(Duration::from_secs(1));
    let manual = h.trigger().await;
    let manual = h.wait_run(manual).await;
    let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
    assert!(manual.finished_at.unwrap() > at("2026-12-12T00:05:00Z"));

    // The missed tick runs as soon as the manual scan ended, not at 00:10.
    let scheduled = h.wait_trigger(ScanTrigger::Schedule).await;
    assert!(scheduled.started_at >= manual.finished_at.unwrap());
    assert!(
        scheduled.started_at < at("2026-12-12T00:06:00Z"),
        "{}",
        scheduled.started_at
    );
    assert_eq!(
        h.handle.status().next_scheduled_at,
        Some(at("2026-12-12T00:10:00Z"))
    );
    // Exactly one coalesced scheduled scan.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(h.runs().await.len(), 2);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn too_many_addresses_fail_the_scan_with_an_actionable_message() {
    let (deps, epoch) = Harness::deps().await;
    add_rbl(&deps, simple(ZONE_A)).await;
    add_target(&deps, "198.41.0.0/30", &[]).await;
    let h = Harness::start(
        deps,
        epoch,
        EngineConfig {
            max_scan_addresses: 2,
            ..config()
        },
    );
    h.lead();
    let run = h.scan().await;
    assert_eq!(run.status, ScanStatus::Failed);
    let error = run.error.unwrap();
    assert!(error.contains("4 addresses"), "{error}");
    assert!(error.contains("scan.max_addresses"), "{error}");
    h.shutdown().await;
}
