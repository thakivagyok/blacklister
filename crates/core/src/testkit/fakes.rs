//! Fakes for the ports: a scripted resolver, a recording notifier and a controllable clock.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use jiff::Timestamp;
use tokio::time::Instant;

use super::MemoryStore;
use crate::{
    domain::{
        ChannelId, DnsOutcome, POSITIVE_TEST_V4, ProbeKind, QueryName, RblDefinition, RblZone,
        probe_plan, query_name,
    },
    ports::{Clock, DeliveryOutcome, Deps, Notifier, Resolver, TxtLookupError},
    storage::{Channel, Notification},
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicking test thread must not hide the original failure behind a poison error.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The instant fake time starts at: 2026-12-12T00:00:00Z.
pub fn test_epoch() -> Timestamp {
    Timestamp::from_second(1_797_033_600).unwrap_or(Timestamp::UNIX_EPOCH)
}

// ---------------------------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct ResolverState {
    answers: HashMap<String, DnsOutcome>,
    zone_defaults: HashMap<String, DnsOutcome>,
    zone_overrides: HashMap<String, DnsOutcome>,
    default: DnsOutcome,
    txt: HashMap<String, Result<Vec<String>, TxtLookupError>>,
    injected: VecDeque<DnsOutcome>,
    latency: Duration,
    a_queries: Vec<String>,
    txt_queries: Vec<String>,
    trackers: Vec<InFlightTracker>,
}

/// Counts the A lookups in flight whose name matches a predicate.
struct InFlightTracker {
    key: String,
    matches: Box<dyn Fn(&str) -> bool + Send + Sync>,
    current: usize,
    peak: usize,
    starts: Vec<Instant>,
}

impl fmt::Debug for InFlightTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InFlightTracker")
            .field("key", &self.key)
            .field("current", &self.current)
            .field("peak", &self.peak)
            .finish_non_exhaustive()
    }
}

/// Ends the tracked lookup of `name` when dropped, also when the lookup is cancelled.
struct InFlight {
    state: Arc<Mutex<ResolverState>>,
    name: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        for tracker in &mut lock(&self.state).trackers {
            if (tracker.matches)(&self.name) {
                tracker.current = tracker.current.saturating_sub(1);
            }
        }
    }
}

/// A [`Resolver`] with scripted answers.
///
/// An A lookup is answered by the first of:
///
/// 1. the next injected outcome ([`FakeResolver::inject`]), consumed in order;
/// 2. an override for the whole zone ([`FakeResolver::override_zone`]), which models a broken
///    resolver or zone (an NXDOMAIN storm, SERVFAIL for everything);
/// 3. the answer scripted for exactly that name ([`FakeResolver::set_answer`]);
/// 4. the default of the zone ([`FakeResolver::set_zone_default`]);
/// 5. the global default, initially NXDOMAIN.
///
/// TXT lookups return what [`FakeResolver::set_txt`] scripted, or an empty list.
///
/// Clones share state, so a test keeps one handle and gives the other to the code under test.
#[derive(Debug, Clone)]
pub struct FakeResolver {
    state: Arc<Mutex<ResolverState>>,
}

impl Default for FakeResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeResolver {
    /// A resolver that answers NXDOMAIN for everything, without latency.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ResolverState {
                answers: HashMap::new(),
                zone_defaults: HashMap::new(),
                zone_overrides: HashMap::new(),
                default: DnsOutcome::NxDomain,
                txt: HashMap::new(),
                injected: VecDeque::new(),
                latency: Duration::ZERO,
                a_queries: Vec::new(),
                txt_queries: Vec::new(),
                trackers: Vec::new(),
            })),
        }
    }

    /// Sets the answer for names nothing else matches.
    pub fn set_default(&self, outcome: DnsOutcome) {
        lock(&self.state).default = outcome;
    }

    /// Sets the answer for names of `zone` without a specific answer.
    pub fn set_zone_default(&self, zone: &RblZone, outcome: DnsOutcome) {
        lock(&self.state)
            .zone_defaults
            .insert(zone.as_str().to_owned(), outcome);
    }

    /// Scripts the A answer for `ip` in `zone`.
    pub fn set_answer(&self, ip: IpAddr, zone: &RblZone, outcome: DnsOutcome) {
        lock(&self.state)
            .answers
            .insert(query_name(ip, zone).into_string(), outcome);
    }

    /// Scripts `ip` as listed in `zone` with the given return codes.
    pub fn list(&self, ip: IpAddr, zone: &RblZone, codes: impl IntoIterator<Item = Ipv4Addr>) {
        self.set_answer(ip, zone, DnsOutcome::answers(codes));
    }

    /// Removes the specific answer for `ip` in `zone`, so the defaults apply again.
    pub fn unlist(&self, ip: IpAddr, zone: &RblZone) {
        lock(&self.state)
            .answers
            .remove(query_name(ip, zone).as_str());
    }

    /// Scripts the TXT records for `ip` in `zone`.
    pub fn set_txt(&self, ip: IpAddr, zone: &RblZone, records: impl IntoIterator<Item = String>) {
        lock(&self.state).txt.insert(
            query_name(ip, zone).into_string(),
            Ok(records.into_iter().collect()),
        );
    }

    /// Makes the TXT lookup for `ip` in `zone` fail.
    pub fn fail_txt(&self, ip: IpAddr, zone: &RblZone) {
        lock(&self.state).txt.insert(
            query_name(ip, zone).into_string(),
            Err(TxtLookupError("scripted TXT failure".to_owned())),
        );
    }

    /// Scripts the test points of `rbl` the way a healthy zone answers them: the positive
    /// test points are listed (with a code the zone's health check accepts), everything else
    /// falls through to the defaults.
    pub fn healthy_zone(&self, rbl: &RblDefinition) {
        let code = if rbl.listed_code(POSITIVE_TEST_V4).is_some() {
            Some(POSITIVE_TEST_V4)
        } else {
            // Zones like DroneBL answer the test point with a non-listing code.
            (1..=u8::MAX)
                .map(|last| Ipv4Addr::new(127, 0, 0, last))
                .find(|candidate| {
                    rbl.health_overrides
                        .extra_positive_codes
                        .iter()
                        .any(|p| p.matches(*candidate))
                        || rbl.listed_code(*candidate).is_some()
                })
        };
        let Some(code) = code else { return };
        for probe in probe_plan(rbl, 0, true) {
            if matches!(probe.kind, ProbeKind::PositiveV4 | ProbeKind::PositiveV6) {
                self.list(probe.ip, &rbl.zone, [code]);
            }
        }
    }

    /// Answers every A lookup in `zone` with `outcome`, regardless of specific answers,
    /// until [`FakeResolver::clear_zone_override`] is called.
    pub fn override_zone(&self, zone: &RblZone, outcome: DnsOutcome) {
        lock(&self.state)
            .zone_overrides
            .insert(zone.as_str().to_owned(), outcome);
    }

    /// Ends an [`FakeResolver::override_zone`].
    pub fn clear_zone_override(&self, zone: &RblZone) {
        lock(&self.state).zone_overrides.remove(zone.as_str());
    }

    /// Makes the next `count` A lookups (of any name) return `outcome`.
    pub fn inject(&self, count: usize, outcome: &DnsOutcome) {
        let mut state = lock(&self.state);
        state
            .injected
            .extend(std::iter::repeat_n(outcome.clone(), count));
    }

    /// Delays every lookup by `latency` of tokio time.
    pub fn set_latency(&self, latency: Duration) {
        lock(&self.state).latency = latency;
    }

    /// The names of all A lookups so far, in order.
    pub fn a_queries(&self) -> Vec<String> {
        lock(&self.state).a_queries.clone()
    }

    /// The names of all TXT lookups so far, in order.
    pub fn txt_queries(&self) -> Vec<String> {
        lock(&self.state).txt_queries.clone()
    }

    /// How many A lookups were made for `ip` in `zone`.
    pub fn a_query_count(&self, ip: IpAddr, zone: &RblZone) -> usize {
        let name = query_name(ip, zone).into_string();
        lock(&self.state)
            .a_queries
            .iter()
            .filter(|query| **query == name)
            .count()
    }

    /// Starts counting the A lookups in flight whose name satisfies `matches`, under `key`
    /// (see [`Self::peak_in_flight`] and [`Self::lookup_starts`]).
    pub fn track_in_flight(
        &self,
        key: impl Into<String>,
        matches: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) {
        lock(&self.state).trackers.push(InFlightTracker {
            key: key.into(),
            matches: Box::new(matches),
            current: 0,
            peak: 0,
            starts: Vec::new(),
        });
    }

    /// The most A lookups tracked under `key` that were in flight at the same time; `None` if
    /// nothing is tracked under `key`.
    pub fn peak_in_flight(&self, key: &str) -> Option<usize> {
        Self::tracker(&lock(&self.state), key).map(|tracker| tracker.peak)
    }

    /// When each A lookup tracked under `key` started, in tokio time; `None` if nothing is
    /// tracked under `key`.
    pub fn lookup_starts(&self, key: &str) -> Option<Vec<Instant>> {
        Self::tracker(&lock(&self.state), key).map(|tracker| tracker.starts.clone())
    }

    fn tracker<'a>(state: &'a ResolverState, key: &str) -> Option<&'a InFlightTracker> {
        state.trackers.iter().find(|tracker| tracker.key == key)
    }

    /// Forgets the query log (scripted answers stay).
    pub fn clear_queries(&self) {
        let mut state = lock(&self.state);
        state.a_queries.clear();
        state.txt_queries.clear();
    }
}

fn zone_match<'a, T>(table: &'a HashMap<String, T>, name: &str) -> Option<&'a T> {
    // Longest zone first, so `a.b.example` wins over `b.example`.
    table
        .iter()
        .filter(|(zone, _)| {
            name.strip_suffix('.')
                .and_then(|n| n.strip_suffix(zone.as_str()))
                .is_some_and(|prefix| prefix.ends_with('.'))
        })
        .max_by_key(|(zone, _)| zone.len())
        .map(|(_, value)| value)
}

impl Resolver for FakeResolver {
    async fn lookup_a(&self, name: &QueryName) -> DnsOutcome {
        let _in_flight = InFlight {
            state: Arc::clone(&self.state),
            name: name.as_str().to_owned(),
        };
        let (latency, outcome) = {
            let mut state = lock(&self.state);
            state.a_queries.push(name.as_str().to_owned());
            let now = Instant::now();
            for tracker in &mut state.trackers {
                if (tracker.matches)(name.as_str()) {
                    tracker.current += 1;
                    tracker.peak = tracker.peak.max(tracker.current);
                    tracker.starts.push(now);
                }
            }
            let outcome = if let Some(injected) = state.injected.pop_front() {
                injected
            } else if let Some(outcome) = zone_match(&state.zone_overrides, name.as_str()) {
                outcome.clone()
            } else if let Some(outcome) = state.answers.get(name.as_str()) {
                outcome.clone()
            } else if let Some(outcome) = zone_match(&state.zone_defaults, name.as_str()) {
                outcome.clone()
            } else {
                state.default.clone()
            };
            (state.latency, outcome)
        };
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        outcome
    }

    async fn lookup_txt(&self, name: &QueryName) -> Result<Vec<String>, TxtLookupError> {
        let (latency, result) = {
            let mut state = lock(&self.state);
            state.txt_queries.push(name.as_str().to_owned());
            (
                state.latency,
                state
                    .txt
                    .get(name.as_str())
                    .cloned()
                    .unwrap_or_else(|| Ok(Vec::new())),
            )
        };
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        result
    }
}

// ---------------------------------------------------------------------------------------------
// Notifier
// ---------------------------------------------------------------------------------------------

/// One recorded call of [`FakeNotifier::send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentNotification {
    /// The channel as it was passed in.
    pub channel: Channel,
    /// The notification as it was passed in (including its attempt number).
    pub notification: Notification,
    /// What the fake answered.
    pub outcome: DeliveryOutcome,
}

#[derive(Debug)]
struct NotifierState {
    sent: Vec<SentNotification>,
    scripted: VecDeque<DeliveryOutcome>,
    scripted_by_channel: HashMap<ChannelId, VecDeque<DeliveryOutcome>>,
    default: DeliveryOutcome,
    latency: Duration,
}

/// A [`Notifier`] that records every attempt and answers with scripted outcomes.
///
/// An attempt is answered by the next outcome scripted for its channel
/// ([`FakeNotifier::push_outcome_for`]), else the next global one
/// ([`FakeNotifier::push_outcome`]), else the default (initially delivered). Clones share
/// state.
#[derive(Debug, Clone)]
pub struct FakeNotifier {
    state: Arc<Mutex<NotifierState>>,
}

impl Default for FakeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeNotifier {
    /// A notifier that delivers everything.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(NotifierState {
                sent: Vec::new(),
                scripted: VecDeque::new(),
                scripted_by_channel: HashMap::new(),
                default: DeliveryOutcome::delivered(),
                latency: Duration::ZERO,
            })),
        }
    }

    /// Sets the outcome used when nothing is scripted.
    pub fn set_default_outcome(&self, outcome: DeliveryOutcome) {
        lock(&self.state).default = outcome;
    }

    /// Scripts the outcome of the next unscripted attempt on any channel.
    pub fn push_outcome(&self, outcome: DeliveryOutcome) {
        lock(&self.state).scripted.push_back(outcome);
    }

    /// Scripts the outcome of the next attempt on `channel`.
    pub fn push_outcome_for(&self, channel: ChannelId, outcome: DeliveryOutcome) {
        lock(&self.state)
            .scripted_by_channel
            .entry(channel)
            .or_default()
            .push_back(outcome);
    }

    /// Delays every attempt by `latency` of tokio time.
    pub fn set_latency(&self, latency: Duration) {
        lock(&self.state).latency = latency;
    }

    /// All attempts so far, in order.
    pub fn sent(&self) -> Vec<SentNotification> {
        lock(&self.state).sent.clone()
    }

    /// Number of attempts so far.
    pub fn sent_count(&self) -> usize {
        lock(&self.state).sent.len()
    }

    /// The attempts that were answered with a successful delivery.
    pub fn delivered(&self) -> Vec<SentNotification> {
        lock(&self.state)
            .sent
            .iter()
            .filter(|s| s.outcome.is_delivered())
            .cloned()
            .collect()
    }

    /// Forgets recorded attempts (scripted outcomes stay).
    pub fn clear(&self) {
        lock(&self.state).sent.clear();
    }
}

impl Notifier for FakeNotifier {
    async fn send(&self, channel: &Channel, notification: &Notification) -> DeliveryOutcome {
        let latency = lock(&self.state).latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        let mut state = lock(&self.state);
        let scripted = state
            .scripted_by_channel
            .get_mut(&channel.id)
            .and_then(VecDeque::pop_front);
        let outcome = scripted
            .or_else(|| state.scripted.pop_front())
            .unwrap_or_else(|| state.default.clone());
        state.sent.push(SentNotification {
            channel: channel.clone(),
            notification: notification.clone(),
            outcome: outcome.clone(),
        });
        outcome
    }
}

// ---------------------------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct ClockState {
    base: Timestamp,
    /// When set, tokio time elapsed since this instant is added to `base`.
    follow: Option<Instant>,
}

/// A [`Clock`] under test control. Clones share state.
///
/// Two modes:
///
/// - [`ManualClock::new`]: time only moves when the test calls [`ManualClock::advance`] or
///   [`ManualClock::set`].
/// - [`ManualClock::following_tokio`]: wall time additionally follows tokio's clock. With
///   `#[tokio::test(start_paused = true)]`, sleeping in the code under test then moves both
///   clocks together, which keeps schedules, lease expiry and backoff consistent.
#[derive(Debug, Clone)]
pub struct ManualClock {
    state: Arc<Mutex<ClockState>>,
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new(test_epoch())
    }
}

impl ManualClock {
    /// A clock frozen at `start`.
    pub fn new(start: Timestamp) -> Self {
        Self {
            state: Arc::new(Mutex::new(ClockState {
                base: start,
                follow: None,
            })),
        }
    }

    /// A clock that starts at `start` and follows tokio time from now on. Must be called
    /// inside a tokio runtime.
    pub fn following_tokio(start: Timestamp) -> Self {
        Self {
            state: Arc::new(Mutex::new(ClockState {
                base: start,
                follow: Some(Instant::now()),
            })),
        }
    }

    /// Moves the clock forward by `duration`.
    pub fn advance(&self, duration: Duration) {
        let mut state = lock(&self.state);
        state.base = state
            .base
            .saturating_add(duration)
            .unwrap_or(Timestamp::MAX);
    }

    /// Sets the clock to `now`.
    pub fn set(&self, now: Timestamp) {
        let mut state = lock(&self.state);
        state.base = now;
        if state.follow.is_some() {
            state.follow = Some(Instant::now());
        }
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        let state = lock(&self.state);
        match state.follow {
            Some(since) => state
                .base
                .saturating_add(since.elapsed())
                .unwrap_or(Timestamp::MAX),
            None => state.base,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Deps
// ---------------------------------------------------------------------------------------------

/// A [`Deps`] bundle of fakes. All parts are cheap handles; clone them out to script and
/// inspect while the engine owns the bundle.
#[derive(Debug, Clone, Default)]
pub struct TestDeps {
    /// The in-memory store.
    pub store: MemoryStore,
    /// The scripted resolver.
    pub resolver: FakeResolver,
    /// The recording notifier.
    pub notifier: FakeNotifier,
    /// The controllable clock.
    pub clock: ManualClock,
}

impl TestDeps {
    /// Fresh fakes with a clock frozen at [`test_epoch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Fresh fakes with a clock that starts at [`test_epoch`] and follows tokio time. Use
    /// with `#[tokio::test(start_paused = true)]`.
    pub fn following_tokio() -> Self {
        Self {
            clock: ManualClock::following_tokio(test_epoch()),
            ..Self::default()
        }
    }
}

impl Deps for TestDeps {
    type Store = MemoryStore;
    type Resolver = FakeResolver;
    type Notifier = FakeNotifier;
    type Clock = ManualClock;

    fn store(&self) -> &MemoryStore {
        &self.store
    }

    fn resolver(&self) -> &FakeResolver {
        &self.resolver
    }

    fn notifier(&self) -> &FakeNotifier {
        &self.notifier
    }

    fn clock(&self) -> &ManualClock {
        &self.clock
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{CatalogOptions, builtin_catalog, evaluate_health, spamhaus_zen};

    fn zone(s: &str) -> RblZone {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn resolver_precedence() {
        let resolver = FakeResolver::new();
        let (a, b) = (zone("a.example.org"), zone("b.example.org"));
        let target = ip("198.41.0.4");
        let name = query_name(target, &a);

        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::NxDomain);

        resolver.set_default(DnsOutcome::NoData);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::NoData);

        resolver.set_zone_default(&a, DnsOutcome::ServFail);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::ServFail);
        assert_eq!(
            resolver.lookup_a(&query_name(target, &b)).await,
            DnsOutcome::NoData
        );

        resolver.list(target, &a, [Ipv4Addr::new(127, 0, 0, 2)]);
        assert_eq!(
            resolver.lookup_a(&name).await,
            DnsOutcome::answers([Ipv4Addr::new(127, 0, 0, 2)])
        );

        resolver.override_zone(&a, DnsOutcome::NxDomain);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::NxDomain);

        resolver.inject(2, &DnsOutcome::Timeout);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::Timeout);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::Timeout);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::NxDomain);

        resolver.clear_zone_override(&a);
        resolver.unlist(target, &a);
        assert_eq!(resolver.lookup_a(&name).await, DnsOutcome::ServFail);

        assert_eq!(resolver.a_query_count(target, &a), 9);
        assert_eq!(resolver.a_queries().len(), 10);
        resolver.clear_queries();
        assert_eq!(resolver.a_queries(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn zone_matching_respects_label_boundaries() {
        let resolver = FakeResolver::new();
        resolver.set_zone_default(&zone("bl.example.org"), DnsOutcome::ServFail);
        let other = query_name(ip("198.41.0.4"), &zone("xbl.example.org"));
        assert_eq!(resolver.lookup_a(&other).await, DnsOutcome::NxDomain);
    }

    #[tokio::test]
    async fn txt_scripting() {
        let resolver = FakeResolver::new();
        let z = zone("a.example.org");
        let name = query_name(ip("198.41.0.4"), &z);
        assert_eq!(resolver.lookup_txt(&name).await, Ok(vec![]));
        resolver.set_txt(
            ip("198.41.0.4"),
            &z,
            ["listed, see https://example.org".to_owned()],
        );
        assert_eq!(resolver.lookup_txt(&name).await.unwrap().len(), 1);
        resolver.fail_txt(ip("198.41.0.4"), &z);
        assert!(resolver.lookup_txt(&name).await.is_err());
        assert_eq!(resolver.txt_queries().len(), 3);
    }

    #[tokio::test]
    async fn healthy_zone_passes_the_health_check_for_every_catalog_entry() {
        let mut catalog = builtin_catalog(&CatalogOptions::default()).unwrap();
        catalog.push(crate::domain::CatalogEntry {
            definition: spamhaus_zen(true).unwrap(),
            enabled: true,
        });
        for entry in catalog {
            let rbl = entry.definition;
            let resolver = FakeResolver::new();
            resolver.healthy_zone(&rbl);
            let mut results = Vec::new();
            let plan = probe_plan(&rbl, 5, true);
            for probe in plan.iter().copied() {
                let outcome = resolver.lookup_a(&query_name(probe.ip, &rbl.zone)).await;
                results.push(crate::domain::ProbeResult { probe, outcome });
            }
            assert_eq!(
                evaluate_health(&rbl, &plan, &results).status,
                crate::domain::RblHealthStatus::Up,
                "{}",
                rbl.zone
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn latency_uses_tokio_time() {
        let resolver = FakeResolver::new();
        resolver.set_latency(Duration::from_secs(2));
        let start = Instant::now();
        let _ = resolver
            .lookup_a(&query_name(ip("198.41.0.4"), &zone("a.example.org")))
            .await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }

    #[test]
    fn manual_clock_only_moves_on_request() {
        let clock = ManualClock::default();
        assert_eq!(clock.now(), test_epoch());
        assert_eq!(clock.now().to_string(), "2026-12-12T00:00:00Z");
        clock.advance(Duration::from_mins(5));
        assert_eq!(clock.now(), test_epoch() + Duration::from_mins(5));
        let shared = clock.clone();
        shared.set(Timestamp::UNIX_EPOCH);
        assert_eq!(clock.now(), Timestamp::UNIX_EPOCH);
    }

    #[tokio::test(start_paused = true)]
    async fn following_clock_tracks_tokio_time() {
        let clock = ManualClock::following_tokio(test_epoch());
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(clock.now(), test_epoch() + Duration::from_hours(1));
        clock.advance(Duration::from_secs(30));
        assert_eq!(clock.now(), test_epoch() + Duration::from_secs(3630));
        clock.set(Timestamp::UNIX_EPOCH);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(clock.now(), Timestamp::UNIX_EPOCH + Duration::from_secs(1));
    }
}
