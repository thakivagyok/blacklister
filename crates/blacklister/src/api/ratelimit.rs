//! In-house rate limiting on `governor` (plan section 7).
//!
//! Keyed GCRA buckets:
//!
//! - **per client**, charged for every API request before authentication;
//! - **auth failures**, a much stricter bucket charged after a failed authentication. Once it
//!   is exhausted the failing party sits in a penalty box and gets `429` without its
//!   credentials being checked, so guessing is throttled even if a guess is right. Failures
//!   of well-formed `blk_` tokens are charged per client *and key id*, so a client sharing an
//!   address (NAT, proxy) with someone who keeps failing still gets in with a valid key;
//!   failures of legacy and malformed tokens are charged per client;
//! - **legacy failures**, one bucket for every client together, charged after a failed
//!   legacy-key attempt. The legacy `API_KEY` is an arbitrary operator-chosen string, so it is
//!   protected from guessing spread over many addresses as well;
//! - **per key**, charged after successful authentication.
//!
//! A *client* is an IPv4 address or an IPv6 prefix (`/64` by default): one host usually owns a
//! whole `/64`, so per-address IPv6 buckets would be trivial to escape. Each keyed family tracks
//! at most a configured number of clients; when it is full even after idle buckets are pruned,
//! new clients share one overflow bucket, so memory stays bounded under address spraying.
//!
//! `tower_governor` is not used: it cannot charge after a `401`, emits `x-ratelimit-*`
//! instead of the IETF `RateLimit` / `RateLimit-Policy` headers and needs manual pruning
//! anyway. Limits are per replica.

use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    num::{NonZeroU32, NonZeroUsize},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue},
    middleware::Next,
    response::{IntoResponse, Response},
};
use blacklister_core::ports::Deps;
use governor::{
    DefaultDirectRateLimiter, Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    middleware::StateInformationMiddleware,
    nanos::Nanos,
    state::{
        InMemoryState, NotKeyed, StateStore,
        keyed::{DashMapStateStore, ShrinkableKeyedStateStore},
    },
};

use super::{
    auth::Principal,
    client_ip::ClientIp,
    error::{ApiError, headers},
    state::AppState,
};

/// A bucket: `burst` requests, refilled completely over `period`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateQuota {
    /// Bucket size.
    pub(crate) burst: NonZeroU32,
    /// Time to refill an empty bucket.
    pub(crate) period: Duration,
}

impl RateQuota {
    /// `burst` requests per `period`.
    pub(crate) const fn new(burst: NonZeroU32, period: Duration) -> Self {
        Self { burst, period }
    }

    fn to_governor(self) -> Quota {
        let per_cell = self.period / self.burst.get();
        Quota::with_period(per_cell.max(Duration::from_nanos(1)))
            .unwrap_or_else(|| Quota::per_second(self.burst))
            .allow_burst(self.burst)
    }
}

/// Default IPv6 prefix length of a client.
pub(crate) const DEFAULT_IPV6_PREFIX_LEN: u8 = 64;
/// Default number of clients each bucket family tracks.
pub(crate) const DEFAULT_MAX_TRACKED: NonZeroUsize = match NonZeroUsize::new(100_000) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};
/// How often a full bucket family may be pruned outside the periodic maintenance.
const FORCED_PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// The quotas and how clients are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimitConfig {
    /// Every API request, per client.
    pub(crate) per_ip: RateQuota,
    /// Failed authentications, per client (legacy and malformed tokens) or per client and
    /// key id (well-formed `blk_` tokens).
    pub(crate) auth_failures: RateQuota,
    /// Authenticated requests, per key.
    pub(crate) per_key: RateQuota,
    /// Failed legacy-key authentications, all clients together.
    pub(crate) legacy_failures: RateQuota,
    /// IPv6 addresses in one prefix of this length are one client (`128`: per address).
    pub(crate) ipv6_prefix_len: u8,
    /// Most clients (or keys) tracked per bucket family.
    pub(crate) max_tracked: NonZeroUsize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        const fn n(value: u32) -> NonZeroU32 {
            match NonZeroU32::new(value) {
                Some(n) => n,
                None => NonZeroU32::MIN,
            }
        }
        Self {
            per_ip: RateQuota::new(n(300), Duration::from_mins(1)),
            auth_failures: RateQuota::new(n(10), Duration::from_mins(10)),
            per_key: RateQuota::new(n(600), Duration::from_mins(1)),
            legacy_failures: RateQuota::new(n(30), Duration::from_mins(10)),
            ipv6_prefix_len: DEFAULT_IPV6_PREFIX_LEN,
            max_tracked: DEFAULT_MAX_TRACKED,
        }
    }
}

/// The rate limiting identity of an address: IPv4 addresses as they are, IPv6 addresses
/// truncated to `ipv6_prefix_len` bits.
pub(crate) fn client_of(ip: IpAddr, ipv6_prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let len = u32::from(ipv6_prefix_len.min(128));
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask))
        }
    }
}

/// A keyed state store with a size bound: keys that are not tracked yet share one overflow
/// state once `max` keys are tracked.
#[derive(Debug)]
struct BoundedStore<K: Hash + Eq + Clone> {
    map: DashMapStateStore<K>,
    overflow: InMemoryState,
    max: usize,
}

impl<K: Hash + Eq + Clone> BoundedStore<K> {
    fn new(max: NonZeroUsize) -> Self {
        Self {
            map: DashMapStateStore::default(),
            overflow: InMemoryState::default(),
            max: max.get(),
        }
    }
}

impl<K: Hash + Eq + Clone> StateStore for BoundedStore<K> {
    type Key = K;

    fn measure_and_replace<T, F, E>(&self, key: &K, f: F) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        if let Some(state) = self.map.get(key) {
            return state.measure_and_replace(&NotKeyed::NonKey, f);
        }
        if self.map.len() >= self.max {
            return self.overflow.measure_and_replace(&NotKeyed::NonKey, f);
        }
        self.map
            .entry(key.clone())
            .or_default()
            .measure_and_replace(&NotKeyed::NonKey, f)
    }
}

impl<K: Hash + Eq + Clone> ShrinkableKeyedStateStore<K> for BoundedStore<K> {
    fn retain_recent(&self, drop_below: Nanos) {
        ShrinkableKeyedStateStore::retain_recent(&self.map, drop_below);
    }

    fn shrink_to_fit(&self) {
        ShrinkableKeyedStateStore::shrink_to_fit(&self.map);
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

type Limiter<K> = RateLimiter<K, BoundedStore<K>, DefaultClock, StateInformationMiddleware>;

/// One named bucket family.
#[derive(Debug)]
struct Bucket<K: Hash + Eq + Clone> {
    name: &'static str,
    quota: RateQuota,
    limiter: Limiter<K>,
    max: usize,
    last_forced_prune: Mutex<Option<Instant>>,
}

/// The outcome of charging a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateState {
    /// Name of the policy (`ip`, `key`, `auth`, `legacy-auth`).
    pub(crate) policy: &'static str,
    /// The quota.
    pub(crate) quota: RateQuota,
    /// Requests left in the bucket.
    pub(crate) remaining: u32,
    /// Time until the bucket is full again (or, when exhausted, until the next request is
    /// allowed).
    pub(crate) reset: Duration,
}

impl<K: Hash + Eq + Clone> Bucket<K> {
    fn new(name: &'static str, quota: RateQuota, max: NonZeroUsize) -> Self {
        Self {
            name,
            quota,
            limiter: RateLimiter::<K, BoundedStore<K>, DefaultClock>::new(
                quota.to_governor(),
                BoundedStore::new(max),
                DefaultClock::default(),
            )
            .with_middleware(),
            max: max.get(),
            last_forced_prune: Mutex::new(None),
        }
    }

    fn check(&self, key: &K) -> Result<RateState, RateState> {
        if self.limiter.len() >= self.max {
            self.forced_prune();
        }
        match self.limiter.check_key(key) {
            Ok(snapshot) => {
                let remaining = snapshot.remaining_burst_capacity();
                let missing = self.quota.burst.get().saturating_sub(remaining);
                Ok(RateState {
                    policy: self.name,
                    quota: self.quota,
                    remaining,
                    reset: (self.quota.period / self.quota.burst.get()) * missing,
                })
            }
            Err(not_until) => Err(RateState {
                policy: self.name,
                quota: self.quota,
                remaining: 0,
                reset: not_until.wait_time_from(self.limiter.clock().now()),
            }),
        }
    }

    /// Prunes a full family, at most once per [`FORCED_PRUNE_INTERVAL`], so that idle
    /// buckets make room before new clients are sent to the overflow bucket.
    fn forced_prune(&self) {
        let now = Instant::now();
        let mut last = self
            .last_forced_prune
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|at| now.duration_since(at) >= FORCED_PRUNE_INTERVAL) {
            *last = Some(now);
            self.limiter.retain_recent();
        }
    }

    fn prune(&self) {
        self.limiter.retain_recent();
        self.limiter.shrink_to_fit();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.limiter.len()
    }
}

/// Who a failed authentication is charged to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FailureScope {
    /// A legacy or malformed credential: the client.
    Client(IpAddr),
    /// A well-formed `blk_` token: the client together with the key id it names.
    Key(IpAddr, String),
}

/// All buckets of one replica.
#[derive(Debug)]
pub(crate) struct RateLimiters {
    config: RateLimitConfig,
    per_ip: Bucket<IpAddr>,
    auth_failures: Bucket<FailureScope>,
    per_key: Bucket<String>,
    legacy_failures: DefaultDirectRateLimiter<StateInformationMiddleware>,
    penalty_box: Mutex<HashMap<FailureScope, Instant>>,
    legacy_penalty: Mutex<Option<Instant>>,
}

impl RateLimiters {
    /// Fresh, empty buckets.
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            per_ip: Bucket::new("ip", config.per_ip, config.max_tracked),
            auth_failures: Bucket::new("auth", config.auth_failures, config.max_tracked),
            per_key: Bucket::new("key", config.per_key, config.max_tracked),
            legacy_failures: RateLimiter::direct(config.legacy_failures.to_governor())
                .with_middleware(),
            penalty_box: Mutex::new(HashMap::new()),
            legacy_penalty: Mutex::new(None),
        }
    }

    /// The client an address belongs to.
    fn client(&self, ip: IpAddr) -> IpAddr {
        client_of(ip, self.config.ipv6_prefix_len)
    }

    /// The failure scope with the address reduced to its client.
    fn normalize(&self, scope: &FailureScope) -> FailureScope {
        match scope {
            FailureScope::Client(ip) => FailureScope::Client(self.client(*ip)),
            FailureScope::Key(ip, key_id) => FailureScope::Key(self.client(*ip), key_id.clone()),
        }
    }

    /// Charges the per-client bucket.
    pub(crate) fn check_ip(&self, ip: IpAddr) -> Result<RateState, RateState> {
        self.per_ip.check(&self.client(ip))
    }

    /// Charges the per-key bucket.
    pub(crate) fn check_key(&self, key: &str) -> Result<RateState, RateState> {
        self.per_key.check(&key.to_owned())
    }

    /// If `scope` is in the penalty box, how long it stays there.
    pub(crate) fn penalty(&self, scope: &FailureScope) -> Option<Duration> {
        let scope = self.normalize(scope);
        let now = Instant::now();
        let mut boxed = self
            .penalty_box
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match boxed.get(&scope) {
            Some(&until) if until > now => Some(until - now),
            Some(_) => {
                boxed.remove(&scope);
                None
            }
            None => None,
        }
    }

    /// Charges a failed authentication. Returns the time to wait if `scope` has now
    /// exhausted its failure budget (and puts it in the penalty box).
    pub(crate) fn charge_auth_failure(&self, scope: &FailureScope) -> Option<Duration> {
        let scope = self.normalize(scope);
        let Err(state) = self.auth_failures.check(&scope) else {
            return None;
        };
        let wait = state.reset.max(Duration::from_secs(1));
        let now = Instant::now();
        let mut boxed = self
            .penalty_box
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if boxed.len() >= self.config.max_tracked.get() {
            boxed.retain(|_, until| *until > now);
        }
        // Still full: the failure budget (shared overflow bucket included) keeps throttling.
        if boxed.len() < self.config.max_tracked.get() || boxed.contains_key(&scope) {
            boxed.insert(scope, now + wait);
        }
        Some(wait)
    }

    /// If legacy-key attempts are blocked for every client, for how long.
    pub(crate) fn legacy_penalty(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut until = self
            .legacy_penalty
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match *until {
            Some(at) if at > now => Some(at - now),
            Some(_) => {
                *until = None;
                None
            }
            None => None,
        }
    }

    /// Charges a failed legacy-key attempt to the global budget. Returns the time to wait if
    /// the budget is now exhausted (legacy keys are then refused for every client).
    pub(crate) fn charge_legacy_failure(&self) -> Option<Duration> {
        let Err(not_until) = self.legacy_failures.check() else {
            return None;
        };
        let wait = not_until
            .wait_time_from(self.legacy_failures.clock().now())
            .max(Duration::from_secs(1));
        *self
            .legacy_penalty
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + wait);
        Some(wait)
    }

    /// The quotas.
    pub(crate) const fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Drops idle buckets and expired penalties. Called periodically.
    pub(crate) fn prune(&self) {
        self.per_ip.prune();
        self.auth_failures.prune();
        self.per_key.prune();
        let now = Instant::now();
        let mut boxed = self
            .penalty_box
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        boxed.retain(|_, until| *until > now);
        boxed.shrink_to_fit();
    }
}

/// Appends the IETF `RateLimit-Policy` and `RateLimit` fields of one bucket
/// (draft-ietf-httpapi-ratelimit-headers, structured field lists).
pub(crate) fn append_headers(headers: &mut HeaderMap, state: &RateState) {
    let window = state.quota.period.as_secs().max(1);
    let policy = format!(
        "\"{}\";q={};w={}",
        state.policy,
        state.quota.burst.get(),
        window
    );
    let reset = state.reset.as_secs() + u64::from(state.reset.subsec_nanos() > 0);
    let current = format!("\"{}\";r={};t={}", state.policy, state.remaining, reset);
    if let Ok(value) = HeaderValue::from_str(&policy) {
        headers.append(headers::RATELIMIT_POLICY, value);
    }
    if let Ok(value) = HeaderValue::from_str(&current) {
        headers.append(headers::RATELIMIT, value);
    }
}

/// The `429` response for an exhausted bucket.
pub(crate) fn limited_response(state: &RateState) -> Response {
    let mut response = ApiError::RateLimited {
        retry_after: state.reset,
    }
    .into_response();
    append_headers(response.headers_mut(), state);
    response
}

/// Middleware: charges the per-IP bucket (needs [`ClientIp`]).
pub(crate) async fn limit_per_ip<D: Deps>(
    State(state): State<AppState<D>>,
    request: Request,
    next: Next,
) -> Response {
    let ip = ClientIp::of(&request);
    match state.limiters().check_ip(ip) {
        Ok(rate) => {
            let mut response = next.run(request).await;
            append_headers(response.headers_mut(), &rate);
            response
        }
        Err(rate) => limited_response(&rate),
    }
}

/// Middleware: charges the per-key bucket (runs after authentication).
pub(crate) async fn limit_per_key<D: Deps>(
    State(state): State<AppState<D>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(key) = request
        .extensions()
        .get::<Principal>()
        .map(Principal::rate_limit_key)
    else {
        return next.run(request).await;
    };
    match state.limiters().check_key(&key) {
        Ok(rate) => {
            let mut response = next.run(request).await;
            append_headers(response.headers_mut(), &rate);
            response
        }
        Err(rate) => limited_response(&rate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quota(burst: u32, secs: u64) -> RateQuota {
        RateQuota::new(NonZeroU32::new(burst).unwrap(), Duration::from_secs(secs))
    }

    #[test]
    fn buckets_allow_the_burst_then_limit() {
        let limiters = RateLimiters::new(RateLimitConfig {
            per_ip: quota(3, 60),
            ..RateLimitConfig::default()
        });
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let first = limiters.check_ip(ip).unwrap();
        assert_eq!((first.policy, first.remaining), ("ip", 2));
        assert_eq!(first.reset, Duration::from_secs(20));
        assert_eq!(limiters.check_ip(ip).unwrap().remaining, 1);
        assert_eq!(limiters.check_ip(ip).unwrap().remaining, 0);
        let limited = limiters.check_ip(ip).unwrap_err();
        assert_eq!(limited.remaining, 0);
        assert!(limited.reset > Duration::from_secs(19));
        // Another address has its own bucket.
        assert!(limiters.check_ip("198.51.100.8".parse().unwrap()).is_ok());
    }

    #[test]
    fn auth_failures_lead_to_the_penalty_box() {
        let limiters = RateLimiters::new(RateLimitConfig {
            auth_failures: quota(2, 60),
            ..RateLimitConfig::default()
        });
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let scope = FailureScope::Client(ip);
        assert_eq!(limiters.penalty(&scope), None);
        assert_eq!(limiters.charge_auth_failure(&scope), None);
        assert_eq!(limiters.charge_auth_failure(&scope), None);
        let wait = limiters.charge_auth_failure(&scope).unwrap();
        assert!(wait >= Duration::from_secs(1));
        assert!(limiters.penalty(&scope).is_some());
        limiters.prune();
        assert!(limiters.penalty(&scope).is_some());
        // Failures of a well-formed key from the same address are accounted separately.
        assert_eq!(
            limiters.penalty(&FailureScope::Key(ip, "abcdefgh".to_owned())),
            None
        );
    }

    #[test]
    fn ipv6_clients_are_counted_per_prefix() {
        assert_eq!(
            client_of("2001:db8:1:2:aaaa::1".parse().unwrap(), 64),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_of("2001:db8:1:2:aaaa::1".parse().unwrap(), 128),
            "2001:db8:1:2:aaaa::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_of("2001:db8::1".parse().unwrap(), 0),
            "::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_of("198.51.100.7".parse().unwrap(), 64),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );

        let limiters = RateLimiters::new(RateLimitConfig {
            per_ip: quota(2, 60),
            auth_failures: quota(1, 60),
            ..RateLimitConfig::default()
        });
        // Rotating through the interface identifiers of one /64 does not help.
        assert!(
            limiters
                .check_ip("2001:db8:0:1::1".parse().unwrap())
                .is_ok()
        );
        assert!(
            limiters
                .check_ip("2001:db8:0:1::2".parse().unwrap())
                .is_ok()
        );
        assert!(
            limiters
                .check_ip("2001:db8:0:1:ffff:ffff:ffff:ffff".parse().unwrap())
                .is_err()
        );
        assert!(
            limiters
                .check_ip("2001:db8:0:2::1".parse().unwrap())
                .is_ok()
        );
        // Nor for the failure budget.
        let first = FailureScope::Client("2001:db8:0:1::1".parse().unwrap());
        let second = FailureScope::Client("2001:db8:0:1::2".parse().unwrap());
        assert_eq!(limiters.charge_auth_failure(&first), None);
        assert!(limiters.charge_auth_failure(&second).is_some());
        assert!(limiters.penalty(&first).is_some());
    }

    #[test]
    fn bucket_families_have_a_size_bound() {
        let limiters = RateLimiters::new(RateLimitConfig {
            per_ip: quota(2, 60),
            max_tracked: NonZeroUsize::new(3).unwrap(),
            ..RateLimitConfig::default()
        });
        for last in 1..=3 {
            let ip = IpAddr::from([198, 51, 100, last]);
            assert!(limiters.check_ip(ip).is_ok());
        }
        // Spraying new addresses does not grow the map; they share the overflow bucket.
        for last in 10..=20 {
            let _ = limiters.check_ip(IpAddr::from([203, 0, 113, last]));
        }
        assert_eq!(limiters.per_ip.len(), 3);
        assert!(
            limiters.check_ip(IpAddr::from([203, 0, 113, 99])).is_err(),
            "the overflow bucket is exhausted"
        );
        // Tracked clients keep their own buckets.
        assert_eq!(
            limiters
                .check_ip(IpAddr::from([198, 51, 100, 1]))
                .unwrap()
                .remaining,
            0
        );

        // The penalty box is bounded as well.
        let limiters = RateLimiters::new(RateLimitConfig {
            auth_failures: quota(1, 60),
            max_tracked: NonZeroUsize::new(2).unwrap(),
            ..RateLimitConfig::default()
        });
        for last in 1..=10 {
            let scope = FailureScope::Client(IpAddr::from([198, 51, 100, last]));
            let _ = limiters.charge_auth_failure(&scope);
            let _ = limiters.charge_auth_failure(&scope);
        }
        assert!(
            limiters
                .penalty_box
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
                <= 2
        );
    }

    #[test]
    fn legacy_failures_have_a_global_budget() {
        let limiters = RateLimiters::new(RateLimitConfig {
            legacy_failures: quota(2, 60),
            ..RateLimitConfig::default()
        });
        assert_eq!(limiters.legacy_penalty(), None);
        assert_eq!(limiters.charge_legacy_failure(), None);
        assert_eq!(limiters.charge_legacy_failure(), None);
        assert!(limiters.charge_legacy_failure().is_some());
        assert!(limiters.legacy_penalty().is_some());
    }

    #[test]
    fn headers_follow_the_ietf_draft() {
        let mut headers = HeaderMap::new();
        append_headers(
            &mut headers,
            &RateState {
                policy: "ip",
                quota: quota(100, 60),
                remaining: 42,
                reset: Duration::from_millis(34_500),
            },
        );
        assert_eq!(headers[headers::RATELIMIT_POLICY], "\"ip\";q=100;w=60");
        assert_eq!(headers[headers::RATELIMIT], "\"ip\";r=42;t=35");
    }
}
