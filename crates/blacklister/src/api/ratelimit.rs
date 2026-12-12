//! In-house rate limiting on `governor` (plan section 7).
//!
//! Three keyed GCRA buckets:
//!
//! - **per IP**, charged for every API request before authentication;
//! - **auth failures per IP**, a much stricter bucket charged after a failed authentication.
//!   Once it is exhausted the address sits in a penalty box and gets `429` without its
//!   credentials being checked, so key guessing is throttled even if a guess is right;
//! - **per key**, charged after successful authentication.
//!
//! `tower_governor` is not used: it cannot charge after a `401`, emits `x-ratelimit-*`
//! instead of the IETF `RateLimit` / `RateLimit-Policy` headers and needs manual pruning
//! anyway. Limits are per replica.

use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    num::NonZeroU32,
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
    DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock,
    middleware::StateInformationMiddleware,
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

/// The three quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimitConfig {
    /// Every API request, per client address.
    pub(crate) per_ip: RateQuota,
    /// Failed authentications, per client address.
    pub(crate) auth_failures: RateQuota,
    /// Authenticated requests, per key.
    pub(crate) per_key: RateQuota,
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
        }
    }
}

type Limiter<K> = DefaultKeyedRateLimiter<K, StateInformationMiddleware>;

/// One named bucket family.
#[derive(Debug)]
struct Bucket<K: Hash + Eq + Clone> {
    name: &'static str,
    quota: RateQuota,
    limiter: Limiter<K>,
}

/// The outcome of charging a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateState {
    /// Name of the policy (`ip`, `key`).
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
    fn new(name: &'static str, quota: RateQuota) -> Self {
        Self {
            name,
            quota,
            limiter: RateLimiter::keyed(quota.to_governor()).with_middleware(),
        }
    }

    fn check(&self, key: &K) -> Result<RateState, RateState> {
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

    fn prune(&self) {
        self.limiter.retain_recent();
        self.limiter.shrink_to_fit();
    }
}

/// All buckets of one replica.
#[derive(Debug)]
pub(crate) struct RateLimiters {
    per_ip: Bucket<IpAddr>,
    auth_failures: Bucket<IpAddr>,
    per_key: Bucket<String>,
    penalty_box: Mutex<HashMap<IpAddr, Instant>>,
}

impl RateLimiters {
    /// Fresh, empty buckets.
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        Self {
            per_ip: Bucket::new("ip", config.per_ip),
            auth_failures: Bucket::new("auth", config.auth_failures),
            per_key: Bucket::new("key", config.per_key),
            penalty_box: Mutex::new(HashMap::new()),
        }
    }

    /// Charges the per-IP bucket.
    pub(crate) fn check_ip(&self, ip: IpAddr) -> Result<RateState, RateState> {
        self.per_ip.check(&ip)
    }

    /// Charges the per-key bucket.
    pub(crate) fn check_key(&self, key: &str) -> Result<RateState, RateState> {
        self.per_key.check(&key.to_owned())
    }

    /// If `ip` is in the penalty box, how long it stays there.
    pub(crate) fn penalty(&self, ip: IpAddr) -> Option<Duration> {
        let now = Instant::now();
        let mut boxed = self
            .penalty_box
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match boxed.get(&ip) {
            Some(&until) if until > now => Some(until - now),
            Some(_) => {
                boxed.remove(&ip);
                None
            }
            None => None,
        }
    }

    /// Charges a failed authentication. Returns the time to wait if the address has now
    /// exhausted its failure budget (and puts it in the penalty box).
    pub(crate) fn charge_auth_failure(&self, ip: IpAddr) -> Option<Duration> {
        match self.auth_failures.check(&ip) {
            Ok(_) => None,
            Err(state) => {
                let wait = state.reset.max(Duration::from_secs(1));
                self.penalty_box
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(ip, Instant::now() + wait);
                Some(wait)
            }
        }
    }

    /// Drops idle buckets and expired penalties. Called periodically.
    pub(crate) fn prune(&self) {
        self.per_ip.prune();
        self.auth_failures.prune();
        self.per_key.prune();
        let now = Instant::now();
        self.penalty_box
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, until| *until > now);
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
        assert_eq!(limiters.penalty(ip), None);
        assert_eq!(limiters.charge_auth_failure(ip), None);
        assert_eq!(limiters.charge_auth_failure(ip), None);
        let wait = limiters.charge_auth_failure(ip).unwrap();
        assert!(wait >= Duration::from_secs(1));
        assert!(limiters.penalty(ip).is_some());
        limiters.prune();
        assert!(limiters.penalty(ip).is_some());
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
