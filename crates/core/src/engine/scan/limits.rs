//! Limits of DNS lookups: per-RBL rate and concurrency limits of scheduled scans, the
//! separate on-demand budget, and the per-RBL circuit breaker.

use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use crate::{
    domain::{RblDefinition, RblId},
    engine::{
        config::{CircuitBreakerConfig, OnDemandConfig},
        context::lock,
        types::EngineError,
    },
    storage::Rbl,
};

/// Converts a configured count into semaphore permits.
fn permits(count: usize) -> usize {
    count.min(Semaphore::MAX_PERMITS)
}

/// Spaces lookups evenly at a fixed rate, without bursts. Uses tokio time, so tests with
/// paused time are deterministic.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    interval: Duration,
    next: Mutex<Option<Instant>>,
}

impl RateLimiter {
    /// A limiter allowing `per_second` lookups per second.
    pub(crate) fn new(per_second: NonZeroU32) -> Self {
        Self {
            interval: Duration::from_secs(1) / per_second.get(),
            next: Mutex::new(None),
        }
    }

    /// Reserves the next free slot, unless it starts more than `max_wait` from now.
    fn reserve(&self, max_wait: Option<Duration>) -> Option<Instant> {
        let now = Instant::now();
        let mut next = lock(&self.next);
        let slot = next.map_or(now, |next| next.max(now));
        if let Some(max_wait) = max_wait
            && now.checked_add(max_wait).is_some_and(|limit| slot > limit)
        {
            return None;
        }
        *next = Some(slot.checked_add(self.interval).unwrap_or(slot));
        Some(slot)
    }

    /// Waits for the next slot.
    pub(crate) async fn acquire(&self) {
        if let Some(slot) = self.reserve(None) {
            tokio::time::sleep_until(slot).await;
        }
    }

    /// Waits for the next slot if it starts within `max_wait`; returns `false` (without
    /// waiting or reserving) otherwise.
    pub(crate) async fn acquire_within(&self, max_wait: Duration) -> bool {
        match self.reserve(Some(max_wait)) {
            Some(slot) => {
                tokio::time::sleep_until(slot).await;
                true
            }
            None => false,
        }
    }
}

/// The scheduled-scan limits of one RBL: at most `max_concurrency` lookups in flight and
/// `max_qps` per second. Health probes share them.
#[derive(Debug)]
pub(crate) struct RblLimiter {
    concurrency: Arc<Semaphore>,
    rate: RateLimiter,
    max_qps: NonZeroU32,
    max_concurrency: NonZeroU32,
}

impl RblLimiter {
    fn new(definition: &RblDefinition) -> Self {
        let concurrency = usize::try_from(definition.max_concurrency.get()).unwrap_or(usize::MAX);
        Self {
            concurrency: Arc::new(Semaphore::new(permits(concurrency))),
            rate: RateLimiter::new(definition.max_qps),
            max_qps: definition.max_qps,
            max_concurrency: definition.max_concurrency,
        }
    }

    fn matches(&self, definition: &RblDefinition) -> bool {
        self.max_qps == definition.max_qps && self.max_concurrency == definition.max_concurrency
    }

    /// Waits for a concurrency slot and then for a rate slot. The returned permit bounds the
    /// lookup's concurrency; `None` only if the semaphore was closed (never in practice).
    pub(crate) async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.slot().await?;
        self.pace().await;
        Some(permit)
    }

    /// Waits for a concurrency slot only.
    pub(crate) async fn slot(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.concurrency).acquire_owned().await.ok()
    }

    /// Waits for a rate slot only.
    pub(crate) async fn pace(&self) {
        self.rate.acquire().await;
    }
}

/// The per-RBL limiters, created on first use and replaced when an RBL's limits change.
#[derive(Debug, Default)]
pub(crate) struct RblLimits(Mutex<HashMap<RblId, Arc<RblLimiter>>>);

impl RblLimits {
    /// The limiter of `rbl`.
    pub(crate) fn get(&self, rbl: &Rbl) -> Arc<RblLimiter> {
        let mut limiters = lock(&self.0);
        match limiters.get(&rbl.id) {
            Some(limiter) if limiter.matches(&rbl.definition) => Arc::clone(limiter),
            _ => {
                let limiter = Arc::new(RblLimiter::new(&rbl.definition));
                limiters.insert(rbl.id, Arc::clone(&limiter));
                limiter
            }
        }
    }
}

/// The budget of on-demand checks: a global concurrency limit and a per-RBL rate, separate
/// from the limits of scheduled scans so that neither can starve the other.
#[derive(Debug)]
pub(crate) struct OnDemandBudget {
    config: OnDemandConfig,
    permits: Arc<Semaphore>,
    rates: Mutex<HashMap<RblId, Arc<RateLimiter>>>,
}

impl OnDemandBudget {
    /// A fresh budget.
    pub(crate) fn new(config: OnDemandConfig) -> Self {
        Self {
            config,
            permits: Arc::new(Semaphore::new(permits(config.max_concurrency))),
            rates: Mutex::new(HashMap::new()),
        }
    }

    /// The configuration of the budget.
    pub(crate) const fn config(&self) -> &OnDemandConfig {
        &self.config
    }

    fn saturated(&self) -> EngineError {
        EngineError::Saturated {
            retry_after: self.config.max_wait.max(Duration::from_secs(1)),
        }
    }

    /// Takes one lookup slot for `rbl_id`, waiting at most [`OnDemandConfig::max_wait`] for
    /// the concurrency limit and again at most that long for the rate limit.
    pub(crate) async fn acquire(&self, rbl_id: RblId) -> Result<OwnedSemaphorePermit, EngineError> {
        let permit = tokio::time::timeout(
            self.config.max_wait,
            Arc::clone(&self.permits).acquire_owned(),
        )
        .await
        .map_err(|_| self.saturated())?
        .map_err(|_| self.saturated())?;
        let rate = Arc::clone(
            lock(&self.rates)
                .entry(rbl_id)
                .or_insert_with(|| Arc::new(RateLimiter::new(self.config.per_rbl_qps))),
        );
        if rate.acquire_within(self.config.max_wait).await {
            Ok(permit)
        } else {
            Err(self.saturated())
        }
    }
}

/// The circuit breaker of one RBL within one scan: once more than
/// [`CircuitBreakerConfig::max_error_percent`] of the last
/// [`CircuitBreakerConfig::window`] lookups failed, the rest of the scan skips the RBL.
#[derive(Debug)]
pub(crate) struct CircuitBreaker {
    config: CircuitBreakerConfig,
    recent: Mutex<VecDeque<bool>>,
    open: AtomicBool,
}

impl CircuitBreaker {
    /// A closed breaker.
    pub(crate) fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            recent: Mutex::new(VecDeque::with_capacity(config.window)),
            open: AtomicBool::new(false),
        }
    }

    /// Whether the breaker is open.
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// Records the result of one lookup. Returns `true` exactly once: for the result that
    /// opened the breaker.
    pub(crate) fn record(&self, error: bool) -> bool {
        let window = self.config.window;
        if window == 0 {
            return false;
        }
        let mut recent = lock(&self.recent);
        recent.push_back(error);
        while recent.len() > window {
            recent.pop_front();
        }
        if recent.len() < window {
            return false;
        }
        let errors = recent.iter().filter(|error| **error).count();
        let tripped = errors.saturating_mul(100)
            > window.saturating_mul(usize::from(self.config.max_error_percent));
        tripped && !self.open.swap(true, Ordering::AcqRel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_opens_once_above_the_threshold_over_a_full_window() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            window: 4,
            max_error_percent: 50,
        });
        assert!(!breaker.record(true));
        assert!(!breaker.record(true));
        assert!(!breaker.record(false));
        // 2 of 4: not more than 50%.
        assert!(!breaker.record(false));
        assert!(!breaker.is_open());
        // Windows [T, F, F, T] and [F, F, T, T] are at 50%; [F, T, T, T] is above.
        assert!(!breaker.record(true));
        assert!(!breaker.record(true));
        assert!(breaker.record(true));
        assert!(breaker.is_open());
        assert!(!breaker.record(true), "reports the opening only once");
    }

    #[test]
    fn breaker_with_an_empty_window_never_opens() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            window: 0,
            max_error_percent: 0,
        });
        assert!(!breaker.record(true));
        assert!(!breaker.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limiter_spaces_slots_evenly() {
        let limiter = RateLimiter::new(NonZeroU32::new(4).unwrap());
        let start = Instant::now();
        for _ in 0..5 {
            limiter.acquire().await;
        }
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        // The next slot is 250 ms away: within 300 ms, not within 100 ms.
        assert!(!limiter.acquire_within(Duration::from_millis(100)).await);
        assert!(limiter.acquire_within(Duration::from_millis(300)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn on_demand_budget_reports_saturation() {
        let budget = OnDemandBudget::new(OnDemandConfig {
            max_concurrency: 1,
            per_rbl_qps: NonZeroU32::MIN,
            max_batch: 20,
            max_wait: Duration::from_millis(200),
        });
        let rbl = RblId::generate();
        let held = budget.acquire(rbl).await.unwrap();
        assert!(matches!(
            budget.acquire(rbl).await,
            Err(EngineError::Saturated { .. })
        ));
        drop(held);
        // The concurrency slot is free again, but the 1/s rate of this RBL is not.
        assert!(matches!(
            budget.acquire(rbl).await,
            Err(EngineError::Saturated { .. })
        ));
        // Another RBL has its own rate.
        assert!(budget.acquire(RblId::generate()).await.is_ok());
    }
}
