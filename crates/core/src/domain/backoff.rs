//! Retry backoff for notification delivery, as pure functions.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Retry policy of the outbox dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackoffPolicy {
    /// Upper bound of the delay after the first failed attempt.
    pub base: Duration,
    /// Upper bound of any delay (6 hours).
    pub cap: Duration,
    /// Attempts after which a notification is dead (12).
    pub max_attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(30),
            cap: Duration::from_hours(6),
            max_attempts: 12,
        }
    }
}

/// What to do after a retryable delivery failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Try again after this delay.
    RetryAfter(Duration),
    /// The attempt budget is exhausted; mark the notification dead.
    GiveUp,
}

/// Full-jitter exponential backoff: a uniformly random delay in
/// `[0, min(cap, base * 2^(attempt - 1))]`.
///
/// `attempt` is the number of attempts made so far (1 after the first failure). `random` is a
/// caller-supplied value in `[0, 1)`; values outside that range (and NaN) are clamped, so the
/// function is total and deterministic.
///
/// ```
/// use std::time::Duration;
/// use blacklister_core::domain::full_jitter_backoff;
///
/// let (base, cap) = (Duration::from_secs(30), Duration::from_hours(6));
/// assert_eq!(full_jitter_backoff(1, base, cap, 0.5), Duration::from_secs(15));
/// assert_eq!(full_jitter_backoff(3, base, cap, 1.0), Duration::from_secs(120));
/// assert_eq!(full_jitter_backoff(40, base, cap, 1.0), cap);
/// ```
pub fn full_jitter_backoff(attempt: u32, base: Duration, cap: Duration, random: f64) -> Duration {
    let exponent = attempt.saturating_sub(1);
    let window = 1u32
        .checked_shl(exponent)
        .and_then(|factor| base.checked_mul(factor))
        .map_or(cap, |window| window.min(cap));
    let random = if random.is_nan() {
        0.0
    } else {
        random.clamp(0.0, 1.0)
    };
    window.mul_f64(random)
}

/// Decides whether and when to retry after the `attempt`-th failed delivery.
///
/// A `Retry-After` hint from the receiver is honoured as a lower bound, capped at
/// [`BackoffPolicy::cap`].
///
/// ```
/// use std::time::Duration;
/// use blacklister_core::domain::{BackoffPolicy, RetryDecision, retry_decision};
///
/// let policy = BackoffPolicy::default();
/// assert_eq!(
///     retry_decision(&policy, 1, 0.0, Some(Duration::from_secs(90))),
///     RetryDecision::RetryAfter(Duration::from_secs(90)),
/// );
/// assert_eq!(retry_decision(&policy, 12, 0.5, None), RetryDecision::GiveUp);
/// ```
pub fn retry_decision(
    policy: &BackoffPolicy,
    attempt: u32,
    random: f64,
    retry_after: Option<Duration>,
) -> RetryDecision {
    if attempt >= policy.max_attempts {
        return RetryDecision::GiveUp;
    }
    let jittered = full_jitter_backoff(attempt, policy.base, policy.cap, random);
    let delay = retry_after
        .map_or(jittered, |hint| jittered.max(hint))
        .min(policy.cap);
    RetryDecision::RetryAfter(delay)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const BASE: Duration = Duration::from_secs(30);
    const CAP: Duration = Duration::from_hours(6);

    #[test]
    fn window_doubles_until_the_cap() {
        let expected_secs = [
            30, 60, 120, 240, 480, 960, 1920, 3840, 7680, 15360, 21600, 21600,
        ];
        for (index, secs) in expected_secs.into_iter().enumerate() {
            let attempt = u32::try_from(index).unwrap() + 1;
            assert_eq!(
                full_jitter_backoff(attempt, BASE, CAP, 1.0),
                Duration::from_secs(secs),
                "attempt {attempt}"
            );
            assert_eq!(full_jitter_backoff(attempt, BASE, CAP, 0.0), Duration::ZERO);
        }
    }

    #[test]
    fn degenerate_inputs_are_clamped() {
        assert_eq!(full_jitter_backoff(0, BASE, CAP, 1.0), BASE);
        assert_eq!(full_jitter_backoff(1, BASE, CAP, -3.0), Duration::ZERO);
        assert_eq!(full_jitter_backoff(1, BASE, CAP, 7.0), BASE);
        assert_eq!(full_jitter_backoff(1, BASE, CAP, f64::NAN), Duration::ZERO);
        assert_eq!(full_jitter_backoff(u32::MAX, BASE, CAP, 1.0), CAP);
        assert_eq!(full_jitter_backoff(33, Duration::MAX, CAP, 1.0), CAP);
        assert_eq!(
            full_jitter_backoff(5, Duration::ZERO, CAP, 1.0),
            Duration::ZERO
        );
    }

    #[test]
    fn retry_decision_honours_budget_and_retry_after() {
        let policy = BackoffPolicy::default();
        assert_eq!(
            retry_decision(&policy, 1, 0.5, None),
            RetryDecision::RetryAfter(Duration::from_secs(15))
        );
        assert_eq!(
            retry_decision(&policy, 11, 1.0, None),
            RetryDecision::RetryAfter(CAP)
        );
        assert_eq!(
            retry_decision(&policy, 12, 0.0, None),
            RetryDecision::GiveUp
        );
        assert_eq!(
            retry_decision(&policy, 99, 0.0, Some(Duration::from_secs(1))),
            RetryDecision::GiveUp
        );
        // Retry-After is a lower bound...
        assert_eq!(
            retry_decision(&policy, 1, 0.5, Some(Duration::from_secs(120))),
            RetryDecision::RetryAfter(Duration::from_secs(120))
        );
        // ...that never shortens the jittered delay...
        assert_eq!(
            retry_decision(&policy, 5, 1.0, Some(Duration::from_secs(1))),
            RetryDecision::RetryAfter(Duration::from_secs(480))
        );
        // ...and is capped.
        assert_eq!(
            retry_decision(&policy, 1, 0.5, Some(Duration::from_hours(48))),
            RetryDecision::RetryAfter(CAP)
        );
    }

    proptest! {
        #[test]
        fn delay_is_bounded_and_monotonic_in_random(
            attempt in 0u32..64,
            a in 0.0f64..1.0,
            b in 0.0f64..1.0,
        ) {
            let (low, high) = if a <= b { (a, b) } else { (b, a) };
            let d_low = full_jitter_backoff(attempt, BASE, CAP, low);
            let d_high = full_jitter_backoff(attempt, BASE, CAP, high);
            prop_assert!(d_low <= d_high);
            prop_assert!(d_high <= CAP);
            prop_assert!(d_high <= full_jitter_backoff(attempt, BASE, CAP, 1.0));
        }
    }
}
