//! The mass-clear guard.
//!
//! A resolver that starts answering NXDOMAIN for everything produces no errors, so neither the
//! state machine nor a circuit breaker notices: every listing of that RBL would be cleared.
//! When one scan would clear an unusually large share of an RBL's listings, the clears are
//! held until the zone's test points have been probed again.

use serde::{Deserialize, Serialize};

use super::health::RblHealthStatus;

/// Thresholds of the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MassClearConfig {
    /// Hold when more than this percentage of an RBL's currently listed IPs would be cleared
    /// in one scan (default 20).
    pub max_share_percent: u8,
    /// Never hold fewer clears than this (default 1: every clear above the share threshold
    /// is verified; the verification costs only a handful of test-point queries).
    pub min_clears: u64,
}

impl Default for MassClearConfig {
    fn default() -> Self {
        Self {
            max_share_percent: 20,
            min_clears: 1,
        }
    }
}

/// What to do with the clears of one RBL collected during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MassClearDecision {
    /// Commit the clears.
    Commit,
    /// Hold the clears, re-probe the zone and decide with [`resolve_held_clears`].
    HoldAndReprobe,
}

/// Decides whether the clears of one RBL may be committed directly.
///
/// `currently_listed` is the number of IPs the RBL lists before the scan's clears are
/// applied; `would_clear` is how many of them the scan wants to clear.
///
/// ```
/// use blacklister_core::domain::{MassClearConfig, MassClearDecision, mass_clear_decision};
///
/// let config = MassClearConfig::default();
/// assert_eq!(mass_clear_decision(100, 20, &config), MassClearDecision::Commit);
/// assert_eq!(mass_clear_decision(100, 21, &config), MassClearDecision::HoldAndReprobe);
/// ```
pub fn mass_clear_decision(
    currently_listed: u64,
    would_clear: u64,
    config: &MassClearConfig,
) -> MassClearDecision {
    if would_clear == 0 || would_clear < config.min_clears {
        return MassClearDecision::Commit;
    }
    // would_clear / currently_listed > percent / 100, without division or overflow.
    let exceeds = u128::from(would_clear) * 100
        > u128::from(currently_listed) * u128::from(config.max_share_percent);
    if exceeds {
        MassClearDecision::HoldAndReprobe
    } else {
        MassClearDecision::Commit
    }
}

/// What happens to held clears after the zone was probed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldClears {
    /// The zone is healthy: the clears are genuine.
    Commit,
    /// The zone is not healthy: drop the clears and count the observations as errors.
    Discard,
}

/// Resolves held clears from the health measured by the re-probe. Only a zone that is
/// positively `up` releases them.
pub const fn resolve_held_clears(health_after_reprobe: RblHealthStatus) -> HeldClears {
    match health_after_reprobe {
        RblHealthStatus::Up => HeldClears::Commit,
        RblHealthStatus::Down | RblHealthStatus::Unknown => HeldClears::Discard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_table() {
        use MassClearDecision::{Commit, HoldAndReprobe};
        let default = MassClearConfig::default();
        let relaxed = MassClearConfig {
            max_share_percent: 50,
            min_clears: 5,
        };
        // (listed, would clear, config, expected)
        let table = [
            (0, 0, default, Commit),
            (100, 0, default, Commit),
            (100, 1, default, Commit),
            (100, 20, default, Commit),
            (100, 21, default, HoldAndReprobe),
            (100, 100, default, HoldAndReprobe),
            (1, 1, default, HoldAndReprobe),
            (4, 1, default, HoldAndReprobe),
            (5, 1, default, Commit),
            // Inconsistent input (more clears than listings) is held, not trusted.
            (0, 3, default, HoldAndReprobe),
            (10, 4, relaxed, Commit),
            (10, 5, relaxed, Commit),
            (10, 6, relaxed, HoldAndReprobe),
            (6, 4, relaxed, Commit),
            (u64::MAX, u64::MAX, default, HoldAndReprobe),
            (u64::MAX, u64::MAX / 5, default, Commit),
        ];
        for (listed, clears, config, expected) in table {
            assert_eq!(
                mass_clear_decision(listed, clears, &config),
                expected,
                "{listed} {clears} {config:?}"
            );
        }
    }

    #[test]
    fn nxdomain_storm_is_held_and_discarded_when_the_zone_is_down() {
        // 8.8.8.8-style failure: all 40 listings of a zone suddenly look clean.
        assert_eq!(
            mass_clear_decision(40, 40, &MassClearConfig::default()),
            MassClearDecision::HoldAndReprobe
        );
        assert_eq!(
            resolve_held_clears(RblHealthStatus::Down),
            HeldClears::Discard
        );
        assert_eq!(
            resolve_held_clears(RblHealthStatus::Unknown),
            HeldClears::Discard
        );
        assert_eq!(resolve_held_clears(RblHealthStatus::Up), HeldClears::Commit);
    }
}
