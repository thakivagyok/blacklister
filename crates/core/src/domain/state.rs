//! The per (IP, RBL) listing state machine with asymmetric flap damping.

use std::{net::Ipv4Addr, num::NonZeroU8, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::{event::EventType, observation::Observation, rbl::RblDefinition, severity::Severity};

/// Delay before a pending change is re-checked, instead of waiting for the next scan.
pub const DEFAULT_RECHECK_DELAY: Duration = Duration::from_mins(1);

/// Listing state of one (IP, RBL) pair, and the derived overall state of an IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingStatus {
    /// Never observed successfully.
    #[default]
    Unknown,
    /// Listed.
    Listed,
    /// Not listed.
    NotListed,
}

impl ListingStatus {
    /// The lowercase name used in JSON and the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Listed => "listed",
            Self::NotListed => "not_listed",
        }
    }
}

/// A state change that has been observed but not yet confirmed often enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    /// The status the pair is moving towards.
    pub status: ListingStatus,
    /// Consecutive observations of `status` so far.
    pub count: u8,
    /// When the first of those observations was made. The pending change expires
    /// [`DampingConfig::pending_ttl`] after this.
    pub since: Timestamp,
}

/// The part of a listing row the state machine owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PairState {
    /// Confirmed status.
    pub status: ListingStatus,
    /// When `status` was entered; `None` while unknown.
    pub since: Option<Timestamp>,
    /// Unconfirmed change, if any.
    pub pending: Option<PendingChange>,
    /// Errors since the last successful observation.
    pub consecutive_errors: u32,
}

/// Damping parameters for one RBL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DampingConfig {
    /// Consecutive `listed` observations needed to become listed (default 1: a missed listing
    /// is worse than a noisy one).
    pub confirm_listed: NonZeroU8,
    /// Consecutive `not_listed` observations needed to clear a listing (default 2).
    pub confirm_cleared: NonZeroU8,
    /// How long a pending change stays valid: twice the scan interval, so stale evidence
    /// cannot combine with a new transient answer.
    pub pending_ttl: Duration,
    /// Delay of the targeted re-check requested while a change is pending.
    pub recheck_delay: Duration,
}

impl DampingConfig {
    /// The damping parameters of `rbl` for a deployment scanning every `scan_interval`.
    pub fn for_rbl(rbl: &RblDefinition, scan_interval: Duration) -> Self {
        Self {
            confirm_listed: rbl.confirm_listed,
            confirm_cleared: rbl.confirm_cleared,
            pending_ttl: scan_interval.saturating_mul(2),
            recheck_delay: DEFAULT_RECHECK_DELAY,
        }
    }
}

/// A confirmed state change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    /// Status before.
    pub from: ListingStatus,
    /// Status after.
    pub to: ListingStatus,
    /// When the change was confirmed.
    pub at: Timestamp,
}

impl Transition {
    /// The event this transition is recorded as.
    ///
    /// Becoming listed is always an event, including the first observation of a new pair
    /// (`unknown -> listed`): a newly added target that is already listed must be reported.
    /// `listed -> not_listed` is a clearing. The first clean observation
    /// (`unknown -> not_listed`) is not an event; it would only produce one row per pair on
    /// every baseline.
    ///
    /// Whether an event also *notifies* is decided by the scan (`notify = false` for baseline
    /// and import runs), not here.
    pub const fn event_type(&self) -> Option<EventType> {
        match (self.from, self.to) {
            (_, ListingStatus::Listed) => Some(EventType::ListingListed),
            (ListingStatus::Listed, ListingStatus::NotListed) => Some(EventType::ListingCleared),
            _ => None,
        }
    }
}

/// Request to look at one pair again soon, because a change is pending confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImmediateRecheck {
    /// How long to wait before the re-check (about 60 s).
    pub after: Duration,
}

/// The result of feeding one observation to the state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The new state to persist.
    pub state: PairState,
    /// The confirmed change, if this observation completed one.
    pub transition: Option<Transition>,
    /// Set when a change is pending and should be confirmed by a targeted re-check.
    pub recheck: Option<ImmediateRecheck>,
}

/// Advances the state of one (IP, RBL) pair by one observation.
///
/// Rules (plan section 3.3):
///
/// - An error never changes `status`. It increments `consecutive_errors` and neither advances
///   nor resets a pending change.
/// - An observation equal to the current status discards any pending change.
/// - A differing observation counts towards `confirm_listed` or `confirm_cleared`. When the
///   count is reached the pair transitions; until then the change is pending and a re-check
///   is requested.
/// - Leaving `unknown` for `not_listed` needs no confirmation (there is no listing to
///   protect); leaving it for `listed` uses `confirm_listed` like any other listing.
/// - A pending change older than `pending_ttl` is dropped before the observation is applied.
///
/// ```
/// use std::time::Duration;
/// use blacklister_core::domain::{
///     DampingConfig, DnsOutcome, ListingStatus, PairState, classify_answer, spamhaus_zen, step,
/// };
/// use jiff::Timestamp;
///
/// let zen = spamhaus_zen(None).unwrap();
/// let config = DampingConfig::for_rbl(&zen, Duration::from_hours(1));
/// let listed = classify_answer(&zen, &DnsOutcome::answers(["127.0.0.2".parse().unwrap()]));
/// let clean = classify_answer(&zen, &DnsOutcome::NxDomain);
/// let t0 = Timestamp::UNIX_EPOCH;
///
/// // First observation: listed immediately, and reported.
/// let first = step(&PairState::default(), &listed, &config, t0);
/// assert_eq!(first.state.status, ListingStatus::Listed);
/// assert!(first.transition.is_some());
///
/// // One clean answer is not enough to clear; a re-check is requested.
/// let second = step(&first.state, &clean, &config, t0);
/// assert_eq!(second.state.status, ListingStatus::Listed);
/// assert!(second.transition.is_none() && second.recheck.is_some());
///
/// // The second consecutive clean answer clears the listing.
/// let third = step(&second.state, &clean, &config, t0);
/// assert_eq!(third.state.status, ListingStatus::NotListed);
/// ```
pub fn step(
    state: &PairState,
    observation: &Observation,
    config: &DampingConfig,
    now: Timestamp,
) -> Step {
    let mut next = *state;

    // Old evidence must not combine with a new answer.
    if let Some(pending) = next.pending
        && let Ok(deadline) = pending.since.checked_add(config.pending_ttl)
        && now > deadline
    {
        next.pending = None;
    }

    let Some(observed) = observation.status() else {
        next.consecutive_errors = next.consecutive_errors.saturating_add(1);
        return Step {
            state: next,
            transition: None,
            recheck: None,
        };
    };
    next.consecutive_errors = 0;

    if observed == next.status {
        next.pending = None;
        return Step {
            state: next,
            transition: None,
            recheck: None,
        };
    }

    let required = match (next.status, observed) {
        (_, ListingStatus::Listed) => config.confirm_listed.get(),
        (ListingStatus::Unknown, _) => 1,
        _ => config.confirm_cleared.get(),
    };
    let (count, since) = match next.pending {
        Some(pending) if pending.status == observed => {
            (pending.count.saturating_add(1), pending.since)
        }
        _ => (1, now),
    };

    if count >= required {
        let transition = Transition {
            from: next.status,
            to: observed,
            at: now,
        };
        next.status = observed;
        next.since = Some(now);
        next.pending = None;
        Step {
            state: next,
            transition: Some(transition),
            recheck: None,
        }
    } else {
        next.pending = Some(PendingChange {
            status: observed,
            count,
            since,
        });
        Step {
            state: next,
            transition: None,
            recheck: Some(ImmediateRecheck {
                after: config.recheck_delay,
            }),
        }
    }
}

/// A confirmed listing as far as change detection is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListingDetail<'a> {
    /// The recognized return codes; `None` when unknown (the last successful answer of a
    /// listed pair can be a clean answer that did not clear it yet).
    pub codes: Option<&'a [Ipv4Addr]>,
    /// The severity of the listing.
    pub severity: Option<Severity>,
}

/// Whether a listing that stays listed changed enough to be reported as `listing.changed`.
///
/// Reported: the set of return codes changed (also when it shrank, for example SBL dropped
/// while PBL stays), or the severity rose (an unknown severity counts as lowest). Not
/// reported: identical codes (TXT or unknown extra codes changing alone is noise), and a
/// severity that fell without a code change (a catalog edit, not a change of the listing).
/// When the previous codes are unknown only a rise in severity counts.
///
/// Changes are not damped: a new code is as urgent as a new listing (`confirm_listed`
/// defaults to 1), and a shrinking code set is still a listing.
///
/// ```
/// use std::net::Ipv4Addr;
/// use blacklister_core::domain::{ListingDetail, Severity, listing_changed};
///
/// let pbl = [Ipv4Addr::new(127, 0, 0, 10)];
/// let sbl_pbl = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 10)];
/// let before = ListingDetail { codes: Some(&pbl), severity: Some(Severity::Info) };
/// let after = ListingDetail { codes: Some(&sbl_pbl), severity: Some(Severity::Critical) };
/// assert!(listing_changed(&before, &after));
/// assert!(!listing_changed(&before, &before));
/// ```
pub fn listing_changed(previous: &ListingDetail<'_>, current: &ListingDetail<'_>) -> bool {
    let severity_rose = current.severity > previous.severity;
    let codes_changed = match (previous.codes, current.codes) {
        (Some(before), Some(after)) => code_set(before) != code_set(after),
        _ => false,
    };
    severity_rose || codes_changed
}

fn code_set(codes: &[Ipv4Addr]) -> std::collections::BTreeSet<Ipv4Addr> {
    codes.iter().copied().collect()
}

/// Derives the overall status of an IP from its per-RBL states: `listed` if any RBL lists it,
/// otherwise `not_listed` if at least one RBL has a confirmed clean result, otherwise
/// `unknown`. The overall status is never stored.
///
/// ```
/// use blacklister_core::domain::{ListingStatus, overall_status};
///
/// let statuses = [ListingStatus::NotListed, ListingStatus::Listed, ListingStatus::Unknown];
/// assert_eq!(overall_status(statuses), ListingStatus::Listed);
/// assert_eq!(overall_status([]), ListingStatus::Unknown);
/// ```
pub fn overall_status(statuses: impl IntoIterator<Item = ListingStatus>) -> ListingStatus {
    let mut overall = ListingStatus::Unknown;
    for status in statuses {
        match status {
            ListingStatus::Listed => return ListingStatus::Listed,
            ListingStatus::NotListed => overall = ListingStatus::NotListed,
            ListingStatus::Unknown => {}
        }
    }
    overall
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::domain::observation::{NotListedReason, ObservationError};

    const HOUR: Duration = Duration::from_hours(1);

    fn at(minutes: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + minutes * 60).unwrap()
    }

    fn config(confirm_listed: u8, confirm_cleared: u8) -> DampingConfig {
        DampingConfig {
            confirm_listed: NonZeroU8::new(confirm_listed).unwrap(),
            confirm_cleared: NonZeroU8::new(confirm_cleared).unwrap(),
            pending_ttl: HOUR * 2,
            recheck_delay: DEFAULT_RECHECK_DELAY,
        }
    }

    fn listed() -> Observation {
        Observation::Listed {
            codes: vec![Ipv4Addr::new(127, 0, 0, 2)],
            unknown_extra_codes: vec![],
            txt: None,
        }
    }

    fn clean() -> Observation {
        Observation::NotListed {
            reason: NotListedReason::NxDomain,
        }
    }

    fn error() -> Observation {
        Observation::Error {
            error: ObservationError::Timeout,
        }
    }

    fn state(status: ListingStatus) -> PairState {
        PairState {
            status,
            since: (status != ListingStatus::Unknown).then(|| at(0)),
            ..PairState::default()
        }
    }

    /// Runs a sequence of `(minute, observation)` and returns the final state and all
    /// transitions.
    fn run(
        start: PairState,
        config: &DampingConfig,
        seq: &[(i64, Observation)],
    ) -> (PairState, Vec<Transition>) {
        let mut current = start;
        let mut transitions = Vec::new();
        for (minute, observation) in seq {
            let result = step(&current, observation, config, at(*minute));
            current = result.state;
            transitions.extend(result.transition);
        }
        (current, transitions)
    }

    #[test]
    fn first_listed_observation_transitions_and_is_an_event() {
        let result = step(&PairState::default(), &listed(), &config(1, 2), at(5));
        assert_eq!(
            result.state,
            PairState {
                status: ListingStatus::Listed,
                since: Some(at(5)),
                pending: None,
                consecutive_errors: 0
            }
        );
        let transition = result.transition.unwrap();
        assert_eq!(
            (transition.from, transition.to, transition.at),
            (ListingStatus::Unknown, ListingStatus::Listed, at(5))
        );
        assert_eq!(transition.event_type(), Some(EventType::ListingListed));
        assert_eq!(result.recheck, None);
    }

    #[test]
    fn first_clean_observation_transitions_without_confirmation_or_event() {
        // Even with confirm_cleared = 3 there is no listing to protect.
        let result = step(&PairState::default(), &clean(), &config(1, 3), at(5));
        assert_eq!(result.state.status, ListingStatus::NotListed);
        assert_eq!(result.state.since, Some(at(5)));
        assert_eq!(result.transition.unwrap().event_type(), None);
        assert_eq!(result.recheck, None);
    }

    #[test]
    fn first_listing_honours_confirm_listed() {
        let cfg = config(2, 2);
        let first = step(&PairState::default(), &listed(), &cfg, at(0));
        assert_eq!(first.state.status, ListingStatus::Unknown);
        assert_eq!(
            first.state.pending,
            Some(PendingChange {
                status: ListingStatus::Listed,
                count: 1,
                since: at(0)
            })
        );
        assert_eq!(
            first.recheck,
            Some(ImmediateRecheck {
                after: DEFAULT_RECHECK_DELAY
            })
        );
        let second = step(&first.state, &listed(), &cfg, at(1));
        assert_eq!(second.state.status, ListingStatus::Listed);
        assert_eq!(second.transition.unwrap().from, ListingStatus::Unknown);
    }

    #[test]
    fn clearing_needs_two_consecutive_clean_observations() {
        let cfg = config(1, 2);
        let first = step(&state(ListingStatus::Listed), &clean(), &cfg, at(10));
        assert_eq!(first.state.status, ListingStatus::Listed);
        assert_eq!(
            first.state.since,
            Some(at(0)),
            "since is untouched while pending"
        );
        assert_eq!(
            first.state.pending,
            Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 1,
                since: at(10)
            })
        );
        assert!(first.transition.is_none());
        assert_eq!(
            first.recheck,
            Some(ImmediateRecheck {
                after: Duration::from_secs(60)
            })
        );

        let second = step(&first.state, &clean(), &cfg, at(11));
        assert_eq!(
            second.state,
            PairState {
                status: ListingStatus::NotListed,
                since: Some(at(11)),
                pending: None,
                consecutive_errors: 0
            }
        );
        let transition = second.transition.unwrap();
        assert_eq!(transition.event_type(), Some(EventType::ListingCleared));
        assert_eq!(second.recheck, None);
    }

    #[test]
    fn relisting_is_immediate_with_default_damping() {
        let result = step(
            &state(ListingStatus::NotListed),
            &listed(),
            &config(1, 2),
            at(3),
        );
        assert_eq!(result.state.status, ListingStatus::Listed);
        assert_eq!(
            result.transition.unwrap().event_type(),
            Some(EventType::ListingListed)
        );
    }

    #[test]
    fn errors_never_change_state() {
        for status in [
            ListingStatus::Unknown,
            ListingStatus::Listed,
            ListingStatus::NotListed,
        ] {
            let start = state(status);
            let (end, transitions) = run(
                start,
                &config(1, 2),
                &[(1, error()), (2, error()), (3, error())],
            );
            assert_eq!(transitions, []);
            assert_eq!(
                end,
                PairState {
                    consecutive_errors: 3,
                    ..start
                },
                "{status:?}"
            );
        }
    }

    #[test]
    fn an_error_on_a_listed_pair_does_not_clear_or_keep_it_sticky() {
        // Legacy bug: an error kept listings sticky forever, or cleared them. Neither happens.
        let cfg = config(1, 2);
        let (end, transitions) = run(
            state(ListingStatus::Listed),
            &cfg,
            &[(1, error()), (2, clean()), (3, clean())],
        );
        assert_eq!(end.status, ListingStatus::NotListed);
        assert_eq!(transitions.len(), 1);
        assert_eq!(end.consecutive_errors, 0);
    }

    #[test]
    fn errors_neither_advance_nor_reset_a_pending_change() {
        let cfg = config(1, 3);
        let seq = [
            (1, clean()),
            (2, error()),
            (3, clean()),
            (4, error()),
            (5, error()),
        ];
        let (mid, transitions) = run(state(ListingStatus::Listed), &cfg, &seq);
        assert_eq!(transitions, []);
        assert_eq!(
            mid.pending,
            Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 2,
                since: at(1)
            })
        );
        assert_eq!(mid.consecutive_errors, 2);

        let done = step(&mid, &clean(), &cfg, at(6));
        assert_eq!(done.state.status, ListingStatus::NotListed);
        assert_eq!(done.state.consecutive_errors, 0);
    }

    #[test]
    fn contradicting_observation_resets_the_pending_change() {
        let cfg = config(1, 2);
        let seq = [(1, clean()), (2, listed()), (3, clean())];
        let (end, transitions) = run(state(ListingStatus::Listed), &cfg, &seq);
        assert_eq!(transitions, [], "flapping never accumulates");
        assert_eq!(end.status, ListingStatus::Listed);
        assert_eq!(
            end.pending,
            Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 1,
                since: at(3)
            })
        );
    }

    #[test]
    fn pending_change_expires_after_twice_the_scan_interval() {
        let cfg = config(1, 2);
        let first = step(&state(ListingStatus::Listed), &clean(), &cfg, at(0));

        // Exactly at the deadline the evidence still counts.
        let on_time = step(&first.state, &clean(), &cfg, at(120));
        assert_eq!(on_time.state.status, ListingStatus::NotListed);

        // After it, counting starts over.
        let late = step(&first.state, &clean(), &cfg, at(121));
        assert_eq!(late.state.status, ListingStatus::Listed);
        assert_eq!(
            late.state.pending,
            Some(PendingChange {
                status: ListingStatus::NotListed,
                count: 1,
                since: at(121)
            })
        );
        assert!(late.transition.is_none());
        assert!(late.recheck.is_some());

        // An error after the deadline drops the stale pending change but changes nothing else.
        let late_error = step(&first.state, &error(), &cfg, at(500));
        assert_eq!(late_error.state.pending, None);
        assert_eq!(late_error.state.status, ListingStatus::Listed);
        assert_eq!(late_error.state.consecutive_errors, 1);
    }

    #[test]
    fn same_status_observation_is_a_no_op() {
        for (status, observation) in [
            (ListingStatus::Listed, listed()),
            (ListingStatus::NotListed, clean()),
        ] {
            let mut start = state(status);
            start.consecutive_errors = 4;
            let result = step(&start, &observation, &config(1, 2), at(9));
            assert_eq!(
                result.state,
                PairState {
                    consecutive_errors: 0,
                    ..start
                }
            );
            assert_eq!((result.transition, result.recheck), (None, None));
        }
    }

    /// Every combination of status, pending change, observation and damping config, checked
    /// against the invariants of the machine.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one exhaustive loop with all invariants in view"
    )]
    fn exhaustive_invariants() {
        let statuses = [
            ListingStatus::Unknown,
            ListingStatus::Listed,
            ListingStatus::NotListed,
        ];
        let observations = [listed(), clean(), error()];
        let now = at(60);
        let mut cases = 0;

        for confirm_listed in 1..=3u8 {
            for confirm_cleared in 1..=3u8 {
                let cfg = config(confirm_listed, confirm_cleared);
                for status in statuses {
                    let mut pendings = vec![None];
                    for target in [ListingStatus::Listed, ListingStatus::NotListed] {
                        if target == status {
                            continue;
                        }
                        for count in 1..=2u8 {
                            for since in [at(59), at(-200)] {
                                pendings.push(Some(PendingChange {
                                    status: target,
                                    count,
                                    since,
                                }));
                            }
                        }
                    }
                    for pending in pendings {
                        for observation in &observations {
                            let start = PairState {
                                pending,
                                consecutive_errors: 2,
                                ..state(status)
                            };
                            let result = step(&start, observation, &cfg, now);
                            let end = result.state;
                            let context = format!("{cfg:?} {start:?} {observation:?}");
                            cases += 1;

                            assert_ne!(
                                (start.status != ListingStatus::Unknown, end.status),
                                (true, ListingStatus::Unknown),
                                "never back to unknown: {context}"
                            );
                            let expired = pending.is_some_and(|p| p.since == at(-200));

                            match observation.status() {
                                None => {
                                    assert_eq!(end.status, start.status, "{context}");
                                    assert_eq!(end.since, start.since, "{context}");
                                    assert_eq!(end.consecutive_errors, 3, "{context}");
                                    assert_eq!(
                                        end.pending,
                                        if expired { None } else { pending },
                                        "{context}"
                                    );
                                    assert_eq!(
                                        (result.transition, result.recheck),
                                        (None, None),
                                        "{context}"
                                    );
                                }
                                Some(observed) if observed == start.status => {
                                    assert_eq!(
                                        end,
                                        PairState {
                                            pending: None,
                                            consecutive_errors: 0,
                                            ..start
                                        },
                                        "{context}"
                                    );
                                    assert_eq!(
                                        (result.transition, result.recheck),
                                        (None, None),
                                        "{context}"
                                    );
                                }
                                Some(observed) => {
                                    assert_eq!(end.consecutive_errors, 0, "{context}");
                                    let carried = pending
                                        .filter(|p| !expired && p.status == observed)
                                        .map_or(0, |p| p.count);
                                    let required = match (start.status, observed) {
                                        (_, ListingStatus::Listed) => confirm_listed,
                                        (ListingStatus::Unknown, _) => 1,
                                        _ => confirm_cleared,
                                    };
                                    if carried + 1 >= required {
                                        let transition = result.transition.expect(&context);
                                        assert_eq!(
                                            (transition.from, transition.to, transition.at),
                                            (start.status, observed, now),
                                            "{context}"
                                        );
                                        assert_eq!(
                                            end,
                                            PairState {
                                                status: observed,
                                                since: Some(now),
                                                pending: None,
                                                consecutive_errors: 0
                                            },
                                            "{context}"
                                        );
                                        assert_eq!(result.recheck, None, "{context}");
                                    } else {
                                        assert_eq!(result.transition, None, "{context}");
                                        assert_eq!(end.status, start.status, "{context}");
                                        assert_eq!(end.since, start.since, "{context}");
                                        let p = end.pending.expect(&context);
                                        assert_eq!(
                                            (p.status, p.count),
                                            (observed, carried + 1),
                                            "{context}"
                                        );
                                        assert!(result.recheck.is_some(), "{context}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 9 * (5 + 5 + 9) * 3);
    }

    #[test]
    fn damping_config_is_derived_from_the_rbl() {
        let mut rbl = crate::domain::spamhaus_zen(None).unwrap();
        rbl.confirm_cleared = NonZeroU8::new(4).unwrap();
        let cfg = DampingConfig::for_rbl(&rbl, Duration::from_mins(30));
        assert_eq!(cfg.confirm_listed.get(), 1);
        assert_eq!(cfg.confirm_cleared.get(), 4);
        assert_eq!(cfg.pending_ttl, Duration::from_hours(1));
        assert_eq!(cfg.recheck_delay, Duration::from_secs(60));
    }

    #[test]
    fn overall_status_derivation() {
        use ListingStatus::{Listed, NotListed, Unknown};
        let cases: [(&[ListingStatus], ListingStatus); 7] = [
            (&[], Unknown),
            (&[Unknown], Unknown),
            (&[NotListed], NotListed),
            (&[Unknown, NotListed], NotListed),
            (&[Listed], Listed),
            (&[NotListed, Unknown, Listed], Listed),
            (&[Listed, NotListed], Listed),
        ];
        for (statuses, expected) in cases {
            assert_eq!(
                overall_status(statuses.iter().copied()),
                expected,
                "{statuses:?}"
            );
        }
    }

    #[test]
    fn listing_change_detection() {
        use Severity::{Critical, High, Info};
        const ONLY_PBL: &[Ipv4Addr] = &[Ipv4Addr::new(127, 0, 0, 10)];
        const WORSE: &[Ipv4Addr] = &[
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 4),
            Ipv4Addr::new(127, 0, 0, 10),
        ];
        const REORDERED: &[Ipv4Addr] = &[
            Ipv4Addr::new(127, 0, 0, 10),
            Ipv4Addr::new(127, 0, 0, 4),
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 2),
        ];

        let detail =
            |codes: Option<&'static [Ipv4Addr]>, severity| ListingDetail { codes, severity };

        // (previous, current, reported)
        let table = [
            // PBL (info) -> PBL + SBL + XBL (critical): the finding that motivated the event.
            (
                detail(Some(ONLY_PBL), Some(Info)),
                detail(Some(WORSE), Some(Critical)),
                true,
            ),
            // The code set shrinks back: reported too.
            (
                detail(Some(WORSE), Some(Critical)),
                detail(Some(ONLY_PBL), Some(Info)),
                true,
            ),
            // Same set, different order and duplicates: nothing.
            (
                detail(Some(WORSE), Some(Critical)),
                detail(Some(REORDERED), Some(Critical)),
                false,
            ),
            // Same codes, severity raised by a catalog edit: reported.
            (
                detail(Some(ONLY_PBL), Some(Info)),
                detail(Some(ONLY_PBL), Some(High)),
                true,
            ),
            // Same codes, severity lowered by a catalog edit: not a change of the listing.
            (
                detail(Some(ONLY_PBL), Some(High)),
                detail(Some(ONLY_PBL), Some(Info)),
                false,
            ),
            // Previous codes unknown: only a severity rise counts.
            (
                detail(None, Some(Info)),
                detail(Some(WORSE), Some(Critical)),
                true,
            ),
            (
                detail(None, Some(Critical)),
                detail(Some(ONLY_PBL), Some(Info)),
                false,
            ),
            (
                detail(None, Some(Info)),
                detail(Some(ONLY_PBL), Some(Info)),
                false,
            ),
            // Unknown severity counts as lowest.
            (
                detail(Some(ONLY_PBL), None),
                detail(Some(ONLY_PBL), Some(Info)),
                true,
            ),
        ];
        for (previous, current, reported) in table {
            assert_eq!(
                listing_changed(&previous, &current),
                reported,
                "{previous:?} -> {current:?}"
            );
        }
    }
}
