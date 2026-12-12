//! Turning one DNS result into an [`Observation`].
//!
//! This is the part that must be right: an answer that is not a known return code is never
//! "not listed", otherwise a filtering resolver would make every address look clean.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::{
    health::RblHealthStatus,
    rbl::{RblDefinition, RefusalReason},
    state::ListingStatus,
};

/// The raw result of an A lookup, as reported by a [`Resolver`](crate::ports::Resolver).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum DnsOutcome {
    /// NOERROR with at least one A record.
    Answers {
        /// The A records of the answer.
        addresses: Vec<Ipv4Addr>,
    },
    /// NXDOMAIN: the name does not exist.
    NxDomain,
    /// NOERROR without A records.
    NoData,
    /// SERVFAIL from every nameserver tried.
    ServFail,
    /// REFUSED by the nameserver.
    Refused,
    /// No response within the query timeout.
    Timeout,
    /// Network failure, malformed response or any other rcode.
    Transport {
        /// Description of the failure.
        message: String,
    },
}

impl DnsOutcome {
    /// Convenience constructor for an answer.
    pub fn answers(addresses: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        Self::Answers {
            addresses: addresses.into_iter().collect(),
        }
    }

    /// Convenience constructor for a transport failure.
    pub fn transport(message: impl Into<String>) -> Self {
        Self::Transport {
            message: message.into(),
        }
    }

    /// Short label for metrics and logs.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Answers { .. } => "answers",
            Self::NxDomain => "nxdomain",
            Self::NoData => "nodata",
            Self::ServFail => "servfail",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Transport { .. } => "transport",
        }
    }
}

/// Why a lookup produced no usable observation. An error never changes listing state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservationError {
    /// An A record outside `127.0.0.0/8`: the resolver rewrites answers (NXDOMAIN hijacking,
    /// captive portal, filtering resolver).
    #[error("resolver returned non-DNSBL answers {answers:?} (hijacked or rewritten)")]
    Hijacked {
        /// All A records of the answer.
        answers: Vec<Ipv4Addr>,
    },
    /// The RBL answered with one of its error codes.
    #[error("RBL refused the query with {code}: {meaning}")]
    Refused {
        /// The error return code.
        code: Ipv4Addr,
        /// Machine-readable reason.
        reason: RefusalReason,
        /// Human-readable explanation from the zone definition.
        meaning: String,
    },
    /// Only return codes the zone definition does not know. Never treated as clean.
    #[error("RBL returned unrecognized codes {codes:?}")]
    UnknownCode {
        /// The unrecognized codes.
        codes: Vec<Ipv4Addr>,
    },
    /// SERVFAIL.
    #[error("DNS server failure (SERVFAIL)")]
    ServFail,
    /// The nameserver answered REFUSED.
    #[error("DNS query refused (REFUSED)")]
    ServerRefused,
    /// The query timed out.
    #[error("DNS query timed out")]
    Timeout,
    /// Network or protocol failure.
    #[error("DNS transport error: {message}")]
    Transport {
        /// Description of the failure.
        message: String,
    },
    /// The zone's health is not `up`, so its answer is not trusted.
    #[error("RBL is not healthy; answer ignored")]
    RblUnhealthy,
    /// The per-RBL circuit breaker is open; the lookup was skipped.
    #[error("RBL circuit breaker is open; lookup skipped")]
    CircuitOpen,
}

impl ObservationError {
    /// Short label for metrics (`blacklister_rbl_queries_total{result}`) and logs.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Hijacked { .. } => "hijacked",
            Self::Refused { .. } => "refused",
            Self::UnknownCode { .. } => "unknown_code",
            Self::ServFail => "servfail",
            Self::ServerRefused => "server_refused",
            Self::Timeout => "timeout",
            Self::Transport { .. } => "transport",
            Self::RblUnhealthy => "rbl_unhealthy",
            Self::CircuitOpen => "circuit_open",
        }
    }
}

/// Which DNS result led to a `not_listed` observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotListedReason {
    /// NXDOMAIN, the normal "not listed" answer.
    NxDomain,
    /// NOERROR without A records. Accepted, but an anomaly worth logging.
    NoData,
    /// Only codes the zone declares as non-listing answers (`ignored_codes`).
    IgnoredCodes,
}

/// The interpretation of one (IP, RBL) lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Observation {
    /// The address is listed.
    Listed {
        /// Recognized listing codes, sorted and deduplicated.
        codes: Vec<Ipv4Addr>,
        /// Other `127.0.0.0/8` codes in the same answer that the definition does not know.
        /// Kept for diagnostics and counted as a metric; not an error.
        #[serde(default)]
        unknown_extra_codes: Vec<Ipv4Addr>,
        /// TXT records, if they were fetched successfully. A failed TXT lookup leaves this
        /// `None` and never invalidates the listing.
        #[serde(default)]
        txt: Option<Vec<String>>,
    },
    /// The address is not listed.
    NotListed {
        /// Which DNS result said so.
        reason: NotListedReason,
    },
    /// The lookup failed or cannot be trusted.
    Error {
        /// Why.
        error: ObservationError,
    },
}

impl Observation {
    /// The listing status this observation is evidence for; `None` for errors.
    pub const fn status(&self) -> Option<ListingStatus> {
        match self {
            Self::Listed { .. } => Some(ListingStatus::Listed),
            Self::NotListed { .. } => Some(ListingStatus::NotListed),
            Self::Error { .. } => None,
        }
    }

    /// Whether this is an error observation.
    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Error { .. })
    }

    /// Attaches the result of the TXT lookup to a listing. `None` records a failed lookup;
    /// other observations are returned unchanged.
    #[must_use]
    pub fn with_txt(self, records: Option<Vec<String>>) -> Self {
        match self {
            Self::Listed {
                codes,
                unknown_extra_codes,
                ..
            } => Self::Listed {
                codes,
                unknown_extra_codes,
                txt: records,
            },
            other => other,
        }
    }

    const fn error(error: ObservationError) -> Self {
        Self::Error { error }
    }
}

/// Classifies a DNS result against a zone definition, ignoring zone health.
///
/// Rules, first match wins:
///
/// 1. any A record outside `127.0.0.0/8`: [`ObservationError::Hijacked`];
/// 2. any A record in `error_codes`: [`ObservationError::Refused`];
/// 3. any A record in `listed_codes` that is not ignored: [`Observation::Listed`], other
///    unrecognized codes kept in `unknown_extra_codes`, ignored codes dropped. An ignored
///    pattern beats a listed pattern that is broader or equally specific
///    ([`RblDefinition::is_ignored_code`]);
/// 4. only A records in `ignored_codes`: not listed;
/// 5. only unrecognized `127.0.0.0/8` records: [`ObservationError::UnknownCode`];
/// 6. NXDOMAIN: not listed;
/// 7. NODATA: not listed (flagged with [`NotListedReason::NoData`]);
/// 8. SERVFAIL, REFUSED, timeout, transport failure: the matching error.
///
/// ```
/// use std::net::Ipv4Addr;
/// use blacklister_core::domain::{DnsOutcome, Observation, classify_answer, spamhaus_zen};
///
/// let zen = spamhaus_zen(false).unwrap();
///
/// let listed = classify_answer(&zen, &DnsOutcome::answers([Ipv4Addr::new(127, 0, 0, 2)]));
/// assert!(matches!(listed, Observation::Listed { .. }));
///
/// // A public resolver gets 127.255.255.254 from Spamhaus: an error, never "clean".
/// let refused = classify_answer(&zen, &DnsOutcome::answers([Ipv4Addr::new(127, 255, 255, 254)]));
/// assert!(refused.is_error());
/// ```
pub fn classify_answer(rbl: &RblDefinition, outcome: &DnsOutcome) -> Observation {
    match outcome {
        DnsOutcome::Answers { addresses } if !addresses.is_empty() => {
            classify_addresses(rbl, addresses)
        }
        DnsOutcome::Answers { .. } | DnsOutcome::NoData => Observation::NotListed {
            reason: NotListedReason::NoData,
        },
        DnsOutcome::NxDomain => Observation::NotListed {
            reason: NotListedReason::NxDomain,
        },
        DnsOutcome::ServFail => Observation::error(ObservationError::ServFail),
        DnsOutcome::Refused => Observation::error(ObservationError::ServerRefused),
        DnsOutcome::Timeout => Observation::error(ObservationError::Timeout),
        DnsOutcome::Transport { message } => Observation::error(ObservationError::Transport {
            message: message.clone(),
        }),
    }
}

fn classify_addresses(rbl: &RblDefinition, addresses: &[Ipv4Addr]) -> Observation {
    let mut answers = addresses.to_vec();
    answers.sort_unstable();
    answers.dedup();

    // Rule 1: anything outside 127/8 means the resolver is rewriting answers.
    if answers.iter().any(|a| !a.is_loopback()) {
        return Observation::error(ObservationError::Hijacked { answers });
    }

    // Rule 2: an error code poisons the whole answer.
    if let Some((code, refusal)) = answers
        .iter()
        .find_map(|a| rbl.error_code(*a).map(|r| (*a, r)))
    {
        return Observation::error(ObservationError::Refused {
            code,
            reason: refusal.reason,
            meaning: refusal.meaning.clone(),
        });
    }

    let (codes, rest): (Vec<Ipv4Addr>, Vec<Ipv4Addr>) = answers
        .into_iter()
        .partition(|a| rbl.listed_code(*a).is_some());
    let unknown: Vec<Ipv4Addr> = rest
        .into_iter()
        .filter(|a| !rbl.is_ignored_code(*a))
        .collect();

    if !codes.is_empty() {
        // Rule 3.
        Observation::Listed {
            codes,
            unknown_extra_codes: unknown,
            txt: None,
        }
    } else if unknown.is_empty() {
        // Rule 4.
        Observation::NotListed {
            reason: NotListedReason::IgnoredCodes,
        }
    } else {
        // Rule 5.
        Observation::error(ObservationError::UnknownCode { codes: unknown })
    }
}

/// Classifies a DNS result and applies the zone's health as a gate.
///
/// A `not_listed` result is only trusted while the zone is [`RblHealthStatus::Up`]: a resolver
/// that answers NXDOMAIN for everything would otherwise clear every listing. A zone that is
/// [`RblHealthStatus::Down`] is not trusted for listings either (its results count as errors).
/// Lookup errors pass through unchanged.
///
/// ```
/// use blacklister_core::domain::{
///     DnsOutcome, Observation, ObservationError, RblHealthStatus, classify, spamhaus_zen,
/// };
///
/// let zen = spamhaus_zen(false).unwrap();
/// let up = classify(&zen, RblHealthStatus::Up, &DnsOutcome::NxDomain);
/// assert!(matches!(up, Observation::NotListed { .. }));
///
/// let down = classify(&zen, RblHealthStatus::Down, &DnsOutcome::NxDomain);
/// assert_eq!(down, Observation::Error { error: ObservationError::RblUnhealthy });
/// ```
pub fn classify(rbl: &RblDefinition, health: RblHealthStatus, outcome: &DnsOutcome) -> Observation {
    let observation = classify_answer(rbl, outcome);
    let trusted = match (&observation, health) {
        (Observation::Error { .. }, _)
        | (_, RblHealthStatus::Up)
        | (Observation::Listed { .. }, RblHealthStatus::Unknown) => true,
        (Observation::NotListed { .. }, RblHealthStatus::Unknown) | (_, RblHealthStatus::Down) => {
            false
        }
    };
    if trusted {
        observation
    } else {
        Observation::error(ObservationError::RblUnhealthy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        catalog::{CatalogOptions, builtin_catalog, spamhaus_zen},
        rbl::{CodePattern, ListedCode},
        severity::Severity,
    };

    fn lo(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, last)
    }

    fn err(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 255, 255, last)
    }

    fn answers<const N: usize>(addresses: [Ipv4Addr; N]) -> DnsOutcome {
        DnsOutcome::answers(addresses)
    }

    fn listed(codes: &[Ipv4Addr], unknown: &[Ipv4Addr]) -> Observation {
        Observation::Listed {
            codes: codes.to_vec(),
            unknown_extra_codes: unknown.to_vec(),
            txt: None,
        }
    }

    fn not_listed(reason: NotListedReason) -> Observation {
        Observation::NotListed { reason }
    }

    fn error(error: ObservationError) -> Observation {
        Observation::Error { error }
    }

    fn refused(code: Ipv4Addr, reason: RefusalReason) -> impl Fn(&Observation) -> bool {
        move |obs| {
            matches!(obs, Observation::Error { error: ObservationError::Refused { code: c, reason: r, .. } }
                if *c == code && *r == reason)
        }
    }

    /// A reputation-style zone: .10 listed, .20/.21 neutral/good, everything else unknown.
    fn reputation_zone() -> RblDefinition {
        let mut rbl =
            RblDefinition::simple("rep.example.org".parse().unwrap(), "rep", Severity::High);
        rbl.listed_codes.clear();
        rbl.listed_codes
            .insert(CodePattern::low(10), ListedCode::new("bad", Severity::High));
        rbl.ignored_codes.insert(CodePattern::low(20));
        rbl.ignored_codes.insert(CodePattern::low(21));
        rbl
    }

    /// Every row of the precedence table of `classify_answer`, in order.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one row per rule of the precedence table"
    )]
    fn precedence_table() {
        let zen = spamhaus_zen(false).unwrap();
        let rep = reputation_zone();
        let hijack = Ipv4Addr::new(203, 0, 113, 10);

        // (rule, zone, DNS result, expected)
        let table: Vec<(&str, &RblDefinition, DnsOutcome, Observation)> = vec![
            (
                "1 hijack alone",
                &zen,
                answers([hijack]),
                error(ObservationError::Hijacked {
                    answers: vec![hijack],
                }),
            ),
            (
                "1 hijack beats error code",
                &zen,
                answers([err(254), hijack]),
                error(ObservationError::Hijacked {
                    answers: vec![err(254), hijack],
                }),
            ),
            (
                "1 hijack beats listed code",
                &zen,
                answers([lo(2), hijack]),
                error(ObservationError::Hijacked {
                    answers: vec![lo(2), hijack],
                }),
            ),
            (
                "1 0.0.0.0 is a hijack",
                &zen,
                answers([Ipv4Addr::UNSPECIFIED]),
                error(ObservationError::Hijacked {
                    answers: vec![Ipv4Addr::UNSPECIFIED],
                }),
            ),
            ("3 listed", &zen, answers([lo(2)]), listed(&[lo(2)], &[])),
            (
                "3 listed, several codes sorted and deduplicated",
                &zen,
                answers([lo(10), lo(4), lo(2), lo(4)]),
                listed(&[lo(2), lo(4), lo(10)], &[]),
            ),
            (
                "3 listed with unknown extra code",
                &zen,
                answers([lo(99), lo(3)]),
                listed(&[lo(3)], &[lo(99)]),
            ),
            (
                "3 listed with ignored extra code (dropped)",
                &rep,
                answers([lo(20), lo(10)]),
                listed(&[lo(10)], &[]),
            ),
            (
                "3 listed with ignored and unknown extras",
                &rep,
                answers([lo(20), lo(10), lo(77)]),
                listed(&[lo(10)], &[lo(77)]),
            ),
            (
                "4 only ignored codes",
                &rep,
                answers([lo(20), lo(21)]),
                not_listed(NotListedReason::IgnoredCodes),
            ),
            (
                "5 only unknown codes",
                &zen,
                answers([lo(1)]),
                error(ObservationError::UnknownCode { codes: vec![lo(1)] }),
            ),
            (
                "5 unknown mixed with ignored is still unknown",
                &rep,
                answers([lo(20), lo(77)]),
                error(ObservationError::UnknownCode {
                    codes: vec![lo(77)],
                }),
            ),
            (
                "6 NXDOMAIN",
                &zen,
                DnsOutcome::NxDomain,
                not_listed(NotListedReason::NxDomain),
            ),
            (
                "7 NODATA",
                &zen,
                DnsOutcome::NoData,
                not_listed(NotListedReason::NoData),
            ),
            (
                "7 empty answer is NODATA",
                &zen,
                answers([]),
                not_listed(NotListedReason::NoData),
            ),
            (
                "8 SERVFAIL",
                &zen,
                DnsOutcome::ServFail,
                error(ObservationError::ServFail),
            ),
            (
                "8 REFUSED",
                &zen,
                DnsOutcome::Refused,
                error(ObservationError::ServerRefused),
            ),
            (
                "8 timeout",
                &zen,
                DnsOutcome::Timeout,
                error(ObservationError::Timeout),
            ),
            (
                "8 transport",
                &zen,
                DnsOutcome::transport("connection reset"),
                error(ObservationError::Transport {
                    message: "connection reset".into(),
                }),
            ),
        ];
        for (rule, rbl, outcome, expected) in table {
            assert_eq!(classify_answer(rbl, &outcome), expected, "rule {rule}");
        }

        // Rule 2 carries zone-specific data, so it is checked with predicates.
        let rule2: Vec<(&str, DnsOutcome, Ipv4Addr, RefusalReason)> = vec![
            (
                "error code alone",
                answers([err(254)]),
                err(254),
                RefusalReason::PublicResolver,
            ),
            (
                "error code beats listed code",
                answers([lo(2), err(255)]),
                err(255),
                RefusalReason::RateLimited,
            ),
            (
                "error code beats unknown code",
                answers([lo(1), err(252)]),
                err(252),
                RefusalReason::InvalidQuery,
            ),
            (
                "unmapped code in the error range",
                answers([err(7)]),
                err(7),
                RefusalReason::Other,
            ),
        ];
        for (rule, outcome, code, reason) in rule2 {
            let obs = classify_answer(&zen, &outcome);
            assert!(refused(code, reason)(&obs), "rule 2 {rule}: {obs:?}");
        }
    }

    #[test]
    fn every_spamhaus_code() {
        let zen = spamhaus_zen(false).unwrap();
        for last in [2, 3, 4, 5, 6, 7, 9, 10, 11, 30] {
            assert_eq!(
                classify_answer(&zen, &answers([lo(last)])),
                listed(&[lo(last)], &[]),
                ".{last}"
            );
        }
        for last in [1, 8, 12, 20, 31, 100, 255] {
            assert_eq!(
                classify_answer(&zen, &answers([lo(last)])),
                error(ObservationError::UnknownCode {
                    codes: vec![lo(last)]
                }),
                ".{last}"
            );
        }
        let reasons = [
            (250, RefusalReason::AccessDenied),
            (251, RefusalReason::AccessDenied),
            (252, RefusalReason::InvalidQuery),
            (253, RefusalReason::Other),
            (254, RefusalReason::PublicResolver),
            (255, RefusalReason::RateLimited),
        ];
        for (last, reason) in reasons {
            let obs = classify_answer(&zen, &answers([err(last)]));
            assert!(
                refused(err(last), reason)(&obs),
                "127.255.255.{last}: {obs:?}"
            );
        }
        // Typical real-world combination: SBL + XBL + PBL.
        assert_eq!(
            zen.severity_of(&[lo(2), lo(4), lo(10)]),
            Some(Severity::Critical)
        );
        assert_eq!(zen.severity_of(&[lo(10)]), Some(Severity::Info));
    }

    #[test]
    fn dronebl_testing_class_is_not_a_listing() {
        let catalog = builtin_catalog(&CatalogOptions::default()).unwrap();
        let dronebl = &catalog
            .iter()
            .find(|e| e.definition.zone.as_str() == "dnsbl.dronebl.org")
            .unwrap()
            .definition;
        // The testing class (the answer for the 127.0.0.2 test point) is an ignored code.
        assert_eq!(
            classify_answer(dronebl, &answers([lo(1)])),
            not_listed(NotListedReason::IgnoredCodes)
        );
        assert_eq!(
            classify_answer(dronebl, &answers([lo(8)])),
            listed(&[lo(8)], &[])
        );
        assert_eq!(
            classify_answer(dronebl, &answers([lo(1), lo(8)])),
            listed(&[lo(8)], &[])
        );
    }

    #[test]
    fn catch_all_zones_list_any_loopback_answer_except_errors() {
        let rbl = RblDefinition::simple("bl.example.org".parse().unwrap(), "x", Severity::Medium);
        assert_eq!(
            classify_answer(&rbl, &answers([lo(2)])),
            listed(&[lo(2)], &[])
        );
        assert_eq!(
            classify_answer(&rbl, &answers([Ipv4Addr::new(127, 9, 9, 9)])),
            listed(&[Ipv4Addr::new(127, 9, 9, 9)], &[])
        );
        assert!(refused(err(1), RefusalReason::Other)(&classify_answer(
            &rbl,
            &answers([err(1)])
        )));
    }

    #[test]
    fn ignored_code_beats_a_broader_listed_pattern() {
        // A catch-all zone (127.0.0.0/8 listed) whose .20 answer means "neutral".
        let mut rbl =
            RblDefinition::simple("rep.example.org".parse().unwrap(), "x", Severity::Medium);
        rbl.ignored_codes.insert(CodePattern::low(20));
        assert_eq!(rbl.validate(), Ok(()));

        assert_eq!(
            classify_answer(&rbl, &answers([lo(20)])),
            not_listed(NotListedReason::IgnoredCodes)
        );
        assert_eq!(
            classify_answer(&rbl, &answers([lo(20), lo(2)])),
            listed(&[lo(2)], &[]),
            "the ignored code is neither a listing code nor an unknown extra"
        );
        assert_eq!(rbl.severity_of(&[lo(20)]), None);
        assert_eq!(rbl.meanings_of(&[lo(20)]), Vec::<String>::new());
        // Hijack and error precedence is untouched.
        assert!(refused(err(1), RefusalReason::Other)(&classify_answer(
            &rbl,
            &answers([lo(20), err(1)])
        )));
        assert!(classify_answer(&rbl, &answers([lo(20), Ipv4Addr::new(10, 0, 0, 1)])).is_error());
    }

    #[test]
    fn health_gate() {
        use RblHealthStatus::{Down, Unknown, Up};
        let zen = spamhaus_zen(false).unwrap();
        let unhealthy = error(ObservationError::RblUnhealthy);
        let listed_answer = answers([lo(2)]);

        // (health, DNS result, expected)
        let table = [
            (
                Up,
                DnsOutcome::NxDomain,
                not_listed(NotListedReason::NxDomain),
            ),
            (Up, DnsOutcome::NoData, not_listed(NotListedReason::NoData)),
            (Up, listed_answer.clone(), listed(&[lo(2)], &[])),
            (Up, DnsOutcome::Timeout, error(ObservationError::Timeout)),
            (Unknown, DnsOutcome::NxDomain, unhealthy.clone()),
            (Unknown, DnsOutcome::NoData, unhealthy.clone()),
            (Unknown, listed_answer.clone(), listed(&[lo(2)], &[])),
            (
                Unknown,
                DnsOutcome::ServFail,
                error(ObservationError::ServFail),
            ),
            (Down, DnsOutcome::NxDomain, unhealthy.clone()),
            (Down, listed_answer, unhealthy),
            (Down, DnsOutcome::Timeout, error(ObservationError::Timeout)),
        ];
        for (health, outcome, expected) in table {
            assert_eq!(
                classify(&zen, health, &outcome),
                expected,
                "{health:?} {outcome:?}"
            );
        }
    }

    #[test]
    fn txt_failure_never_invalidates_a_listing() {
        let base = listed(&[lo(2)], &[]);
        assert_eq!(base.clone().with_txt(None), base);
        let with = base.with_txt(Some(vec!["https://check.spamhaus.org/".into()]));
        assert!(matches!(&with, Observation::Listed { txt: Some(t), .. } if t.len() == 1));
        assert_eq!(with.status(), Some(ListingStatus::Listed));

        let clean = not_listed(NotListedReason::NxDomain);
        assert_eq!(clean.clone().with_txt(Some(vec!["ignored".into()])), clean);
        assert_eq!(error(ObservationError::Timeout).status(), None);
    }

    #[test]
    fn serialized_shapes() {
        insta::assert_json_snapshot!(
            "observation_shapes",
            vec![
                listed(&[lo(2), lo(4)], &[lo(99)])
                    .with_txt(Some(vec!["see https://example.org".into()])),
                not_listed(NotListedReason::NoData),
                error(ObservationError::Refused {
                    code: err(254),
                    reason: RefusalReason::PublicResolver,
                    meaning: "public resolver".into(),
                }),
                error(ObservationError::Hijacked {
                    answers: vec![Ipv4Addr::new(203, 0, 113, 10)]
                }),
                error(ObservationError::CircuitOpen),
            ]
        );
        insta::assert_json_snapshot!(
            "dns_outcome_shapes",
            vec![
                answers([lo(2)]),
                DnsOutcome::NxDomain,
                DnsOutcome::NoData,
                DnsOutcome::ServFail,
                DnsOutcome::Refused,
                DnsOutcome::Timeout,
                DnsOutcome::transport("boom"),
            ]
        );
    }
}
