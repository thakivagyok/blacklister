//! RBL health evaluation from test-point probes (RFC 5782 section 5).
//!
//! A healthy zone lists `127.0.0.2`, does not list `127.0.0.1` and does not list a random
//! documentation address. A resolver that silently filters a zone (the legacy 8.8.8.8 and
//! Spamhaus problem) fails the first check; a wildcarding zone or resolver fails the others.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::{
    cidr::IpFamily,
    observation::{DnsOutcome, Observation, ObservationError, classify_answer},
    rbl::RblDefinition,
};

/// IPv4 test point that every zone must list.
pub const POSITIVE_TEST_V4: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
/// IPv4 test point that no zone may list.
pub const NEGATIVE_TEST_V4: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// IPv6 test point that every IPv6 zone must list (`::ffff:7f00:2`).
pub const POSITIVE_TEST_V6: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 2);
/// IPv6 test point that no IPv6 zone may list (`::ffff:7f00:1`).
pub const NEGATIVE_TEST_V6: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1);

/// Whether a zone can currently be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RblHealthStatus {
    /// Not probed yet.
    #[default]
    Unknown,
    /// All probes passed.
    Up,
    /// At least one probe failed; results of the zone count as errors.
    Down,
}

impl RblHealthStatus {
    /// The lowercase name used in JSON and the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

/// The role of a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// `127.0.0.2` must be listed.
    PositiveV4,
    /// `127.0.0.1` must not be listed.
    NegativeV4,
    /// `::ffff:7f00:2` must be listed.
    PositiveV6,
    /// `::ffff:7f00:1` must not be listed.
    NegativeV6,
    /// A random documentation address must not be listed (wildcard detection).
    Wildcard,
}

impl ProbeKind {
    /// Whether the probed address is expected to be listed.
    pub const fn expects_listing(self) -> bool {
        matches!(self, Self::PositiveV4 | Self::PositiveV6)
    }
}

/// One address to query for a health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Probe {
    /// What the probe checks.
    pub kind: ProbeKind,
    /// The address to look up in the zone.
    pub ip: IpAddr,
}

/// A probe together with what the resolver returned for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// The probe that was sent.
    pub probe: Probe,
    /// The DNS result.
    pub outcome: DnsOutcome,
}

/// Why a probe failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "failure", rename_all = "snake_case")]
pub enum ProbeFailure {
    /// The positive test point is not listed: the resolver filters the zone or the zone is
    /// dead.
    #[error("test point is not listed")]
    TestPointNotListed,
    /// An address that must be clean is listed: wildcarding zone or resolver.
    #[error("address that must not be listed returned {codes:?}")]
    UnexpectedListing {
        /// The codes returned.
        codes: Vec<Ipv4Addr>,
    },
    /// The lookup itself failed.
    #[error("{error}")]
    Lookup {
        /// The underlying error.
        error: ObservationError,
    },
}

/// A failed probe within a [`HealthReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedProbe {
    /// The probe that failed.
    pub probe: Probe,
    /// Why it failed.
    #[serde(flatten)]
    pub failure: ProbeFailure,
}

/// The outcome of a health check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// The resulting health.
    pub status: RblHealthStatus,
    /// Probes that failed; empty when the zone is up.
    pub failures: Vec<FailedProbe>,
}

impl HealthReport {
    /// One-line description of the failures for events and notifications; `None` when up.
    pub fn reason(&self) -> Option<String> {
        if self.failures.is_empty() {
            return None;
        }
        let parts: Vec<String> = self
            .failures
            .iter()
            .map(|failed| {
                format!(
                    "{} ({:?}): {}",
                    failed.probe.ip, failed.probe.kind, failed.failure
                )
            })
            .collect();
        Some(parts.join("; "))
    }
}

/// Picks the wildcard probe address from documentation space using a caller-supplied random
/// value: TEST-NET-1/2/3 for IPv4 zones, `2001:db8::/32` for IPv6-only zones.
pub fn wildcard_probe_address(family: IpFamily, random: u32) -> IpAddr {
    match family {
        IpFamily::V4 => {
            let [a, b, c] = match random % 3 {
                0 => [192, 0, 2],
                1 => [198, 51, 100],
                _ => [203, 0, 113],
            };
            // Hosts 1..=254; `random >> 8` keeps the host independent of the network choice.
            let host = u8::try_from((random >> 8) % 254 + 1).unwrap_or(1);
            IpAddr::V4(Ipv4Addr::new(a, b, c, host))
        }
        IpFamily::V6 => {
            let [hi, lo] = [(random >> 16) & 0xffff, random & 0xffff]
                .map(|part| u16::try_from(part).unwrap_or(u16::MAX));
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, hi, lo.max(1)))
        }
    }
}

/// The probes to send for a zone, honouring its families and health overrides.
///
/// ```
/// use blacklister_core::domain::{ProbeKind, probe_plan, spamhaus_zen};
///
/// // ZEN lists documentation space (PBL), so the catalog skips its wildcard probe.
/// let kinds: Vec<_> = probe_plan(&spamhaus_zen(None).unwrap(), 7).iter().map(|p| p.kind).collect();
/// assert_eq!(kinds, [
///     ProbeKind::PositiveV4, ProbeKind::NegativeV4,
///     ProbeKind::PositiveV6, ProbeKind::NegativeV6,
/// ]);
/// ```
pub fn probe_plan(rbl: &RblDefinition, random: u32) -> Vec<Probe> {
    let overrides = &rbl.health_overrides;
    let mut probes = Vec::with_capacity(5);
    let mut push = |skip: bool, kind: ProbeKind, ip: IpAddr| {
        if !skip {
            probes.push(Probe { kind, ip });
        }
    };

    if rbl.families.ipv4 {
        push(
            overrides.skip_positive,
            ProbeKind::PositiveV4,
            IpAddr::V4(POSITIVE_TEST_V4),
        );
        push(
            overrides.skip_negative,
            ProbeKind::NegativeV4,
            IpAddr::V4(NEGATIVE_TEST_V4),
        );
    }
    let wildcard_family = if rbl.families.ipv4 {
        IpFamily::V4
    } else {
        IpFamily::V6
    };
    push(
        overrides.skip_wildcard || !(rbl.families.ipv4 || rbl.families.ipv6),
        ProbeKind::Wildcard,
        wildcard_probe_address(wildcard_family, random),
    );
    if rbl.families.ipv6 && !overrides.skip_ipv6 {
        push(
            overrides.skip_positive,
            ProbeKind::PositiveV6,
            IpAddr::V6(POSITIVE_TEST_V6),
        );
        push(
            overrides.skip_negative,
            ProbeKind::NegativeV6,
            IpAddr::V6(NEGATIVE_TEST_V6),
        );
    }
    probes
}

/// Judges one probe result.
pub fn evaluate_probe(
    rbl: &RblDefinition,
    kind: ProbeKind,
    outcome: &DnsOutcome,
) -> Result<(), ProbeFailure> {
    if kind.expects_listing() {
        // Zone quirks first: DroneBL answers 127.0.0.1, which is not one of its listing codes.
        if let DnsOutcome::Answers { addresses } = outcome
            && !addresses.is_empty()
            && addresses.iter().all(|a| {
                rbl.health_overrides
                    .extra_positive_codes
                    .iter()
                    .any(|p| p.matches(*a))
                    || rbl.listed_code(*a).is_some()
            })
        {
            return Ok(());
        }
        match classify_answer(rbl, outcome) {
            Observation::Listed { .. } => Ok(()),
            Observation::NotListed { .. } => Err(ProbeFailure::TestPointNotListed),
            Observation::Error { error } => Err(ProbeFailure::Lookup { error }),
        }
    } else {
        match classify_answer(rbl, outcome) {
            Observation::NotListed { .. } => Ok(()),
            Observation::Listed { codes, .. } => Err(ProbeFailure::UnexpectedListing { codes }),
            Observation::Error { error } => Err(ProbeFailure::Lookup { error }),
        }
    }
}

/// Derives a zone's health from the results of its [`probe_plan`].
///
/// The zone is `up` only if every probe passed. With no results it is `up` if the zone has no
/// probes at all (everything skipped by overrides) and `unknown` otherwise.
///
/// ```
/// use blacklister_core::domain::{
///     DnsOutcome, ProbeResult, RblHealthStatus, evaluate_health, probe_plan, spamhaus_zen,
/// };
///
/// // A resolver that answers NXDOMAIN for everything (8.8.8.8 with Spamhaus).
/// let zen = spamhaus_zen(None).unwrap();
/// let results: Vec<_> = probe_plan(&zen, 1)
///     .into_iter()
///     .map(|probe| ProbeResult { probe, outcome: DnsOutcome::NxDomain })
///     .collect();
/// assert_eq!(evaluate_health(&zen, &results).status, RblHealthStatus::Down);
/// ```
pub fn evaluate_health(rbl: &RblDefinition, results: &[ProbeResult]) -> HealthReport {
    if results.is_empty() {
        let status = if probe_plan(rbl, 0).is_empty() {
            RblHealthStatus::Up
        } else {
            RblHealthStatus::Unknown
        };
        return HealthReport {
            status,
            failures: Vec::new(),
        };
    }
    let failures: Vec<FailedProbe> = results
        .iter()
        .filter_map(|result| {
            evaluate_probe(rbl, result.probe.kind, &result.outcome)
                .err()
                .map(|failure| FailedProbe {
                    probe: result.probe,
                    failure,
                })
        })
        .collect();
    let status = if failures.is_empty() {
        RblHealthStatus::Up
    } else {
        RblHealthStatus::Down
    };
    HealthReport { status, failures }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::domain::{
        addr::{AddressScope, address_scope},
        catalog::{CatalogOptions, builtin_catalog, spamhaus_zen},
        rbl::{CodePattern, Families},
        severity::Severity,
    };

    fn lo(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, last)
    }

    /// Answers each probe the way a healthy zone would.
    fn healthy(rbl: &RblDefinition, positive: Ipv4Addr) -> Vec<ProbeResult> {
        probe_plan(rbl, 42)
            .into_iter()
            .map(|probe| ProbeResult {
                probe,
                outcome: if probe.kind.expects_listing() {
                    DnsOutcome::answers([positive])
                } else {
                    DnsOutcome::NxDomain
                },
            })
            .collect()
    }

    fn with_outcome(
        mut results: Vec<ProbeResult>,
        kind: ProbeKind,
        outcome: DnsOutcome,
    ) -> Vec<ProbeResult> {
        results
            .iter_mut()
            .find(|r| r.probe.kind == kind)
            .unwrap()
            .outcome = outcome;
        results
    }

    /// A dual-stack zone without overrides, so every probe kind is planned.
    fn generic() -> RblDefinition {
        let mut rbl =
            RblDefinition::simple("bl.example.org".parse().unwrap(), "Example", Severity::High);
        rbl.families = Families::BOTH;
        rbl
    }

    fn dronebl() -> RblDefinition {
        builtin_catalog(&CatalogOptions::default())
            .unwrap()
            .into_iter()
            .find(|e| e.definition.zone.as_str() == "dnsbl.dronebl.org")
            .unwrap()
            .definition
    }

    #[test]
    fn plan_follows_families_and_overrides() {
        use ProbeKind::{NegativeV4, NegativeV6, PositiveV4, PositiveV6, Wildcard};

        let kinds = |rbl: &RblDefinition| {
            probe_plan(rbl, 3)
                .iter()
                .map(|p| p.kind)
                .collect::<Vec<_>>()
        };

        let mut rbl = RblDefinition::simple("bl.example.org".parse().unwrap(), "x", Severity::Low);
        assert_eq!(kinds(&rbl), [PositiveV4, NegativeV4, Wildcard]);

        rbl.families = Families::BOTH;
        assert_eq!(
            kinds(&rbl),
            [PositiveV4, NegativeV4, Wildcard, PositiveV6, NegativeV6]
        );
        let plan = probe_plan(&rbl, 3);
        assert_eq!(plan[0].ip, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(plan[1].ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(plan[3].ip, "::ffff:7f00:2".parse::<IpAddr>().unwrap());
        assert_eq!(plan[4].ip, "::ffff:7f00:1".parse::<IpAddr>().unwrap());

        rbl.families = Families::V6;
        assert_eq!(kinds(&rbl), [Wildcard, PositiveV6, NegativeV6]);
        assert!(probe_plan(&rbl, 3)[0].ip.is_ipv6());

        rbl.families = Families::BOTH;
        rbl.health_overrides.skip_ipv6 = true;
        rbl.health_overrides.skip_negative = true;
        assert_eq!(kinds(&rbl), [PositiveV4, Wildcard]);

        rbl.health_overrides.skip_positive = true;
        rbl.health_overrides.skip_wildcard = true;
        assert_eq!(kinds(&rbl), []);
        assert_eq!(evaluate_health(&rbl, &[]).status, RblHealthStatus::Up);
    }

    #[test]
    fn wildcard_addresses_are_documentation_space() {
        for random in [0, 1, 2, 3, 0xff, 0x100, 0xfe00, 0xffff_ffff, 123_456_789] {
            for family in [IpFamily::V4, IpFamily::V6] {
                let ip = wildcard_probe_address(family, random);
                assert_eq!(IpFamily::of(ip), family);
                assert_eq!(address_scope(ip), AddressScope::Documentation, "{ip}");
            }
        }
        assert_ne!(
            wildcard_probe_address(IpFamily::V4, 0x0100),
            wildcard_probe_address(IpFamily::V4, 0x0200)
        );
    }

    #[test]
    fn healthy_zone_is_up() {
        let zen = spamhaus_zen(None).unwrap();
        let report = evaluate_health(&zen, &healthy(&zen, lo(2)));
        assert_eq!(
            report,
            HealthReport {
                status: RblHealthStatus::Up,
                failures: vec![]
            }
        );
        assert_eq!(report.reason(), None);
    }

    #[test]
    fn no_results_means_unknown() {
        let zen = spamhaus_zen(None).unwrap();
        assert_eq!(evaluate_health(&zen, &[]).status, RblHealthStatus::Unknown);
    }

    #[test]
    fn filtered_resolver_is_down() {
        // 8.8.8.8 answers NXDOMAIN for every Spamhaus name, including the test point.
        let zen = spamhaus_zen(None).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::PositiveV4,
            DnsOutcome::NxDomain,
        );
        let report = evaluate_health(&zen, &results);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].failure, ProbeFailure::TestPointNotListed);
        assert!(report.reason().unwrap().contains("127.0.0.2"));
    }

    #[test]
    fn refusal_codes_mark_the_zone_down() {
        // Spamhaus answers .254 to public resolvers and .255 when rate limiting.
        let zen = spamhaus_zen(None).unwrap();
        for last in [254, 255] {
            let refused = DnsOutcome::answers([Ipv4Addr::new(127, 255, 255, last)]);
            let results = with_outcome(healthy(&zen, lo(2)), ProbeKind::PositiveV4, refused);
            let report = evaluate_health(&zen, &results);
            assert_eq!(report.status, RblHealthStatus::Down);
            assert_matches!(
                &report.failures[0].failure,
                ProbeFailure::Lookup {
                    error: ObservationError::Refused { .. }
                }
            );
        }
    }

    #[test]
    fn wildcarding_is_detected() {
        let zone = generic();
        for kind in [
            ProbeKind::NegativeV4,
            ProbeKind::Wildcard,
            ProbeKind::NegativeV6,
        ] {
            let results = with_outcome(healthy(&zone, lo(2)), kind, DnsOutcome::answers([lo(2)]));
            let report = evaluate_health(&zone, &results);
            assert_eq!(report.status, RblHealthStatus::Down, "{kind:?}");
            assert_eq!(
                report.failures[0].failure,
                ProbeFailure::UnexpectedListing { codes: vec![lo(2)] }
            );
        }
        // A hijacking resolver answers with its own address for nonexistent names.
        let hijacked = DnsOutcome::answers([Ipv4Addr::new(198, 51, 100, 1)]);
        let report = evaluate_health(
            &zone,
            &with_outcome(healthy(&zone, lo(2)), ProbeKind::Wildcard, hijacked),
        );
        assert_matches!(
            &report.failures[0].failure,
            ProbeFailure::Lookup {
                error: ObservationError::Hijacked { .. }
            }
        );
    }

    #[test]
    fn zen_policy_listings_of_documentation_space_keep_it_up() {
        // Live ZEN answers 127.0.0.11 (PBL) for 203.0.113.154: no wildcard probe is sent.
        let zen = spamhaus_zen(None).unwrap();
        assert!(zen.health_overrides.skip_wildcard);
        let plan = probe_plan(&zen, 0x9902);
        assert!(plan.iter().all(|probe| probe.kind != ProbeKind::Wildcard));
        assert_eq!(
            evaluate_health(&zen, &healthy(&zen, lo(2))).status,
            RblHealthStatus::Up
        );
        // The negative probes still catch a wildcarding zone or resolver.
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::NegativeV4,
            DnsOutcome::answers([lo(11)]),
        );
        assert_eq!(
            evaluate_health(&zen, &results).status,
            RblHealthStatus::Down
        );
    }

    #[test]
    fn lookup_errors_fail_the_probe() {
        let zen = generic();
        for outcome in [
            DnsOutcome::Timeout,
            DnsOutcome::ServFail,
            DnsOutcome::Refused,
        ] {
            for kind in [
                ProbeKind::PositiveV4,
                ProbeKind::NegativeV4,
                ProbeKind::Wildcard,
            ] {
                let report = evaluate_health(
                    &zen,
                    &with_outcome(healthy(&zen, lo(2)), kind, outcome.clone()),
                );
                assert_eq!(report.status, RblHealthStatus::Down, "{kind:?} {outcome:?}");
            }
        }
    }

    #[test]
    fn nodata_is_accepted_for_negative_probes() {
        let zen = spamhaus_zen(None).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::NegativeV4,
            DnsOutcome::NoData,
        );
        assert_eq!(evaluate_health(&zen, &results).status, RblHealthStatus::Up);
    }

    #[test]
    fn ipv6_test_points_are_checked() {
        let zen = spamhaus_zen(None).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::PositiveV6,
            DnsOutcome::NxDomain,
        );
        let report = evaluate_health(&zen, &results);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(report.failures[0].probe.ip, IpAddr::V6(POSITIVE_TEST_V6));
    }

    #[test]
    fn dronebl_quirk_test_point_answers_testing_class() {
        let dronebl = dronebl();
        // The positive test point answers 127.0.0.1, which is not a listing code.
        assert_eq!(
            evaluate_health(&dronebl, &healthy(&dronebl, lo(1))).status,
            RblHealthStatus::Up
        );
        // A regular listing code is fine too.
        assert_eq!(
            evaluate_health(&dronebl, &healthy(&dronebl, lo(3))).status,
            RblHealthStatus::Up
        );
        // Without the override the same answer fails.
        let mut strict = dronebl.clone();
        strict.health_overrides.extra_positive_codes.clear();
        let report = evaluate_health(&strict, &healthy(&strict, lo(1)));
        assert_eq!(report.status, RblHealthStatus::Down);
        // The override never makes 127.0.0.1 acceptable for probes that must be clean.
        let results = with_outcome(
            healthy(&dronebl, lo(1)),
            ProbeKind::Wildcard,
            DnsOutcome::answers([lo(1)]),
        );
        assert_eq!(
            evaluate_health(&dronebl, &results).status,
            RblHealthStatus::Down
        );
    }

    #[test]
    fn suomispam_style_quirk_answers_dot_99() {
        let mut rbl = RblDefinition::simple(
            "bl.suomispam.net".parse().unwrap(),
            "Suomispam",
            Severity::Low,
        );
        rbl.listed_codes.clear();
        rbl.listed_codes.insert(
            CodePattern::low(2),
            crate::domain::ListedCode::new("listed", Severity::Low),
        );
        assert_eq!(
            evaluate_health(&rbl, &healthy(&rbl, lo(99))).status,
            RblHealthStatus::Down
        );
        rbl.health_overrides
            .extra_positive_codes
            .insert(CodePattern::low(99));
        assert_eq!(
            evaluate_health(&rbl, &healthy(&rbl, lo(99))).status,
            RblHealthStatus::Up
        );
    }

    #[test]
    fn evaluate_probe_directly() {
        let zen = spamhaus_zen(None).unwrap();
        assert_eq!(
            evaluate_probe(&zen, ProbeKind::PositiveV4, &DnsOutcome::answers([lo(2)])),
            Ok(())
        );
        assert_eq!(
            evaluate_probe(&zen, ProbeKind::PositiveV4, &DnsOutcome::NoData),
            Err(ProbeFailure::TestPointNotListed)
        );
        assert_eq!(
            evaluate_probe(&zen, ProbeKind::Wildcard, &DnsOutcome::NxDomain),
            Ok(())
        );
    }
}
