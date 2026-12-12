//! RBL health evaluation from test-point probes (RFC 5782 section 5).
//!
//! A healthy zone lists `127.0.0.2`, does not list `127.0.0.1` and does not list a random
//! documentation address. A resolver that silently filters a zone (a public resolver querying
//! Spamhaus, for example) fails the first check; a wildcarding zone or resolver fails the others.
//!
//! One probe round is judged by [`evaluate_health`]. The zone health that is stored and
//! reported follows from the previous health and the round through [`next_health`], which
//! distinguishes *definitive* failures (a wrong answer: a filtered or refused test point, a
//! listed address that must be clean) from *inconclusive* ones (no answer: timeout,
//! SERVFAIL, REFUSED, transport errors, a probe without a result). A definitive failure takes
//! the zone down at once; inconclusive failures only after two consecutive rounds.
//!
//! Health is gated per address family ([`FamilyHealth`]): a failing IPv6 test point does not
//! stop IPv4 lookups, and IPv6 test points are only probed when IPv6 addresses are checked.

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

    /// The address family whose lookups the probe vouches for; `None` for the wildcard probe,
    /// which checks the zone as a whole (a wildcarding zone or resolver is wrong for every
    /// family).
    pub const fn family(self) -> Option<IpFamily> {
        match self {
            Self::PositiveV4 | Self::NegativeV4 => Some(IpFamily::V4),
            Self::PositiveV6 | Self::NegativeV6 => Some(IpFamily::V6),
            Self::Wildcard => None,
        }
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
    /// The probe was planned but produced no result (its task failed).
    #[error("probe produced no result")]
    Missing,
}

impl ProbeFailure {
    /// Whether the failure is a wrong answer from the zone or resolver, as opposed to the
    /// absence of an answer.
    ///
    /// Definitive: the positive test point is not listed, an address that must be clean is
    /// listed, or the answer is a refusal code (`127.255.255.254`), a rewritten (hijacked)
    /// answer or an unrecognized code. These are deterministic: asking again returns the same
    /// answer, and scanning on would turn them into false clears or false listings.
    ///
    /// Inconclusive: timeout, SERVFAIL, REFUSED, transport errors and missing results. They
    /// say nothing about the zone's answers, and scan lookups that hit the same problem are
    /// errors, which never change listing state.
    ///
    /// ```
    /// use blacklister_core::domain::{ObservationError, ProbeFailure};
    ///
    /// assert!(ProbeFailure::TestPointNotListed.is_definitive());
    /// assert!(!ProbeFailure::Lookup { error: ObservationError::Timeout }.is_definitive());
    /// ```
    pub const fn is_definitive(&self) -> bool {
        match self {
            Self::TestPointNotListed | Self::UnexpectedListing { .. } => true,
            Self::Lookup { error } => matches!(
                error,
                ObservationError::Refused { .. }
                    | ObservationError::Hijacked { .. }
                    | ObservationError::UnknownCode { .. }
            ),
            Self::Missing => false,
        }
    }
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

/// The outcome of one probe round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// The verdict of this round alone: `up` if every planned probe passed, `down` otherwise.
    /// The zone health derived from it is [`next_health`].
    pub status: RblHealthStatus,
    /// Probes that failed; empty when the zone is up.
    pub failures: Vec<FailedProbe>,
}

impl HealthReport {
    /// Whether the round failed, but only inconclusively (see
    /// [`ProbeFailure::is_definitive`]).
    pub fn is_inconclusive(&self) -> bool {
        !self.failures.is_empty()
            && self
                .failures
                .iter()
                .all(|failed| !failed.failure.is_definitive())
    }

    /// Whether a failure of this round affects lookups of `family`: one of the family's own
    /// test points failed, or a zone-wide probe did.
    pub fn fails_family(&self, family: IpFamily) -> bool {
        self.failures
            .iter()
            .any(|failed| failed.probe.kind.family().is_none_or(|f| f == family))
    }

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
/// IPv6 test points are only probed when `ipv6_targets` is set, that is when IPv6 addresses
/// will be looked up: many zones do not implement them, and a failing IPv6 test point must
/// not matter to a deployment that monitors IPv4 only. IPv4 test points and the wildcard
/// probe are always sent (for zones that list IPv4).
///
/// ```
/// use blacklister_core::domain::{ProbeKind, probe_plan, spamhaus_zen};
///
/// // ZEN lists documentation space (PBL), so the catalog skips its wildcard probe.
/// let zen = spamhaus_zen(false).unwrap();
/// let kinds = |ipv6| probe_plan(&zen, 7, ipv6).iter().map(|p| p.kind).collect::<Vec<_>>();
/// assert_eq!(kinds(true), [
///     ProbeKind::PositiveV4, ProbeKind::NegativeV4,
///     ProbeKind::PositiveV6, ProbeKind::NegativeV6,
/// ]);
/// assert_eq!(kinds(false), [ProbeKind::PositiveV4, ProbeKind::NegativeV4]);
/// ```
pub fn probe_plan(rbl: &RblDefinition, random: u32, ipv6_targets: bool) -> Vec<Probe> {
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
    if ipv6_targets && rbl.families.ipv6 && !overrides.skip_ipv6 {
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

/// Judges one probe round: the results of the probes of `plan`.
///
/// The round is `up` only if every planned probe has a result and passed. A planned probe
/// without a result (its task failed) counts as an inconclusive failure
/// ([`ProbeFailure::Missing`]), never as a pass. An empty plan (everything skipped by
/// overrides) is `up`.
///
/// ```
/// use blacklister_core::domain::{
///     DnsOutcome, ProbeResult, RblHealthStatus, evaluate_health, probe_plan, spamhaus_zen,
/// };
///
/// // A resolver that answers NXDOMAIN for everything (8.8.8.8 with Spamhaus).
/// let zen = spamhaus_zen(false).unwrap();
/// let plan = probe_plan(&zen, 1, false);
/// let results: Vec<_> = plan
///     .iter()
///     .map(|probe| ProbeResult { probe: *probe, outcome: DnsOutcome::NxDomain })
///     .collect();
/// assert_eq!(evaluate_health(&zen, &plan, &results).status, RblHealthStatus::Down);
/// // Without results nothing passed.
/// assert_eq!(evaluate_health(&zen, &plan, &[]).status, RblHealthStatus::Down);
/// ```
pub fn evaluate_health(
    rbl: &RblDefinition,
    plan: &[Probe],
    results: &[ProbeResult],
) -> HealthReport {
    let mut failures: Vec<FailedProbe> = results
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
    failures.extend(
        plan.iter()
            .filter(|probe| !results.iter().any(|result| result.probe == **probe))
            .map(|probe| FailedProbe {
                probe: *probe,
                failure: ProbeFailure::Missing,
            }),
    );
    let status = if failures.is_empty() {
        RblHealthStatus::Up
    } else {
        RblHealthStatus::Down
    };
    HealthReport { status, failures }
}

/// The zone health a probe round leads to, given the health before it.
///
/// - Every probe passed: `up`, also coming from `down` (a fully clean round is required, so
///   rounds with lookup errors never bring a zone back).
/// - A definitive failure ([`ProbeFailure::is_definitive`]): `down` at once. Waiting for a
///   second round would let a scan treat a filtering resolver's NXDOMAIN answers as clean
///   and commit false clears; a wrong answer does not go away by asking again.
/// - Only inconclusive failures: `down` if the previous round was inconclusive too
///   (`previous_inconclusive`) or the zone is already down; otherwise the health stays as
///   it was. Lookup errors during scans are errors and change no state, so keeping a zone
///   `up` for one more round is safe, and a single timed-out probe no longer takes the zone
///   out of a scan and back in (two alerts) on the next round.
///
/// No further hysteresis is applied on the way up: the remaining flaps are zones that give
/// wrong answers every other round, which deserve the alerts.
///
/// ```
/// use blacklister_core::domain::{
///     FailedProbe, HealthReport, ObservationError, Probe, ProbeFailure, ProbeKind,
///     RblHealthStatus::{Down, Up}, next_health,
/// };
///
/// let timeout = HealthReport {
///     status: Down,
///     failures: vec![FailedProbe {
///         probe: Probe { kind: ProbeKind::PositiveV4, ip: "127.0.0.2".parse().unwrap() },
///         failure: ProbeFailure::Lookup { error: ObservationError::Timeout },
///     }],
/// };
/// assert_eq!(next_health(Up, false, &timeout), Up);
/// assert_eq!(next_health(Up, true, &timeout), Down);
/// ```
pub fn next_health(
    previous: RblHealthStatus,
    previous_inconclusive: bool,
    round: &HealthReport,
) -> RblHealthStatus {
    if round.failures.is_empty() {
        RblHealthStatus::Up
    } else if !round.is_inconclusive() || previous_inconclusive || previous == RblHealthStatus::Down
    {
        RblHealthStatus::Down
    } else {
        previous
    }
}

/// Zone health per address family: which lookups of a scan may be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FamilyHealth {
    /// Health for IPv4 lookups.
    pub ipv4: RblHealthStatus,
    /// Health for IPv6 lookups.
    pub ipv6: RblHealthStatus,
}

impl FamilyHealth {
    /// The same health for both families.
    pub const fn uniform(status: RblHealthStatus) -> Self {
        Self {
            ipv4: status,
            ipv6: status,
        }
    }

    /// The health for lookups of `family`.
    pub const fn get(self, family: IpFamily) -> RblHealthStatus {
        match family {
            IpFamily::V4 => self.ipv4,
            IpFamily::V6 => self.ipv6,
        }
    }

    /// The health for lookups of `ip`.
    pub const fn for_ip(self, ip: IpAddr) -> RblHealthStatus {
        self.get(IpFamily::of(ip))
    }

    /// Why lookups of the zone are skipped, if any are: `None` when both families are `up`.
    pub fn skip_reason(self) -> Option<String> {
        match (self.ipv4, self.ipv6) {
            (RblHealthStatus::Up, RblHealthStatus::Up) => None,
            (v4, v6) if v4 == v6 => Some(format!("health is {}", v4.as_str())),
            (RblHealthStatus::Up, v6) => Some(format!("IPv6 health is {}", v6.as_str())),
            (v4, RblHealthStatus::Up) => Some(format!("IPv4 health is {}", v4.as_str())),
            (v4, v6) => Some(format!(
                "IPv4 health is {}, IPv6 health is {}",
                v4.as_str(),
                v6.as_str()
            )),
        }
    }
}

/// Splits a zone's health into per-family health, using the round that produced it.
///
/// A zone that is not `down` has the same health for both families. A `down` zone is down
/// for a family only if this round failed for it ([`HealthReport::fails_family`]): a failing
/// IPv6 test point does not stop IPv4 lookups. When `plan` has no IPv6 test points (no IPv6
/// targets), IPv6 follows IPv4.
///
/// The stored zone health stays one value (`down` if any probed family is down), which is
/// what on-demand checks and the API use.
///
/// ```
/// use blacklister_core::domain::{
///     DnsOutcome, IpFamily, ProbeKind, ProbeResult, RblHealthStatus, evaluate_health,
///     family_health, probe_plan, spamhaus_zen,
/// };
///
/// let zen = spamhaus_zen(false).unwrap();
/// let plan = probe_plan(&zen, 1, true);
/// // Healthy IPv4 test points, but the zone does not list the IPv6 test point.
/// let results: Vec<_> = plan
///     .iter()
///     .map(|probe| ProbeResult {
///         probe: *probe,
///         outcome: if probe.kind == ProbeKind::PositiveV4 {
///             DnsOutcome::answers(["127.0.0.2".parse().unwrap()])
///         } else {
///             DnsOutcome::NxDomain
///         },
///     })
///     .collect();
/// let round = evaluate_health(&zen, &plan, &results);
/// let health = family_health(RblHealthStatus::Down, &plan, &round);
/// assert_eq!(health.get(IpFamily::V4), RblHealthStatus::Up);
/// assert_eq!(health.get(IpFamily::V6), RblHealthStatus::Down);
/// ```
pub fn family_health(zone: RblHealthStatus, plan: &[Probe], round: &HealthReport) -> FamilyHealth {
    if zone != RblHealthStatus::Down {
        return FamilyHealth::uniform(zone);
    }
    let probed = |family| plan.iter().any(|probe| probe.kind.family() == Some(family));
    let status = |family| {
        if round.fails_family(family) {
            RblHealthStatus::Down
        } else {
            RblHealthStatus::Up
        }
    };
    // Without IPv4 test points (IPv6-only zone, overrides) only the wildcard vouches for IPv4.
    let ipv4 = status(IpFamily::V4);
    let ipv6 = if probed(IpFamily::V6) {
        status(IpFamily::V6)
    } else {
        ipv4
    };
    FamilyHealth { ipv4, ipv6 }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::domain::{
        addr::{AddressScope, address_scope},
        catalog::{CatalogOptions, builtin_catalog, spamhaus_zen},
        rbl::{CodePattern, Families, HealthOverrides},
        severity::Severity,
    };

    fn lo(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, last)
    }

    /// Answers each probe the way a healthy zone would.
    fn healthy(rbl: &RblDefinition, positive: Ipv4Addr) -> Vec<ProbeResult> {
        probe_plan(rbl, 42, true)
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

    /// Judges `results` against the full plan of `rbl` (IPv6 targets included).
    fn judge(rbl: &RblDefinition, results: &[ProbeResult]) -> HealthReport {
        evaluate_health(rbl, &probe_plan(rbl, 42, true), results)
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
            probe_plan(rbl, 3, true)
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
        let plan = probe_plan(&rbl, 3, true);
        assert_eq!(plan[0].ip, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(plan[1].ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(plan[3].ip, "::ffff:7f00:2".parse::<IpAddr>().unwrap());
        assert_eq!(plan[4].ip, "::ffff:7f00:1".parse::<IpAddr>().unwrap());

        rbl.families = Families::V6;
        assert_eq!(kinds(&rbl), [Wildcard, PositiveV6, NegativeV6]);
        assert!(probe_plan(&rbl, 3, true)[0].ip.is_ipv6());

        rbl.families = Families::BOTH;
        rbl.health_overrides.skip_ipv6 = true;
        rbl.health_overrides.skip_negative = true;
        assert_eq!(kinds(&rbl), [PositiveV4, Wildcard]);

        rbl.health_overrides.skip_positive = true;
        rbl.health_overrides.skip_wildcard = true;
        assert_eq!(kinds(&rbl), []);
        assert_eq!(judge(&rbl, &[]).status, RblHealthStatus::Up);

        // Without IPv6 targets the IPv6 test points are not probed.
        rbl.health_overrides = HealthOverrides::default();
        let without_v6: Vec<_> = probe_plan(&rbl, 3, false).iter().map(|p| p.kind).collect();
        assert_eq!(without_v6, [PositiveV4, NegativeV4, Wildcard]);
        rbl.families = Families::V6;
        let without_v6: Vec<_> = probe_plan(&rbl, 3, false).iter().map(|p| p.kind).collect();
        assert_eq!(without_v6, [Wildcard]);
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
        let zen = spamhaus_zen(false).unwrap();
        let report = judge(&zen, &healthy(&zen, lo(2)));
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
    fn missing_results_fail_inconclusively() {
        let zen = spamhaus_zen(false).unwrap();
        let report = judge(&zen, &[]);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(report.failures.len(), probe_plan(&zen, 42, true).len());
        assert!(report.is_inconclusive());

        // One probe task failed: the round is not up, however well the others went.
        let mut results = healthy(&zen, lo(2));
        let lost = results.remove(0);
        let report = judge(&zen, &results);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(
            report.failures,
            [FailedProbe {
                probe: lost.probe,
                failure: ProbeFailure::Missing
            }]
        );
        assert!(report.reason().unwrap().contains("no result"));
    }

    #[test]
    fn filtered_resolver_is_down() {
        // 8.8.8.8 answers NXDOMAIN for every Spamhaus name, including the test point.
        let zen = spamhaus_zen(false).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::PositiveV4,
            DnsOutcome::NxDomain,
        );
        let report = judge(&zen, &results);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].failure, ProbeFailure::TestPointNotListed);
        assert!(report.reason().unwrap().contains("127.0.0.2"));
    }

    #[test]
    fn refusal_codes_mark_the_zone_down() {
        // Spamhaus answers .254 to public resolvers and .255 when rate limiting.
        let zen = spamhaus_zen(false).unwrap();
        for last in [254, 255] {
            let refused = DnsOutcome::answers([Ipv4Addr::new(127, 255, 255, last)]);
            let results = with_outcome(healthy(&zen, lo(2)), ProbeKind::PositiveV4, refused);
            let report = judge(&zen, &results);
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
            let report = judge(&zone, &results);
            assert_eq!(report.status, RblHealthStatus::Down, "{kind:?}");
            assert_eq!(
                report.failures[0].failure,
                ProbeFailure::UnexpectedListing { codes: vec![lo(2)] }
            );
        }
        // A hijacking resolver answers with its own address for nonexistent names.
        let hijacked = DnsOutcome::answers([Ipv4Addr::new(198, 51, 100, 1)]);
        let report = judge(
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
        let zen = spamhaus_zen(false).unwrap();
        assert!(zen.health_overrides.skip_wildcard);
        let plan = probe_plan(&zen, 0x9902, true);
        assert!(plan.iter().all(|probe| probe.kind != ProbeKind::Wildcard));
        assert_eq!(
            judge(&zen, &healthy(&zen, lo(2))).status,
            RblHealthStatus::Up
        );
        // The negative probes still catch a wildcarding zone or resolver.
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::NegativeV4,
            DnsOutcome::answers([lo(11)]),
        );
        assert_eq!(judge(&zen, &results).status, RblHealthStatus::Down);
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
                let report = judge(
                    &zen,
                    &with_outcome(healthy(&zen, lo(2)), kind, outcome.clone()),
                );
                assert_eq!(report.status, RblHealthStatus::Down, "{kind:?} {outcome:?}");
            }
        }
    }

    #[test]
    fn nodata_is_accepted_for_negative_probes() {
        let zen = spamhaus_zen(false).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::NegativeV4,
            DnsOutcome::NoData,
        );
        assert_eq!(judge(&zen, &results).status, RblHealthStatus::Up);
    }

    #[test]
    fn ipv6_test_points_are_checked() {
        let zen = spamhaus_zen(false).unwrap();
        let results = with_outcome(
            healthy(&zen, lo(2)),
            ProbeKind::PositiveV6,
            DnsOutcome::NxDomain,
        );
        let report = judge(&zen, &results);
        assert_eq!(report.status, RblHealthStatus::Down);
        assert_eq!(report.failures[0].probe.ip, IpAddr::V6(POSITIVE_TEST_V6));
    }

    #[test]
    fn dronebl_quirk_test_point_answers_testing_class() {
        let dronebl = dronebl();
        // The positive test point answers 127.0.0.1, which is not a listing code.
        assert_eq!(
            judge(&dronebl, &healthy(&dronebl, lo(1))).status,
            RblHealthStatus::Up
        );
        // A regular listing code is fine too.
        assert_eq!(
            judge(&dronebl, &healthy(&dronebl, lo(3))).status,
            RblHealthStatus::Up
        );
        // Without the override the same answer fails.
        let mut strict = dronebl.clone();
        strict.health_overrides.extra_positive_codes.clear();
        let report = judge(&strict, &healthy(&strict, lo(1)));
        assert_eq!(report.status, RblHealthStatus::Down);
        // The testing class is an ignored code, so on a probe that must be clean it reads as
        // not listed...
        let results = with_outcome(
            healthy(&dronebl, lo(1)),
            ProbeKind::Wildcard,
            DnsOutcome::answers([lo(1)]),
        );
        assert_eq!(judge(&dronebl, &results).status, RblHealthStatus::Up);
        // ...while a listing code there still takes the zone down.
        let results = with_outcome(
            healthy(&dronebl, lo(1)),
            ProbeKind::Wildcard,
            DnsOutcome::answers([lo(3)]),
        );
        assert_eq!(judge(&dronebl, &results).status, RblHealthStatus::Down);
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
            judge(&rbl, &healthy(&rbl, lo(99))).status,
            RblHealthStatus::Down
        );
        rbl.health_overrides
            .extra_positive_codes
            .insert(CodePattern::low(99));
        assert_eq!(
            judge(&rbl, &healthy(&rbl, lo(99))).status,
            RblHealthStatus::Up
        );
    }

    #[test]
    fn evaluate_probe_directly() {
        let zen = spamhaus_zen(false).unwrap();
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

    #[test]
    fn failures_are_definitive_or_inconclusive() {
        let lookup = |error| ProbeFailure::Lookup { error };
        for definitive in [
            ProbeFailure::TestPointNotListed,
            ProbeFailure::UnexpectedListing { codes: vec![lo(2)] },
            lookup(ObservationError::Refused {
                code: Ipv4Addr::new(127, 255, 255, 254),
                reason: crate::domain::RefusalReason::PublicResolver,
                meaning: "public resolver".into(),
            }),
            lookup(ObservationError::Hijacked {
                answers: vec![Ipv4Addr::new(198, 51, 100, 1)],
            }),
            lookup(ObservationError::UnknownCode {
                codes: vec![lo(99)],
            }),
        ] {
            assert!(definitive.is_definitive(), "{definitive:?}");
        }
        for inconclusive in [
            ProbeFailure::Missing,
            lookup(ObservationError::Timeout),
            lookup(ObservationError::ServFail),
            lookup(ObservationError::ServerRefused),
            lookup(ObservationError::Transport {
                message: "reset".into(),
            }),
        ] {
            assert!(!inconclusive.is_definitive(), "{inconclusive:?}");
        }
    }

    #[test]
    fn next_health_needs_two_inconclusive_rounds_but_one_definitive() {
        use RblHealthStatus::{Down, Unknown, Up};
        let zen = spamhaus_zen(false).unwrap();
        let clean = judge(&zen, &healthy(&zen, lo(2)));
        let timeout = judge(
            &zen,
            &with_outcome(
                healthy(&zen, lo(2)),
                ProbeKind::PositiveV4,
                DnsOutcome::Timeout,
            ),
        );
        let filtered = judge(
            &zen,
            &with_outcome(
                healthy(&zen, lo(2)),
                ProbeKind::PositiveV4,
                DnsOutcome::NxDomain,
            ),
        );
        // A definitive failure mixed with lookup errors is definitive.
        let mixed = judge(
            &zen,
            &with_outcome(
                filtered_results(&zen),
                ProbeKind::NegativeV4,
                DnsOutcome::Timeout,
            ),
        );
        assert!(timeout.is_inconclusive());
        assert!(!filtered.is_inconclusive() && !mixed.is_inconclusive());
        assert!(!clean.is_inconclusive());

        // (previous, previous round inconclusive, round, expected)
        let table = [
            (Up, false, &clean, Up),
            (Down, false, &clean, Up),
            (Down, true, &clean, Up),
            (Unknown, false, &clean, Up),
            (Up, false, &timeout, Up),
            (Unknown, false, &timeout, Unknown),
            (Up, true, &timeout, Down),
            (Unknown, true, &timeout, Down),
            (Down, false, &timeout, Down),
            (Up, false, &filtered, Down),
            (Unknown, false, &filtered, Down),
            (Up, false, &mixed, Down),
        ];
        for (previous, inconclusive, round, expected) in table {
            assert_eq!(
                next_health(previous, inconclusive, round),
                expected,
                "{previous:?} {inconclusive} {round:?}"
            );
        }
    }

    fn filtered_results(rbl: &RblDefinition) -> Vec<ProbeResult> {
        with_outcome(
            healthy(rbl, lo(2)),
            ProbeKind::PositiveV4,
            DnsOutcome::NxDomain,
        )
    }

    #[test]
    fn families_are_gated_by_their_own_probes() {
        use RblHealthStatus::{Down, Unknown, Up};
        let zen = generic();
        let plan = probe_plan(&zen, 42, true);
        let v4_only_plan = probe_plan(&zen, 42, false);
        let fail = |kind, outcome| judge(&zen, &with_outcome(healthy(&zen, lo(2)), kind, outcome));
        let health = |zone, plan: &[Probe], round: &HealthReport| {
            let health = family_health(zone, plan, round);
            (health.ipv4, health.ipv6)
        };

        let v6_broken = fail(ProbeKind::PositiveV6, DnsOutcome::NxDomain);
        assert_eq!(health(Down, &plan, &v6_broken), (Up, Down));
        let v4_broken = fail(ProbeKind::NegativeV4, DnsOutcome::answers([lo(2)]));
        assert_eq!(health(Down, &plan, &v4_broken), (Down, Up));
        let wildcard = fail(ProbeKind::Wildcard, DnsOutcome::answers([lo(2)]));
        assert_eq!(
            health(Down, &plan, &wildcard),
            (Down, Down),
            "the wildcard probe vouches for the whole zone"
        );
        // Without IPv6 test points IPv6 follows IPv4.
        let v4_round = evaluate_health(
            &zen,
            &v4_only_plan,
            &filtered_results(&zen)
                .into_iter()
                .filter(|r| r.probe.kind.family() != Some(IpFamily::V6))
                .collect::<Vec<_>>(),
        );
        assert_eq!(health(Down, &v4_only_plan, &v4_round), (Down, Down));
        // Zones that are not down are the same for both families.
        for zone in [Up, Unknown] {
            assert_eq!(health(zone, &plan, &v6_broken), (zone, zone));
        }

        let gate = FamilyHealth {
            ipv4: Up,
            ipv6: Down,
        };
        assert_eq!(gate.for_ip("198.41.0.4".parse().unwrap()), Up);
        assert_eq!(gate.for_ip("2001:db8::1".parse().unwrap()), Down);
        assert_eq!(gate.skip_reason().as_deref(), Some("IPv6 health is down"));
        assert_eq!(FamilyHealth::uniform(Up).skip_reason(), None);
        assert_eq!(
            FamilyHealth::uniform(Unknown).skip_reason().as_deref(),
            Some("health is unknown")
        );
        assert_eq!(
            FamilyHealth {
                ipv4: Down,
                ipv6: Up
            }
            .skip_reason()
            .as_deref(),
            Some("IPv4 health is down")
        );
    }
}
