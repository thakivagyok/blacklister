//! RBL zone definitions: which answers mean what.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU32},
    str::FromStr,
};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use super::{severity::Severity, zone::RblZone};

/// Default number of consecutive `listed` observations needed to become listed.
pub const DEFAULT_CONFIRM_LISTED: NonZeroU8 = NonZeroU8::MIN;
/// Default number of consecutive `not_listed` observations needed to clear a listing.
pub const DEFAULT_CONFIRM_CLEARED: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);
/// Default per-zone query rate limit (queries per second).
pub const DEFAULT_MAX_QPS: NonZeroU32 = NonZeroU32::MIN.saturating_add(19);
/// Default per-zone limit of in-flight queries.
pub const DEFAULT_MAX_CONCURRENCY: NonZeroU32 = NonZeroU32::MIN.saturating_add(7);

const LOOPBACK_NET: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8);
const DEFAULT_ERROR_NET: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(127, 255, 255, 0), 24);

/// Error returned for an invalid [`CodePattern`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodePatternError {
    /// Not an IPv4 address or IPv4 CIDR block.
    #[error("`{0}` is not an IPv4 address or CIDR block")]
    Invalid(String),
    /// DNSBL return codes live in `127.0.0.0/8`; anything else is treated as a hijacked answer.
    #[error("`{0}` is outside 127.0.0.0/8")]
    OutsideLoopback(String),
}

/// A return code or a range of return codes inside `127.0.0.0/8`.
///
/// `127.0.0.2` matches one answer; `127.0.0.0/24` matches a range. When several patterns match
/// an answer, the longest prefix wins.
///
/// ```
/// use blacklister_core::domain::CodePattern;
///
/// let exact: CodePattern = "127.0.0.2".parse().unwrap();
/// let range: CodePattern = "127.0.0.9/24".parse().unwrap();
/// assert_eq!(exact.to_string(), "127.0.0.2");
/// assert_eq!(range.to_string(), "127.0.0.0/24");
/// assert!(range.matches("127.0.0.200".parse().unwrap()));
/// assert!("8.8.8.8".parse::<CodePattern>().is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CodePattern(Ipv4Net);

impl CodePattern {
    /// The catch-all pattern `127.0.0.0/8`.
    pub const ANY: Self = Self(LOOPBACK_NET);
    /// The conventional error range `127.255.255.0/24`.
    pub const DEFAULT_ERRORS: Self = Self(DEFAULT_ERROR_NET);

    /// A pattern matching exactly one return code. Returns `None` outside `127.0.0.0/8`.
    pub fn exact(code: Ipv4Addr) -> Option<Self> {
        code.is_loopback().then(|| Self(Ipv4Net::from(code)))
    }

    /// A pattern matching exactly `127.0.0.<last>`.
    pub const fn low(last: u8) -> Self {
        Self(Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, last), 32))
    }

    /// Whether `code` falls inside the pattern.
    pub fn matches(&self, code: Ipv4Addr) -> bool {
        self.0.contains(&code)
    }

    /// The prefix length; 32 for a single code.
    pub const fn prefix_len(&self) -> u8 {
        self.0.prefix_len()
    }
}

impl fmt::Display for CodePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.prefix_len() == 32 {
            self.0.addr().fmt(f)
        } else {
            self.0.fmt(f)
        }
    }
}

impl FromStr for CodePattern {
    type Err = CodePatternError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let net = if s.contains('/') {
            s.parse::<Ipv4Net>().ok().map(|net| net.trunc())
        } else {
            s.parse::<Ipv4Addr>().ok().map(Ipv4Net::from)
        }
        .ok_or_else(|| CodePatternError::Invalid(s.to_owned()))?;
        if LOOPBACK_NET.contains(&net) {
            Ok(Self(net))
        } else {
            Err(CodePatternError::OutsideLoopback(s.to_owned()))
        }
    }
}

impl TryFrom<String> for CodePattern {
    type Error = CodePatternError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<CodePattern> for String {
    fn from(pattern: CodePattern) -> Self {
        pattern.to_string()
    }
}

/// Finds the most specific pattern of `table` matching `code`.
pub(crate) fn lookup_code<T>(table: &BTreeMap<CodePattern, T>, code: Ipv4Addr) -> Option<&T> {
    table
        .iter()
        .filter(|(pattern, _)| pattern.matches(code))
        .max_by_key(|(pattern, _)| pattern.prefix_len())
        .map(|(_, value)| value)
}

/// What a listed return code means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedCode {
    /// Human-readable meaning, such as `SBL` or `PBL (ISP maintained)`.
    pub meaning: String,
    /// How serious a listing with this code is.
    pub severity: Severity,
}

impl ListedCode {
    /// Creates a listed code description.
    pub fn new(meaning: impl Into<String>, severity: Severity) -> Self {
        Self {
            meaning: meaning.into(),
            severity,
        }
    }
}

/// Why an RBL refused to answer a query (an answer inside its `error_codes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The query name is malformed for this zone (Spamhaus `127.255.255.252`).
    InvalidQuery,
    /// The query came through a public or open resolver (Spamhaus `127.255.255.254`).
    PublicResolver,
    /// Too many queries from this resolver (Spamhaus `127.255.255.255`).
    RateLimited,
    /// The account or key is not allowed to query the zone.
    AccessDenied,
    /// An error code without a more specific mapping.
    Other,
}

/// Description of one error return code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalCode {
    /// Machine-readable reason.
    pub reason: RefusalReason,
    /// Human-readable explanation shown in health details.
    pub meaning: String,
}

impl RefusalCode {
    /// Creates an error code description.
    pub fn new(reason: RefusalReason, meaning: impl Into<String>) -> Self {
        Self {
            reason,
            meaning: meaning.into(),
        }
    }
}

/// Address families a zone can be queried for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Families {
    /// The zone lists IPv4 addresses.
    pub ipv4: bool,
    /// The zone lists IPv6 addresses.
    pub ipv6: bool,
}

impl Families {
    /// IPv4 only.
    pub const V4: Self = Self {
        ipv4: true,
        ipv6: false,
    };
    /// IPv6 only.
    pub const V6: Self = Self {
        ipv4: false,
        ipv6: true,
    };
    /// Both families.
    pub const BOTH: Self = Self {
        ipv4: true,
        ipv6: true,
    };

    /// Whether the zone can be queried for `family`.
    pub const fn supports(self, family: super::IpFamily) -> bool {
        match family {
            super::IpFamily::V4 => self.ipv4,
            super::IpFamily::V6 => self.ipv6,
        }
    }
}

impl Default for Families {
    fn default() -> Self {
        Self::V4
    }
}

/// Per-zone deviations from the RFC 5782 section 5 test-point rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent per-probe switches that map one to one to stored settings"
)]
pub struct HealthOverrides {
    /// Additional answers accepted for the positive test point (`127.0.0.2`) even though they
    /// are not listing codes. DroneBL answers `127.0.0.1` ("testing class") and Suomispam
    /// answers `127.0.0.99`.
    pub extra_positive_codes: BTreeSet<CodePattern>,
    /// The zone has no positive test point; skip that probe.
    pub skip_positive: bool,
    /// The zone answers for `127.0.0.1`; skip the negative probe.
    pub skip_negative: bool,
    /// Skip the random TEST-NET wildcard probe.
    pub skip_wildcard: bool,
    /// Skip the IPv6 test points even though the zone lists IPv6 addresses.
    pub skip_ipv6: bool,
}

/// Reasons an [`RblDefinition`] is rejected by [`RblDefinition::validate`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RblDefinitionError {
    /// Without listed codes the zone could never report a listing.
    #[error("an RBL needs at least one listed code")]
    NoListedCodes,
    /// The zone must support at least one address family.
    #[error("an RBL must support IPv4, IPv6 or both")]
    NoFamilies,
    /// The same pattern is both listed and ignored.
    #[error("code {0} is both listed and ignored")]
    ListedAndIgnored(CodePattern),
    /// The display name is empty.
    #[error("the RBL name is empty")]
    EmptyName,
}

/// Everything needed to query a zone and interpret its answers.
///
/// This is the editable part of an RBL catalog entry; bookkeeping (id, enabled flag, health)
/// lives in [`storage::Rbl`](crate::storage::Rbl).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblDefinition {
    /// The DNS zone to query.
    pub zone: RblZone,
    /// Display name.
    pub name: String,
    /// Address families the zone lists.
    #[serde(default)]
    pub families: Families,
    /// Return codes that mean "listed", with meaning and severity.
    pub listed_codes: BTreeMap<CodePattern, ListedCode>,
    /// Return codes that mean "the RBL refused the query". Checked before `listed_codes`.
    #[serde(default = "default_error_codes")]
    pub error_codes: BTreeMap<CodePattern, RefusalCode>,
    /// Return codes that are valid answers but not listings (reputation "neutral/good").
    /// An ignored pattern beats a listed pattern that is broader or equally specific (see
    /// [`Self::is_ignored_code`]), so `127.0.0.20` can be carved out of a `127.0.0.0/8`
    /// catch-all.
    #[serde(default)]
    pub ignored_codes: BTreeSet<CodePattern>,
    /// Fetch the TXT record after a positive answer.
    #[serde(default = "default_true")]
    pub fetch_txt: bool,
    /// Consecutive `listed` observations required before the pair becomes listed.
    #[serde(default = "default_confirm_listed")]
    pub confirm_listed: NonZeroU8,
    /// Consecutive `not_listed` observations required before a listing is cleared.
    #[serde(default = "default_confirm_cleared")]
    pub confirm_cleared: NonZeroU8,
    /// Maximum queries per second sent to the zone by scheduled scans.
    #[serde(default = "default_max_qps")]
    pub max_qps: NonZeroU32,
    /// Maximum in-flight queries to the zone.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: NonZeroU32,
    /// Deviations from the standard health test points.
    #[serde(default)]
    pub health_overrides: HealthOverrides,
}

const fn default_true() -> bool {
    true
}
const fn default_confirm_listed() -> NonZeroU8 {
    DEFAULT_CONFIRM_LISTED
}
const fn default_confirm_cleared() -> NonZeroU8 {
    DEFAULT_CONFIRM_CLEARED
}
const fn default_max_qps() -> NonZeroU32 {
    DEFAULT_MAX_QPS
}
const fn default_max_concurrency() -> NonZeroU32 {
    DEFAULT_MAX_CONCURRENCY
}

/// The default error table: all of `127.255.255.0/24` is an unspecified refusal.
pub fn default_error_codes() -> BTreeMap<CodePattern, RefusalCode> {
    BTreeMap::from([(
        CodePattern::DEFAULT_ERRORS,
        RefusalCode::new(RefusalReason::Other, "RBL error code"),
    )])
}

impl RblDefinition {
    /// A definition with default settings where any `127.0.0.0/8` answer (outside the error
    /// range) counts as listed with one severity. Suitable for simple zones and custom RBLs.
    ///
    /// ```
    /// use blacklister_core::domain::{RblDefinition, Severity};
    ///
    /// let rbl = RblDefinition::simple("bl.example.org".parse().unwrap(), "Example", Severity::Medium);
    /// assert_eq!(rbl.confirm_listed.get(), 1);
    /// assert_eq!(rbl.confirm_cleared.get(), 2);
    /// assert!(rbl.validate().is_ok());
    /// ```
    pub fn simple(zone: RblZone, name: impl Into<String>, severity: Severity) -> Self {
        Self {
            zone,
            name: name.into(),
            families: Families::V4,
            listed_codes: BTreeMap::from([(CodePattern::ANY, ListedCode::new("listed", severity))]),
            error_codes: default_error_codes(),
            ignored_codes: BTreeSet::new(),
            fetch_txt: true,
            confirm_listed: DEFAULT_CONFIRM_LISTED,
            confirm_cleared: DEFAULT_CONFIRM_CLEARED,
            max_qps: DEFAULT_MAX_QPS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            health_overrides: HealthOverrides::default(),
        }
    }

    /// Checks the invariants that the type system does not enforce.
    pub fn validate(&self) -> Result<(), RblDefinitionError> {
        if self.name.trim().is_empty() {
            return Err(RblDefinitionError::EmptyName);
        }
        if self.listed_codes.is_empty() {
            return Err(RblDefinitionError::NoListedCodes);
        }
        if !self.families.ipv4 && !self.families.ipv6 {
            return Err(RblDefinitionError::NoFamilies);
        }
        if let Some(pattern) = self
            .ignored_codes
            .iter()
            .find(|p| self.listed_codes.contains_key(p))
        {
            return Err(RblDefinitionError::ListedAndIgnored(*pattern));
        }
        Ok(())
    }

    /// The refusal description for `code`, if it is one of the zone's error codes.
    pub fn error_code(&self, code: Ipv4Addr) -> Option<&RefusalCode> {
        lookup_code(&self.error_codes, code)
    }

    /// The listing description for `code`, if it is one of the zone's listed codes.
    ///
    /// Error codes take precedence, mirroring the classification order. An ignored code is
    /// never a listing code, even if a broader listed pattern matches it.
    pub fn listed_code(&self, code: Ipv4Addr) -> Option<&ListedCode> {
        if self.error_code(code).is_some() || self.is_ignored_code(code) {
            return None;
        }
        lookup_code(&self.listed_codes, code)
    }

    /// Whether `code` is a valid non-listing answer for this zone: the most specific ignored
    /// pattern matching it is at least as specific as every listed pattern matching it.
    pub fn is_ignored_code(&self, code: Ipv4Addr) -> bool {
        self.ignored_codes
            .iter()
            .filter(|pattern| pattern.matches(code))
            .map(CodePattern::prefix_len)
            .max()
            .is_some_and(|ignored_len| {
                // A more specific listed pattern beats a broader ignored one.
                self.listed_codes
                    .keys()
                    .filter(|pattern| pattern.matches(code))
                    .all(|pattern| pattern.prefix_len() <= ignored_len)
            })
    }

    /// The highest severity among the given listed codes; `None` if none of them is a listed
    /// code of this zone.
    pub fn severity_of(&self, codes: &[Ipv4Addr]) -> Option<Severity> {
        codes
            .iter()
            .filter_map(|code| self.listed_code(*code))
            .map(|listed| listed.severity)
            .max()
    }

    /// The meanings of the given listed codes, in input order, without duplicates.
    pub fn meanings_of(&self, codes: &[Ipv4Addr]) -> Vec<String> {
        let mut meanings: Vec<String> = Vec::new();
        for listed in codes.iter().filter_map(|code| self.listed_code(*code)) {
            if !meanings.contains(&listed.meaning) {
                meanings.push(listed.meaning.clone());
            }
        }
        meanings
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn code(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, last)
    }

    #[test]
    fn code_patterns_parse_and_display() {
        assert_eq!(
            "127.0.0.2".parse::<CodePattern>().unwrap(),
            CodePattern::low(2)
        );
        assert_eq!(
            "127.0.0.2/32".parse::<CodePattern>().unwrap().to_string(),
            "127.0.0.2"
        );
        assert_eq!(
            "127.255.255.7/24".parse::<CodePattern>().unwrap(),
            CodePattern::DEFAULT_ERRORS
        );
        assert_eq!(
            "127.0.0.0/8".parse::<CodePattern>().unwrap(),
            CodePattern::ANY
        );
        assert_matches!(
            "10.0.0.1".parse::<CodePattern>(),
            Err(CodePatternError::OutsideLoopback(_))
        );
        assert_matches!(
            "126.0.0.0/7".parse::<CodePattern>(),
            Err(CodePatternError::OutsideLoopback(_))
        );
        assert_matches!(
            "x".parse::<CodePattern>(),
            Err(CodePatternError::Invalid(_))
        );
        assert_eq!(CodePattern::exact(Ipv4Addr::new(8, 8, 8, 8)), None);
        assert_eq!(CodePattern::exact(code(4)), Some(CodePattern::low(4)));
    }

    #[test]
    fn longest_prefix_wins() {
        let mut rbl = RblDefinition::simple("bl.example.org".parse().unwrap(), "x", Severity::Low);
        rbl.listed_codes.insert(
            CodePattern::low(2),
            ListedCode::new("spam source", Severity::High),
        );
        assert_eq!(rbl.listed_code(code(2)).unwrap().severity, Severity::High);
        assert_eq!(rbl.listed_code(code(3)).unwrap().severity, Severity::Low);
        assert_eq!(rbl.severity_of(&[code(3), code(2)]), Some(Severity::High));
        assert_eq!(
            rbl.meanings_of(&[code(3), code(2), code(9)]),
            vec!["listed", "spam source"]
        );
        // Error codes are never listed codes, even under a catch-all.
        assert!(rbl.listed_code(Ipv4Addr::new(127, 255, 255, 254)).is_none());
        assert!(rbl.error_code(Ipv4Addr::new(127, 255, 255, 254)).is_some());
    }

    #[test]
    fn ignored_codes_respect_specificity() {
        let mut rbl = RblDefinition::simple("rep.example.org".parse().unwrap(), "x", Severity::Low);
        rbl.listed_codes.clear();
        rbl.listed_codes
            .insert(CodePattern::low(10), ListedCode::new("bad", Severity::High));
        rbl.ignored_codes.insert("127.0.0.0/24".parse().unwrap());
        assert!(rbl.is_ignored_code(code(20)));
        assert!(
            !rbl.is_ignored_code(code(10)),
            "a more specific listed code wins"
        );
        assert!(!rbl.is_ignored_code(Ipv4Addr::new(127, 0, 1, 1)));
    }

    #[test]
    fn validation() {
        let good = RblDefinition::simple("bl.example.org".parse().unwrap(), "x", Severity::Low);
        assert_eq!(good.validate(), Ok(()));

        let mut bad = good.clone();
        bad.listed_codes.clear();
        assert_eq!(bad.validate(), Err(RblDefinitionError::NoListedCodes));

        let mut bad = good.clone();
        bad.families = Families {
            ipv4: false,
            ipv6: false,
        };
        assert_eq!(bad.validate(), Err(RblDefinitionError::NoFamilies));

        let mut bad = good.clone();
        bad.ignored_codes.insert(CodePattern::ANY);
        assert_eq!(
            bad.validate(),
            Err(RblDefinitionError::ListedAndIgnored(CodePattern::ANY))
        );

        let mut bad = good;
        bad.name = "  ".into();
        assert_eq!(bad.validate(), Err(RblDefinitionError::EmptyName));
    }

    #[test]
    fn minimal_json_gets_defaults() {
        let rbl: RblDefinition = serde_json::from_str(
            r#"{"zone":"bl.example.org","name":"Example",
                "listed_codes":{"127.0.0.2":{"meaning":"listed","severity":"high"}}}"#,
        )
        .unwrap();
        assert_eq!(rbl.families, Families::V4);
        assert_eq!(rbl.confirm_listed, DEFAULT_CONFIRM_LISTED);
        assert_eq!(rbl.confirm_cleared.get(), 2);
        assert_eq!(rbl.max_qps.get(), 20);
        assert_eq!(rbl.max_concurrency.get(), 8);
        assert!(rbl.fetch_txt);
        assert_eq!(rbl.error_codes, default_error_codes());
        let json = serde_json::to_value(&rbl).unwrap();
        assert_eq!(json["listed_codes"]["127.0.0.2"]["severity"], "high");
        assert_eq!(json["error_codes"]["127.255.255.0/24"]["reason"], "other");
        assert_eq!(serde_json::from_value::<RblDefinition>(json).unwrap(), rbl);
    }
}
