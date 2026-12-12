//! The built-in RBL catalog (plan section 3.4), seeded on first boot and editable afterwards.

use std::{collections::BTreeMap, net::Ipv4Addr};

use super::{
    rbl::{
        CodePattern, Families, ListedCode, RblDefinition, RefusalCode, RefusalReason,
        default_error_codes,
    },
    severity::Severity,
    zone::{RblZone, ZoneError},
};

/// Deployment-specific inputs for the catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogOptions {
    /// Spamhaus Data Query Service key. When set, `<key>.zen.dq.spamhaus.net` replaces the
    /// public `zen.spamhaus.org` mirror (required from cloud and hosting networks).
    pub spamhaus_dqs_key: Option<String>,
    /// Abusix Mail Intelligence key. When set, `<key>.combined.mail.abusix.zone` is added.
    pub abusix_key: Option<String>,
}

/// One built-in zone and whether it is enabled when first seeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// How to query and interpret the zone.
    pub definition: RblDefinition,
    /// Whether the zone is enabled by default. Low-severity breadth lists and the UCEPROTECT
    /// level 2/3 zones are opt-in.
    pub enabled: bool,
}

fn listed(codes: &[(CodePattern, &str, Severity)]) -> BTreeMap<CodePattern, ListedCode> {
    codes
        .iter()
        .map(|(pattern, meaning, severity)| (*pattern, ListedCode::new(*meaning, *severity)))
        .collect()
}

fn simple(
    zone: &str,
    name: &str,
    severity: Severity,
    families: Families,
    enabled: bool,
) -> Result<CatalogEntry, ZoneError> {
    let mut definition = RblDefinition::simple(RblZone::new(zone)?, name, severity);
    definition.families = families;
    Ok(CatalogEntry {
        definition,
        enabled,
    })
}

/// The Spamhaus ZEN zone: the public mirror, or the DQS zone when a key is given.
///
/// Listed codes: SBL `.2`, CSS `.3`, XBL `.4`–`.7` and DROP `.9` are critical, BCL `.30` is
/// high and PBL `.10`/`.11` informational. Answers in `127.255.255.0/24` are refusals:
/// `.252` malformed query, `.254` query through a public resolver, `.255` rate limited, and
/// `.250`/`.251` access problems of the querying account.
///
/// ```
/// use blacklister_core::domain::spamhaus_zen;
///
/// assert_eq!(spamhaus_zen(None).unwrap().zone.as_str(), "zen.spamhaus.org");
/// let dqs = spamhaus_zen(Some("abc123")).unwrap();
/// assert_eq!(dqs.zone.as_str(), "abc123.zen.dq.spamhaus.net");
/// ```
pub fn spamhaus_zen(dqs_key: Option<&str>) -> Result<RblDefinition, ZoneError> {
    use Severity::{Critical, High, Info};

    let (zone, name) = match dqs_key {
        Some(key) => (
            RblZone::new(&format!("{}.zen.dq.spamhaus.net", key.trim()))?,
            "Spamhaus ZEN (DQS)",
        ),
        None => (RblZone::new("zen.spamhaus.org")?, "Spamhaus ZEN"),
    };
    let mut definition = RblDefinition::simple(zone, name, Critical);
    definition.families = Families::BOTH;
    definition.listed_codes = listed(&[
        (CodePattern::low(2), "SBL (Spamhaus Block List)", Critical),
        (CodePattern::low(3), "CSS (snowshoe spam)", Critical),
        (
            CodePattern::low(4),
            "XBL (exploited or infected host)",
            Critical,
        ),
        (
            CodePattern::low(5),
            "XBL (exploited or infected host)",
            Critical,
        ),
        (
            CodePattern::low(6),
            "XBL (exploited or infected host)",
            Critical,
        ),
        (
            CodePattern::low(7),
            "XBL (exploited or infected host)",
            Critical,
        ),
        (
            CodePattern::low(9),
            "DROP (hijacked or criminal network)",
            Critical,
        ),
        (
            CodePattern::low(10),
            "PBL (ISP maintained policy list)",
            Info,
        ),
        (
            CodePattern::low(11),
            "PBL (Spamhaus maintained policy list)",
            Info,
        ),
        (CodePattern::low(30), "BCL (botnet controller)", High),
    ]);
    definition.error_codes = default_error_codes();
    let refusals = [
        (
            250,
            RefusalReason::AccessDenied,
            "Spamhaus refused the query: account or key problem (.250)",
        ),
        (
            251,
            RefusalReason::AccessDenied,
            "Spamhaus refused the query: account or key problem (.251)",
        ),
        (
            252,
            RefusalReason::InvalidQuery,
            "Spamhaus: malformed query name (.252)",
        ),
        (
            254,
            RefusalReason::PublicResolver,
            "Spamhaus: query through a public or open resolver (.254)",
        ),
        (
            255,
            RefusalReason::RateLimited,
            "Spamhaus: excessive number of queries (.255)",
        ),
    ];
    for (last, reason, meaning) in refusals {
        if let Some(pattern) = CodePattern::exact(Ipv4Addr::new(127, 255, 255, last)) {
            definition
                .error_codes
                .insert(pattern, RefusalCode::new(reason, meaning));
        }
    }
    // The PBL part of ZEN lists documentation space (all of 198.51.100.0/24 and
    // 203.0.113.0/24, parts of 192.0.2.0/24, answering `.10`/`.11`), so the random TEST-NET
    // wildcard probe would mark the zone down most of the time. Wildcarding zones and
    // NXDOMAIN-rewriting resolvers are still caught by the 127.0.0.1 / ::ffff:7f00:1
    // negative probes.
    definition.health_overrides.skip_wildcard = true;
    Ok(definition)
}

fn dronebl() -> Result<CatalogEntry, ZoneError> {
    use Severity::High;

    let mut entry = simple("dnsbl.dronebl.org", "DroneBL", High, Families::BOTH, true)?;
    // DroneBL encodes the listing class in the last octet. Class 1 ("testing") is what the
    // RFC 5782 test point answers with; it is not a listing.
    entry.definition.listed_codes = listed(&[
        (CodePattern::low(3), "IRC spam drone", High),
        (CodePattern::low(5), "bottler", High),
        (CodePattern::low(6), "unknown worm or spambot", High),
        (CodePattern::low(7), "DDoS drone", High),
        (CodePattern::low(8), "open SOCKS proxy", High),
        (CodePattern::low(9), "open HTTP proxy", High),
        (CodePattern::low(10), "proxy chain", High),
        (CodePattern::low(11), "web page proxy", High),
        (CodePattern::low(12), "open DNS resolver", High),
        (CodePattern::low(13), "automated dictionary attacks", High),
        (CodePattern::low(14), "open WinGate proxy", High),
        (CodePattern::low(15), "compromised router or gateway", High),
        (CodePattern::low(16), "autorooting worm", High),
        (
            CodePattern::low(17),
            "automatically determined botnet address",
            High,
        ),
        (
            CodePattern::low(18),
            "DNS/MX type hostname detected on IRC",
            High,
        ),
        (CodePattern::low(19), "abused VPN service", High),
        (CodePattern::low(255), "uncategorized threat class", High),
    ]);
    entry
        .definition
        .health_overrides
        .extra_positive_codes
        .insert(CodePattern::low(1));
    Ok(entry)
}

fn mailspike() -> Result<CatalogEntry, ZoneError> {
    use Severity::{High, Low};

    let mut entry = simple("bl.mailspike.net", "Mailspike BL", High, Families::V4, true)?;
    entry.definition.listed_codes = listed(&[
        (CodePattern::low(2), "active spam wave", High),
        (CodePattern::low(10), "worst reputation (L5)", High),
        (CodePattern::low(11), "very bad reputation (L4)", High),
        (CodePattern::low(12), "bad reputation (L3)", Low),
        (CodePattern::low(13), "suspicious behaviour (L2)", Low),
        (CodePattern::low(14), "suspicious behaviour (L1)", Low),
    ]);
    Ok(entry)
}

/// Builds the built-in catalog.
///
/// Fails only if a configured key does not form a valid zone label.
///
/// ```
/// use blacklister_core::domain::{CatalogOptions, builtin_catalog};
///
/// let catalog = builtin_catalog(&CatalogOptions::default()).unwrap();
/// assert!(catalog.iter().any(|e| e.definition.zone.as_str() == "zen.spamhaus.org" && e.enabled));
/// assert!(catalog.iter().all(|e| e.definition.validate().is_ok()));
/// ```
pub fn builtin_catalog(options: &CatalogOptions) -> Result<Vec<CatalogEntry>, ZoneError> {
    use Severity::{High, Info, Low, Medium};

    let (v4, both) = (Families::V4, Families::BOTH);
    let mut catalog = vec![
        CatalogEntry {
            definition: spamhaus_zen(options.spamhaus_dqs_key.as_deref())?,
            enabled: true,
        },
        simple(
            "b.barracudacentral.org",
            "Barracuda Reputation Block List",
            High,
            v4,
            true,
        )?,
        simple("bl.spamcop.net", "SpamCop", High, v4, true)?,
        dronebl()?,
        mailspike()?,
        simple(
            "psbl.surriel.com",
            "Passive Spam Block List",
            Medium,
            v4,
            true,
        )?,
        simple(
            "dnsbl-1.uceprotect.net",
            "UCEPROTECT Level 1",
            Medium,
            v4,
            true,
        )?,
        simple(
            "dnsbl-2.uceprotect.net",
            "UCEPROTECT Level 2",
            Info,
            v4,
            false,
        )?,
        simple(
            "dnsbl-3.uceprotect.net",
            "UCEPROTECT Level 3",
            Info,
            v4,
            false,
        )?,
        simple("bl.blocklist.de", "blocklist.de", Medium, both, true)?,
        simple("all.spamrats.com", "SpamRATS", Medium, v4, true)?,
        simple("ips.backscatterer.org", "Backscatterer", Low, v4, false)?,
        simple("all.s5h.net", "s5h.net", Low, both, false)?,
        simple(
            "bl.spameatingmonkey.net",
            "Spam Eating Monkey",
            Low,
            v4,
            false,
        )?,
        simple(
            "bl.ipv6.spameatingmonkey.net",
            "Spam Eating Monkey (IPv6)",
            Low,
            Families::V6,
            false,
        )?,
        simple("bl.0spam.org", "0spam", Low, v4, false)?,
        simple("bl.nordspam.com", "NordSpam", Low, v4, false)?,
        simple("dnsbl.justspam.org", "JustSpam", Low, v4, false)?,
    ];
    if let Some(key) = options.abusix_key.as_deref() {
        let zone = format!("{}.combined.mail.abusix.zone", key.trim());
        catalog.push(simple(
            &zone,
            "Abusix Mail Intelligence (combined)",
            High,
            both,
            true,
        )?);
    }
    Ok(catalog)
}

/// Zones that earlier versions shipped and that are dead, broken or subsets of ZEN. They are
/// never seeded, and importers skip them.
pub const DROPPED_ZONES: &[&str] = &[
    "dnsbl.sorbs.net",
    "blacklist.sci.kun.nl",
    "dnsbl.tornevall.org",
    "bl.drmx.org",
    "db.wpbl.info",
    "ix.dnsbl.manitu.net",
    "access.redhawk.org",
    "free.v4bl.org",
    "cbl.abuseat.org",
    "sbl.spamhaus.org",
    "xbl.spamhaus.org",
    "pbl.spamhaus.org",
    "bogons.cymru.com",
    "hostkarma.junkemailfilter.com",
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn entry<'a>(catalog: &'a [CatalogEntry], zone: &str) -> &'a CatalogEntry {
        catalog
            .iter()
            .find(|e| e.definition.zone.as_str() == zone)
            .unwrap()
    }

    fn code(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, last)
    }

    #[test]
    fn catalog_is_valid_and_has_unique_zones() {
        let catalog = builtin_catalog(&CatalogOptions::default()).unwrap();
        let zones: BTreeSet<_> = catalog.iter().map(|e| e.definition.zone.clone()).collect();
        assert_eq!(zones.len(), catalog.len());
        for e in &catalog {
            assert_eq!(e.definition.validate(), Ok(()), "{}", e.definition.zone);
            assert!(!DROPPED_ZONES.contains(&e.definition.zone.as_str()));
        }
        insta::assert_json_snapshot!(
            "builtin_catalog_overview",
            catalog
                .iter()
                .map(|e| {
                    let severities: BTreeSet<_> = e
                        .definition
                        .listed_codes
                        .values()
                        .map(|c| c.severity)
                        .collect();
                    serde_json::json!({
                        "zone": e.definition.zone,
                        "enabled": e.enabled,
                        "ipv4": e.definition.families.ipv4,
                        "ipv6": e.definition.families.ipv6,
                        "severities": severities,
                    })
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn spamhaus_codes_and_severities() {
        let zen = spamhaus_zen(None).unwrap();
        let expect = [
            (2, Severity::Critical),
            (3, Severity::Critical),
            (4, Severity::Critical),
            (9, Severity::Critical),
            (10, Severity::Info),
            (11, Severity::Info),
            (30, Severity::High),
        ];
        for (last, severity) in expect {
            assert_eq!(
                zen.listed_code(code(last)).unwrap().severity,
                severity,
                ".{last}"
            );
        }
        assert!(zen.listed_code(code(1)).is_none());
        assert!(zen.listed_code(code(8)).is_none());

        let reason = |last| {
            zen.error_code(Ipv4Addr::new(127, 255, 255, last))
                .unwrap()
                .reason
        };
        assert_eq!(reason(250), RefusalReason::AccessDenied);
        assert_eq!(reason(251), RefusalReason::AccessDenied);
        assert_eq!(reason(252), RefusalReason::InvalidQuery);
        assert_eq!(reason(254), RefusalReason::PublicResolver);
        assert_eq!(reason(255), RefusalReason::RateLimited);
        assert_eq!(reason(1), RefusalReason::Other);
    }

    #[test]
    fn keys_select_dqs_and_abusix_zones() {
        let options = CatalogOptions {
            spamhaus_dqs_key: Some(" MyKey123 ".into()),
            abusix_key: Some("abusixkey".into()),
        };
        let catalog = builtin_catalog(&options).unwrap();
        assert!(
            catalog
                .iter()
                .all(|e| e.definition.zone.as_str() != "zen.spamhaus.org")
        );
        let dqs = entry(&catalog, "mykey123.zen.dq.spamhaus.net");
        assert_eq!(
            dqs.definition.listed_codes,
            spamhaus_zen(None).unwrap().listed_codes
        );
        assert!(entry(&catalog, "abusixkey.combined.mail.abusix.zone").enabled);

        let bad = CatalogOptions {
            spamhaus_dqs_key: Some("not a key".into()),
            abusix_key: None,
        };
        assert!(builtin_catalog(&bad).is_err());
    }

    #[test]
    fn quirks_are_encoded() {
        let catalog = builtin_catalog(&CatalogOptions::default()).unwrap();

        let dronebl = &entry(&catalog, "dnsbl.dronebl.org").definition;
        assert!(
            dronebl
                .health_overrides
                .extra_positive_codes
                .contains(&CodePattern::low(1))
        );
        assert!(
            dronebl.listed_code(code(1)).is_none(),
            "the testing class is not a listing"
        );
        assert!(dronebl.listed_code(code(3)).is_some());
        assert!(dronebl.families.ipv6);

        let mailspike = &entry(&catalog, "bl.mailspike.net").definition;
        for last in [2, 10, 11] {
            assert_eq!(
                mailspike.listed_code(code(last)).unwrap().severity,
                Severity::High
            );
        }
        for last in [12, 13, 14] {
            assert_eq!(
                mailspike.listed_code(code(last)).unwrap().severity,
                Severity::Low
            );
        }

        assert!(!entry(&catalog, "dnsbl-2.uceprotect.net").enabled);
        assert!(!entry(&catalog, "bl.0spam.org").enabled);
        assert_eq!(
            entry(&catalog, "bl.ipv6.spameatingmonkey.net")
                .definition
                .families,
            Families::V6
        );
    }
}
