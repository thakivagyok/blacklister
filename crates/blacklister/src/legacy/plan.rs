//! The pure part of the import: turning the legacy rows and the old environment variables
//! into targets and transitions, without touching any store.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
};

use blacklister_core::domain::{Cidr, CidrLimits, ListingStatus, RblZone, canonical_ip};
use blacklister_core::storage::NewTarget;
use jiff::{Timestamp, civil::DateTime, tz::TimeZone};

use crate::config::SecretString;

/// Description of the targets created from `MONITORED_IPS`.
pub(crate) const TARGET_DESCRIPTION: &str = "imported from the legacy MONITORED_IPS";

/// A `checkTimestamp` as stored by Prisma: integer milliseconds since the epoch, or text
/// when written by SQLite itself (`CURRENT_TIMESTAMP`) or an older client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LegacyTimestamp {
    /// Milliseconds since the Unix epoch.
    Millis(i64),
    /// `YYYY-MM-DD HH:MM:SS[.fff]` (UTC), RFC 3339, or milliseconds as text.
    Text(String),
}

impl LegacyTimestamp {
    /// The instant, if the value is recognizable.
    pub(crate) fn parse(&self) -> Option<Timestamp> {
        match self {
            Self::Millis(millis) => Timestamp::from_millisecond(*millis).ok(),
            Self::Text(text) => {
                let text = text.trim();
                if let Ok(millis) = text.parse::<i64>() {
                    return Timestamp::from_millisecond(millis).ok();
                }
                if let Ok(timestamp) = text.parse::<Timestamp>() {
                    return Some(timestamp);
                }
                text.replacen(' ', "T", 1)
                    .parse::<DateTime>()
                    .ok()
                    .and_then(|civil| TimeZone::UTC.to_timestamp(civil).ok())
            }
        }
    }
}

/// One row of `blacklist_history` with status `listed` or `not_listed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LegacyRow {
    /// Prisma `cuid()`; makes the imported event id deterministic.
    pub(crate) id: String,
    /// `ipAddress`.
    pub(crate) ip: String,
    /// `rblDomain`.
    pub(crate) rbl_domain: String,
    /// `status`: `listed` or `not_listed`.
    pub(crate) status: String,
    /// `checkTimestamp`.
    pub(crate) checked_at: LegacyTimestamp,
    /// `aRecords`: a JSON array of strings, or `null`.
    pub(crate) a_records: Option<String>,
    /// `txtRecords`: records joined with a literal `\n`.
    pub(crate) txt_records: Option<String>,
}

/// What was read from the legacy database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LegacyData {
    /// Transition rows (`listed`, `not_listed`), in any order.
    pub(crate) rows: Vec<LegacyRow>,
    /// Rows with an error status, which carry no listing information.
    pub(crate) error_rows: u64,
}

/// Inputs of [`ImportPlan::build`] besides the database content.
#[derive(Debug)]
pub(crate) struct PlanInput<'a> {
    /// The old `MONITORED_IPS`: comma-separated addresses and blocks.
    pub(crate) monitored_ips: &'a str,
    /// The old `RBL_DOMAINS_TO_USE`; empty means every zone.
    pub(crate) rbls: &'a str,
    /// The old `API_KEY`.
    pub(crate) api_key: Option<SecretString>,
    /// Size caps of targets (`scan.min_ipv4_prefix_len`, `scan.min_ipv6_prefix_len`).
    pub(crate) limits: CidrLimits,
    /// `security.allow_private_targets`.
    pub(crate) allow_private_targets: bool,
}

/// Direction of a legacy transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransitionKind {
    /// The address became listed.
    Listed,
    /// The listing was cleared.
    Cleared,
}

/// One legacy transition, ready to become a `source = legacy` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LegacyTransition {
    /// The legacy row id.
    pub(crate) legacy_id: String,
    /// The address (canonical).
    pub(crate) ip: IpAddr,
    /// The zone.
    pub(crate) zone: RblZone,
    /// Listed or cleared.
    pub(crate) kind: TransitionKind,
    /// Status before, from the preceding legacy transition of the same pair.
    pub(crate) from: ListingStatus,
    /// When the old version recorded it.
    pub(crate) at: Timestamp,
    /// Return codes of a listing.
    pub(crate) codes: Vec<Ipv4Addr>,
    /// TXT records of a listing.
    pub(crate) txt: Vec<String>,
}

/// Why a legacy row is not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SkipReason {
    /// `error_*` statuses carry no listing information.
    ErrorStatus,
    /// The address is not inside any imported target.
    NotMonitored,
    /// The zone is not in `--rbls`.
    ZoneNotSelected,
    /// The zone is not in the catalog (for example a dropped zone such as SORBS).
    ZoneNotInCatalog,
    /// The address, zone or timestamp does not parse.
    Unparseable,
}

impl SkipReason {
    /// Human-readable reason.
    pub(crate) const fn describe(self) -> &'static str {
        match self {
            Self::ErrorStatus => "error status (no listing information)",
            Self::NotMonitored => "address outside --monitored-ips",
            Self::ZoneNotSelected => "zone not in --rbls",
            Self::ZoneNotInCatalog => "zone not in the catalog",
            Self::Unparseable => "unparseable address, zone or timestamp",
        }
    }
}

/// Everything the import will do, computed without a store.
#[derive(Debug)]
pub(crate) struct ImportPlan {
    /// Targets from `MONITORED_IPS`, canonical and deduplicated.
    pub(crate) targets: Vec<NewTarget>,
    /// `MONITORED_IPS` entries that were rejected, with the reason.
    pub(crate) rejected_targets: Vec<(String, String)>,
    /// Transitions in chronological order.
    pub(crate) transitions: Vec<LegacyTransition>,
    /// Rows not imported, by reason.
    pub(crate) skipped: BTreeMap<SkipReason, u64>,
    /// The old API key.
    pub(crate) api_key: Option<SecretString>,
}

/// Splits a comma-separated list, dropping empty items.
fn split_list(list: &str) -> impl Iterator<Item = &str> {
    list.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Return codes from the `aRecords` JSON; anything unexpected yields no codes.
fn parse_codes(a_records: Option<&str>) -> Vec<Ipv4Addr> {
    a_records
        .and_then(|json| serde_json::from_str::<Vec<String>>(json).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|code| code.trim().parse().ok())
        .collect()
}

/// TXT records: the old version joined them with a literal backslash-n.
fn parse_txt(txt: Option<&str>) -> Vec<String> {
    txt.map_or_else(Vec::new, |txt| {
        txt.split("\\n")
            .flat_map(str::lines)
            .map(str::trim)
            .filter(|record| !record.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

impl ImportPlan {
    /// Builds the plan. Never fails: every rejected input is reported.
    pub(crate) fn build(data: &LegacyData, input: &PlanInput<'_>) -> Self {
        let mut rejected_targets = Vec::new();
        let mut cidrs = BTreeSet::new();
        for entry in split_list(input.monitored_ips) {
            let checked = Cidr::parse(entry)
                .map_err(|error| error.to_string())
                .and_then(|cidr| {
                    cidr.check_size(input.limits)
                        .map_err(|error| error.to_string())?;
                    if !input.allow_private_targets {
                        cidr.check_global().map_err(|error| error.to_string())?;
                    }
                    Ok(cidr)
                });
            match checked {
                Ok(cidr) => {
                    cidrs.insert(cidr);
                }
                Err(reason) => rejected_targets.push((entry.to_owned(), reason)),
            }
        }

        let selected: BTreeSet<RblZone> = split_list(input.rbls)
            .filter_map(|zone| RblZone::new(zone).ok())
            .collect();

        let mut skipped = BTreeMap::new();
        if data.error_rows > 0 {
            skipped.insert(SkipReason::ErrorStatus, data.error_rows);
        }
        let mut candidates = Vec::new();
        for row in &data.rows {
            let parsed = (
                row.ip.trim().parse::<IpAddr>().ok().map(canonical_ip),
                RblZone::new(&row.rbl_domain).ok(),
                row.checked_at.parse(),
                match row.status.as_str() {
                    "listed" => Some(TransitionKind::Listed),
                    "not_listed" => Some(TransitionKind::Cleared),
                    _ => None,
                },
            );
            let (Some(ip), Some(zone), Some(at), Some(kind)) = parsed else {
                *skipped.entry(SkipReason::Unparseable).or_default() += 1;
                continue;
            };
            if !cidrs.iter().any(|cidr| cidr.contains(ip)) {
                *skipped.entry(SkipReason::NotMonitored).or_default() += 1;
                continue;
            }
            if !selected.is_empty() && !selected.contains(&zone) {
                *skipped.entry(SkipReason::ZoneNotSelected).or_default() += 1;
                continue;
            }
            candidates.push((at, row, ip, zone, kind));
        }
        candidates.sort_by(|left, right| (left.0, &left.1.id).cmp(&(right.0, &right.1.id)));

        let mut last: HashMap<(IpAddr, RblZone), ListingStatus> = HashMap::new();
        let transitions = candidates
            .into_iter()
            .map(|(at, row, ip, zone, kind)| {
                let to = match kind {
                    TransitionKind::Listed => ListingStatus::Listed,
                    TransitionKind::Cleared => ListingStatus::NotListed,
                };
                let from = last.insert((ip, zone.clone()), to).unwrap_or(match kind {
                    // The old version only recorded a clear after a listing.
                    TransitionKind::Listed => ListingStatus::Unknown,
                    TransitionKind::Cleared => ListingStatus::Listed,
                });
                let listed = kind == TransitionKind::Listed;
                LegacyTransition {
                    legacy_id: row.id.clone(),
                    ip,
                    zone,
                    kind,
                    from,
                    at,
                    codes: if listed {
                        parse_codes(row.a_records.as_deref())
                    } else {
                        Vec::new()
                    },
                    txt: if listed {
                        parse_txt(row.txt_records.as_deref())
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect();

        Self {
            targets: cidrs
                .into_iter()
                .map(|cidr| NewTarget {
                    description: Some(TARGET_DESCRIPTION.to_owned()),
                    ..NewTarget::new(cidr)
                })
                .collect(),
            rejected_targets,
            transitions,
            skipped,
            api_key: input.api_key.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_in_every_legacy_representation() {
        let expected: Timestamp = "2025-05-30T22:47:11.123Z".parse().unwrap();
        for raw in [
            LegacyTimestamp::Millis(expected.as_millisecond()),
            LegacyTimestamp::Text(expected.as_millisecond().to_string()),
            LegacyTimestamp::Text("2025-05-30T22:47:11.123Z".to_owned()),
            LegacyTimestamp::Text("2025-05-30 22:47:11.123".to_owned()),
        ] {
            assert_eq!(raw.parse(), Some(expected), "{raw:?}");
        }
        assert_eq!(
            LegacyTimestamp::Text("2025-05-30 22:47:11".to_owned()).parse(),
            Some("2025-05-30T22:47:11Z".parse().unwrap())
        );
        assert_eq!(LegacyTimestamp::Text("yesterday".to_owned()).parse(), None);
    }

    #[test]
    fn codes_and_txt() {
        assert_eq!(
            parse_codes(Some(r#"["127.0.0.2","127.0.0.4","nope"]"#)),
            vec![Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 4)]
        );
        assert_eq!(parse_codes(Some("null")).len(), 0);
        assert_eq!(parse_codes(None).len(), 0);
        assert_eq!(
            parse_txt(Some(r"first record\nsecond record")),
            vec!["first record", "second record"]
        );
    }
}
