//! Validated RBL zone names.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Longest zone accepted: a DNS name is at most 253 characters and the IPv6 query prefix
/// (32 nibbles and 32 dots) needs 64 of them.
const MAX_ZONE_LEN: usize = 253 - 64;

/// Reasons a string is rejected as an RBL zone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZoneError {
    /// The zone is empty.
    #[error("zone is empty")]
    Empty,
    /// The zone leaves no room for the reversed IPv6 address in a DNS name.
    #[error("zone is longer than {MAX_ZONE_LEN} characters")]
    TooLong,
    /// A zone needs at least two labels, for example `bl.example`.
    #[error("zone `{0}` must contain at least two labels")]
    SingleLabel(String),
    /// A label is empty, longer than 63 characters, starts or ends with a hyphen or contains
    /// a character other than ASCII letters, digits, `-` and `_`.
    #[error("zone `{zone}` has an invalid label `{label}`")]
    InvalidLabel {
        /// The rejected zone.
        zone: String,
        /// The offending label.
        label: String,
    },
}

/// The DNS zone of an RBL, such as `zen.spamhaus.org`.
///
/// Stored lowercase without a trailing dot; the dot is added when a query name is built (see
/// [`query_name`](super::query_name)).
///
/// ```
/// use blacklister_core::domain::RblZone;
///
/// let zone: RblZone = "Zen.Spamhaus.Org.".parse().unwrap();
/// assert_eq!(zone.as_str(), "zen.spamhaus.org");
/// assert!("not a zone".parse::<RblZone>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RblZone(String);

impl RblZone {
    /// Parses and normalizes a zone name.
    pub fn new(input: &str) -> Result<Self, ZoneError> {
        let zone = input.trim().trim_end_matches('.').to_ascii_lowercase();
        if zone.is_empty() {
            return Err(ZoneError::Empty);
        }
        if zone.len() > MAX_ZONE_LEN {
            return Err(ZoneError::TooLong);
        }
        if !zone.contains('.') {
            return Err(ZoneError::SingleLabel(zone));
        }
        if let Some(label) = zone.split('.').find(|label| !is_valid_label(label)) {
            return Err(ZoneError::InvalidLabel {
                label: label.to_owned(),
                zone,
            });
        }
        Ok(Self(zone))
    }

    /// The normalized zone, lowercase and without a trailing dot.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl fmt::Display for RblZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RblZone {
    type Err = ZoneError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for RblZone {
    type Error = ZoneError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<RblZone> for String {
    fn from(zone: RblZone) -> Self {
        zone.0
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn zones_are_normalized() {
        assert_eq!(
            RblZone::new(" BL.SpamCop.net. ").unwrap().as_str(),
            "bl.spamcop.net"
        );
        assert_eq!(
            RblZone::new("key_1.zen.dq.spamhaus.net")
                .unwrap()
                .to_string(),
            "key_1.zen.dq.spamhaus.net"
        );
    }

    #[test]
    fn invalid_zones_are_rejected() {
        assert_matches!(RblZone::new(""), Err(ZoneError::Empty));
        assert_matches!(RblZone::new("."), Err(ZoneError::Empty));
        assert_matches!(RblZone::new("localhost"), Err(ZoneError::SingleLabel(_)));
        assert_matches!(RblZone::new("a..b"), Err(ZoneError::InvalidLabel { .. }));
        assert_matches!(
            RblZone::new("-a.example"),
            Err(ZoneError::InvalidLabel { .. })
        );
        assert_matches!(
            RblZone::new("a b.example"),
            Err(ZoneError::InvalidLabel { .. })
        );
        assert_matches!(
            RblZone::new("exa$mple.org"),
            Err(ZoneError::InvalidLabel { .. })
        );
        let long_label = format!("{}.example", "a".repeat(64));
        assert_matches!(
            RblZone::new(&long_label),
            Err(ZoneError::InvalidLabel { .. })
        );
        let long_zone = ["abcdefgh"; 30].join(".");
        assert_matches!(RblZone::new(&long_zone), Err(ZoneError::TooLong));
    }

    #[test]
    fn serde_validates_on_deserialize() {
        let zone: RblZone = serde_json::from_str("\"ZEN.spamhaus.org\"").unwrap();
        assert_eq!(
            serde_json::to_string(&zone).unwrap(),
            "\"zen.spamhaus.org\""
        );
        assert!(serde_json::from_str::<RblZone>("\"nope\"").is_err());
    }
}
