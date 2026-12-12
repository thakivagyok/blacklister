//! DNSBL query names (RFC 5782).

use std::{
    fmt::{self, Write as _},
    net::IpAddr,
};

use serde::{Deserialize, Serialize};

use super::zone::RblZone;

/// A fully qualified DNSBL query name, always ending in a dot.
///
/// The trailing dot makes the name absolute, so resolver search domains are never appended.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct QueryName(String);

impl QueryName {
    /// The name, including the trailing dot.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the name and returns the string.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for QueryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for QueryName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Builds the name to query for `ip` in `zone`.
///
/// - IPv4: the four octets in reverse order.
/// - IPv6: the 32 nibbles of the 16 raw bytes in reverse order (RFC 5782 section 2.4).
///
/// The address is used exactly as given. In particular an IPv4-mapped IPv6 address is *not*
/// unmapped, because the IPv6 health test points (`::ffff:7f00:2`) must be queried in nibble
/// form; monitored addresses are canonicalized earlier, when a [`Cidr`](super::Cidr) is
/// parsed.
///
/// ```
/// use blacklister_core::domain::{RblZone, query_name};
///
/// let zone: RblZone = "zen.spamhaus.org".parse().unwrap();
/// let name = query_name("192.0.2.99".parse().unwrap(), &zone);
/// assert_eq!(name.as_str(), "99.2.0.192.zen.spamhaus.org.");
///
/// let name = query_name("2001:db8::1".parse().unwrap(), &zone);
/// assert!(name.as_str().starts_with("1.0.0.0."));
/// assert!(name.as_str().ends_with(".8.b.d.0.1.0.0.2.zen.spamhaus.org."));
/// ```
pub fn query_name(ip: IpAddr, zone: &RblZone) -> QueryName {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let zone = zone.as_str();
    let mut name = String::with_capacity(64 + zone.len() + 1);
    match ip {
        IpAddr::V4(v4) => {
            for octet in v4.octets().iter().rev() {
                // Writing to a `String` cannot fail.
                let _ = write!(name, "{octet}.");
            }
        }
        IpAddr::V6(v6) => {
            for byte in v6.octets().iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    name.push(char::from(HEX[usize::from(nibble)]));
                    name.push('.');
                }
            }
        }
    }
    name.push_str(zone);
    name.push('.');
    QueryName(name)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    fn zone() -> RblZone {
        "bl.example.org".parse().unwrap()
    }

    /// Test-only inverse of [`query_name`].
    fn parse_back(name: &QueryName, zone: &RblZone) -> IpAddr {
        let suffix = format!(".{zone}.");
        let prefix = name.as_str().strip_suffix(&suffix).unwrap();
        let labels: Vec<&str> = prefix.split('.').collect();
        match labels.len() {
            4 => {
                let octets: Vec<u8> = labels.iter().rev().map(|l| l.parse().unwrap()).collect();
                IpAddr::V4(Ipv4Addr::from_octets([
                    octets[0], octets[1], octets[2], octets[3],
                ]))
            }
            32 => {
                let nibbles: Vec<u8> = labels
                    .iter()
                    .rev()
                    .map(|l| {
                        assert_eq!(l.len(), 1, "one nibble per label");
                        u8::from_str_radix(l, 16).unwrap()
                    })
                    .collect();
                let mut octets = [0u8; 16];
                for (i, pair) in nibbles.chunks(2).enumerate() {
                    octets[i] = (pair[0] << 4) | pair[1];
                }
                IpAddr::V6(Ipv6Addr::from_octets(octets))
            }
            other => panic!("unexpected label count {other}"),
        }
    }

    #[test]
    fn known_names() {
        let cases = [
            ("127.0.0.2", "2.0.0.127.bl.example.org."),
            ("1.2.3.4", "4.3.2.1.bl.example.org."),
            ("255.0.10.200", "200.10.0.255.bl.example.org."),
            (
                "2001:db8:7ca6:22::45",
                "5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.2.0.0.6.a.c.7.8.b.d.0.1.0.0.2.bl.example.org.",
            ),
            (
                "::1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.example.org.",
            ),
            (
                // The RFC 5782 IPv6 test point must stay in nibble form.
                "::ffff:7f00:2",
                "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.example.org.",
            ),
        ];
        for (ip, expected) in cases {
            assert_eq!(
                query_name(ip.parse().unwrap(), &zone()).as_str(),
                expected,
                "{ip}"
            );
        }
    }

    proptest! {
        #[test]
        fn ipv4_names_round_trip(bits in any::<u32>()) {
            let ip = IpAddr::V4(Ipv4Addr::from_bits(bits));
            let name = query_name(ip, &zone());
            prop_assert!(name.as_str().ends_with(".bl.example.org."));
            prop_assert_eq!(parse_back(&name, &zone()), ip);
        }

        #[test]
        fn ipv6_names_round_trip(bits in any::<u128>()) {
            let ip = IpAddr::V6(Ipv6Addr::from_bits(bits));
            let name = query_name(ip, &zone());
            // 32 nibbles, 32 dots, zone, trailing dot.
            prop_assert_eq!(name.as_str().len(), 64 + zone().as_str().len() + 1);
            prop_assert!(name.as_str().is_ascii());
            prop_assert_eq!(name.as_str(), name.as_str().to_ascii_lowercase());
            prop_assert_eq!(parse_back(&name, &zone()), ip);
        }
    }
}
