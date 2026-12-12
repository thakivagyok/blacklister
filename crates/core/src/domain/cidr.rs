//! Validated, canonical CIDR blocks.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use super::{
    addr::{AddressScope, range_special_scope},
    ranges::IpRange,
};

/// IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    /// IPv4.
    #[serde(rename = "ipv4")]
    V4,
    /// IPv6.
    #[serde(rename = "ipv6")]
    V6,
}

impl IpFamily {
    /// The family of an address. IPv4-mapped IPv6 addresses count as IPv6 here; canonicalize
    /// with [`canonical_ip`](super::canonical_ip) first if that is not wanted.
    pub const fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// `ipv4` or `ipv6`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reasons a CIDR block is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// The input is neither an IP address nor `address/prefix`.
    #[error("`{0}` is not an IP address or CIDR block")]
    Invalid(String),
    /// The block covers more addresses than the configured cap allows.
    #[error("{cidr} is too large: the shortest allowed {family} prefix is /{min_prefix}")]
    TooLarge {
        /// The rejected block.
        cidr: Cidr,
        /// Its address family.
        family: IpFamily,
        /// The shortest prefix the limits allow for that family.
        min_prefix: u8,
    },
    /// The block overlaps private, loopback, link-local or otherwise reserved space.
    #[error("{cidr} overlaps non-global address space ({scope:?})")]
    NotGlobal {
        /// The rejected block.
        cidr: Cidr,
        /// The first special-purpose range it overlaps.
        scope: AddressScope,
    },
}

/// Size caps for monitored blocks: the shortest prefix accepted per family.
///
/// The defaults (IPv4 `/20`, 4096 addresses; IPv6 `/120`, 256 addresses) bound the number of
/// DNS queries one target can cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrLimits {
    /// Shortest IPv4 prefix accepted.
    pub min_v4_prefix: u8,
    /// Shortest IPv6 prefix accepted.
    pub min_v6_prefix: u8,
}

impl Default for CidrLimits {
    fn default() -> Self {
        Self {
            min_v4_prefix: 20,
            min_v6_prefix: 120,
        }
    }
}

/// A canonical CIDR block: host bits are zero and IPv4-mapped IPv6 blocks are stored as IPv4.
///
/// A bare address parses as a single-address block (`/32` or `/128`).
///
/// ```
/// use blacklister_core::domain::Cidr;
///
/// let cidr: Cidr = "192.0.2.77/24".parse().unwrap();
/// assert_eq!(cidr.to_string(), "192.0.2.0/24");
/// assert_eq!(cidr.address_count(), 256);
///
/// let single: Cidr = "::ffff:192.0.2.1".parse().unwrap();
/// assert_eq!(single.to_string(), "192.0.2.1/32");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr(IpNet);

impl Cidr {
    /// Parses an address or `address/prefix` and canonicalizes it.
    pub fn parse(input: &str) -> Result<Self, CidrError> {
        let trimmed = input.trim();
        let net = if trimmed.contains('/') {
            trimmed.parse::<IpNet>().ok()
        } else {
            trimmed.parse::<IpAddr>().ok().map(IpNet::from)
        };
        net.map(Self::from_net)
            .ok_or_else(|| CidrError::Invalid(input.to_owned()))
    }

    /// The single-address block containing `ip`.
    pub fn from_ip(ip: IpAddr) -> Self {
        Self::from_net(IpNet::from(ip))
    }

    /// Canonicalizes an [`IpNet`]: truncates host bits and unmaps IPv4-mapped IPv6 blocks.
    pub fn from_net(net: IpNet) -> Self {
        let net = net.trunc();
        if let IpNet::V6(v6) = net
            && v6.prefix_len() >= 96
            && let Some(v4) = v6.network().to_ipv4_mapped()
            && let Ok(mapped) = Ipv4Net::new(v4, v6.prefix_len() - 96)
        {
            return Self(IpNet::V4(mapped));
        }
        Self(net)
    }

    /// The underlying network.
    pub const fn as_net(&self) -> IpNet {
        self.0
    }

    /// The address family of the block.
    pub const fn family(&self) -> IpFamily {
        match self.0 {
            IpNet::V4(_) => IpFamily::V4,
            IpNet::V6(_) => IpFamily::V6,
        }
    }

    /// The prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.0.prefix_len()
    }

    /// The first address of the block (the network address).
    pub fn first(&self) -> IpAddr {
        self.0.network()
    }

    /// The last address of the block (the broadcast address for IPv4).
    pub fn last(&self) -> IpAddr {
        self.0.broadcast()
    }

    /// The block as an inclusive address range.
    pub fn range(&self) -> IpRange {
        IpRange::from_ordered(self.first(), self.last())
    }

    /// Number of addresses in the block, saturating at `u128::MAX` for `::/0`.
    ///
    /// Every address is counted, including the IPv4 network and broadcast addresses: each of
    /// them can be listed.
    pub fn address_count(&self) -> u128 {
        let host_bits = u32::from(self.0.max_prefix_len() - self.0.prefix_len());
        1u128.checked_shl(host_bits).unwrap_or(u128::MAX)
    }

    /// Whether `ip` (after unmapping IPv4-mapped addresses) is inside the block.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(&super::canonical_ip(ip))
    }

    /// Checks the block against the size caps.
    pub fn check_size(&self, limits: CidrLimits) -> Result<(), CidrError> {
        let (family, min_prefix) = match self.family() {
            IpFamily::V4 => (IpFamily::V4, limits.min_v4_prefix),
            IpFamily::V6 => (IpFamily::V6, limits.min_v6_prefix),
        };
        if self.prefix_len() < min_prefix {
            return Err(CidrError::TooLarge {
                cidr: *self,
                family,
                min_prefix,
            });
        }
        Ok(())
    }

    /// Checks that no address of the block is private, loopback, link-local or otherwise
    /// reserved (the target guard, plan section 7).
    ///
    /// ```
    /// use blacklister_core::domain::Cidr;
    ///
    /// assert!("198.41.0.0/24".parse::<Cidr>().unwrap().check_global().is_ok());
    /// assert!("10.0.0.0/24".parse::<Cidr>().unwrap().check_global().is_err());
    /// ```
    pub fn check_global(&self) -> Result<(), CidrError> {
        match range_special_scope(self.first(), self.last()) {
            Some(scope) => Err(CidrError::NotGlobal { cidr: *self, scope }),
            None => Ok(()),
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Cidr {
    type Error = CidrError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Cidr> for String {
    fn from(cidr: Cidr) -> Self {
        cidr.to_string()
    }
}

impl From<IpAddr> for Cidr {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<Ipv4Addr> for Cidr {
    fn from(ip: Ipv4Addr) -> Self {
        Self::from_ip(IpAddr::V4(ip))
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn parsing_canonicalizes() {
        let cases = [
            ("192.0.2.1", "192.0.2.1/32"),
            ("192.0.2.77/24", "192.0.2.0/24"),
            (" 10.1.2.3/8 ", "10.0.0.0/8"),
            ("2001:DB8::1", "2001:db8::1/128"),
            ("2001:db8::ff/120", "2001:db8::/120"),
            ("::ffff:192.0.2.9", "192.0.2.9/32"),
            ("::ffff:192.0.2.9/120", "192.0.2.0/24"),
            ("::ffff:0:0/96", "0.0.0.0/0"),
            ("::/0", "::/0"),
        ];
        for (input, expected) in cases {
            assert_eq!(cidr(input).to_string(), expected, "{input}");
        }
        // A prefix shorter than /96 cannot be expressed in IPv4 and stays IPv6.
        assert_eq!(cidr("::ffff:0:0/90").family(), IpFamily::V6);
    }

    #[test]
    fn invalid_input_is_rejected() {
        for input in [
            "",
            "nope",
            "192.0.2.1/33",
            "192.0.2/24",
            "2001:db8::/129",
            "1.2.3.4/",
        ] {
            assert_matches!(Cidr::parse(input), Err(CidrError::Invalid(_)), "{input}");
        }
    }

    #[test]
    fn bounds_counts_and_membership() {
        let net = cidr("192.0.2.0/24");
        assert_eq!(net.first(), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(net.last(), "192.0.2.255".parse::<IpAddr>().unwrap());
        assert_eq!(net.address_count(), 256);
        assert!(net.contains("192.0.2.200".parse().unwrap()));
        assert!(net.contains("::ffff:192.0.2.200".parse().unwrap()));
        assert!(!net.contains("192.0.3.0".parse().unwrap()));
        assert_eq!(cidr("2001:db8::/120").address_count(), 256);
        assert_eq!(cidr("::/0").address_count(), u128::MAX);
        assert_eq!(cidr("0.0.0.0/0").address_count(), 1 << 32);
    }

    #[test]
    fn size_caps_apply_per_family() {
        let limits = CidrLimits::default();
        assert!(cidr("198.41.0.0/20").check_size(limits).is_ok());
        assert_matches!(
            cidr("198.41.0.0/19").check_size(limits),
            Err(CidrError::TooLarge {
                family: IpFamily::V4,
                min_prefix: 20,
                ..
            })
        );
        assert!(cidr("2606:4700::/120").check_size(limits).is_ok());
        assert_matches!(
            cidr("2606:4700::/119").check_size(limits),
            Err(CidrError::TooLarge {
                family: IpFamily::V6,
                min_prefix: 120,
                ..
            })
        );
        let relaxed = CidrLimits {
            min_v4_prefix: 16,
            min_v6_prefix: 112,
        };
        assert!(cidr("198.41.0.0/16").check_size(relaxed).is_ok());
    }

    #[test]
    fn target_guard_rejects_non_global_blocks() {
        assert!(cidr("198.41.0.4").check_global().is_ok());
        assert!(cidr("2606:4700::/120").check_global().is_ok());
        for input in [
            "10.0.0.0/24",
            "127.0.0.2",
            "169.254.1.1",
            "100.64.0.0/20",
            "192.168.0.0/24",
            "::1",
            "fe80::1",
            "fd00::/120",
            "::ffff:10.0.0.1",
            "8.0.0.0/6",
        ] {
            assert_matches!(
                cidr(input).check_global(),
                Err(CidrError::NotGlobal { .. }),
                "{input}"
            );
        }
    }

    #[test]
    fn serde_uses_the_canonical_string() {
        let parsed: Cidr = serde_json::from_str("\"192.0.2.9/24\"").unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), "\"192.0.2.0/24\"");
        assert!(serde_json::from_str::<Cidr>("\"x\"").is_err());
    }
}
