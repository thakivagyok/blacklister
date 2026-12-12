//! Classification of IP addresses into global and special-purpose ranges.
//!
//! One table backs two security checks: the target guard (private or reserved addresses must
//! not be sent to public RBLs) and outbound SSRF protection (webhooks must not reach internal
//! services). Both go through [`address_scope`], so the two can never disagree.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The special-purpose range an address belongs to, or [`AddressScope::Global`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressScope {
    /// Publicly routable unicast address.
    Global,
    /// `0.0.0.0/8` and `::`.
    Unspecified,
    /// `127.0.0.0/8` and `::1`.
    Loopback,
    /// RFC 1918 private space: `10/8`, `172.16/12`, `192.168/16`.
    Private,
    /// `169.254.0.0/16` and `fe80::/10`.
    LinkLocal,
    /// RFC 6598 carrier-grade NAT space `100.64.0.0/10`.
    CarrierGradeNat,
    /// IPv6 unique local addresses `fc00::/7`.
    UniqueLocal,
    /// `224.0.0.0/4` and `ff00::/8`.
    Multicast,
    /// Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
    /// `2001:db8::/32`, `3fff::/20`).
    Documentation,
    /// Benchmarking range `198.18.0.0/15`.
    Benchmarking,
    /// Everything else that is not global unicast: `240.0.0.0/4`, IETF protocol assignments,
    /// translation prefixes that can embed internal IPv4 addresses (NAT64, 6to4), the discard
    /// prefix, deprecated site-local space and unallocated IPv6 space outside `2000::/3`.
    Reserved,
}

impl AddressScope {
    /// Returns `true` only for [`AddressScope::Global`].
    pub const fn is_global(self) -> bool {
        matches!(self, Self::Global)
    }
}

/// Special-purpose IPv4 blocks as `(network, prefix length, scope)`.
const V4_SPECIAL: &[(Ipv4Addr, u8, AddressScope)] = &[
    (Ipv4Addr::UNSPECIFIED, 8, AddressScope::Unspecified),
    (Ipv4Addr::new(10, 0, 0, 0), 8, AddressScope::Private),
    (
        Ipv4Addr::new(100, 64, 0, 0),
        10,
        AddressScope::CarrierGradeNat,
    ),
    (Ipv4Addr::new(127, 0, 0, 0), 8, AddressScope::Loopback),
    (Ipv4Addr::new(169, 254, 0, 0), 16, AddressScope::LinkLocal),
    (Ipv4Addr::new(172, 16, 0, 0), 12, AddressScope::Private),
    (Ipv4Addr::new(192, 0, 0, 0), 24, AddressScope::Reserved),
    (Ipv4Addr::new(192, 0, 2, 0), 24, AddressScope::Documentation),
    (Ipv4Addr::new(192, 88, 99, 0), 24, AddressScope::Reserved),
    (Ipv4Addr::new(192, 168, 0, 0), 16, AddressScope::Private),
    (Ipv4Addr::new(198, 18, 0, 0), 15, AddressScope::Benchmarking),
    (
        Ipv4Addr::new(198, 51, 100, 0),
        24,
        AddressScope::Documentation,
    ),
    (
        Ipv4Addr::new(203, 0, 113, 0),
        24,
        AddressScope::Documentation,
    ),
    (Ipv4Addr::new(224, 0, 0, 0), 4, AddressScope::Multicast),
    (Ipv4Addr::new(240, 0, 0, 0), 4, AddressScope::Reserved),
];

/// Special-purpose IPv6 blocks inside or outside `2000::/3`, most specific first.
const V6_SPECIAL: &[(Ipv6Addr, u8, AddressScope)] = &[
    (Ipv6Addr::UNSPECIFIED, 128, AddressScope::Unspecified),
    (Ipv6Addr::LOCALHOST, 128, AddressScope::Loopback),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        AddressScope::Documentation,
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        AddressScope::Documentation,
    ),
    (
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        23,
        AddressScope::Reserved,
    ),
    (
        Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
        16,
        AddressScope::Reserved,
    ),
    (
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        AddressScope::UniqueLocal,
    ),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        AddressScope::LinkLocal,
    ),
    (
        Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
        8,
        AddressScope::Multicast,
    ),
];

/// The global unicast block `2000::/3`; IPv6 space outside it is not routable.
const V6_GLOBAL_UNICAST: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// Converts an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its IPv4 form and returns every
/// other address unchanged.
///
/// Classification and deduplication always work on the canonical form, so `::ffff:10.0.0.1`
/// cannot be used to smuggle a private address past a check.
///
/// ```
/// use std::net::IpAddr;
/// use blacklister_core::domain::canonical_ip;
///
/// let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
/// assert_eq!(canonical_ip(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
/// ```
pub const fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
    }
}

const fn v4_in(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    ip.to_bits() & mask == net.to_bits() & mask
}

const fn v6_in(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    ip.to_bits() & mask == net.to_bits() & mask
}

/// Classifies an address. IPv4-mapped IPv6 addresses are unmapped first.
///
/// ```
/// use blacklister_core::domain::{AddressScope, address_scope};
///
/// assert_eq!(address_scope("10.1.2.3".parse().unwrap()), AddressScope::Private);
/// assert_eq!(address_scope("::ffff:127.0.0.1".parse().unwrap()), AddressScope::Loopback);
/// assert_eq!(address_scope("2606:4700::1".parse().unwrap()), AddressScope::Global);
/// ```
pub fn address_scope(ip: IpAddr) -> AddressScope {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => V4_SPECIAL
            .iter()
            .find(|(net, prefix, _)| v4_in(v4, *net, *prefix))
            .map_or(AddressScope::Global, |(_, _, scope)| *scope),
        IpAddr::V6(v6) => {
            if let Some((_, _, scope)) = V6_SPECIAL
                .iter()
                .find(|(net, prefix, _)| v6_in(v6, *net, *prefix))
            {
                *scope
            } else if v6_in(v6, V6_GLOBAL_UNICAST.0, V6_GLOBAL_UNICAST.1) {
                AddressScope::Global
            } else {
                AddressScope::Reserved
            }
        }
    }
}

/// Returns `true` if the address is publicly routable unicast space.
///
/// Rejects loopback, RFC 1918, link-local, CGNAT, unique local, unspecified, multicast,
/// documentation, benchmarking and reserved ranges, after unmapping IPv4-mapped IPv6
/// addresses. Used by the target guard and by the outbound SSRF filter.
///
/// ```
/// use blacklister_core::domain::is_global;
///
/// assert!(is_global("8.8.8.8".parse().unwrap()));
/// assert!(!is_global("169.254.169.254".parse().unwrap()));
/// assert!(!is_global("::ffff:10.0.0.1".parse().unwrap()));
/// ```
pub fn is_global(ip: IpAddr) -> bool {
    address_scope(ip).is_global()
}

/// Finds the first special-purpose block overlapping the inclusive range `first..=last`.
///
/// Both ends must be of the same family (mixed input is reported as
/// [`AddressScope::Reserved`]). Returns `None` when the whole range is global.
pub(crate) fn range_special_scope(first: IpAddr, last: IpAddr) -> Option<AddressScope> {
    match (first, last) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            let (lo, hi) = (first.to_bits(), last.to_bits());
            V4_SPECIAL.iter().find_map(|(net, prefix, scope)| {
                let start = net.to_bits();
                let end = start | (u32::MAX.checked_shr(u32::from(*prefix)).unwrap_or(0));
                (lo <= end && start <= hi).then_some(*scope)
            })
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => {
            let (lo, hi) = (first.to_bits(), last.to_bits());
            let block = |net: Ipv6Addr, prefix: u8| {
                let start = net.to_bits();
                (
                    start,
                    start | u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0),
                )
            };
            let special = V6_SPECIAL.iter().find_map(|(net, prefix, scope)| {
                let (start, end) = block(*net, *prefix);
                (lo <= end && start <= hi).then_some(*scope)
            });
            let (global_start, global_end) = block(V6_GLOBAL_UNICAST.0, V6_GLOBAL_UNICAST.1);
            special.or_else(|| {
                (lo < global_start || hi > global_end).then_some(AddressScope::Reserved)
            })
        }
        _ => Some(AddressScope::Reserved),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(ip: &str) -> AddressScope {
        address_scope(ip.parse().unwrap())
    }

    #[test]
    fn classifies_every_special_range() {
        use AddressScope as S;
        let cases = [
            ("0.0.0.0", S::Unspecified),
            ("0.255.255.255", S::Unspecified),
            ("1.1.1.1", S::Global),
            ("9.255.255.255", S::Global),
            ("10.0.0.0", S::Private),
            ("10.255.255.255", S::Private),
            ("11.0.0.0", S::Global),
            ("100.63.255.255", S::Global),
            ("100.64.0.0", S::CarrierGradeNat),
            ("100.127.255.255", S::CarrierGradeNat),
            ("100.128.0.0", S::Global),
            ("127.0.0.1", S::Loopback),
            ("127.255.255.255", S::Loopback),
            ("169.254.169.254", S::LinkLocal),
            ("172.15.255.255", S::Global),
            ("172.16.0.0", S::Private),
            ("172.31.255.255", S::Private),
            ("172.32.0.0", S::Global),
            ("192.0.0.8", S::Reserved),
            ("192.0.2.55", S::Documentation),
            ("192.88.99.1", S::Reserved),
            ("192.168.1.1", S::Private),
            ("198.18.0.1", S::Benchmarking),
            ("198.19.255.255", S::Benchmarking),
            ("198.51.100.7", S::Documentation),
            ("203.0.113.9", S::Documentation),
            ("223.255.255.255", S::Global),
            ("224.0.0.1", S::Multicast),
            ("239.255.255.255", S::Multicast),
            ("240.0.0.1", S::Reserved),
            ("255.255.255.255", S::Reserved),
            ("::", S::Unspecified),
            ("::1", S::Loopback),
            ("::2", S::Reserved),
            ("64:ff9b::a00:1", S::Reserved),
            ("100::1", S::Reserved),
            ("2001::1", S::Reserved),
            ("2001:db8::1", S::Documentation),
            ("2002:a00:1::1", S::Reserved),
            ("2606:4700:4700::1111", S::Global),
            ("2a00:1450::1", S::Global),
            ("3fff::1", S::Documentation),
            ("4000::1", S::Reserved),
            ("fc00::1", S::UniqueLocal),
            ("fd12:3456::1", S::UniqueLocal),
            ("fe80::1", S::LinkLocal),
            ("fec0::1", S::Reserved),
            ("ff02::1", S::Multicast),
        ];
        for (ip, expected) in cases {
            assert_eq!(scope(ip), expected, "{ip}");
            assert_eq!(
                is_global(ip.parse().unwrap()),
                expected == S::Global,
                "{ip}"
            );
        }
    }

    #[test]
    fn ipv4_mapped_addresses_are_unmapped_before_classification() {
        assert_eq!(scope("::ffff:10.0.0.1"), AddressScope::Private);
        assert_eq!(scope("::ffff:127.0.0.1"), AddressScope::Loopback);
        assert_eq!(scope("::ffff:169.254.169.254"), AddressScope::LinkLocal);
        assert_eq!(scope("::ffff:8.8.8.8"), AddressScope::Global);
        assert_eq!(
            canonical_ip("2001:db8::1".parse().unwrap()),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn ranges_report_the_first_overlapping_special_block() {
        let range = |a: &str, b: &str| range_special_scope(a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(range("8.8.8.0", "8.8.8.255"), None);
        assert_eq!(
            range("9.255.255.0", "10.0.0.5"),
            Some(AddressScope::Private)
        );
        assert_eq!(
            range("192.0.1.0", "192.0.3.255"),
            Some(AddressScope::Documentation)
        );
        assert_eq!(
            range("0.0.0.0", "255.255.255.255"),
            Some(AddressScope::Unspecified)
        );
        assert_eq!(range("2606:4700::", "2606:4700::ff"), None);
        assert_eq!(
            range("2001:db8::", "2001:db8::ff"),
            Some(AddressScope::Documentation)
        );
        assert_eq!(range("1fff::", "2000::1"), Some(AddressScope::Reserved));
        assert_eq!(
            range("8.8.8.8", "2606:4700::1"),
            Some(AddressScope::Reserved)
        );
    }
}
