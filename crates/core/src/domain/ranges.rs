//! Coalescing targets into disjoint address ranges and iterating them lazily.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::cidr::{Cidr, IpFamily};

/// An inclusive range of addresses of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpRange {
    first: IpAddr,
    last: IpAddr,
}

impl IpRange {
    /// Creates a range. Returns `None` if the ends are of different families or
    /// `first > last`.
    pub fn new(first: IpAddr, last: IpAddr) -> Option<Self> {
        (IpFamily::of(first) == IpFamily::of(last) && first <= last).then_some(Self { first, last })
    }

    /// For callers that already guarantee same-family, ordered ends.
    pub(crate) const fn from_ordered(first: IpAddr, last: IpAddr) -> Self {
        Self { first, last }
    }

    /// First address of the range.
    pub const fn first(&self) -> IpAddr {
        self.first
    }

    /// Last address of the range.
    pub const fn last(&self) -> IpAddr {
        self.last
    }

    /// Address family of the range.
    pub const fn family(&self) -> IpFamily {
        IpFamily::of(self.first)
    }

    /// Number of addresses, saturating at `u128::MAX`.
    pub fn address_count(&self) -> u128 {
        (to_bits(self.last) - to_bits(self.first)).saturating_add(1)
    }

    /// Whether `ip` is inside the range. Addresses of the other family never are.
    pub fn contains(&self, ip: IpAddr) -> bool {
        IpFamily::of(ip) == self.family() && self.first <= ip && ip <= self.last
    }
}

const fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_bits() as u128,
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

fn from_bits(family: IpFamily, bits: u128) -> IpAddr {
    match family {
        // Values of the IPv4 family never exceed `u32::MAX`; saturate instead of panicking.
        IpFamily::V4 => IpAddr::V4(Ipv4Addr::from_bits(u32::try_from(bits).unwrap_or(u32::MAX))),
        IpFamily::V6 => IpAddr::V6(Ipv6Addr::from_bits(bits)),
    }
}

/// Error returned when a target set exceeds the configured total size.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("targets cover {count} addresses, more than the limit of {max}")]
pub struct TargetSetTooLarge {
    /// Number of distinct addresses covered (saturating).
    pub count: u128,
    /// The limit that was exceeded.
    pub max: u128,
}

/// A set of addresses stored as sorted, disjoint, non-adjacent ranges (IPv4 before IPv6).
///
/// Built with [`coalesce`]. Iteration is lazy: a `/20` is never expanded in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetSet {
    ranges: Vec<IpRange>,
}

impl TargetSet {
    /// The disjoint ranges in ascending order, IPv4 first.
    pub fn ranges(&self) -> &[IpRange] {
        &self.ranges
    }

    /// Whether the set contains no address.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Number of distinct addresses, saturating at `u128::MAX`.
    pub fn address_count(&self) -> u128 {
        self.ranges.iter().fold(0u128, |sum, range| {
            sum.saturating_add(range.address_count())
        })
    }

    /// Fails if the set covers more than `max` addresses.
    pub fn ensure_at_most(&self, max: u128) -> Result<(), TargetSetTooLarge> {
        let count = self.address_count();
        if count > max {
            Err(TargetSetTooLarge { count, max })
        } else {
            Ok(())
        }
    }

    /// Whether `ip` (after unmapping IPv4-mapped addresses) is in the set. `O(log n)`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = super::canonical_ip(ip);
        let key = (IpFamily::of(ip), to_bits(ip));
        let index = self
            .ranges
            .partition_point(|range| (range.family(), to_bits(range.first)) <= key);
        index
            .checked_sub(1)
            .and_then(|i| self.ranges.get(i))
            .is_some_and(|range| range.contains(ip))
    }

    /// Iterates every address in ascending order without materializing the set.
    pub fn iter(&self) -> TargetAddresses {
        TargetAddresses {
            ranges: self.ranges.clone(),
            index: 0,
            next: None,
        }
    }
}

impl IntoIterator for TargetSet {
    type Item = IpAddr;
    type IntoIter = TargetAddresses;

    fn into_iter(self) -> Self::IntoIter {
        TargetAddresses {
            ranges: self.ranges,
            index: 0,
            next: None,
        }
    }
}

impl IntoIterator for &TargetSet {
    type Item = IpAddr;
    type IntoIter = TargetAddresses;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Lazy iterator over the addresses of a [`TargetSet`]. Owns its ranges, so it is `Send` and
/// can be moved into a task.
#[derive(Debug, Clone)]
pub struct TargetAddresses {
    ranges: Vec<IpRange>,
    index: usize,
    /// Next address of the current range as bits; `None` means "start of range `index`".
    next: Option<u128>,
}

impl Iterator for TargetAddresses {
    type Item = IpAddr;

    fn next(&mut self) -> Option<IpAddr> {
        let range = self.ranges.get(self.index)?;
        let current = self.next.unwrap_or_else(|| to_bits(range.first));
        if current == to_bits(range.last) {
            self.index += 1;
            self.next = None;
        } else {
            self.next = Some(current + 1);
        }
        Some(from_bits(range.family(), current))
    }
}

/// Merges targets into sorted, disjoint ranges, so an address covered by several targets
/// (`10.0.0.0/24` and `10.0.0.5/32`) is checked once per scan. Adjacent ranges are merged too.
///
/// ```
/// use blacklister_core::domain::{Cidr, coalesce};
///
/// let targets: Vec<Cidr> = ["198.41.0.0/30", "198.41.0.2", "198.41.0.4/31"]
///     .iter()
///     .map(|s| s.parse().unwrap())
///     .collect();
/// let set = coalesce(targets);
/// assert_eq!(set.ranges().len(), 1);
/// assert_eq!(set.address_count(), 6);
/// assert_eq!(set.iter().next(), Some("198.41.0.0".parse().unwrap()));
/// ```
pub fn coalesce(cidrs: impl IntoIterator<Item = Cidr>) -> TargetSet {
    let mut spans: Vec<(IpFamily, u128, u128)> = cidrs
        .into_iter()
        .map(|cidr| (cidr.family(), to_bits(cidr.first()), to_bits(cidr.last())))
        .collect();
    spans.sort_unstable();

    let mut merged: Vec<(IpFamily, u128, u128)> = Vec::with_capacity(spans.len());
    for (family, start, end) in spans {
        if let Some((last_family, _, last_end)) = merged.last_mut()
            && *last_family == family
            && start <= last_end.saturating_add(1)
        {
            *last_end = (*last_end).max(end);
        } else {
            merged.push((family, start, end));
        }
    }

    TargetSet {
        ranges: merged
            .into_iter()
            .map(|(family, start, end)| {
                IpRange::from_ordered(from_bits(family, start), from_bits(family, end))
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn overlapping_and_adjacent_targets_are_merged() {
        let set = coalesce(
            [
                "10.0.0.0/24",
                "10.0.0.5/32",
                "10.0.1.0/24",
                "10.0.3.0/24",
                "2001:db8::/126",
                "2001:db8::2",
            ]
            .map(cidr),
        );
        let ranges: Vec<_> = set.ranges().iter().map(|r| (r.first(), r.last())).collect();
        assert_eq!(
            ranges,
            vec![
                (ip("10.0.0.0"), ip("10.0.1.255")),
                (ip("10.0.3.0"), ip("10.0.3.255")),
                (ip("2001:db8::"), ip("2001:db8::3")),
            ]
        );
        assert_eq!(set.address_count(), 512 + 256 + 4);
    }

    #[test]
    fn iteration_is_ascending_and_complete() {
        let set = coalesce(["192.0.2.254/31", "192.0.2.0/31", "2001:db8::fffe/127"].map(cidr));
        let all: Vec<_> = set.iter().collect();
        assert_eq!(
            all,
            vec![
                ip("192.0.2.0"),
                ip("192.0.2.1"),
                ip("192.0.2.254"),
                ip("192.0.2.255"),
                ip("2001:db8::fffe"),
                ip("2001:db8::ffff"),
            ]
        );
        assert_eq!((&set).into_iter().count(), 6);
        assert_eq!(set.into_iter().count(), 6);
    }

    #[test]
    fn extremes_do_not_overflow() {
        let set = coalesce(["255.255.255.254/31", "0.0.0.0/31"].map(cidr));
        assert_eq!(set.iter().count(), 4);
        let v6 = coalesce(["ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"].map(cidr));
        assert_eq!(v6.iter().count(), 2);
        let everything = coalesce(["::/0", "0.0.0.0/0"].map(cidr));
        assert_eq!(everything.address_count(), u128::MAX);
        assert_eq!(everything.ranges().len(), 2);
        assert_eq!(everything.iter().next(), Some(ip("0.0.0.0")));
    }

    #[test]
    fn empty_set_and_size_cap() {
        let empty = coalesce([]);
        assert!(empty.is_empty());
        assert_eq!(empty.iter().next(), None);
        assert!(!empty.contains(ip("192.0.2.1")));

        let set = coalesce(["192.0.2.0/24"].map(cidr));
        assert!(set.ensure_at_most(256).is_ok());
        assert_eq!(
            set.ensure_at_most(255),
            Err(TargetSetTooLarge {
                count: 256,
                max: 255
            })
        );
    }

    #[test]
    fn membership_uses_canonical_addresses() {
        let set = coalesce(["192.0.2.0/30", "198.51.100.7", "2001:db8::/127"].map(cidr));
        assert!(set.contains(ip("192.0.2.3")));
        assert!(set.contains(ip("::ffff:192.0.2.3")));
        assert!(!set.contains(ip("192.0.2.4")));
        assert!(set.contains(ip("198.51.100.7")));
        assert!(!set.contains(ip("198.51.100.6")));
        assert!(set.contains(ip("2001:db8::1")));
        assert!(!set.contains(ip("2001:db8::2")));
    }

    #[test]
    fn ip_range_constructor_validates() {
        assert!(IpRange::new(ip("10.0.0.1"), ip("10.0.0.0")).is_none());
        assert!(IpRange::new(ip("10.0.0.1"), ip("::1")).is_none());
        let range = IpRange::new(ip("10.0.0.1"), ip("10.0.0.4")).unwrap();
        assert_eq!(range.address_count(), 4);
        assert!(!range.contains(ip("::1")));
    }

    fn small_v4_cidr() -> impl Strategy<Value = Cidr> {
        // A small universe so that overlaps and adjacency are common.
        (0u32..2048, 24u8..=32).prop_map(|(offset, prefix)| {
            Cidr::from_net(ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::from_bits(0xC612_0000 + offset), prefix).unwrap(),
            ))
        })
    }

    fn small_v6_cidr() -> impl Strategy<Value = Cidr> {
        (0u128..2048, 120u8..=128).prop_map(|(offset, prefix)| {
            let base = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0).to_bits();
            Cidr::from_net(ipnet::IpNet::V6(
                ipnet::Ipv6Net::new(Ipv6Addr::from_bits(base + offset), prefix).unwrap(),
            ))
        })
    }

    proptest! {
        #[test]
        fn coalesced_set_equals_the_naive_union(
            cidrs in prop::collection::vec(prop_oneof![small_v4_cidr(), small_v6_cidr()], 0..24)
        ) {
            let set = coalesce(cidrs.clone());

            // Naive model: expand every block into a sorted set of addresses.
            let mut expected = BTreeSet::new();
            for cidr in &cidrs {
                let (family, first, last) = (cidr.family(), to_bits(cidr.first()), to_bits(cidr.last()));
                for bits in first..=last {
                    expected.insert(from_bits(family, bits));
                }
            }

            let actual: Vec<IpAddr> = set.iter().collect();
            let expected: Vec<IpAddr> = expected.into_iter().collect();
            prop_assert_eq!(&actual, &expected);
            prop_assert_eq!(set.address_count(), expected.len() as u128);

            // Ranges are sorted, disjoint and not adjacent.
            for pair in set.ranges().windows(2) {
                let (a, b) = (pair[0], pair[1]);
                prop_assert!(a.family() <= b.family());
                if a.family() == b.family() {
                    prop_assert!(to_bits(a.last()) + 1 < to_bits(b.first()));
                }
            }

            // Membership agrees with the model.
            for cidr in &cidrs {
                prop_assert!(set.contains(cidr.first()));
                prop_assert!(set.contains(cidr.last()));
            }
        }

        #[test]
        fn coalescing_is_idempotent_and_order_independent(
            mut cidrs in prop::collection::vec(small_v4_cidr(), 0..16)
        ) {
            let forward = coalesce(cidrs.clone());
            cidrs.reverse();
            prop_assert_eq!(&coalesce(cidrs), &forward);
        }
    }
}
