//! Well-known public recursive resolvers.
//!
//! Most RBL operators refuse or rate-limit queries that arrive through shared public
//! resolvers (Spamhaus answers `127.255.255.254`, SpamRATS and Barracuda time out or answer
//! wrongly), so the configuration rejects them unless `allow_public_resolvers` is set.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address block of a public resolver service.
struct Block {
    provider: &'static str,
    network: IpAddr,
    prefix_len: u8,
}

impl Block {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix_len))
                    .unwrap_or(0);
                network.to_bits() & mask == ip.to_bits() & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix_len))
                    .unwrap_or(0);
                network.to_bits() & mask == ip.to_bits() & mask
            }
            _ => false,
        }
    }
}

/// A single IPv4 address.
const fn v4(provider: &'static str, a: u8, b: u8, c: u8, d: u8) -> Block {
    net4(provider, a, b, c, d, 32)
}

/// An IPv4 block.
const fn net4(provider: &'static str, a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> Block {
    Block {
        provider,
        network: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        prefix_len,
    }
}

/// A single IPv6 address.
const fn v6(provider: &'static str, segments: [u16; 8]) -> Block {
    net6(provider, segments, 128)
}

/// An IPv6 block.
const fn net6(provider: &'static str, segments: [u16; 8], prefix_len: u8) -> Block {
    Block {
        provider,
        network: IpAddr::V6(Ipv6Addr::from_segments(segments)),
        prefix_len,
    }
}

const GOOGLE: &str = "Google Public DNS";
const CLOUDFLARE: &str = "Cloudflare (1.1.1.1)";
const QUAD9: &str = "Quad9";
const OPENDNS: &str = "Cisco OpenDNS";
const ADGUARD: &str = "AdGuard DNS";
const CLEANBROWSING: &str = "CleanBrowsing";
const CONTROLD: &str = "Control D";
const LEVEL3: &str = "Level 3 / Lumen";
const COMODO: &str = "Comodo Secure DNS";
const ULTRADNS: &str = "Vercara UltraDNS Public";
const YANDEX: &str = "Yandex DNS";
const DNSWATCH: &str = "DNS.WATCH";
const MULLVAD: &str = "Mullvad DNS";
const NEXTDNS: &str = "NextDNS";
const ALIDNS: &str = "AliDNS";
const DNSPOD: &str = "DNSPod Public DNS";
const DNS_SB: &str = "DNS.SB";

/// Anycast addresses (and the anycast blocks of per-user services) of well-known public
/// resolvers, as published by the operators.
const PUBLIC_RESOLVERS: &[Block] = &[
    v4(GOOGLE, 8, 8, 8, 8),
    v4(GOOGLE, 8, 8, 4, 4),
    v6(GOOGLE, [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888]),
    v6(GOOGLE, [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844]),
    v4(CLOUDFLARE, 1, 1, 1, 1),
    v4(CLOUDFLARE, 1, 0, 0, 1),
    v4(CLOUDFLARE, 1, 1, 1, 2),
    v4(CLOUDFLARE, 1, 0, 0, 2),
    v4(CLOUDFLARE, 1, 1, 1, 3),
    v4(CLOUDFLARE, 1, 0, 0, 3),
    net6(CLOUDFLARE, [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0], 48),
    v4(QUAD9, 9, 9, 9, 9),
    v4(QUAD9, 9, 9, 9, 10),
    v4(QUAD9, 9, 9, 9, 11),
    v4(QUAD9, 9, 9, 9, 12),
    v4(QUAD9, 149, 112, 112, 9),
    v4(QUAD9, 149, 112, 112, 10),
    v4(QUAD9, 149, 112, 112, 11),
    v4(QUAD9, 149, 112, 112, 12),
    v4(QUAD9, 149, 112, 112, 112),
    net6(QUAD9, [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0], 48),
    v4(OPENDNS, 208, 67, 222, 222),
    v4(OPENDNS, 208, 67, 220, 220),
    v4(OPENDNS, 208, 67, 222, 220),
    v4(OPENDNS, 208, 67, 220, 222),
    v4(OPENDNS, 208, 67, 222, 123),
    v4(OPENDNS, 208, 67, 220, 123),
    net6(OPENDNS, [0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0], 48),
    net6(OPENDNS, [0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0], 48),
    net6(OPENDNS, [0x2620, 0, 0x0ccc, 0, 0, 0, 0, 0], 48),
    net6(OPENDNS, [0x2620, 0, 0x0ccd, 0, 0, 0, 0, 0], 48),
    net4(ADGUARD, 94, 140, 14, 0, 23),
    net6(ADGUARD, [0x2a10, 0x50c0, 0, 0, 0, 0, 0, 0], 32),
    net4(CLEANBROWSING, 185, 228, 168, 0, 23),
    net6(CLEANBROWSING, [0x2a0d, 0x2a00, 0, 0, 0, 0, 0, 0], 32),
    net4(CONTROLD, 76, 76, 2, 0, 24),
    net4(CONTROLD, 76, 76, 10, 0, 24),
    net6(CONTROLD, [0x2606, 0x1a40, 0, 0, 0, 0, 0, 0], 31),
    v4(LEVEL3, 4, 2, 2, 1),
    v4(LEVEL3, 4, 2, 2, 2),
    v4(LEVEL3, 4, 2, 2, 3),
    v4(LEVEL3, 4, 2, 2, 4),
    v4(LEVEL3, 4, 2, 2, 5),
    v4(LEVEL3, 4, 2, 2, 6),
    v4(COMODO, 8, 26, 56, 26),
    v4(COMODO, 8, 20, 247, 20),
    v4(ULTRADNS, 64, 6, 64, 6),
    v4(ULTRADNS, 64, 6, 65, 6),
    v4(ULTRADNS, 156, 154, 70, 1),
    v4(ULTRADNS, 156, 154, 71, 1),
    v4(YANDEX, 77, 88, 8, 1),
    v4(YANDEX, 77, 88, 8, 2),
    v4(YANDEX, 77, 88, 8, 3),
    v4(YANDEX, 77, 88, 8, 7),
    v4(YANDEX, 77, 88, 8, 8),
    v4(YANDEX, 77, 88, 8, 88),
    v6(YANDEX, [0x2a02, 0x06b8, 0, 0, 0, 0, 0xfeed, 0x0ff]),
    v6(YANDEX, [0x2a02, 0x06b8, 0, 1, 0, 0, 0xfeed, 0x0ff]),
    v4(DNSWATCH, 84, 200, 69, 80),
    v4(DNSWATCH, 84, 200, 70, 40),
    v6(DNSWATCH, [0x2001, 0x1608, 0x10, 0x25, 0, 0, 0x1c04, 0xb12f]),
    v6(DNSWATCH, [0x2001, 0x1608, 0x10, 0x25, 0, 0, 0x9249, 0xd69b]),
    net4(MULLVAD, 194, 242, 2, 0, 24),
    net6(MULLVAD, [0x2a07, 0xe340, 0, 0, 0, 0, 0, 0], 32),
    net4(NEXTDNS, 45, 90, 28, 0, 24),
    net4(NEXTDNS, 45, 90, 30, 0, 24),
    net6(NEXTDNS, [0x2a07, 0xa8c0, 0, 0, 0, 0, 0, 0], 31),
    v4(ALIDNS, 223, 5, 5, 5),
    v4(ALIDNS, 223, 6, 6, 6),
    v6(ALIDNS, [0x2400, 0x3200, 0, 0, 0, 0, 0, 1]),
    v6(ALIDNS, [0x2400, 0x3200, 0xbaba, 0, 0, 0, 0, 1]),
    v4(DNSPOD, 119, 29, 29, 29),
    v4(DNS_SB, 185, 222, 222, 222),
    v4(DNS_SB, 45, 11, 45, 11),
    v6(DNS_SB, [0x2a09, 0, 0, 0, 0, 0, 0, 0]),
    v6(DNS_SB, [0x2a11, 0, 0, 0, 0, 0, 0, 0]),
];

/// The operator of `ip` if it is a well-known public recursive resolver.
///
/// IPv4-mapped IPv6 addresses are unmapped first. Configuration validation uses this to
/// reject public resolvers unless `allow_public_resolvers` is set.
pub(crate) fn public_resolver(ip: IpAddr) -> Option<&'static str> {
    let ip = ip.to_canonical();
    PUBLIC_RESOLVERS
        .iter()
        .find(|block| block.contains(ip))
        .map(|block| block.provider)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_resolvers_are_detected() {
        let cases = [
            ("8.8.8.8", GOOGLE),
            ("8.8.4.4", GOOGLE),
            ("2001:4860:4860::8888", GOOGLE),
            ("1.1.1.1", CLOUDFLARE),
            ("1.0.0.1", CLOUDFLARE),
            ("2606:4700:4700::1111", CLOUDFLARE),
            ("2606:4700:4700::1001", CLOUDFLARE),
            ("9.9.9.9", QUAD9),
            ("149.112.112.112", QUAD9),
            ("2620:fe::fe", QUAD9),
            ("2620:fe::9", QUAD9),
            ("208.67.222.222", OPENDNS),
            ("2620:119:35::35", OPENDNS),
            ("94.140.14.14", ADGUARD),
            ("94.140.15.15", ADGUARD),
            ("2a10:50c0::ad1:ff", ADGUARD),
            ("185.228.169.9", CLEANBROWSING),
            ("76.76.2.0", CONTROLD),
            ("4.2.2.2", LEVEL3),
            ("45.90.28.17", NEXTDNS),
            ("223.5.5.5", ALIDNS),
            // IPv4-mapped forms are unmapped.
            ("::ffff:8.8.8.8", GOOGLE),
            ("::ffff:1.1.1.1", CLOUDFLARE),
        ];
        for (ip, provider) in cases {
            assert_eq!(public_resolver(ip.parse().unwrap()), Some(provider), "{ip}");
        }
    }

    #[test]
    fn private_and_unrelated_addresses_are_not_public_resolvers() {
        for ip in [
            "127.0.0.1",
            "127.0.0.53",
            "10.0.0.53",
            "172.20.0.2",
            "192.168.1.1",
            "192.0.2.53",
            "8.8.8.9",
            "1.1.1.4",
            "9.9.9.8",
            "::1",
            "fd00::53",
            "2001:4860:4860::8889",
            "2001:db8::53",
        ] {
            assert_eq!(public_resolver(ip.parse().unwrap()), None, "{ip}");
        }
    }

    #[test]
    fn block_prefixes_match() {
        let block = net4("test", 192, 0, 2, 0, 24);
        assert!(block.contains("192.0.2.255".parse().unwrap()));
        assert!(!block.contains("192.0.3.0".parse().unwrap()));
        assert!(!block.contains("::ffff:192.0.2.1".parse().unwrap()));

        let all = net4("test", 0, 0, 0, 0, 0);
        assert!(all.contains("203.0.113.9".parse().unwrap()));

        let host = v6("test", [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        assert!(host.contains("2001:db8::1".parse().unwrap()));
        assert!(!host.contains("2001:db8::2".parse().unwrap()));
    }
}
