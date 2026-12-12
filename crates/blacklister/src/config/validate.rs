//! Parsers shared by the garde rules and the conversion into the typed configuration, so a
//! value is checked by exactly the code that later turns it into its type.

#![expect(
    clippy::trivially_copy_pass_by_ref,
    clippy::ref_option,
    reason = "garde calls custom rules as `fn(&Field, &Context)`"
)]

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use blacklister_core::engine::ScanSchedule;
use ipnet::IpNet;
use jiff::tz::TimeZone;

use super::secret::SecretString;
use crate::crypto::keyring::{EncryptionKey, KeyId, Pepper};

/// Default DNS port of a resolver given without one.
const DNS_PORT: u16 = 53;

fn invalid(message: impl fmt::Display) -> garde::Error {
    garde::Error::new(message.to_string())
}

/// Parses `host:port` with a literal IP address.
pub(crate) fn parse_socket_addr(value: &str) -> Result<SocketAddr, String> {
    value
        .trim()
        .parse()
        .map_err(|_| format!("`{value}` is not an `ip:port` address"))
}

pub(super) fn socket_addr(value: &str, (): &()) -> garde::Result {
    parse_socket_addr(value).map(drop).map_err(invalid)
}

/// Parses a resolver address: an IP address with an optional port (`10.0.0.53`,
/// `10.0.0.53:5353`, `[2001:db8::53]:53`).
pub(crate) fn parse_resolver(value: &str) -> Result<SocketAddr, String> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, DNS_PORT));
    }
    value
        .parse()
        .map_err(|_| format!("`{value}` is not an IP address or `ip:port`"))
}

/// Well-known public recursive resolvers. DNSBL operators refuse or blind queries from
/// them (plan section 1: every Spamhaus zone looks clean through 8.8.8.8).
//
// TODO(dns agent): replace with `crate::dns::is_public_resolver` once it is merged.
fn is_public_resolver(ip: IpAddr) -> bool {
    const V4: [Ipv4Addr; 16] = [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(1, 1, 1, 2),
        Ipv4Addr::new(1, 0, 0, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 4, 4),
        Ipv4Addr::new(9, 9, 9, 9),
        Ipv4Addr::new(149, 112, 112, 112),
        Ipv4Addr::new(9, 9, 9, 10),
        Ipv4Addr::new(208, 67, 222, 222),
        Ipv4Addr::new(208, 67, 220, 220),
        Ipv4Addr::new(94, 140, 14, 14),
        Ipv4Addr::new(94, 140, 15, 15),
        Ipv4Addr::new(76, 76, 2, 0),
        Ipv4Addr::new(76, 76, 10, 0),
        Ipv4Addr::new(185, 228, 168, 9),
    ];
    const V6: [Ipv6Addr; 8] = [
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
        Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe),
        Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9),
        Ipv6Addr::new(0x2620, 0x119, 0x35, 0, 0, 0, 0, 0x35),
        Ipv6Addr::new(0x2620, 0x119, 0x53, 0, 0, 0, 0, 0x53),
    ];
    match ip.to_canonical() {
        IpAddr::V4(v4) => V4.contains(&v4),
        IpAddr::V6(v6) => V6.contains(&v6),
    }
}

/// Parses a resolver and rejects public resolvers unless they are allowed.
pub(crate) fn check_resolver(value: &str, allow_public: bool) -> Result<SocketAddr, String> {
    let addr = parse_resolver(value)?;
    if !allow_public && is_public_resolver(addr.ip()) {
        return Err(format!(
            "{} is a public resolver; DNSBLs refuse or blind those. Use a private recursive \
             resolver (the compose stack runs unbound) or set dns.allow_public_resolvers = true",
            addr.ip()
        ));
    }
    Ok(addr)
}

pub(super) fn resolver(allow_public: bool) -> impl FnOnce(&str, &()) -> garde::Result {
    move |value, ()| {
        check_resolver(value, allow_public)
            .map(drop)
            .map_err(invalid)
    }
}

/// Parses a cron expression in an IANA time zone with the engine's own parser.
pub(crate) fn parse_schedule(cron: &str, time_zone: &str) -> Result<ScanSchedule, String> {
    ScanSchedule::parse(cron, time_zone).map_err(|error| error.to_string())
}

pub(super) fn schedule(time_zone: &str) -> impl FnOnce(&str, &()) -> garde::Result + '_ {
    move |cron, ()| {
        if TimeZone::get(time_zone).is_err() {
            // Reported on `timezone`; the expression is checked once the zone is valid.
            return Ok(());
        }
        parse_schedule(cron, time_zone).map(drop).map_err(invalid)
    }
}

pub(super) fn time_zone(value: &str, (): &()) -> garde::Result {
    TimeZone::get(value).map(drop).map_err(|_| {
        invalid(format!(
            "unknown time zone `{value}`: use an IANA name such as UTC or Europe/Budapest"
        ))
    })
}

/// The two backends, selected by the URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatabaseKind {
    /// `sqlite:`.
    Sqlite,
    /// `postgres:` or `postgresql:`.
    Postgres,
}

/// Returns the backend of a database URL.
pub(crate) fn database_kind(url: &str) -> Result<DatabaseKind, String> {
    let scheme = url
        .split_once(':')
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    match scheme.as_deref() {
        Some("sqlite") => Ok(DatabaseKind::Sqlite),
        Some("postgres" | "postgresql") => Ok(DatabaseKind::Postgres),
        _ => Err(
            "the URL scheme must be `sqlite:` or `postgres:` (for example \
             sqlite:///data/blacklister.db)"
                .to_owned(),
        ),
    }
}

pub(super) fn database_url(value: &Option<SecretString>, (): &()) -> garde::Result {
    value.as_ref().map_or(Ok(()), |url| {
        database_kind(url.expose()).map(drop).map_err(invalid)
    })
}

pub(super) fn dqs_key(value: &Option<SecretString>, (): &()) -> garde::Result {
    match value {
        Some(key)
            if key.expose().is_empty()
                || !key
                    .expose()
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric()) =>
        {
            Err(invalid(
                "a Spamhaus DQS key consists of letters and digits only",
            ))
        }
        _ => Ok(()),
    }
}

/// Whether `value` is a DNS host name (letters, digits, `-`, `.`) or an IP address.
pub(crate) fn is_hostname(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = value.strip_suffix('.').unwrap_or(value);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub(super) fn hostname(value: &str, (): &()) -> garde::Result {
    if is_hostname(value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "`{value}` is not a host name or IP address"
        )))
    }
}

pub(super) fn required_hostname(
    enabled: bool,
) -> impl FnOnce(&Option<String>, &()) -> garde::Result {
    move |value, ()| match value {
        None if enabled => Err(invalid("required when email is enabled")),
        Some(host) if !is_hostname(host) => Err(invalid(format!(
            "`{host}` is not a host name or IP address"
        ))),
        _ => Ok(()),
    }
}

pub(super) fn credentials(
    enabled: bool,
    has_password: bool,
) -> impl FnOnce(&Option<String>, &()) -> garde::Result {
    move |username, ()| match (username, has_password) {
        (Some(name), _) if name.trim().is_empty() => Err(invalid("must not be empty")),
        (Some(_), false) | (None, true) if enabled => Err(invalid(
            "set both `username` and `password` (or `password_file`), or neither",
        )),
        _ => Ok(()),
    }
}

/// Checks an SMTP sender: `addr@domain` or `Display Name <addr@domain>`.
pub(crate) fn check_sender(value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.chars().any(char::is_control) {
        return Err("the sender must not contain control characters".to_owned());
    }
    let address = match (value.find('<'), value.strip_suffix('>')) {
        (Some(open), Some(rest)) => &rest[open + 1..],
        (None, None) => value,
        _ => {
            return Err(format!(
                "`{value}` is not `addr@domain` or `Name <addr@domain>`"
            ));
        }
    };
    let valid = address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !local.contains(['<', '>', ' ', '@'])
            && domain.contains('.')
            && is_hostname(domain)
    });
    if valid {
        Ok(())
    } else {
        Err(format!("`{value}` is not a valid sender address"))
    }
}

pub(super) fn sender(enabled: bool) -> impl FnOnce(&Option<String>, &()) -> garde::Result {
    move |value, ()| match value {
        None if enabled => Err(invalid(
            "required when email is enabled (there is deliberately no default)",
        )),
        Some(from) => check_sender(from).map_err(invalid),
        None => Ok(()),
    }
}

pub(super) fn cidr(value: &str, (): &()) -> garde::Result {
    parse_cidr(value).map(drop).map_err(invalid)
}

/// Parses an IP network; a bare address is a single-address network.
pub(crate) fn parse_cidr(value: &str) -> Result<IpNet, String> {
    let value = value.trim();
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map(|net| net.trunc())
        .map_err(|_| format!("`{value}` is not an IP address or CIDR block"))
}

/// The two kinds of keyring.
#[derive(Debug, Clone, Copy)]
pub(super) enum KeyKind {
    /// API-key peppers (at least 32 bytes).
    Pepper,
    /// AES-256-GCM keys (exactly 32 bytes).
    Encryption,
}

/// Checks one keyring entry: id and key material.
pub(crate) fn check_key(kind: KeyKind, id: &str, value: &SecretString) -> Result<(), String> {
    KeyId::parse(id).map_err(|error| error.to_string())?;
    match kind {
        KeyKind::Pepper => Pepper::from_base64(id, value.expose()).map(drop),
        KeyKind::Encryption => EncryptionKey::from_base64(id, value.expose()).map(drop),
    }
    .map_err(|error| error.to_string())
}

pub(super) fn keyring_entries(
    kind: KeyKind,
) -> impl FnOnce(&BTreeMap<String, SecretString>, &()) -> garde::Result {
    move |keys, ()| {
        if keys.is_empty() {
            let hint = match kind {
                KeyKind::Pepper => {
                    "add at least one pepper (`[security.pepper_files]` or \
                     `[security.peppers]`, base64, at least 32 bytes)"
                }
                KeyKind::Encryption => {
                    "add at least one key (`[security.encryption_key_files]` or \
                     `[security.encryption_keys]`, base64, 32 bytes)"
                }
            };
            return Err(invalid(hint));
        }
        let problems: Vec<String> = keys
            .iter()
            .filter_map(|(id, value)| check_key(kind, id, value).err())
            .collect();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(invalid(problems.join("; ")))
        }
    }
}

pub(super) fn keyring_active(
    keys: &BTreeMap<String, SecretString>,
) -> impl FnOnce(&Option<String>, &()) -> garde::Result + '_ {
    move |active, ()| match active {
        // The empty keyring is reported on the key map itself.
        _ if keys.is_empty() => Ok(()),
        None => Err(invalid(format!(
            "required: the id of the key used for new material (one of: {})",
            keys.keys().cloned().collect::<Vec<_>>().join(", ")
        ))),
        Some(id) if !keys.contains_key(id) => Err(invalid(format!(
            "`{id}` is not one of the configured keys ({})",
            keys.keys().cloned().collect::<Vec<_>>().join(", ")
        ))),
        Some(_) => Ok(()),
    }
}

pub(super) fn legacy_api_key(value: &Option<SecretString>, (): &()) -> garde::Result {
    match value {
        Some(key) if key.expose().trim().is_empty() => Err(invalid("must not be empty")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolvers_default_to_port_53_and_reject_public_ones() {
        assert_eq!(
            parse_resolver("10.0.0.53").unwrap(),
            "10.0.0.53:53".parse().unwrap()
        );
        assert_eq!(
            parse_resolver("[2001:db8::53]:5353").unwrap(),
            "[2001:db8::53]:5353".parse().unwrap()
        );
        assert!(parse_resolver("resolver.local").is_err());
        assert!(
            check_resolver("8.8.8.8", false)
                .unwrap_err()
                .contains("public resolver")
        );
        assert!(check_resolver("[2606:4700:4700::1111]:53", false).is_err());
        assert!(check_resolver("8.8.8.8", true).is_ok());
        assert!(check_resolver("172.28.53.53", false).is_ok());
    }

    #[test]
    fn database_schemes() {
        assert_eq!(
            database_kind("sqlite:///data/x.db"),
            Ok(DatabaseKind::Sqlite)
        );
        assert_eq!(database_kind("sqlite::memory:"), Ok(DatabaseKind::Sqlite));
        assert_eq!(
            database_kind("postgres://u@h/db"),
            Ok(DatabaseKind::Postgres)
        );
        assert_eq!(
            database_kind("PostgreSQL://u@h/db"),
            Ok(DatabaseKind::Postgres)
        );
        assert!(database_kind("mysql://h/db").is_err());
        assert!(database_kind("/data/x.db").is_err());
    }

    #[test]
    fn senders() {
        for good in [
            "blacklister@example.org",
            "Blacklister <alerts@mail.example.org>",
            "<a@b.io>",
        ] {
            assert!(check_sender(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "blacklister",
            "a@localhost",
            "Name <a@b.io",
            "a b@c.io",
            "a@b.io\r\nBcc: x@y.io",
            "@example.org",
        ] {
            assert!(check_sender(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hostnames() {
        assert!(is_hostname("smtp.example.org"));
        assert!(is_hostname("mailpit"));
        assert!(is_hostname("10.1.2.3"));
        assert!(!is_hostname("-bad.example"));
        assert!(!is_hostname("has space.example"));
        assert!(!is_hostname(""));
    }

    #[test]
    fn cidrs_are_truncated() {
        assert_eq!(parse_cidr("10.0.0.7/8").unwrap().to_string(), "10.0.0.0/8");
        assert_eq!(parse_cidr("192.0.2.1").unwrap().to_string(), "192.0.2.1/32");
        assert!(parse_cidr("nope").is_err());
    }
}
