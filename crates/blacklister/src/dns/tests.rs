//! [`HickoryResolver`] against the in-process fake DNS server.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    time::{Duration, Instant},
};

use blacklister_core::{
    domain::{
        DnsOutcome, NEGATIVE_TEST_V4, NEGATIVE_TEST_V6, POSITIVE_TEST_V4, POSITIVE_TEST_V6,
        QueryName, RblZone, query_name,
    },
    ports::Resolver,
};
use hickory_resolver::proto::rr::RecordType;

use super::{
    DnsConfig, DnsConfigError, HickoryResolver, public_resolver,
    testing::{DnsScript, FakeDns, LoggedQuery, TEST_POINT_TXT, Transport},
};
use crate::config::SecretString;

fn zone() -> RblZone {
    "bl.test".parse().unwrap()
}

fn ip(ip: &str) -> IpAddr {
    ip.parse().unwrap()
}

fn code(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

fn name(target: &str) -> QueryName {
    query_name(ip(target), &zone())
}

async fn lookup_a(dns: &FakeDns, name: &QueryName) -> DnsOutcome {
    dns.resolver().unwrap().lookup_a(name).await
}

fn sorted(outcome: DnsOutcome) -> DnsOutcome {
    match outcome {
        DnsOutcome::Answers { mut addresses } => {
            addresses.sort_unstable();
            DnsOutcome::Answers { addresses }
        }
        other => other,
    }
}

#[tokio::test]
async fn a_records_are_answers() {
    let listed = name("192.0.2.99");
    let dns = DnsScript::new()
        .a(&listed, [code(4), code(2)])
        .start()
        .await
        .unwrap();

    let outcome = sorted(lookup_a(&dns, &listed).await);

    assert_eq!(outcome, DnsOutcome::answers([code(2), code(4)]));
    assert_eq!(
        dns.queries(),
        [LoggedQuery {
            name: listed.to_string(),
            record_type: RecordType::A,
            transport: Transport::Udp,
        }]
    );
}

#[tokio::test]
async fn nxdomain_for_unscripted_and_explicit_names() {
    let explicit = name("192.0.2.1");
    let dns = DnsScript::new().nxdomain(&explicit).start().await.unwrap();

    assert_eq!(lookup_a(&dns, &explicit).await, DnsOutcome::NxDomain);
    assert_eq!(
        lookup_a(&dns, &name("192.0.2.2")).await,
        DnsOutcome::NxDomain
    );
}

#[tokio::test]
async fn nodata_is_distinguished_from_nxdomain() {
    let empty = name("192.0.2.1");
    let txt_only = name("192.0.2.2");
    let dns = DnsScript::new()
        .nodata(&empty)
        .txt(&txt_only, ["only text"])
        .start()
        .await
        .unwrap();

    assert_eq!(lookup_a(&dns, &empty).await, DnsOutcome::NoData);
    assert_eq!(lookup_a(&dns, &txt_only).await, DnsOutcome::NoData);
}

#[tokio::test]
async fn servfail_and_refused() {
    let servfail = name("192.0.2.1");
    let refused = name("192.0.2.2");
    let dns = DnsScript::new()
        .servfail(&servfail)
        .refused(&refused)
        .start()
        .await
        .unwrap();

    assert_eq!(lookup_a(&dns, &servfail).await, DnsOutcome::ServFail);
    assert_eq!(lookup_a(&dns, &refused).await, DnsOutcome::Refused);
}

#[tokio::test]
async fn only_transient_failures_are_retried() {
    let servfail = name("192.0.2.1");
    let refused = name("192.0.2.2");
    let missing = name("192.0.2.3");
    let dns = DnsScript::new()
        .servfail(&servfail)
        .refused(&refused)
        .start()
        .await
        .unwrap();
    let config = DnsConfig {
        attempts: NonZeroU32::new(3).unwrap(),
        ..dns.resolver_config()
    };
    let resolver = HickoryResolver::new(&config).unwrap();

    assert_eq!(resolver.lookup_a(&servfail).await, DnsOutcome::ServFail);
    assert_eq!(resolver.lookup_a(&refused).await, DnsOutcome::Refused);
    assert_eq!(resolver.lookup_a(&missing).await, DnsOutcome::NxDomain);

    assert_eq!(dns.query_count(&servfail), 3);
    assert_eq!(dns.query_count(&refused), 1);
    assert_eq!(dns.query_count(&missing), 1);
}

#[tokio::test]
async fn servfail_moves_on_to_the_next_nameserver() {
    let listed = name("192.0.2.99");
    let broken = DnsScript::new().servfail(&listed).start().await.unwrap();
    let healthy = DnsScript::new()
        .a(&listed, [code(2)])
        .start()
        .await
        .unwrap();
    let config = DnsConfig {
        nameservers: vec![broken.addr(), healthy.addr()],
        ..healthy.resolver_config()
    };

    for _ in 0..3 {
        let outcome = HickoryResolver::new(&config)
            .unwrap()
            .lookup_a(&listed)
            .await;
        assert_eq!(outcome, DnsOutcome::answers([code(2)]));
    }
}

#[tokio::test]
async fn silence_is_a_timeout_bounded_by_the_config() {
    let silent = name("192.0.2.1");
    let dns = DnsScript::new().no_response(&silent).start().await.unwrap();
    let config = DnsConfig {
        timeout: Duration::from_millis(200),
        attempts: NonZeroU32::new(2).unwrap(),
        ..dns.resolver_config()
    };
    let resolver = HickoryResolver::new(&config).unwrap();

    let started = Instant::now();
    let outcome = resolver.lookup_a(&silent).await;
    let elapsed = started.elapsed();

    assert_eq!(outcome, DnsOutcome::Timeout);
    assert!(
        elapsed >= Duration::from_millis(200),
        "gave up too early: {elapsed:?}"
    );
    assert!(
        elapsed < config.lookup_deadline() + Duration::from_millis(250),
        "exceeded timeout × attempts: {elapsed:?}"
    );
    // Both attempts reached the server (hickory may also retransmit within an attempt).
    assert!(dns.query_count(&silent) >= 2);
}

#[tokio::test]
async fn delays_within_the_timeout_are_answered() {
    let slow = name("192.0.2.1");
    let too_slow = name("192.0.2.2");
    let dns = DnsScript::new()
        .a(&slow, [code(2)])
        .delay(&slow, Duration::from_millis(100))
        .a(&too_slow, [code(2)])
        .delay(&too_slow, Duration::from_secs(2))
        .start()
        .await
        .unwrap();

    let started = Instant::now();
    assert_eq!(lookup_a(&dns, &slow).await, DnsOutcome::answers([code(2)]));
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(lookup_a(&dns, &too_slow).await, DnsOutcome::Timeout);
}

#[tokio::test]
async fn truncated_answers_are_repeated_over_tcp() {
    let big = name("192.0.2.1");
    let dns = DnsScript::new()
        .a(&big, [code(2), code(3)])
        .truncate_udp(&big)
        .start()
        .await
        .unwrap();

    assert_eq!(
        sorted(lookup_a(&dns, &big).await),
        DnsOutcome::answers([code(2), code(3)])
    );
    let transports: Vec<_> = dns.queries().iter().map(|query| query.transport).collect();
    assert_eq!(transports, [Transport::Udp, Transport::Tcp]);
}

#[tokio::test]
async fn truncated_answers_without_tcp_fallback_are_transport_errors() {
    let big = name("192.0.2.1");
    let dns = DnsScript::new()
        .a(&big, [code(2)])
        .truncate_udp(&big)
        .start()
        .await
        .unwrap();
    let config = DnsConfig {
        tcp_fallback: false,
        ..dns.resolver_config()
    };

    let outcome = HickoryResolver::new(&config).unwrap().lookup_a(&big).await;

    assert!(
        matches!(outcome, DnsOutcome::Transport { .. }),
        "{outcome:?}"
    );
    assert!(
        dns.queries()
            .iter()
            .all(|query| query.transport == Transport::Udp)
    );
}

#[tokio::test]
async fn ipv6_addresses_are_queried_in_nibble_form() {
    let zone = zone();
    let listed = ip("2001:db8:7ca6:22::45");
    let dns = DnsScript::new()
        .listed(&zone, listed, [code(2)])
        .start()
        .await
        .unwrap();

    let outcome = lookup_a(&dns, &query_name(listed, &zone)).await;

    assert_eq!(outcome, DnsOutcome::answers([code(2)]));
    assert_eq!(
        dns.queries()[0].name,
        "5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.2.0.0.6.a.c.7.8.b.d.0.1.0.0.2.bl.test."
    );
    // A neighbour is not listed.
    assert_eq!(
        lookup_a(&dns, &query_name(ip("2001:db8:7ca6:22::46"), &zone)).await,
        DnsOutcome::NxDomain
    );
}

#[tokio::test]
async fn rbl_test_points_follow_rfc_5782() {
    let zone = zone();
    let dns = DnsScript::new()
        .rbl_test_points(&zone)
        .start()
        .await
        .unwrap();
    let resolver = dns.resolver().unwrap();

    for positive in [IpAddr::V4(POSITIVE_TEST_V4), IpAddr::V6(POSITIVE_TEST_V6)] {
        let name = query_name(positive, &zone);
        assert_eq!(
            resolver.lookup_a(&name).await,
            DnsOutcome::answers([POSITIVE_TEST_V4]),
            "{positive}"
        );
        assert_eq!(
            resolver.lookup_txt(&name).await,
            Ok(vec![TEST_POINT_TXT.to_owned()])
        );
    }
    for negative in [IpAddr::V4(NEGATIVE_TEST_V4), IpAddr::V6(NEGATIVE_TEST_V6)] {
        assert_eq!(
            resolver.lookup_a(&query_name(negative, &zone)).await,
            DnsOutcome::NxDomain,
            "{negative}"
        );
    }
}

#[tokio::test]
async fn txt_records_are_joined_per_record() {
    let listed = name("192.0.2.1");
    let a_only = name("192.0.2.2");
    let failing = name("192.0.2.3");
    let long = "x".repeat(300);
    let dns = DnsScript::new()
        .a(&listed, [code(2)])
        .txt(&listed, ["Listed, see ", "https://bl.test/192.0.2.1"])
        .txt(&listed, [long.as_str()])
        .a(&a_only, [code(2)])
        .servfail(&failing)
        .start()
        .await
        .unwrap();
    let resolver = dns.resolver().unwrap();

    let mut txt = resolver.lookup_txt(&listed).await.unwrap();
    txt.sort_unstable();
    assert_eq!(
        txt,
        [
            "Listed, see https://bl.test/192.0.2.1".to_owned(),
            long.clone()
        ]
    );
    assert_eq!(resolver.lookup_txt(&a_only).await, Ok(Vec::new()));
    assert_eq!(
        resolver.lookup_txt(&name("192.0.2.4")).await,
        Ok(Vec::new())
    );
    let error = resolver.lookup_txt(&failing).await.unwrap_err();
    assert!(error.0.contains("Server Failure"), "{error}");
    assert!(
        dns.queries()
            .iter()
            .all(|query| query.record_type == RecordType::TXT)
    );
}

#[tokio::test]
async fn cache_lifetimes_are_capped() {
    let listed = name("192.0.2.1");
    let missing = name("192.0.2.2");
    let dns = DnsScript::new()
        .a(&listed, [code(2)])
        .ttl(3_600)
        .start()
        .await
        .unwrap();

    // Caps of zero: every lookup is a real query despite the one-hour TTL.
    let uncached = dns.resolver().unwrap();
    for _ in 0..2 {
        assert_eq!(
            uncached.lookup_a(&listed).await,
            DnsOutcome::answers([code(2)])
        );
        assert_eq!(uncached.lookup_a(&missing).await, DnsOutcome::NxDomain);
    }
    assert_eq!(dns.query_count(&listed), 2);
    assert_eq!(dns.query_count(&missing), 2);

    // Small caps still cache within their lifetime.
    dns.clear_queries();
    let config = DnsConfig {
        cache_max_ttl: Duration::from_secs(60),
        cache_max_negative_ttl: Duration::from_secs(60),
        ..dns.resolver_config()
    };
    let cached = HickoryResolver::new(&config).unwrap();
    for _ in 0..2 {
        assert_eq!(
            cached.lookup_a(&listed).await,
            DnsOutcome::answers([code(2)])
        );
        assert_eq!(cached.lookup_a(&missing).await, DnsOutcome::NxDomain);
    }
    assert_eq!(dns.query_count(&listed), 1);
    assert_eq!(dns.query_count(&missing), 1);
}

#[tokio::test]
async fn the_script_can_change_while_serving() {
    let zone = zone();
    let target = ip("192.0.2.99");
    let dns = DnsScript::new()
        .listed(&zone, target, [code(2)])
        .start()
        .await
        .unwrap();
    let name = query_name(target, &zone);

    assert_eq!(lookup_a(&dns, &name).await, DnsOutcome::answers([code(2)]));
    dns.edit(|script| script.remove(&name));
    assert_eq!(lookup_a(&dns, &name).await, DnsOutcome::NxDomain);
    dns.edit(|script| script.servfail(&name));
    assert_eq!(lookup_a(&dns, &name).await, DnsOutcome::ServFail);
    dns.edit(|script| script.nodata(&name));
    assert_eq!(lookup_a(&dns, &name).await, DnsOutcome::NoData);
}

#[tokio::test]
async fn names_are_case_insensitive_in_scripts() {
    let dns = DnsScript::new()
        .a("2.0.0.127.BL.Test", [code(2)])
        .start()
        .await
        .unwrap();

    assert_eq!(
        lookup_a(&dns, &name("127.0.0.2")).await,
        DnsOutcome::answers([code(2)])
    );
    assert_eq!(dns.query_count("2.0.0.127.bl.test"), 1);
}

#[tokio::test]
async fn unusable_configs_are_rejected() {
    assert_eq!(
        HickoryResolver::new(&DnsConfig::new([])).unwrap_err(),
        DnsConfigError::NoNameservers
    );
}

#[test]
fn public_resolvers_in_a_config_are_found() {
    let config = DnsConfig::new([
        "127.0.0.1:5353".parse().unwrap(),
        "[2620:fe::fe]:53".parse().unwrap(),
    ]);
    let public: Vec<_> = config
        .nameservers
        .iter()
        .filter_map(|addr| public_resolver(addr.ip()))
        .collect();
    assert_eq!(public, ["Quad9"]);
}

/// Checks the RFC 5782 test points of a real zone through a real resolver.
///
/// `BLACKLISTER_LIVE_RESOLVER` (default `9.9.9.9:53`) and `BLACKLISTER_LIVE_ZONE` (default
/// `bl.spamcop.net`) select them. Many zones refuse public resolvers; use your own.
#[tokio::test]
#[ignore = "needs network access; configure with BLACKLISTER_LIVE_RESOLVER and BLACKLISTER_LIVE_ZONE"]
async fn live_zone_lists_its_test_point() {
    let resolver: SocketAddr = std::env::var("BLACKLISTER_LIVE_RESOLVER")
        .unwrap_or_else(|_| "9.9.9.9:53".to_owned())
        .parse()
        .unwrap();
    let zone: RblZone = std::env::var("BLACKLISTER_LIVE_ZONE")
        .unwrap_or_else(|_| "bl.spamcop.net".to_owned())
        .parse()
        .unwrap();
    let config = DnsConfig {
        timeout: Duration::from_secs(5),
        ..DnsConfig::new([resolver])
    };
    let resolver = HickoryResolver::new(&config).unwrap();

    let positive = resolver
        .lookup_a(&query_name(IpAddr::V4(POSITIVE_TEST_V4), &zone))
        .await;
    let DnsOutcome::Answers { addresses } = &positive else {
        panic!("127.0.0.2 is not listed in {zone}: {positive:?}");
    };
    assert!(
        addresses.iter().all(Ipv4Addr::is_loopback),
        "{zone} answered outside 127/8 (hijacked?): {addresses:?}"
    );

    let negative = resolver
        .lookup_a(&query_name(IpAddr::V4(NEGATIVE_TEST_V4), &zone))
        .await;
    assert_eq!(negative, DnsOutcome::NxDomain, "127.0.0.1 in {zone}");
}

#[tokio::test]
async fn the_dqs_key_is_added_on_the_wire_only() {
    let zen: RblZone = "zen.dq.spamhaus.net".parse().unwrap();
    let listed = query_name(ip("192.0.2.99"), &zen);
    let dns = DnsScript::new()
        .a("99.2.0.192.abc123.zen.dq.spamhaus.net.", [code(2)])
        .txt("99.2.0.192.abc123.zen.dq.spamhaus.net.", ["listed"])
        .start()
        .await
        .unwrap();
    let keyed = HickoryResolver::new(&DnsConfig {
        spamhaus_dqs_key: Some(SecretString::new("abc123".to_owned())),
        ..dns.resolver_config()
    })
    .unwrap();

    assert_eq!(listed.as_str(), "99.2.0.192.zen.dq.spamhaus.net.");
    assert_eq!(
        keyed.lookup_a(&listed).await,
        DnsOutcome::answers([code(2)])
    );
    assert_eq!(keyed.lookup_txt(&listed).await.unwrap(), ["listed"]);
    assert_eq!(dns.query_count("99.2.0.192.abc123.zen.dq.spamhaus.net."), 2);

    // Other zones are queried unchanged.
    assert_eq!(
        keyed.lookup_a(&name("192.0.2.1")).await,
        DnsOutcome::NxDomain
    );

    // Without a key nothing is sent: an unkeyed DQS query would read as "not listed".
    dns.clear_queries();
    let unkeyed = dns.resolver().unwrap();
    let DnsOutcome::Transport { message } = unkeyed.lookup_a(&listed).await else {
        panic!("a DQS lookup without a key must fail");
    };
    assert!(message.contains("dns.spamhaus_dqs_key"), "{message}");
    assert!(unkeyed.lookup_txt(&listed).await.is_err());
    assert_eq!(dns.queries(), Vec::<LoggedQuery>::new());
}
