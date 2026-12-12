//! Deterministic channels and notifications for the notifier tests.

use std::net::Ipv4Addr;

use blacklister_core::{
    domain::{
        ListingChange, ListingStatus, NotificationData, NotificationFilter, NotificationPayload,
        RblHealthChange, RblHealthStatus, RblRef, ScanCounters, ScanDigest, ScanFailure,
        ScanStatus, ScanSummary, ScanTrigger, Severity, TestMessage,
    },
    storage::{Channel, ChannelConfig, Notification, NotificationStatus},
};
use jiff::Timestamp;
use uuid::Uuid;

use super::http::{Allowlist, HttpConfig};

fn id<T: From<Uuid>>(n: u128) -> T {
    T::from(Uuid::from_u128(
        0x0190_0000_0000_7000_8000_0000_0000_0000 + n,
    ))
}

fn ts(second: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000 + second).unwrap()
}

/// HTTP settings that allow plain-http loopback receivers (wiremock).
pub(super) fn loopback_http_config() -> HttpConfig {
    HttpConfig {
        allowlist: Allowlist {
            cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            hosts: Vec::new(),
        },
        ..HttpConfig::default()
    }
}

pub(super) fn email_config() -> ChannelConfig {
    ChannelConfig::Email {
        to: vec!["ops@example.net".into()],
        subject_prefix: Some("[prod]".into()),
    }
}

pub(super) fn channel(config: ChannelConfig) -> Channel {
    Channel {
        id: id(7),
        name: "Ops alerts".into(),
        config,
        secret: None,
        filter: NotificationFilter::default(),
        digest: true,
        enabled: true,
        created_at: ts(0),
        updated_at: ts(0),
    }
}

pub(super) fn notification(data: NotificationData) -> Notification {
    Notification {
        id: id(42),
        channel_id: id(7),
        dedupe_key: "event:1".into(),
        payload: NotificationPayload {
            timestamp: ts(40),
            data,
        },
        status: NotificationStatus::Sending,
        attempts: 1,
        next_attempt_at: ts(40),
        locked_until: Some(ts(70)),
        last_error: None,
        last_http_status: None,
        created_at: ts(40),
        delivered_at: None,
    }
}

fn rbl(n: u128, name: &str, zone: &str) -> RblRef {
    RblRef {
        id: id(n),
        zone: zone.parse().unwrap(),
        name: name.into(),
    }
}

fn zen() -> RblRef {
    rbl(1, "Spamhaus ZEN", "zen.spamhaus.org")
}

fn listing(n: u128, ip: &str, rbl: RblRef, severity: Option<Severity>) -> ListingChange {
    ListingChange {
        event_id: id(100 + n),
        occurred_at: ts(10),
        ip: ip.parse().unwrap(),
        rbl,
        from: ListingStatus::NotListed,
        to: ListingStatus::Listed,
        severity,
        codes: vec![Ipv4Addr::new(127, 0, 0, 2)],
        meanings: vec!["SBL (Spamhaus Block List)".into()],
        txt: vec!["https://check.spamhaus.org/listed/?searchterm=198.41.0.4".into()],
        previous_codes: None,
        previous_severity: None,
        labels: vec!["mail".into()],
    }
}

fn cleared(n: u128, ip: &str, rbl: RblRef, severity: Option<Severity>) -> ListingChange {
    ListingChange {
        from: ListingStatus::Listed,
        to: ListingStatus::NotListed,
        codes: Vec::new(),
        meanings: Vec::new(),
        txt: Vec::new(),
        ..listing(n, ip, rbl, severity)
    }
}

/// PBL (info) became SBL + XBL + PBL (critical) while the address stayed listed.
fn changed(n: u128, ip: &str, rbl: RblRef) -> ListingChange {
    ListingChange {
        from: ListingStatus::Listed,
        to: ListingStatus::Listed,
        codes: vec![
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 4),
            Ipv4Addr::new(127, 0, 0, 10),
        ],
        meanings: vec![
            "SBL (Spamhaus Block List)".into(),
            "XBL (Exploits Block List)".into(),
            "PBL (Policy Block List, ISP maintained)".into(),
        ],
        previous_codes: Some(vec![Ipv4Addr::new(127, 0, 0, 10)]),
        previous_severity: Some(Severity::Info),
        ..listing(n, ip, rbl, Some(Severity::Critical))
    }
}

fn health() -> RblHealthChange {
    RblHealthChange {
        event_id: id(200),
        occurred_at: ts(5),
        rbl: rbl(2, "Barracuda", "b.barracudacentral.org"),
        from: RblHealthStatus::Up,
        to: RblHealthStatus::Down,
        reason: Some("127.0.0.2 (PositiveV4): test point is not listed".into()),
    }
}

fn failure() -> ScanFailure {
    ScanFailure {
        event_id: id(300),
        occurred_at: ts(20),
        scan_id: id(9),
        trigger: ScanTrigger::Schedule,
        error: "database unavailable".into(),
    }
}

fn summary() -> ScanSummary {
    ScanSummary {
        id: id(9),
        trigger: ScanTrigger::Schedule,
        status: ScanStatus::Completed,
        started_at: ts(0),
        finished_at: ts(30),
        counters: ScanCounters {
            ips_total: 2,
            checks_total: 40,
            checks_done: 40,
            listed: 2,
            not_listed: 38,
            transitions: 3,
            ..ScanCounters::default()
        },
    }
}

pub(super) fn digest_data() -> NotificationData {
    NotificationData::ScanDigest(ScanDigest {
        scan: summary(),
        listed: vec![
            listing(1, "198.41.0.4", zen(), Some(Severity::Critical)),
            listing(
                2,
                "198.41.0.4",
                rbl(3, "SpamCop", "bl.spamcop.net"),
                Some(Severity::Medium),
            ),
        ],
        cleared: vec![cleared(
            3,
            "192.33.4.12",
            rbl(4, "Custom list", "rbl.example.org"),
            None,
        )],
        changed: vec![changed(4, "198.41.0.4", zen())],
        health_changes: vec![health()],
        failure: None,
    })
}

/// A digest with `n` listings, each on its own RBL named `RBL <n>`.
pub(super) fn large_digest(n: u128) -> NotificationData {
    let listed = (0..n)
        .map(|i| {
            listing(
                i,
                "198.41.0.4",
                rbl(
                    1000 + i,
                    &format!("RBL {i}"),
                    &format!("rbl{i}.example.org"),
                ),
                Some(Severity::ALL[usize::try_from(i % 5).unwrap()]),
            )
        })
        .collect();
    NotificationData::ScanDigest(ScanDigest {
        scan: summary(),
        listed,
        cleared: Vec::new(),
        changed: Vec::new(),
        health_changes: Vec::new(),
        failure: None,
    })
}

pub(super) fn listed_data() -> NotificationData {
    NotificationData::ListingListed(listing(1, "198.41.0.4", zen(), Some(Severity::Critical)))
}

pub(super) fn listed_with_txt(txt: &str) -> NotificationData {
    NotificationData::ListingListed(ListingChange {
        txt: vec![txt.into()],
        meanings: vec![txt.into()],
        ..listing(1, "198.41.0.4", zen(), Some(Severity::High))
    })
}

pub(super) fn cleared_data() -> NotificationData {
    NotificationData::ListingCleared(cleared(3, "198.41.0.4", zen(), Some(Severity::Critical)))
}

pub(super) fn changed_data() -> NotificationData {
    NotificationData::ListingChanged(changed(4, "198.41.0.4", zen()))
}

pub(super) fn health_data() -> NotificationData {
    NotificationData::RblHealthChanged(health())
}

pub(super) fn failed_data() -> NotificationData {
    NotificationData::ScanFailed(failure())
}

pub(super) fn test_data() -> NotificationData {
    NotificationData::Test(TestMessage {
        channel_id: id(7),
        message: "blacklister test notification".into(),
    })
}
