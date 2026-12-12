//! Events and notification payloads.
//!
//! An *event* is a recorded fact (a confirmed listing change, an RBL health change, a failed
//! scan). A *notification* is a message for one channel: either a single event or the digest
//! of one scan. Notification payloads serialize to the webhook envelope
//! `{"type": ..., "timestamp": ..., "data": ...}` of plan section 6.

use std::net::{IpAddr, Ipv4Addr};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::{
    health::RblHealthStatus,
    ids::{ChannelId, EventId, RblId, ScanRunId},
    scan::{ScanCounters, ScanStatus, ScanTrigger},
    severity::Severity,
    state::ListingStatus,
    zone::RblZone,
};

/// Kinds of recorded events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EventType {
    /// An address became listed on an RBL.
    #[serde(rename = "listing.listed")]
    ListingListed,
    /// A listing was cleared.
    #[serde(rename = "listing.cleared")]
    ListingCleared,
    /// A listing that stays listed changed: its return codes, or its severity rose.
    #[serde(rename = "listing.changed")]
    ListingChanged,
    /// An RBL went up or down.
    #[serde(rename = "rbl.health_changed")]
    RblHealthChanged,
    /// A scan failed.
    #[serde(rename = "scan.failed")]
    ScanFailed,
}

impl EventType {
    /// Every event type.
    pub const ALL: [Self; 5] = [
        Self::ListingListed,
        Self::ListingCleared,
        Self::ListingChanged,
        Self::RblHealthChanged,
        Self::ScanFailed,
    ];

    /// The dotted name used in JSON, the database and webhook payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ListingListed => "listing.listed",
            Self::ListingCleared => "listing.cleared",
            Self::ListingChanged => "listing.changed",
            Self::RblHealthChanged => "rbl.health_changed",
            Self::ScanFailed => "scan.failed",
        }
    }
}

/// Kinds of notifications: every event type plus the scan digest and the channel test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NotificationType {
    /// Summary of all changes of one scan.
    #[serde(rename = "scan.digest")]
    ScanDigest,
    /// See [`EventType::ListingListed`].
    #[serde(rename = "listing.listed")]
    ListingListed,
    /// See [`EventType::ListingCleared`].
    #[serde(rename = "listing.cleared")]
    ListingCleared,
    /// See [`EventType::ListingChanged`].
    #[serde(rename = "listing.changed")]
    ListingChanged,
    /// See [`EventType::RblHealthChanged`].
    #[serde(rename = "rbl.health_changed")]
    RblHealthChanged,
    /// See [`EventType::ScanFailed`].
    #[serde(rename = "scan.failed")]
    ScanFailed,
    /// Test message sent from `POST /channels/{id}/test`.
    #[serde(rename = "test")]
    Test,
}

impl NotificationType {
    /// The dotted name used in webhook payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScanDigest => "scan.digest",
            Self::ListingListed => "listing.listed",
            Self::ListingCleared => "listing.cleared",
            Self::ListingChanged => "listing.changed",
            Self::RblHealthChanged => "rbl.health_changed",
            Self::ScanFailed => "scan.failed",
            Self::Test => "test",
        }
    }
}

impl From<EventType> for NotificationType {
    fn from(kind: EventType) -> Self {
        match kind {
            EventType::ListingListed => Self::ListingListed,
            EventType::ListingCleared => Self::ListingCleared,
            EventType::ListingChanged => Self::ListingChanged,
            EventType::RblHealthChanged => Self::RblHealthChanged,
            EventType::ScanFailed => Self::ScanFailed,
        }
    }
}

/// Where an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    /// A regular scan or targeted re-check.
    Scan,
    /// A baseline scan (`notify = false`).
    Baseline,
    /// Imported from the legacy database.
    Legacy,
    /// The RBL health prober.
    Health,
}

/// A snapshot of the RBL an event refers to. Events keep the zone and name so they stay
/// readable after the RBL is renamed or deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblRef {
    /// Catalog id.
    pub id: RblId,
    /// Zone at the time of the event.
    pub zone: RblZone,
    /// Display name at the time of the event.
    pub name: String,
}

/// A confirmed listing change of one (IP, RBL) pair: `listing.listed`, `listing.cleared`, or
/// `listing.changed` (`from` and `to` both `listed`, with the codes and severity before the
/// change in `previous_codes` and `previous_severity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingChange {
    /// Id of the recorded event.
    pub event_id: EventId,
    /// When the change was confirmed.
    pub occurred_at: Timestamp,
    /// The affected address.
    pub ip: IpAddr,
    /// The RBL that lists or no longer lists it.
    pub rbl: RblRef,
    /// Status before the change.
    pub from: ListingStatus,
    /// Status after the change.
    pub to: ListingStatus,
    /// Severity of the listing: the worst listed code for `listed` and `changed` (the new
    /// severity, which channel filters compare with), the severity the listing had for
    /// `cleared`.
    pub severity: Option<Severity>,
    /// Return codes of the listing (empty for `cleared`).
    #[serde(default)]
    pub codes: Vec<Ipv4Addr>,
    /// For `listing.changed`: the return codes before the change, when known (they are not
    /// after a clean answer interrupted the listing). Absent for other types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_codes: Option<Vec<Ipv4Addr>>,
    /// For `listing.changed`: the severity before the change. Absent for other types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_severity: Option<Severity>,
    /// Meanings of those codes from the zone definition.
    #[serde(default)]
    pub meanings: Vec<String>,
    /// TXT records of the listing. Untrusted input: escape before rendering.
    #[serde(default)]
    pub txt: Vec<String>,
    /// Labels of the targets covering the address, for channel filters.
    #[serde(default)]
    pub labels: Vec<String>,
}

/// An RBL changed health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblHealthChange {
    /// Id of the recorded event.
    pub event_id: EventId,
    /// When the change was detected.
    pub occurred_at: Timestamp,
    /// The affected RBL.
    pub rbl: RblRef,
    /// Health before.
    pub from: RblHealthStatus,
    /// Health after.
    pub to: RblHealthStatus,
    /// Which probes failed, if the zone went down.
    pub reason: Option<String>,
}

/// A scan ended with status `failed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFailure {
    /// Id of the recorded event.
    pub event_id: EventId,
    /// When the scan failed.
    pub occurred_at: Timestamp,
    /// The failed run.
    pub scan_id: ScanRunId,
    /// What started the run.
    pub trigger: ScanTrigger,
    /// Error description.
    pub error: String,
}

/// The typed content of an event, serialized as `{"type": ..., "data": ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum EventBody {
    /// An address became listed.
    #[serde(rename = "listing.listed")]
    ListingListed(ListingChange),
    /// A listing was cleared.
    #[serde(rename = "listing.cleared")]
    ListingCleared(ListingChange),
    /// A listing that stays listed changed codes or rose in severity.
    #[serde(rename = "listing.changed")]
    ListingChanged(ListingChange),
    /// An RBL went up or down.
    #[serde(rename = "rbl.health_changed")]
    RblHealthChanged(RblHealthChange),
    /// A scan failed.
    #[serde(rename = "scan.failed")]
    ScanFailed(ScanFailure),
}

/// A recorded event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// The scan that produced the event, if any. Digests are built from the events of a scan.
    pub scan_id: Option<ScanRunId>,
    /// Where the event came from.
    pub source: EventSource,
    /// The typed content, including the event id and time.
    #[serde(flatten)]
    pub body: EventBody,
}

impl Event {
    /// The event id.
    pub const fn id(&self) -> EventId {
        match &self.body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => change.event_id,
            EventBody::RblHealthChanged(change) => change.event_id,
            EventBody::ScanFailed(failure) => failure.event_id,
        }
    }

    /// When the event happened.
    pub const fn occurred_at(&self) -> Timestamp {
        match &self.body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => change.occurred_at,
            EventBody::RblHealthChanged(change) => change.occurred_at,
            EventBody::ScanFailed(failure) => failure.occurred_at,
        }
    }

    /// The event type.
    pub const fn kind(&self) -> EventType {
        self.body.kind()
    }

    /// The address the event is about, for listing events.
    pub const fn ip(&self) -> Option<IpAddr> {
        match &self.body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => Some(change.ip),
            EventBody::RblHealthChanged(_) | EventBody::ScanFailed(_) => None,
        }
    }

    /// The RBL the event is about, for listing and health events.
    pub const fn rbl_id(&self) -> Option<RblId> {
        match &self.body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => Some(change.rbl.id),
            EventBody::RblHealthChanged(change) => Some(change.rbl.id),
            EventBody::ScanFailed(_) => None,
        }
    }

    /// The severity of the listing, for listing events.
    pub const fn severity(&self) -> Option<Severity> {
        match &self.body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => change.severity,
            EventBody::RblHealthChanged(_) | EventBody::ScanFailed(_) => None,
        }
    }
}

impl EventBody {
    /// The event type.
    pub const fn kind(&self) -> EventType {
        match self {
            Self::ListingListed(_) => EventType::ListingListed,
            Self::ListingCleared(_) => EventType::ListingCleared,
            Self::ListingChanged(_) => EventType::ListingChanged,
            Self::RblHealthChanged(_) => EventType::RblHealthChanged,
            Self::ScanFailed(_) => EventType::ScanFailed,
        }
    }
}

/// Which events a channel wants.
///
/// Empty lists mean "no restriction". Severity and labels only apply to listing events;
/// health changes and scan failures pass them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationFilter {
    /// Minimum severity of listing events. A listing without a known severity counts as
    /// [`Severity::Info`].
    pub min_severity: Option<Severity>,
    /// Only listing events whose address carries at least one of these target labels.
    pub labels: Vec<String>,
    /// Only these event types.
    pub event_types: Vec<EventType>,
}

impl NotificationFilter {
    /// Whether the channel wants this event.
    ///
    /// ```
    /// use blacklister_core::domain::{EventType, NotificationFilter};
    ///
    /// let filter = NotificationFilter { event_types: vec![EventType::ListingListed], ..Default::default() };
    /// assert!(filter.allows_type(EventType::ListingListed));
    /// assert!(!filter.allows_type(EventType::ListingCleared));
    /// ```
    pub fn matches(&self, body: &EventBody) -> bool {
        if !self.allows_type(body.kind()) {
            return false;
        }
        match body {
            EventBody::ListingListed(change)
            | EventBody::ListingCleared(change)
            | EventBody::ListingChanged(change) => {
                let severity_ok = self
                    .min_severity
                    .is_none_or(|min| change.severity.unwrap_or(Severity::Info) >= min);
                let labels_ok = self.labels.is_empty()
                    || change
                        .labels
                        .iter()
                        .any(|label| self.labels.contains(label));
                severity_ok && labels_ok
            }
            EventBody::RblHealthChanged(_) | EventBody::ScanFailed(_) => true,
        }
    }

    /// Whether the channel wants events of this type at all.
    pub fn allows_type(&self, kind: EventType) -> bool {
        self.event_types.is_empty() || self.event_types.contains(&kind)
    }
}

/// The scan a digest summarizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Run id.
    pub id: ScanRunId,
    /// What started the run.
    pub trigger: ScanTrigger,
    /// How it ended. Interrupted and cancelled runs produce digests too, so committed
    /// transitions are always reported.
    pub status: ScanStatus,
    /// When it started.
    pub started_at: Timestamp,
    /// When it ended.
    pub finished_at: Timestamp,
    /// Final counters.
    pub counters: ScanCounters,
}

/// All changes of one scan that passed a channel's filter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDigest {
    /// The scan.
    pub scan: ScanSummary,
    /// New listings.
    pub listed: Vec<ListingChange>,
    /// Cleared listings.
    pub cleared: Vec<ListingChange>,
    /// Listings that stayed listed but changed codes or rose in severity.
    #[serde(default)]
    pub changed: Vec<ListingChange>,
    /// RBL health changes detected during the scan.
    pub health_changes: Vec<RblHealthChange>,
    /// The failure, if the scan failed.
    pub failure: Option<ScanFailure>,
}

impl ScanDigest {
    /// Builds the digest of a scan for one channel from that scan's committed events.
    ///
    /// Returns `None` when no event passes the filter: a scan without relevant changes sends
    /// nothing.
    pub fn build(scan: ScanSummary, events: &[Event], filter: &NotificationFilter) -> Option<Self> {
        let mut digest = Self {
            scan,
            listed: Vec::new(),
            cleared: Vec::new(),
            changed: Vec::new(),
            health_changes: Vec::new(),
            failure: None,
        };
        for event in events.iter().filter(|event| filter.matches(&event.body)) {
            match &event.body {
                EventBody::ListingListed(change) => digest.listed.push(change.clone()),
                EventBody::ListingCleared(change) => digest.cleared.push(change.clone()),
                EventBody::ListingChanged(change) => digest.changed.push(change.clone()),
                EventBody::RblHealthChanged(change) => digest.health_changes.push(change.clone()),
                EventBody::ScanFailed(failure) => digest.failure = Some(failure.clone()),
            }
        }
        let empty = digest.listed.is_empty()
            && digest.cleared.is_empty()
            && digest.changed.is_empty()
            && digest.health_changes.is_empty()
            && digest.failure.is_none();
        (!empty).then_some(digest)
    }
}

/// Content of a channel test message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestMessage {
    /// The channel under test.
    pub channel_id: ChannelId,
    /// Free-form text.
    pub message: String,
}

/// The typed content of a notification, serialized as `{"type": ..., "data": ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum NotificationData {
    /// Digest of one scan.
    #[serde(rename = "scan.digest")]
    ScanDigest(ScanDigest),
    /// A single new listing (per-event channels).
    #[serde(rename = "listing.listed")]
    ListingListed(ListingChange),
    /// A single cleared listing (per-event channels).
    #[serde(rename = "listing.cleared")]
    ListingCleared(ListingChange),
    /// A single changed listing (per-event channels).
    #[serde(rename = "listing.changed")]
    ListingChanged(ListingChange),
    /// An RBL went up or down.
    #[serde(rename = "rbl.health_changed")]
    RblHealthChanged(RblHealthChange),
    /// A scan failed.
    #[serde(rename = "scan.failed")]
    ScanFailed(ScanFailure),
    /// Channel test.
    #[serde(rename = "test")]
    Test(TestMessage),
}

impl NotificationData {
    /// The notification type.
    pub const fn kind(&self) -> NotificationType {
        match self {
            Self::ScanDigest(_) => NotificationType::ScanDigest,
            Self::ListingListed(_) => NotificationType::ListingListed,
            Self::ListingCleared(_) => NotificationType::ListingCleared,
            Self::ListingChanged(_) => NotificationType::ListingChanged,
            Self::RblHealthChanged(_) => NotificationType::RblHealthChanged,
            Self::ScanFailed(_) => NotificationType::ScanFailed,
            Self::Test(_) => NotificationType::Test,
        }
    }
}

impl From<EventBody> for NotificationData {
    fn from(body: EventBody) -> Self {
        match body {
            EventBody::ListingListed(change) => Self::ListingListed(change),
            EventBody::ListingCleared(change) => Self::ListingCleared(change),
            EventBody::ListingChanged(change) => Self::ListingChanged(change),
            EventBody::RblHealthChanged(change) => Self::RblHealthChanged(change),
            EventBody::ScanFailed(failure) => Self::ScanFailed(failure),
        }
    }
}

/// The message stored in the outbox and sent to a channel.
///
/// Serializes to the Standard Webhooks style envelope:
///
/// ```
/// use blacklister_core::domain::{ChannelId, NotificationData, NotificationPayload, TestMessage};
/// use jiff::Timestamp;
///
/// let payload = NotificationPayload {
///     timestamp: Timestamp::UNIX_EPOCH,
///     data: NotificationData::Test(TestMessage {
///         channel_id: ChannelId::generate(),
///         message: "hello".into(),
///     }),
/// };
/// let json = serde_json::to_value(&payload).unwrap();
/// assert_eq!(json["type"], "test");
/// assert_eq!(json["timestamp"], "1970-01-01T00:00:00Z");
/// assert_eq!(json["data"]["message"], "hello");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPayload {
    /// When the notification was created (not when it is sent; the `webhook-timestamp`
    /// header is fresh on every attempt).
    pub timestamp: Timestamp,
    /// Type and content.
    #[serde(flatten)]
    pub data: NotificationData,
}

impl NotificationPayload {
    /// The notification type.
    pub const fn kind(&self) -> NotificationType {
        self.data.kind()
    }
}

/// The outbox dedupe key of a scan digest: one digest per scan per channel.
pub fn digest_dedupe_key(scan_id: ScanRunId) -> String {
    format!("scan:{scan_id}")
}

/// The outbox dedupe key of a per-event notification: one notification per event per channel.
pub fn event_dedupe_key(event_id: EventId) -> String {
    format!("event:{event_id}")
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn fixed<T: From<Uuid>>(n: u128) -> T {
        T::from(Uuid::from_u128(
            0x0190_0000_0000_7000_8000_0000_0000_0000 + n,
        ))
    }

    fn ts(second: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + second).unwrap()
    }

    fn rbl() -> RblRef {
        RblRef {
            id: fixed(1),
            zone: "zen.spamhaus.org".parse().unwrap(),
            name: "Spamhaus ZEN".into(),
        }
    }

    fn listing(n: u128, severity: Severity, labels: &[&str]) -> ListingChange {
        ListingChange {
            event_id: fixed(100 + n),
            occurred_at: ts(10),
            ip: "198.41.0.4".parse().unwrap(),
            rbl: rbl(),
            from: ListingStatus::NotListed,
            to: ListingStatus::Listed,
            severity: Some(severity),
            codes: vec![Ipv4Addr::new(127, 0, 0, 2)],
            meanings: vec!["SBL (Spamhaus Block List)".into()],
            txt: vec!["https://check.spamhaus.org/listed/?searchterm=198.41.0.4".into()],
            previous_codes: None,
            previous_severity: None,
            labels: labels.iter().map(|&l| l.to_owned()).collect(),
        }
    }

    fn cleared(n: u128) -> ListingChange {
        ListingChange {
            from: ListingStatus::Listed,
            to: ListingStatus::NotListed,
            codes: vec![],
            meanings: vec![],
            txt: vec![],
            ..listing(n, Severity::Critical, &["mail"])
        }
    }

    fn changed(n: u128, from: Severity, to: Severity) -> ListingChange {
        ListingChange {
            from: ListingStatus::Listed,
            codes: vec![Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 10)],
            previous_codes: Some(vec![Ipv4Addr::new(127, 0, 0, 10)]),
            previous_severity: Some(from),
            ..listing(n, to, &["mail"])
        }
    }

    fn health() -> RblHealthChange {
        RblHealthChange {
            event_id: fixed(200),
            occurred_at: ts(5),
            rbl: rbl(),
            from: RblHealthStatus::Up,
            to: RblHealthStatus::Down,
            reason: Some("127.0.0.2 (PositiveV4): test point is not listed".into()),
        }
    }

    fn failure() -> ScanFailure {
        ScanFailure {
            event_id: fixed(300),
            occurred_at: ts(20),
            scan_id: fixed(9),
            trigger: ScanTrigger::Schedule,
            error: "database unavailable".into(),
        }
    }

    fn event(body: EventBody) -> Event {
        Event {
            scan_id: Some(fixed(9)),
            source: EventSource::Scan,
            body,
        }
    }

    fn summary() -> ScanSummary {
        ScanSummary {
            id: fixed(9),
            trigger: ScanTrigger::Schedule,
            status: ScanStatus::Completed,
            started_at: ts(0),
            finished_at: ts(30),
            counters: ScanCounters {
                ips_total: 2,
                checks_total: 4,
                checks_done: 4,
                listed: 1,
                not_listed: 3,
                transitions: 2,
                ..ScanCounters::default()
            },
        }
    }

    #[test]
    fn webhook_envelopes() {
        let digest = ScanDigest::build(
            summary(),
            &[
                event(EventBody::ListingListed(listing(
                    1,
                    Severity::Critical,
                    &["mail"],
                ))),
                event(EventBody::ListingCleared(cleared(2))),
                event(EventBody::RblHealthChanged(health())),
            ],
            &NotificationFilter::default(),
        )
        .unwrap();
        let payloads = vec![
            NotificationPayload {
                timestamp: ts(31),
                data: NotificationData::ScanDigest(digest),
            },
            NotificationPayload {
                timestamp: ts(11),
                data: NotificationData::ListingListed(listing(1, Severity::Critical, &["mail"])),
            },
            NotificationPayload {
                timestamp: ts(11),
                data: NotificationData::ListingCleared(cleared(2)),
            },
            NotificationPayload {
                timestamp: ts(11),
                data: NotificationData::ListingChanged(changed(
                    3,
                    Severity::Info,
                    Severity::Critical,
                )),
            },
            NotificationPayload {
                timestamp: ts(6),
                data: NotificationData::RblHealthChanged(health()),
            },
            NotificationPayload {
                timestamp: ts(21),
                data: NotificationData::ScanFailed(failure()),
            },
            NotificationPayload {
                timestamp: ts(1),
                data: NotificationData::Test(TestMessage {
                    channel_id: fixed(7),
                    message: "blacklister test notification".into(),
                }),
            },
        ];
        for payload in &payloads {
            let json = serde_json::to_value(payload).unwrap();
            let object = json.as_object().unwrap();
            let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(keys, ["data", "timestamp", "type"]);
            assert_eq!(object["type"], payload.kind().as_str());
            assert_eq!(
                &serde_json::from_value::<NotificationPayload>(json).unwrap(),
                payload
            );
        }
        insta::assert_json_snapshot!("webhook_envelopes", payloads);
    }

    #[test]
    fn events_round_trip_and_expose_their_keys() {
        let listed = event(EventBody::ListingListed(listing(1, Severity::High, &[])));
        assert_eq!(listed.kind(), EventType::ListingListed);
        assert_eq!(listed.id(), fixed(101));
        assert_eq!(listed.occurred_at(), ts(10));
        assert_eq!(listed.ip(), Some("198.41.0.4".parse().unwrap()));
        assert_eq!(listed.rbl_id(), Some(fixed(1)));
        assert_eq!(listed.severity(), Some(Severity::High));

        let down = Event {
            scan_id: None,
            source: EventSource::Health,
            body: EventBody::RblHealthChanged(health()),
        };
        assert_eq!(
            (down.ip(), down.rbl_id(), down.severity()),
            (None, Some(fixed(1)), None)
        );
        let failed = event(EventBody::ScanFailed(failure()));
        assert_eq!(
            (failed.kind(), failed.rbl_id()),
            (EventType::ScanFailed, None)
        );

        for e in [listed, down, failed] {
            let json = serde_json::to_value(&e).unwrap();
            assert_eq!(json["type"], e.kind().as_str());
            assert_eq!(serde_json::from_value::<Event>(json).unwrap(), e);
        }
        insta::assert_json_snapshot!(
            "event_shape",
            event(EventBody::ListingListed(listing(
                1,
                Severity::High,
                &["mail"]
            )))
        );
    }

    #[test]
    fn filter_by_type_severity_and_labels() {
        let high = EventBody::ListingListed(listing(1, Severity::High, &["mail", "eu"]));
        let info = EventBody::ListingListed(listing(2, Severity::Info, &["web"]));
        let unknown_severity = EventBody::ListingListed(ListingChange {
            severity: None,
            ..listing(3, Severity::Info, &[])
        });
        let clear = EventBody::ListingCleared(cleared(4));
        let worse = EventBody::ListingChanged(changed(5, Severity::Info, Severity::Critical));
        let better = EventBody::ListingChanged(changed(6, Severity::Critical, Severity::Info));
        let down = EventBody::RblHealthChanged(health());
        let failed = EventBody::ScanFailed(failure());

        let all = NotificationFilter::default();
        for body in [&high, &info, &unknown_severity, &clear, &down, &failed] {
            assert!(all.matches(body));
        }

        let severe = NotificationFilter {
            min_severity: Some(Severity::High),
            ..Default::default()
        };
        assert!(severe.matches(&high));
        assert!(!severe.matches(&info));
        assert!(!severe.matches(&unknown_severity));
        assert!(severe.matches(&clear), "a cleared critical listing passes");
        assert!(
            severe.matches(&worse),
            "a change is judged by its new severity"
        );
        assert!(!severe.matches(&better));
        assert_eq!(
            event(worse).severity(),
            Some(Severity::Critical),
            "the event severity is the new one"
        );
        assert!(
            severe.matches(&down) && severe.matches(&failed),
            "non-listing events ignore severity"
        );

        let info_and_up = NotificationFilter {
            min_severity: Some(Severity::Info),
            ..Default::default()
        };
        assert!(info_and_up.matches(&unknown_severity));

        let labelled = NotificationFilter {
            labels: vec!["eu".into(), "us".into()],
            ..Default::default()
        };
        assert!(labelled.matches(&high));
        assert!(!labelled.matches(&info));
        assert!(!labelled.matches(&unknown_severity));
        assert!(labelled.matches(&down));

        let only_listed = NotificationFilter {
            event_types: vec![EventType::ListingListed],
            ..Default::default()
        };
        assert!(only_listed.matches(&high));
        assert!(
            !only_listed.matches(&clear)
                && !only_listed.matches(&down)
                && !only_listed.matches(&failed)
        );
    }

    #[test]
    fn digest_groups_events_and_skips_empty_scans() {
        let events = [
            event(EventBody::ListingListed(listing(
                1,
                Severity::Critical,
                &["mail"],
            ))),
            event(EventBody::ListingListed(listing(
                2,
                Severity::Info,
                &["mail"],
            ))),
            event(EventBody::ListingCleared(cleared(3))),
            event(EventBody::ListingChanged(changed(
                4,
                Severity::Info,
                Severity::Critical,
            ))),
            event(EventBody::RblHealthChanged(health())),
            event(EventBody::ScanFailed(failure())),
        ];
        let digest = ScanDigest::build(summary(), &events, &NotificationFilter::default()).unwrap();
        assert_eq!(
            (
                digest.listed.len(),
                digest.cleared.len(),
                digest.health_changes.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(digest.changed.len(), 1);
        assert!(digest.failure.is_some());

        let severe = NotificationFilter {
            min_severity: Some(Severity::High),
            event_types: vec![EventType::ListingListed, EventType::ListingCleared],
            ..Default::default()
        };
        let digest = ScanDigest::build(summary(), &events, &severe).unwrap();
        assert_eq!(
            (
                digest.listed.len(),
                digest.cleared.len(),
                digest.health_changes.len()
            ),
            (1, 1, 0)
        );
        assert!(digest.failure.is_none());

        let nothing = NotificationFilter {
            labels: vec!["nope".into()],
            event_types: vec![EventType::ListingListed],
            ..Default::default()
        };
        assert_eq!(ScanDigest::build(summary(), &events, &nothing), None);
        assert_eq!(
            ScanDigest::build(summary(), &[], &NotificationFilter::default()),
            None
        );
    }

    #[test]
    fn dedupe_keys_and_type_names() {
        let scan: ScanRunId = fixed(9);
        assert_eq!(digest_dedupe_key(scan), format!("scan:{scan}"));
        let event_id: EventId = fixed(5);
        assert_eq!(event_dedupe_key(event_id), format!("event:{event_id}"));
        for kind in EventType::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
            assert_eq!(NotificationType::from(kind).as_str(), kind.as_str());
        }
        assert_eq!(NotificationType::ScanDigest.as_str(), "scan.digest");
        assert_eq!(NotificationType::Test.as_str(), "test");
    }
}
