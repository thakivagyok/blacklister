//! Row types, inputs and filters that cross the storage boundary.

use std::{collections::BTreeSet, fmt, net::IpAddr, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::error::LeaseEpoch;
use crate::domain::{
    ApiKeyId, AuditId, ChannelId, Cidr, DnsOutcome, Event, EventType, ListingStatus,
    NotificationFilter, NotificationId, NotificationPayload, Observation, ObservationError,
    PairState, Probe, RblDefinition, RblHealthStatus, RblId, ScanCounters, ScanRunId, ScanStatus,
    ScanTrigger, Severity, Step, TargetId,
};

// ---------------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------------

/// A monitored IP address or CIDR block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Id.
    pub id: TargetId,
    /// The canonical block; unique among targets.
    pub cidr: Cidr,
    /// Free-form labels used for filtering listings and routing notifications.
    pub labels: Vec<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Disabled targets are not scanned and their addresses count as not covered.
    pub enabled: bool,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last modification time.
    pub updated_at: Timestamp,
}

/// Input for creating a target. Size caps and the private-address guard are applied by the
/// caller before the target reaches storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTarget {
    /// The block to monitor.
    pub cidr: Cidr,
    /// Labels.
    #[serde(default)]
    pub labels: Vec<String>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the target is scanned.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

impl NewTarget {
    /// An enabled target without labels or description.
    pub const fn new(cidr: Cidr) -> Self {
        Self {
            cidr,
            labels: Vec::new(),
            description: None,
            enabled: true,
        }
    }
}

/// Partial update of a target. `None` leaves a field unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetPatch {
    /// New block. Conflicts if another target already has it.
    pub cidr: Option<Cidr>,
    /// New labels (replaces the list).
    pub labels: Option<Vec<String>>,
    /// New description; `Some(None)` clears it.
    pub description: Option<Option<String>>,
    /// New enabled flag.
    pub enabled: Option<bool>,
}

/// Filter of the target listing. All set fields must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetFilter {
    /// Targets carrying this label.
    pub label: Option<String>,
    /// Targets with this enabled flag.
    pub enabled: Option<bool>,
    /// Targets whose block contains this address.
    pub contains_ip: Option<IpAddr>,
    /// Case-insensitive substring of the CIDR text, the description or a label.
    pub q: Option<String>,
}

/// Result of a merge-only target import.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    /// Targets that did not exist and were created.
    pub created: u64,
    /// Targets whose block already existed; they are left untouched.
    pub existing: u64,
}

// ---------------------------------------------------------------------------------------------
// RBLs
// ---------------------------------------------------------------------------------------------

/// Where a catalog entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RblSource {
    /// Seeded from the built-in catalog.
    Builtin,
    /// Created through the API.
    Custom,
}

/// An RBL catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rbl {
    /// Id.
    pub id: RblId,
    /// How to query the zone and interpret its answers. The zone is unique.
    #[serde(flatten)]
    pub definition: RblDefinition,
    /// Disabled RBLs are neither scanned nor probed.
    pub enabled: bool,
    /// Built-in or custom.
    pub source: RblSource,
    /// Current health.
    pub health: RblHealthStatus,
    /// Why the zone is down, if it is. While the zone is not down, a reason records that the
    /// last probe round failed inconclusively (lookup errors only); a second such round in a
    /// row takes the zone down ([`next_health`](crate::domain::next_health)).
    pub health_reason: Option<String>,
    /// When health was last evaluated.
    pub health_checked_at: Option<Timestamp>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last modification time of definition or enabled flag (health updates do not count).
    pub updated_at: Timestamp,
}

/// Input for creating or seeding an RBL. New entries start with health `unknown`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRbl {
    /// The definition; validate it with [`RblDefinition::validate`] first.
    pub definition: RblDefinition,
    /// Whether the RBL is scanned.
    pub enabled: bool,
    /// Built-in or custom.
    pub source: RblSource,
}

/// Update of an RBL. `None` leaves a part unchanged; a definition is replaced as a whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RblUpdate {
    /// New definition. Conflicts if another RBL already has its zone.
    pub definition: Option<RblDefinition>,
    /// New enabled flag.
    pub enabled: Option<bool>,
}

/// Filter of the RBL listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RblFilter {
    /// RBLs with this enabled flag.
    pub enabled: Option<bool>,
    /// RBLs from this source.
    pub source: Option<RblSource>,
}

/// A new health value for an RBL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RblHealthUpdate {
    /// The RBL.
    pub rbl_id: RblId,
    /// New health.
    pub status: RblHealthStatus,
    /// Why the zone is down, or why the round was inconclusive; `None` after a clean round.
    pub reason: Option<String>,
    /// When the probes ran.
    pub checked_at: Timestamp,
}

/// One health probe, kept for seven days as diagnostics for `GET /rbls/{id}/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRecord {
    /// The probed RBL.
    pub rbl_id: RblId,
    /// What was probed.
    pub probe: Probe,
    /// What the resolver returned.
    pub outcome: DnsOutcome,
    /// Whether the probe passed.
    pub passed: bool,
    /// Failure description, if it did not.
    pub detail: Option<String>,
    /// How long the lookup took, in milliseconds.
    pub duration_ms: u64,
    /// When the probe ran.
    pub at: Timestamp,
}

// ---------------------------------------------------------------------------------------------
// Listing state
// ---------------------------------------------------------------------------------------------

/// The current truth about one (IP, RBL) pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingState {
    /// The address (canonical form).
    pub ip: IpAddr,
    /// The RBL.
    pub rbl_id: RblId,
    /// Status, since, pending change and error counter, owned by the state machine.
    #[serde(flatten)]
    pub state: PairState,
    /// Severity of the listing while `listed`; kept from the last listing otherwise so that a
    /// clearing can report what was cleared.
    pub severity: Option<Severity>,
    /// When the pair was last looked up, successfully or not.
    pub last_checked_at: Option<Timestamp>,
    /// When the pair was last looked up successfully.
    pub last_success_at: Option<Timestamp>,
    /// The last successful observation (codes and TXT of a listing).
    pub last_answer: Option<Observation>,
    /// The last error; `None` after a successful observation.
    pub last_error: Option<ObservationError>,
    /// The scan that last touched the pair.
    pub last_scan_id: Option<ScanRunId>,
}

impl ListingState {
    /// The state of a pair that has never been observed.
    pub fn new(ip: IpAddr, rbl_id: RblId) -> Self {
        Self {
            ip,
            rbl_id,
            state: PairState::default(),
            severity: None,
            last_checked_at: None,
            last_success_at: None,
            last_answer: None,
            last_error: None,
            last_scan_id: None,
        }
    }

    /// Records one observation and the resulting state machine step on the row.
    ///
    /// `severity` is the severity of the observed listing (ignored unless the observation is
    /// a listing).
    pub fn record(
        &mut self,
        observation: &Observation,
        step: &Step,
        severity: Option<Severity>,
        scan_id: Option<ScanRunId>,
        now: Timestamp,
    ) {
        self.state = step.state;
        self.last_checked_at = Some(now);
        self.last_scan_id = scan_id.or(self.last_scan_id);
        match observation {
            Observation::Error { error } => self.last_error = Some(error.clone()),
            Observation::Listed { .. } => {
                self.last_success_at = Some(now);
                self.last_error = None;
                self.last_answer = Some(observation.clone());
                self.severity = severity;
            }
            Observation::NotListed { .. } => {
                self.last_success_at = Some(now);
                self.last_error = None;
                self.last_answer = Some(observation.clone());
            }
        }
    }
}

/// Sort order of the listings listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingSort {
    /// By address (IPv4 before IPv6, numerically), then RBL id.
    #[default]
    Ip,
    /// Most recently changed first (`since` descending, rows without `since` last), then
    /// address and RBL id.
    Recent,
}

/// Filter of the listings listing. All set fields must match.
///
/// Rows whose address is no longer covered by an enabled target ("orphans") are excluded
/// unless `include_orphans` is set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListingFilter {
    /// Rows with this status.
    pub status: Option<ListingStatus>,
    /// Rows of this RBL.
    pub rbl_id: Option<RblId>,
    /// Rows whose severity is at least this. Rows without a severity never match.
    pub min_severity: Option<Severity>,
    /// Rows whose address is inside this target's block, whether or not that target is
    /// enabled (orphan exclusion still applies). An unknown id matches nothing.
    pub target_id: Option<TargetId>,
    /// Rows whose address is covered by an enabled target carrying this label.
    pub label: Option<String>,
    /// Rows of this address.
    pub ip: Option<IpAddr>,
    /// Rows whose status changed at or after this time.
    pub changed_since: Option<Timestamp>,
    /// Include rows not covered by any enabled target.
    pub include_orphans: bool,
    /// Sort order.
    pub sort: ListingSort,
}

/// Number of listed pairs of one RBL at one severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingCount {
    /// The RBL.
    pub rbl_id: RblId,
    /// Severity of the listings; `None` if unknown.
    pub severity: Option<Severity>,
    /// Number of listed (IP, RBL) pairs.
    pub count: u64,
}

/// Aggregate numbers for `GET /stats` and the `blacklister_listings` metric. Orphaned rows
/// are excluded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingStats {
    /// Distinct addresses with at least one state row.
    pub tracked_ips: u64,
    /// Distinct addresses listed on at least one RBL.
    pub listed_ips: u64,
    /// Listed (IP, RBL) pairs.
    pub listed_pairs: u64,
    /// Listed pairs by RBL and severity, ordered by RBL id then severity (unknown severity
    /// first).
    pub by_rbl: Vec<ListingCount>,
}

// ---------------------------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------------------------

/// Restriction of a scan to some RBLs or targets. `None` means all enabled ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanScope {
    /// Only these RBLs.
    pub rbl_ids: Option<Vec<RblId>>,
    /// Only these targets.
    pub target_ids: Option<Vec<TargetId>>,
}

/// One scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRun {
    /// Id.
    pub id: ScanRunId,
    /// What started the run.
    pub trigger: ScanTrigger,
    /// Lifecycle state.
    pub status: ScanStatus,
    /// Whether transitions of this run notify. `false` for baseline and import runs.
    pub notify: bool,
    /// Who asked for a manual run (API key name or `cli`).
    pub requested_by: Option<String>,
    /// Scope restriction.
    pub scope: ScanScope,
    /// Lease epoch the run was started under.
    pub lease_epoch: LeaseEpoch,
    /// Start time.
    pub started_at: Timestamp,
    /// End time; `None` while running.
    pub finished_at: Option<Timestamp>,
    /// Progress and result counters.
    pub counters: ScanCounters,
    /// Error description of a failed run.
    pub error: Option<String>,
}

/// Input for starting a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScanRun {
    /// What starts the run.
    pub trigger: ScanTrigger,
    /// Whether transitions notify.
    pub notify: bool,
    /// Who asked.
    pub requested_by: Option<String>,
    /// Scope restriction.
    pub scope: ScanScope,
}

/// Filter of the scan run listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanFilter {
    /// Runs with this status.
    pub status: Option<ScanStatus>,
    /// Runs with this trigger.
    pub trigger: Option<ScanTrigger>,
}

/// Everything the state writer commits in one transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteBatch {
    /// Full listing rows to upsert, keyed by `(ip, rbl_id)`. Rows of an RBL that no longer
    /// exists are skipped.
    pub states: Vec<ListingState>,
    /// Events to insert. Ids are chosen by the caller, so that notifications can refer to
    /// them; an event whose id already exists is skipped.
    pub events: Vec<Event>,
    /// Outbox rows for per-event channels. Rows whose `(channel_id, dedupe_key)` already
    /// exists, or whose channel no longer exists, are skipped.
    pub notifications: Vec<NewNotification>,
    /// RBL health changes to apply in the same transaction as their events. Updates of an
    /// RBL that no longer exists are skipped.
    pub rbl_health: Vec<RblHealthUpdate>,
}

impl WriteBatch {
    /// Whether the batch writes nothing.
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
            && self.events.is_empty()
            && self.notifications.is_empty()
            && self.rbl_health.is_empty()
    }
}

/// What a batch actually wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchOutcome {
    /// Listing rows upserted.
    pub states_written: u64,
    /// Events inserted (duplicates excluded).
    pub events_written: u64,
    /// Notifications inserted (duplicates and unknown channels excluded).
    pub notifications_enqueued: u64,
}

/// Input for finalizing a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizeRun {
    /// Final status; must be terminal.
    pub status: ScanStatus,
    /// Final counters.
    pub counters: ScanCounters,
    /// Error description for failed runs.
    pub error: Option<String>,
    /// End time.
    pub finished_at: Timestamp,
    /// Events created by finalization itself (such as `scan.failed`), inserted in the same
    /// transaction.
    pub events: Vec<Event>,
    /// Digest and per-event outbox rows created by finalization. Same skipping rules as
    /// [`WriteBatch::notifications`].
    pub notifications: Vec<NewNotification>,
}

/// Filter of the event listing. All set fields must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// Events of this type.
    pub kind: Option<EventType>,
    /// Events about this address.
    pub ip: Option<IpAddr>,
    /// Events about this RBL.
    pub rbl_id: Option<RblId>,
    /// Events of this scan.
    pub scan_id: Option<ScanRunId>,
    /// Events at or after this time.
    pub since: Option<Timestamp>,
    /// Events before this time.
    pub until: Option<Timestamp>,
}

// ---------------------------------------------------------------------------------------------
// Channels and the outbox
// ---------------------------------------------------------------------------------------------

/// An encrypted channel secret, opaque to storage.
///
/// The bytes are the versioned envelope `v1:<key_id>:<nonce>:<ciphertext+tag>` produced by the
/// binary's crypto module (AES-256-GCM with the channel id as associated data). Storage never
/// sees plaintext. `Debug` does not print the content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretEnvelope(Vec<u8>);

impl SecretEnvelope {
    /// Wraps envelope bytes.
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The envelope bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the envelope and returns its bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for SecretEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretEnvelope({} bytes)", self.0.len())
    }
}

/// Kind of a notification channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Email over SMTP.
    Email,
    /// Slack incoming webhook.
    Slack,
    /// Generic webhook following the Standard Webhooks specification.
    Webhook,
}

/// The non-secret, kind-specific configuration of a channel.
///
/// Secrets live in [`Channel::secret`]: the Slack webhook URL, and the `whsec_` signing
/// secret(s) of a generic webhook. SMTP credentials are deployment configuration, not channel
/// data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChannelConfig {
    /// Email recipients.
    Email {
        /// Recipient addresses.
        to: Vec<String>,
        /// Optional prefix for the subject line.
        #[serde(default)]
        subject_prefix: Option<String>,
    },
    /// Slack incoming webhook; the URL is the channel secret.
    Slack {},
    /// Generic webhook.
    Webhook {
        /// The `https` endpoint.
        url: String,
        /// Allow the endpoint to resolve to a non-global address (explicit allowlisting of an
        /// internal receiver).
        #[serde(default)]
        allow_internal: bool,
    },
}

impl ChannelConfig {
    /// The channel kind.
    pub const fn kind(&self) -> ChannelKind {
        match self {
            Self::Email { .. } => ChannelKind::Email,
            Self::Slack {} => ChannelKind::Slack,
            Self::Webhook { .. } => ChannelKind::Webhook,
        }
    }
}

/// A notification channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    /// Id. Also the associated data of the secret envelope.
    pub id: ChannelId,
    /// Display name.
    pub name: String,
    /// Kind-specific configuration.
    pub config: ChannelConfig,
    /// Encrypted secret, if the kind needs one. Never serialized to API clients.
    #[serde(default, skip_serializing)]
    pub secret: Option<SecretEnvelope>,
    /// Which events the channel wants.
    pub filter: NotificationFilter,
    /// `true`: one digest per scan. `false`: one notification per event.
    pub digest: bool,
    /// Disabled channels get no new notifications.
    pub enabled: bool,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last modification time.
    pub updated_at: Timestamp,
}

/// Input for creating a channel.
///
/// The id is chosen by the caller because the secret must be encrypted with the channel id as
/// associated data before the row exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewChannel {
    /// Caller-generated id.
    pub id: ChannelId,
    /// Display name.
    pub name: String,
    /// Kind-specific configuration.
    pub config: ChannelConfig,
    /// Encrypted secret.
    pub secret: Option<SecretEnvelope>,
    /// Event filter.
    pub filter: NotificationFilter,
    /// Digest or per-event delivery.
    pub digest: bool,
    /// Whether the channel is active.
    pub enabled: bool,
}

/// Partial update of a channel. `None` leaves a field unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelPatch {
    /// New name.
    pub name: Option<String>,
    /// New configuration. The kind of a channel cannot change (conflict).
    pub config: Option<ChannelConfig>,
    /// New secret; `Some(None)` removes it.
    pub secret: Option<Option<SecretEnvelope>>,
    /// New filter.
    pub filter: Option<NotificationFilter>,
    /// New delivery mode.
    pub digest: Option<bool>,
    /// New enabled flag.
    pub enabled: Option<bool>,
}

/// Delivery state of an outbox row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    /// Waiting for (the next) delivery attempt at `next_attempt_at`.
    Pending,
    /// Claimed by a dispatcher until `locked_until`.
    Sending,
    /// Delivered.
    Delivered,
    /// Given up: a permanent failure or too many attempts. Can be revived.
    Dead,
    /// Recorded but intentionally not sent.
    Suppressed,
}

/// An outbox row: one message for one channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    /// Id; the `webhook-id` of every delivery attempt.
    pub id: NotificationId,
    /// Destination channel.
    pub channel_id: ChannelId,
    /// Idempotency key, unique per channel (`scan:{id}` or `event:{id}`).
    pub dedupe_key: String,
    /// The message.
    pub payload: NotificationPayload,
    /// Delivery state.
    pub status: NotificationStatus,
    /// Attempts started so far.
    pub attempts: u32,
    /// Earliest time of the next attempt.
    pub next_attempt_at: Timestamp,
    /// Until when the current claim is valid; an expired claim can be taken over.
    pub locked_until: Option<Timestamp>,
    /// Error of the last failed attempt.
    pub last_error: Option<String>,
    /// HTTP status of the last attempt, for HTTP channels.
    pub last_http_status: Option<u16>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Delivery time.
    pub delivered_at: Option<Timestamp>,
}

/// Identifies one claim of an outbox row.
///
/// Every [`OutboxRepo::claim_notifications`](super::OutboxRepo::claim_notifications) of a row
/// draws a new token from a per-row counter that never decreases (not on retry, release or
/// revive). The `mark_*` methods and `release_notifications` only act on a row that is still
/// `sending` under the token they present, so the late result of a send that outlived its
/// claim cannot overwrite the outcome of the newer attempt that reclaimed the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClaimToken(pub u64);

impl fmt::Display for ClaimToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// One claim of one outbox row: what the dispatcher presents to record its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NotificationClaim {
    /// The row.
    pub id: NotificationId,
    /// The claim.
    pub token: ClaimToken,
}

/// A row returned by
/// [`OutboxRepo::claim_notifications`](super::OutboxRepo::claim_notifications), in its
/// claimed (`sending`) state, with the token of this claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedNotification {
    /// The row.
    pub notification: Notification,
    /// The token of this claim.
    pub token: ClaimToken,
}

impl ClaimedNotification {
    /// The claim to present when recording the result.
    pub const fn claim(&self) -> NotificationClaim {
        NotificationClaim {
            id: self.notification.id,
            token: self.token,
        }
    }
}

/// What a `mark_*` method of [`OutboxRepo`](super::OutboxRepo) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum MarkOutcome {
    /// The row moved to its next status and the attempt was recorded.
    Recorded,
    /// The claim is no longer current (the row was reclaimed, or already finished): nothing
    /// was written.
    Stale,
}

/// Input for enqueueing a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNotification {
    /// Caller-generated id.
    pub id: NotificationId,
    /// Destination channel.
    pub channel_id: ChannelId,
    /// Idempotency key, unique per channel.
    pub dedupe_key: String,
    /// The message.
    pub payload: NotificationPayload,
    /// Record the notification as `suppressed` instead of `pending`.
    pub suppressed: bool,
    /// Creation time; also the earliest time of the first attempt.
    pub created_at: Timestamp,
}

/// How a delivery attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// Accepted by the receiver.
    Delivered,
    /// Failed; will be retried.
    Retryable,
    /// Failed permanently or exhausted the attempt budget.
    Permanent,
}

/// What the dispatcher reports about one finished attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    /// When the attempt started.
    pub started_at: Timestamp,
    /// How long it took.
    pub duration: Duration,
    /// HTTP status, for HTTP channels.
    pub http_status: Option<u16>,
    /// Error description; `None` on success.
    pub error: Option<String>,
}

/// A stored delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAttempt {
    /// The notification.
    pub notification_id: NotificationId,
    /// Attempt number, starting at 1.
    pub attempt: u32,
    /// When the attempt started.
    pub started_at: Timestamp,
    /// How long it took, in milliseconds.
    pub duration_ms: u64,
    /// How it ended.
    pub outcome: AttemptOutcome,
    /// HTTP status, for HTTP channels.
    pub http_status: Option<u16>,
    /// Error description.
    pub error: Option<String>,
}

/// A notification with its attempt history, oldest attempt first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDetail {
    /// The outbox row.
    #[serde(flatten)]
    pub notification: Notification,
    /// Its delivery attempts.
    pub attempts: Vec<DeliveryAttempt>,
}

/// Filter of the notification listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotificationListFilter {
    /// Rows with this status.
    pub status: Option<NotificationStatus>,
    /// Rows of this channel.
    pub channel_id: Option<ChannelId>,
}

/// Outbox gauges (`blacklister_outbox_pending`, `blacklister_outbox_dead`,
/// `blacklister_outbox_paused`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxCounts {
    /// Rows waiting for delivery, paused ones included.
    pub pending: u64,
    /// Rows currently claimed, paused ones included.
    pub sending: u64,
    /// Dead rows.
    pub dead: u64,
    /// Pending and sending rows whose channel is disabled or of a [`PausedKinds`] kind. They
    /// are not claimed (an expired claim is not taken over) until the channel can deliver
    /// again, so they wait rather than being stuck.
    #[serde(default)]
    pub paused: u64,
}

/// Channel kinds this deployment cannot deliver, such as email without an SMTP relay.
/// Notifications of these kinds wait like those of a disabled channel: they are not claimed
/// and count as paused.
///
/// ```
/// use blacklister_core::storage::{ChannelKind, PausedKinds};
///
/// let paused = PausedKinds { email: true };
/// assert!(paused.contains(ChannelKind::Email));
/// assert!(!paused.contains(ChannelKind::Slack));
/// assert!(!PausedKinds::NONE.contains(ChannelKind::Email));
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausedKinds {
    /// Email channels: no SMTP relay is configured (`notify.email`).
    pub email: bool,
}

impl PausedKinds {
    /// Every kind can be delivered.
    pub const NONE: Self = Self { email: false };

    /// Whether notifications of `kind` wait.
    pub const fn contains(self, kind: ChannelKind) -> bool {
        match kind {
            ChannelKind::Email => self.email,
            ChannelKind::Slack | ChannelKind::Webhook => false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

/// Permission of an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Scope {
    /// Read everything except keys and the audit log.
    #[serde(rename = "read")]
    Read,
    /// Create and change targets, run scans and retry notifications.
    #[serde(rename = "write")]
    Write,
    /// Everything, including RBLs, channels, keys, baseline scans and the audit log.
    #[serde(rename = "admin")]
    Admin,
    /// Run on-demand checks only.
    #[serde(rename = "checks:run")]
    ChecksRun,
}

impl Scope {
    /// The name used in JSON, the CLI and the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
            Self::ChecksRun => "checks:run",
        }
    }
}

/// An API key record. The secret itself is never stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKey {
    /// Record id.
    pub id: ApiKeyId,
    /// The public identifier embedded in the token (`blk_<key_id>_...`); unique.
    pub key_id: String,
    /// `HMAC-SHA256(pepper, secret)`. Never serialized to API clients.
    #[serde(default, skip_serializing)]
    pub hash: Vec<u8>,
    /// Which pepper the hash was computed with, so peppers can be rotated.
    pub pepper_id: String,
    /// Granted scopes.
    pub scopes: BTreeSet<Scope>,
    /// Display name.
    pub name: String,
    /// Expiry; `None` for keys that do not expire.
    pub expires_at: Option<Timestamp>,
    /// Revocation time; revoked keys never authenticate.
    pub revoked_at: Option<Timestamp>,
    /// Last successful authentication (written with coalescing, so approximate).
    pub last_used_at: Option<Timestamp>,
    /// Creation time.
    pub created_at: Timestamp,
}

impl ApiKey {
    /// Whether the key may authenticate at `now`: not revoked and not expired.
    pub fn is_active(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|expires| now < expires)
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("key_id", &self.key_id)
            .field("hash", &"<redacted>")
            .field("pepper_id", &self.pepper_id)
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("last_used_at", &self.last_used_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Input for creating an API key.
#[derive(Clone, PartialEq, Eq)]
pub struct NewApiKey {
    /// Public identifier; unique.
    pub key_id: String,
    /// `HMAC-SHA256(pepper, secret)`.
    pub hash: Vec<u8>,
    /// Pepper version.
    pub pepper_id: String,
    /// Granted scopes.
    pub scopes: BTreeSet<Scope>,
    /// Display name.
    pub name: String,
    /// Expiry.
    pub expires_at: Option<Timestamp>,
}

impl fmt::Debug for NewApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewApiKey")
            .field("key_id", &self.key_id)
            .field("hash", &"<redacted>")
            .field("pepper_id", &self.pepper_id)
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Partial update of an API key. `None` leaves a field unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiKeyPatch {
    /// New name.
    pub name: Option<String>,
    /// New scopes.
    pub scopes: Option<BTreeSet<Scope>>,
    /// New expiry; `Some(None)` removes it.
    pub expires_at: Option<Option<Timestamp>>,
}

// ---------------------------------------------------------------------------------------------
// Leases, audit, retention
// ---------------------------------------------------------------------------------------------

/// Name of the lease that elects the leader. Fenced writes are checked against its epoch.
pub const LEADER_LEASE: &str = "leader";

/// A lease row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Lease name.
    pub name: String,
    /// Identifier of the replica holding (or last holding) the lease.
    pub holder_id: String,
    /// Incremented every time the lease is acquired after having expired or been released.
    pub epoch: LeaseEpoch,
    /// Until when the holder owns the lease without renewing.
    pub expires_at: Timestamp,
}

impl Lease {
    /// Whether the lease is held at `now`.
    pub fn is_live(&self, now: Timestamp) -> bool {
        now < self.expires_at
    }
}

/// An audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Id.
    pub id: AuditId,
    /// The API key that performed the action; `None` for the CLI.
    pub actor_key_id: Option<ApiKeyId>,
    /// What was done, such as `target.create` or `api_key.revoke`.
    pub action: String,
    /// Kind of resource, such as `target`.
    pub resource: String,
    /// Id of the resource.
    pub resource_id: Option<String>,
    /// Before/after detail. Must not contain secrets.
    pub diff: Option<serde_json::Value>,
    /// When.
    pub at: Timestamp,
}

/// Input for appending to the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditEntry {
    /// The acting API key.
    pub actor_key_id: Option<ApiKeyId>,
    /// What was done.
    pub action: String,
    /// Kind of resource.
    pub resource: String,
    /// Id of the resource.
    pub resource_id: Option<String>,
    /// Before/after detail.
    pub diff: Option<serde_json::Value>,
}

/// Filter of the audit log listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// Entries of this actor.
    pub actor_key_id: Option<ApiKeyId>,
    /// Entries about this kind of resource.
    pub resource: Option<String>,
    /// Entries about this resource id.
    pub resource_id: Option<String>,
    /// Entries at or after this time.
    pub since: Option<Timestamp>,
    /// Entries before this time.
    pub until: Option<Timestamp>,
}

const DAY: Duration = Duration::from_hours(24);

/// How long each kind of row is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Events (400 days).
    pub events: Duration,
    /// Health probe history (7 days).
    pub probes: Duration,
    /// Finished scan runs (90 days). Running runs are never deleted.
    pub scan_runs: Duration,
    /// Delivered and suppressed notifications (90 days), by creation time. Pending and
    /// sending rows are kept until resolved.
    pub notifications: Duration,
    /// Dead notifications (30 days), counted from their last attempt, so that a dead row
    /// stays visible for a manual retry for this long and then goes away on its own.
    pub dead_notifications: Duration,
    /// Delivery attempts (30 days).
    pub delivery_attempts: Duration,
    /// Audit log entries (400 days).
    pub audit_log: Duration,
    /// Listing rows whose address is no longer covered by an enabled target (30 days after
    /// they were last checked).
    pub orphaned_states: Duration,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            events: DAY * 400,
            probes: DAY * 7,
            scan_runs: DAY * 90,
            notifications: DAY * 90,
            dead_notifications: DAY * 30,
            delivery_attempts: DAY * 30,
            audit_log: DAY * 400,
            orphaned_states: DAY * 30,
        }
    }
}

/// Number of rows deleted by one retention pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionReport {
    /// Events deleted.
    pub events: u64,
    /// Probe records deleted.
    pub probes: u64,
    /// Scan runs deleted.
    pub scan_runs: u64,
    /// Notifications deleted: resolved and dead ones.
    pub notifications: u64,
    /// Delivery attempts deleted, by age or together with their notification.
    pub delivery_attempts: u64,
    /// Audit entries deleted.
    pub audit_entries: u64,
    /// Orphaned listing rows deleted.
    pub orphaned_states: u64,
}
