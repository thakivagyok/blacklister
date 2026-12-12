//! The pure domain model: no `async`, no IO, no clocks. Everything here is a value or a
//! function of its arguments, which is what makes the rules testable exhaustively.
//!
//! Main entry points:
//!
//! - [`query_name`] builds the DNS name for an (IP, zone) pair;
//! - [`classify`] turns a [`DnsOutcome`] into an [`Observation`];
//! - [`step`] advances the per (IP, RBL) state machine;
//! - [`probe_plan`], [`evaluate_health`] and [`next_health`] implement RBL health checks;
//! - [`coalesce`] merges targets into a [`TargetSet`] for lazy iteration;
//! - [`is_global`] backs the target guard and outbound SSRF protection;
//! - [`builtin_catalog`] is the seeded RBL catalog.

mod addr;
mod backoff;
mod catalog;
mod cidr;
mod event;
mod guard;
mod health;
mod ids;
mod observation;
mod query;
mod ranges;
mod rbl;
mod scan;
mod severity;
mod state;
mod zone;

pub use self::{
    addr::{AddressScope, address_scope, canonical_ip, is_global},
    backoff::{BackoffPolicy, RetryDecision, full_jitter_backoff, retry_decision},
    catalog::{CatalogEntry, CatalogOptions, DROPPED_ZONES, builtin_catalog, spamhaus_zen},
    cidr::{Cidr, CidrError, CidrLimits, IpFamily},
    event::{
        Event, EventBody, EventSource, EventType, ListingChange, NotificationData,
        NotificationFilter, NotificationPayload, NotificationType, RblHealthChange, RblRef,
        ScanDigest, ScanFailure, ScanSummary, TestMessage, digest_dedupe_key, event_dedupe_key,
    },
    guard::{
        HeldClears, MassClearConfig, MassClearDecision, mass_clear_decision, resolve_held_clears,
    },
    health::{
        FailedProbe, FamilyHealth, HealthReport, NEGATIVE_TEST_V4, NEGATIVE_TEST_V6,
        POSITIVE_TEST_V4, POSITIVE_TEST_V6, Probe, ProbeFailure, ProbeKind, ProbeResult,
        RblHealthStatus, evaluate_health, evaluate_probe, family_health, next_health, probe_plan,
        wildcard_probe_address,
    },
    ids::{
        ApiKeyId, AuditId, ChannelId, EventId, IdParseError, NotificationId, RblId, ScanRunId,
        TargetId,
    },
    observation::{
        DnsOutcome, NotListedReason, Observation, ObservationError, classify, classify_answer,
    },
    query::{QueryName, query_name},
    ranges::{IpRange, TargetAddresses, TargetSet, TargetSetTooLarge, coalesce},
    rbl::{
        CodePattern, CodePatternError, DEFAULT_CONFIRM_CLEARED, DEFAULT_CONFIRM_LISTED,
        DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_QPS, Families, HealthOverrides, ListedCode,
        RblDefinition, RblDefinitionError, RefusalCode, RefusalReason, default_error_codes,
    },
    scan::{ScanCounters, ScanStatus, ScanTrigger},
    severity::{Severity, SeverityParseError},
    state::{
        DEFAULT_RECHECK_DELAY, DampingConfig, ImmediateRecheck, ListingDetail, ListingStatus,
        PairState, PendingChange, Step, Transition, listing_changed, overall_status, step,
    },
    zone::{RblZone, SPAMHAUS_DQS_PARENT, ZoneError},
};
