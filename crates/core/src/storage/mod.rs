//! The storage abstraction: repository traits, the [`Store`] aggregate, row types,
//! [`StoreError`] and cursor pagination.
//!
//! Backends (`storage-sqlite`, `storage-postgres`, and the in-memory store of the `testkit`
//! feature) implement the traits; the engine and the API are written against them. The shared
//! contract test suite (`storage_contract_tests!`) pins the behaviour every backend must have.

mod error;
mod page;
mod repos;
mod types;

pub use self::{
    error::{LeaseEpoch, StoreError, StoreResult},
    page::{Cursor, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page, PageRequest},
    repos::{
        AuditRepo, ChannelRepo, EventRepo, KeyRepo, LeaseRepo, MaintenanceRepo, OutboxRepo,
        RblRepo, ScanRepo, StateRepo, Store, TargetRepo,
    },
    types::{
        ApiKey, ApiKeyPatch, AttemptOutcome, AttemptRecord, AuditEntry, AuditFilter, BatchOutcome,
        Channel, ChannelConfig, ChannelKind, ChannelPatch, ClaimToken, ClaimedNotification,
        DeliveryAttempt, EventFilter, FinalizeRun, ImportOutcome, LEADER_LEASE, Lease,
        ListingCount, ListingFilter, ListingSort, ListingState, ListingStats, MarkOutcome,
        NewApiKey, NewAuditEntry, NewChannel, NewNotification, NewRbl, NewScanRun, NewTarget,
        Notification, NotificationClaim, NotificationDetail, NotificationListFilter,
        NotificationStatus, OutboxCounts, PausedKinds, ProbeRecord, Rbl, RblFilter,
        RblHealthUpdate, RblSource, RblUpdate, RetentionPolicy, RetentionReport, ScanFilter,
        ScanRun, ScanScope, Scope, SecretEnvelope, Target, TargetFilter, TargetPatch, WriteBatch,
    },
};
