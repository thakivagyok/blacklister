//! The repository traits.
//!
//! Conventions shared by all of them:
//!
//! - Methods are coarse, atomic use-case operations. No transaction handle crosses the
//!   boundary; a method either happens completely or not at all.
//! - Trait definitions spell the future out as `-> impl Future<Output = ..> + Send`, so every
//!   method can be spawned on a multi-threaded runtime without `async_trait`, boxing or
//!   `dyn`. Implementations simply write `async fn`.
//! - Method names are unique across all traits, because callers hold one [`Store`] and would
//!   otherwise have to disambiguate every call.
//! - Time is an argument (`now`), never read from the database clock, so behaviour is
//!   deterministic under a fake [`Clock`](crate::ports::Clock).
//! - `get_*`, `update_*`, `delete_*`, `revoke_*` and `revive_*` methods return
//!   [`StoreError::NotFound`] for unknown ids; lookups by natural key (`find_*`,
//!   `get_rbl_by_zone`, `get_listing_state`, `get_lease`) return `Option`.
//! - A failed call leaves no partial writes.
//! - Methods taking a [`LeaseEpoch`] are *fenced*: before any other check they compare the
//!   epoch with the current epoch of the [`LEADER_LEASE`](super::LEADER_LEASE) row and fail
//!   with [`StoreError::Fenced`] if they differ or the row does not exist, in the same
//!   transaction as the write.
//! - Time comparisons are exact and uniform: "due" and "expired" mean `<= now`; retention
//!   and pruning delete rows strictly older than the cutoff (`< cutoff`); `since` bounds are
//!   inclusive and `until` bounds exclusive.
//! - Addresses sort numerically with IPv4 before IPv6; severities sort by rank, not by name.
//! - Listings are keyset-paginated with an opaque [`Cursor`](super::Cursor) and a stable
//!   total order, documented per method. An undecodable cursor is
//!   [`StoreError::Validation`].

use std::{future::Future, net::IpAddr, time::Duration};

use jiff::Timestamp;

use super::{
    error::{LeaseEpoch, StoreError},
    page::{Page, PageRequest},
    types::{
        ApiKey, ApiKeyPatch, AttemptRecord, AuditEntry, AuditFilter, BatchOutcome, Channel,
        ChannelPatch, ClaimedNotification, EventFilter, FinalizeRun, ImportOutcome, Lease,
        ListingFilter, ListingState, ListingStats, MarkOutcome, NewApiKey, NewAuditEntry,
        NewChannel, NewNotification, NewRbl, NewScanRun, NewTarget, Notification,
        NotificationClaim, NotificationDetail, NotificationListFilter, OutboxCounts, PausedKinds,
        ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblUpdate, RetentionPolicy, RetentionReport,
        ScanFilter, ScanRun, Target, TargetFilter, TargetPatch, WriteBatch,
    },
};
use crate::domain::{
    ApiKeyId, ChannelId, Cidr, Event, NotificationId, RblHealthStatus, RblId, RblZone,
    ScanCounters, ScanRunId, TargetId,
};

/// Monitored targets.
pub trait TargetRepo: Send + Sync + 'static {
    /// Lists targets matching `filter`, ordered by id (creation order).
    fn list_targets(
        &self,
        filter: &TargetFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<Target>, StoreError>> + Send;

    /// Returns one target.
    fn get_target(&self, id: TargetId) -> impl Future<Output = Result<Target, StoreError>> + Send;

    /// Creates a target. [`StoreError::Conflict`] if a target with the same block exists.
    fn create_target(
        &self,
        new: NewTarget,
        now: Timestamp,
    ) -> impl Future<Output = Result<Target, StoreError>> + Send;

    /// Applies a partial update and bumps `updated_at`. [`StoreError::Conflict`] if the new
    /// block belongs to another target.
    fn update_target(
        &self,
        id: TargetId,
        patch: TargetPatch,
        now: Timestamp,
    ) -> impl Future<Output = Result<Target, StoreError>> + Send;

    /// Deletes a target. Its listing rows become orphans (unless another enabled target
    /// covers them) and are pruned by retention.
    fn delete_target(&self, id: TargetId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Merge-only import: creates the targets whose block does not exist yet and leaves
    /// existing ones untouched. Duplicates within the input count as existing. Atomic.
    fn import_targets(
        &self,
        targets: Vec<NewTarget>,
        now: Timestamp,
    ) -> impl Future<Output = Result<ImportOutcome, StoreError>> + Send;

    /// The blocks of all enabled targets, or of the enabled targets among `only` when given,
    /// for a scan to [`coalesce`](crate::domain::coalesce). Unknown ids are ignored.
    fn enabled_target_cidrs(
        &self,
        only: Option<&[TargetId]>,
    ) -> impl Future<Output = Result<Vec<Cidr>, StoreError>> + Send;

    /// The enabled targets whose block contains `ip`, ordered by id. Used for event labels
    /// and `GET /ips/{ip}`.
    fn targets_covering(
        &self,
        ip: IpAddr,
    ) -> impl Future<Output = Result<Vec<Target>, StoreError>> + Send;
}

/// The RBL catalog and health history.
pub trait RblRepo: Send + Sync + 'static {
    /// Lists RBLs matching `filter`, ordered by zone. The catalog is small, so the listing is
    /// not paginated.
    fn list_rbls(
        &self,
        filter: &RblFilter,
    ) -> impl Future<Output = Result<Vec<Rbl>, StoreError>> + Send;

    /// Returns one RBL.
    fn get_rbl(&self, id: RblId) -> impl Future<Output = Result<Rbl, StoreError>> + Send;

    /// Looks an RBL up by zone.
    fn get_rbl_by_zone(
        &self,
        zone: &RblZone,
    ) -> impl Future<Output = Result<Option<Rbl>, StoreError>> + Send;

    /// Creates an RBL with health `unknown`. [`StoreError::Conflict`] if the zone exists.
    fn create_rbl(
        &self,
        new: NewRbl,
        now: Timestamp,
    ) -> impl Future<Output = Result<Rbl, StoreError>> + Send;

    /// Updates definition and/or enabled flag and bumps `updated_at`. Replacing the
    /// definition resets health to `unknown`. [`StoreError::Conflict`] if the new zone
    /// belongs to another RBL.
    fn update_rbl(
        &self,
        id: RblId,
        update: RblUpdate,
        now: Timestamp,
    ) -> impl Future<Output = Result<Rbl, StoreError>> + Send;

    /// Deletes an RBL together with its listing rows and probe history. Events keep their
    /// snapshot of the zone.
    fn delete_rbl(&self, id: RblId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Seeds the built-in catalog idempotently: inserts the entries whose zone does not exist
    /// and never touches existing rows (operators may have edited them). Returns the number
    /// of rows inserted.
    fn seed_rbls(
        &self,
        entries: Vec<NewRbl>,
        now: Timestamp,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Sets health, reason and `health_checked_at`, and returns the previous health so the
    /// caller can detect a change.
    fn set_rbl_health(
        &self,
        update: RblHealthUpdate,
    ) -> impl Future<Output = Result<RblHealthStatus, StoreError>> + Send;

    /// Appends health probe records. Records of unknown RBLs are skipped.
    fn record_probes(
        &self,
        probes: Vec<ProbeRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Lists the probe history of one RBL, newest first.
    fn list_probes(
        &self,
        rbl_id: RblId,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<ProbeRecord>, StoreError>> + Send;
}

/// Read access to listing state. Rows are written through [`ScanRepo::apply_batch`] only.
///
/// "Orphans" are rows whose address is not covered by any enabled target. They are excluded
/// from listings (unless asked for), stats and counts immediately, and deleted by retention.
pub trait StateRepo: Send + Sync + 'static {
    /// The row of one (IP, RBL) pair, orphaned or not.
    fn get_listing_state(
        &self,
        ip: IpAddr,
        rbl_id: RblId,
    ) -> impl Future<Output = Result<Option<ListingState>, StoreError>> + Send;

    /// All rows of one address (orphaned or not), ordered by RBL id.
    fn listing_states_for_ip(
        &self,
        ip: IpAddr,
    ) -> impl Future<Output = Result<Vec<ListingState>, StoreError>> + Send;

    /// All rows of the given addresses (orphaned or not), ordered by address then RBL id.
    /// The state writer loads a batch of pairs with this before applying observations.
    fn listing_states_for_ips(
        &self,
        ips: &[IpAddr],
    ) -> impl Future<Output = Result<Vec<ListingState>, StoreError>> + Send;

    /// Lists rows matching `filter` in the order of [`ListingFilter::sort`]
    /// (see [`ListingSort`](super::ListingSort) for the exact keys).
    fn list_listings(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<ListingState>, StoreError>> + Send;

    /// Aggregate numbers, orphans excluded.
    fn listing_stats(&self) -> impl Future<Output = Result<ListingStats, StoreError>> + Send;

    /// Number of addresses currently listed on one RBL, orphans excluded. Input of the
    /// mass-clear guard.
    fn listed_count(&self, rbl_id: RblId) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Deletes orphaned rows last checked before `checked_before` (or never checked) and
    /// returns how many were deleted.
    fn prune_orphaned_states(
        &self,
        checked_before: Timestamp,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// Scan bookkeeping and the scan write path. All mutating methods are fenced.
pub trait ScanRepo: Send + Sync + 'static {
    /// Starts a run with status `running`, zero counters and the given epoch.
    ///
    /// [`StoreError::AlreadyRunning`] if any run is `running` (enforced by the database, not
    /// by a check-then-insert).
    fn start_run(
        &self,
        epoch: LeaseEpoch,
        new: NewScanRun,
        now: Timestamp,
    ) -> impl Future<Output = Result<ScanRun, StoreError>> + Send;

    /// Overwrites the counters of a running run. [`StoreError::Conflict`] if the run is not
    /// running.
    fn update_progress(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        counters: ScanCounters,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Writes listing rows, events, per-event outbox rows and RBL health changes in one
    /// transaction. See [`WriteBatch`] for the skipping rules.
    fn apply_batch(
        &self,
        epoch: LeaseEpoch,
        batch: WriteBatch,
    ) -> impl Future<Output = Result<BatchOutcome, StoreError>> + Send;

    /// All events of one scan in the order they occurred (time, then id). Unpaginated: it
    /// feeds digest building and `GET /scans/{id}/results`.
    fn events_for_scan(
        &self,
        id: ScanRunId,
    ) -> impl Future<Output = Result<Vec<Event>, StoreError>> + Send;

    /// Ends a run: sets the final status, counters, error and `finished_at`, and inserts the
    /// given events and outbox rows (the scan digests) in the same transaction, so a digest
    /// exists if and only if the run was finalized.
    ///
    /// [`StoreError::Conflict`] if the run is not running or the status is not terminal. The
    /// epoch is checked against the current lease, not against the epoch the run was started
    /// under, so a new leader can finalize the orphaned run of its predecessor.
    fn finalize_run(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        finalize: FinalizeRun,
    ) -> impl Future<Output = Result<ScanRun, StoreError>> + Send;

    /// Lists runs matching `filter`, newest first (start time, then id, descending).
    fn list_runs(
        &self,
        filter: &ScanFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<ScanRun>, StoreError>> + Send;

    /// Returns one run.
    fn get_run(&self, id: ScanRunId) -> impl Future<Output = Result<ScanRun, StoreError>> + Send;

    /// Runs with status `running`. After acquiring the lease, a new leader finalizes them as
    /// `interrupted`.
    fn running_runs(&self) -> impl Future<Output = Result<Vec<ScanRun>, StoreError>> + Send;

    /// The most recent run with status `completed`, if any (for status and catch-up).
    fn last_completed_run(
        &self,
    ) -> impl Future<Output = Result<Option<ScanRun>, StoreError>> + Send;
}

/// Read access to events. Events are written through [`ScanRepo`].
pub trait EventRepo: Send + Sync + 'static {
    /// Lists events matching `filter`, newest first (time, then id, descending). Filter by
    /// [`EventFilter::ip`] for the history of one address.
    fn list_events(
        &self,
        filter: &EventFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<Event>, StoreError>> + Send;
}

/// The notification outbox.
///
/// State machine of a row: `pending -> sending -> delivered`, `sending -> pending` (retry or
/// release), `sending -> dead`, `dead -> pending` (revive). `suppressed` rows never move.
///
/// Every claim of a row carries a [`ClaimToken`](super::ClaimToken). The methods that finish
/// a claim (`mark_*`, `release_notifications`) take the
/// [`NotificationClaim`] the dispatcher was given and only act on a
/// row that is still `sending` under that claim; anything else is a stale claim (the send
/// outlived its claim and the row was reclaimed, or the row has finished since) and is left
/// alone.
pub trait OutboxRepo: Send + Sync + 'static {
    /// Enqueues one notification outside a scan batch. Returns `false` if a row with the same
    /// `(channel_id, dedupe_key)` already exists. [`StoreError::NotFound`] if the channel
    /// does not exist; [`StoreError::Conflict`] if the id is already used by a row with a
    /// different key.
    fn enqueue_notification(
        &self,
        new: NewNotification,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Claims up to `limit` rows for delivery: rows that are `pending` with
    /// `next_attempt_at <= now`, or `sending` with `locked_until <= now` (a crashed
    /// dispatcher, or a send that outlived its claim). Claimed rows become `sending` with
    /// `locked_until = now + lease`, `attempts + 1` and a new claim token, and are returned in
    /// that state, oldest `next_attempt_at` first. Concurrent claims never return the same
    /// row. Rows of a disabled channel, or of a channel whose kind is in `paused`, are left
    /// alone. Fenced.
    fn claim_notifications(
        &self,
        epoch: LeaseEpoch,
        limit: u32,
        now: Timestamp,
        lease: Duration,
        paused: PausedKinds,
    ) -> impl Future<Output = Result<Vec<ClaimedNotification>, StoreError>> + Send;

    /// Marks a claimed row `delivered` and records the attempt. [`MarkOutcome::Stale`] (and
    /// nothing written) if the row is not `sending` under `claim`; [`StoreError::NotFound`]
    /// if the row does not exist. Fenced.
    fn mark_delivered(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
        now: Timestamp,
    ) -> impl Future<Output = Result<MarkOutcome, StoreError>> + Send;

    /// Puts a claimed row back to `pending` for a retry at `next_attempt_at`, stores the
    /// error and HTTP status, and records the attempt. Stale claims and missing rows as for
    /// [`mark_delivered`](Self::mark_delivered). Fenced.
    fn mark_retry(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        next_attempt_at: Timestamp,
        attempt: AttemptRecord,
    ) -> impl Future<Output = Result<MarkOutcome, StoreError>> + Send;

    /// Marks a claimed row `dead`, stores the error and HTTP status, and records the attempt.
    /// Stale claims and missing rows as for [`mark_delivered`](Self::mark_delivered). Fenced.
    fn mark_dead(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
    ) -> impl Future<Output = Result<MarkOutcome, StoreError>> + Send;

    /// Gives claimed rows back without consuming an attempt (graceful shutdown): rows that
    /// are still `sending` under the given claim become `pending` with `attempts - 1`; others
    /// (stale claims, missing rows) are left alone. Returns the number of rows released.
    /// Fenced.
    fn release_notifications(
        &self,
        epoch: LeaseEpoch,
        claims: &[NotificationClaim],
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Revives a `dead` row: `pending`, zero attempts, due at `now`, error cleared.
    /// [`StoreError::Conflict`] if the row is not dead. Not fenced: any replica serves
    /// `POST /notifications/{id}/retry`.
    fn revive_notification(
        &self,
        id: NotificationId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Notification, StoreError>> + Send;

    /// Deletes a `dead` row and its delivery attempts, and returns the row as it was.
    /// [`StoreError::NotFound`] if the row does not exist; [`StoreError::Conflict`] if it is
    /// not dead. Not fenced: any replica serves `DELETE /notifications/{id}`.
    fn discard_notification(
        &self,
        id: NotificationId,
    ) -> impl Future<Output = Result<Notification, StoreError>> + Send;

    /// Lists rows matching `filter`, newest first (creation time, then id, descending).
    fn list_notifications(
        &self,
        filter: &NotificationListFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<Notification>, StoreError>> + Send;

    /// Returns one row with its delivery attempts, oldest first.
    fn get_notification(
        &self,
        id: NotificationId,
    ) -> impl Future<Output = Result<NotificationDetail, StoreError>> + Send;

    /// Current gauges; rows of a channel whose kind is in `paused` count as paused.
    fn outbox_counts(
        &self,
        paused: PausedKinds,
    ) -> impl Future<Output = Result<OutboxCounts, StoreError>> + Send;
}

/// Notification channels. Secrets pass through as opaque
/// [`SecretEnvelope`](super::SecretEnvelope)s; encryption happens outside storage.
pub trait ChannelRepo: Send + Sync + 'static {
    /// Lists channels, optionally only those with the given enabled flag, ordered by id.
    fn list_channels(
        &self,
        enabled: Option<bool>,
    ) -> impl Future<Output = Result<Vec<Channel>, StoreError>> + Send;

    /// Returns one channel.
    fn get_channel(
        &self,
        id: ChannelId,
    ) -> impl Future<Output = Result<Channel, StoreError>> + Send;

    /// Creates a channel with the caller-chosen id. [`StoreError::Conflict`] if the id
    /// exists.
    fn create_channel(
        &self,
        new: NewChannel,
        now: Timestamp,
    ) -> impl Future<Output = Result<Channel, StoreError>> + Send;

    /// Applies a partial update and bumps `updated_at`. [`StoreError::Conflict`] if the patch
    /// would change the channel kind.
    fn update_channel(
        &self,
        id: ChannelId,
        patch: ChannelPatch,
        now: Timestamp,
    ) -> impl Future<Output = Result<Channel, StoreError>> + Send;

    /// Deletes a channel together with its notifications and their attempts.
    fn delete_channel(&self, id: ChannelId) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// API keys.
pub trait KeyRepo: Send + Sync + 'static {
    /// Creates a key. [`StoreError::Conflict`] if the `key_id` exists.
    fn create_api_key(
        &self,
        new: NewApiKey,
        now: Timestamp,
    ) -> impl Future<Output = Result<ApiKey, StoreError>> + Send;

    /// Looks a key up by the public `key_id` of a presented token. Returns revoked and
    /// expired keys too; the caller decides (and runs its dummy computation on `None`).
    fn find_api_key(
        &self,
        key_id: &str,
    ) -> impl Future<Output = Result<Option<ApiKey>, StoreError>> + Send;

    /// Lists keys ordered by id (creation order), revoked ones included.
    fn list_api_keys(
        &self,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<ApiKey>, StoreError>> + Send;

    /// Returns one key.
    fn get_api_key(&self, id: ApiKeyId) -> impl Future<Output = Result<ApiKey, StoreError>> + Send;

    /// Applies a partial update.
    fn update_api_key(
        &self,
        id: ApiKeyId,
        patch: ApiKeyPatch,
    ) -> impl Future<Output = Result<ApiKey, StoreError>> + Send;

    /// Revokes a key. Idempotent: an already revoked key keeps its original `revoked_at`.
    fn revoke_api_key(
        &self,
        id: ApiKeyId,
        now: Timestamp,
    ) -> impl Future<Output = Result<ApiKey, StoreError>> + Send;

    /// Records the last use of several keys in one write. Callers coalesce: they collect uses
    /// in memory and flush periodically. `last_used_at` only moves forward (of several uses
    /// of one key the latest wins); unknown ids are ignored.
    fn touch_api_keys(
        &self,
        uses: &[(ApiKeyId, Timestamp)],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Leases for leader election.
///
/// A lease row is never deleted, so its epoch only grows.
pub trait LeaseRepo: Send + Sync + 'static {
    /// Tries to take the lease `name` for `holder_id` until `now + ttl`.
    ///
    /// - No row, or the row expired (`expires_at <= now`): the caller gets the lease with the
    ///   next epoch (1 for a new row), even if it was the previous holder.
    /// - The row is live and held by `holder_id`: the lease is extended, same epoch.
    /// - The row is live and held by someone else: `None`.
    fn try_acquire_lease(
        &self,
        name: &str,
        holder_id: &str,
        now: Timestamp,
        ttl: Duration,
    ) -> impl Future<Output = Result<Option<Lease>, StoreError>> + Send;

    /// Extends a lease the caller still holds. [`StoreError::Fenced`] if the holder or epoch
    /// no longer match or the lease already expired: the caller has lost leadership.
    fn renew_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
        ttl: Duration,
    ) -> impl Future<Output = Result<Lease, StoreError>> + Send;

    /// Gives a lease up by expiring it at `now`, so another replica can take over at once.
    /// A no-op if the holder or epoch no longer match.
    fn release_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Reads a lease row. `/readyz` uses it to check that some replica holds a fresh lease.
    fn get_lease(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Lease>, StoreError>> + Send;
}

/// The admin audit trail.
pub trait AuditRepo: Send + Sync + 'static {
    /// Appends an entry.
    fn append_audit(
        &self,
        entry: NewAuditEntry,
        now: Timestamp,
    ) -> impl Future<Output = Result<AuditEntry, StoreError>> + Send;

    /// Lists entries matching `filter`, newest first (time, then id, descending).
    fn list_audit(
        &self,
        filter: &AuditFilter,
        page: &PageRequest,
    ) -> impl Future<Output = Result<Page<AuditEntry>, StoreError>> + Send;
}

/// Schema management, retention and liveness.
pub trait MaintenanceRepo: Send + Sync + 'static {
    /// Applies pending schema migrations (expand-only within a release). Idempotent.
    fn migrate(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Checks that the backend is reachable (`/readyz`).
    fn ping(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Deletes rows older than the policy allows, relative to `now`, and reports how many
    /// (see [`RetentionPolicy`] for what each period covers). Backends also run their own
    /// housekeeping here (`PRAGMA optimize` on SQLite).
    fn apply_retention(
        &self,
        policy: &RetentionPolicy,
        now: Timestamp,
    ) -> impl Future<Output = Result<RetentionReport, StoreError>> + Send;
}

/// Everything the engine and the API need from a storage backend.
///
/// Implemented automatically for every type that implements all repository traits.
pub trait Store:
    TargetRepo
    + RblRepo
    + StateRepo
    + ScanRepo
    + EventRepo
    + OutboxRepo
    + ChannelRepo
    + KeyRepo
    + LeaseRepo
    + AuditRepo
    + MaintenanceRepo
{
}

impl<T> Store for T where
    T: TargetRepo
        + RblRepo
        + StateRepo
        + ScanRepo
        + EventRepo
        + OutboxRepo
        + ChannelRepo
        + KeyRepo
        + LeaseRepo
        + AuditRepo
        + MaintenanceRepo
{
}
