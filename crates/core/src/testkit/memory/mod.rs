//! [`MemoryStore`]: a faithful in-memory implementation of every storage trait.
//!
//! The store keeps all rows in ordered maps behind one mutex. Every trait method takes the
//! lock once, validates its input and only then mutates, so a method either happens completely
//! or not at all, exactly like a database transaction. The lock is never held across an
//! `.await` (the methods are `async` only because the traits are).

#![expect(
    clippy::unused_async_trait_impl,
    reason = "the storage traits are async; an in-memory store has nothing to await"
)]

mod catalog;
mod outbox;
mod scans;

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use jiff::Timestamp;
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    domain::{
        ApiKeyId, AuditId, ChannelId, Event, EventId, NotificationId, RblId, ScanRunId, TargetId,
        TargetSet, coalesce,
    },
    storage::{
        ApiKey, AuditEntry, Channel, ClaimToken, Cursor, DeliveryAttempt, LEADER_LEASE, Lease,
        LeaseEpoch, LeaseRepo, ListingState, MaintenanceRepo, NewNotification, Notification,
        NotificationStatus, Page, PageRequest, ProbeRecord, Rbl, RetentionPolicy, RetentionReport,
        ScanRun, StoreError, Target,
    },
};

/// An in-memory [`Store`](crate::storage::Store) for engine and API tests.
///
/// It implements the documented behaviour of every repository trait: fencing against the
/// leader lease, the single running scan, the outbox state machine, orphan handling, keyset
/// pagination and retention. The storage contract test suite
/// ([`storage_contract_tests!`](crate::storage_contract_tests)) runs against it, so it behaves
/// like the SQL backends.
///
/// Clones share state, so a test keeps one handle and gives the other to the code under test.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
}

/// All rows of the store.
#[derive(Debug, Default)]
struct State {
    /// How many upcoming trait method calls fail with an injected error.
    fail_next: usize,
    /// Faults injected into named methods, with how many upcoming calls they affect.
    faults: BTreeMap<&'static str, (Fault, usize)>,
    /// Number of trait method calls so far.
    calls: u64,
    /// Insertion counter; orders probe records with equal timestamps.
    seq: u64,
    targets: BTreeMap<TargetId, Target>,
    rbls: BTreeMap<RblId, Rbl>,
    probes: Vec<(u64, ProbeRecord)>,
    listings: BTreeMap<(IpAddr, RblId), ListingState>,
    runs: BTreeMap<ScanRunId, ScanRun>,
    events: BTreeMap<EventId, Event>,
    channels: BTreeMap<ChannelId, Channel>,
    notifications: BTreeMap<NotificationId, Notification>,
    /// The current claim token of each row ever claimed. Tokens come from `seq`, so a row
    /// never gets the same token twice.
    claims: BTreeMap<NotificationId, ClaimToken>,
    attempts: Vec<DeliveryAttempt>,
    keys: BTreeMap<ApiKeyId, ApiKey>,
    leases: BTreeMap<String, Lease>,
    audit: BTreeMap<AuditId, AuditEntry>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next `count` trait method calls fail with
    /// `StoreError::Backend("injected failure")` without touching any state. Use it to test
    /// how callers handle a failing database.
    pub fn fail_next(&self, count: usize) {
        self.lock().fail_next = count;
    }

    /// Makes the next `count` calls of the [`ScanRepo`](crate::storage::ScanRepo) method
    /// named `method` (such as `"finalize_run"`) fail with `fault`; calls of other methods
    /// are unaffected. `count = 0` removes the fault. Unlike [`fail_next`](Self::fail_next)
    /// this targets one step of a longer flow, such as finalizing a scan.
    pub fn inject(&self, method: &'static str, fault: Fault, count: usize) {
        let mut state = self.lock();
        if count == 0 {
            state.faults.remove(method);
        } else {
            state.faults.insert(method, (fault, count));
        }
    }

    /// Number of trait method calls made so far, failed ones included.
    pub fn call_count(&self) -> u64 {
        self.lock().calls
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panicking test thread must not hide the original failure behind a poison error.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Entry point of every trait method: counts the call, applies injected failures and
    /// hands out the locked state.
    fn enter(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        let mut state = self.lock();
        state.calls = state.calls.saturating_add(1);
        if state.fail_next > 0 {
            state.fail_next -= 1;
            return Err(StoreError::Backend("injected failure".to_owned()));
        }
        Ok(state)
    }

    /// Like [`enter`](Self::enter), but also applies faults injected into `method` with
    /// [`inject`](Self::inject).
    fn enter_as(&self, method: &'static str) -> Result<MutexGuard<'_, State>, StoreError> {
        let mut state = self.enter()?;
        let Some((fault, remaining)) = state.faults.get_mut(method) else {
            return Ok(state);
        };
        let fault = *fault;
        *remaining = remaining.saturating_sub(1);
        if *remaining == 0 {
            state.faults.remove(method);
        }
        drop(state);
        match fault {
            Fault::Error => Err(StoreError::Backend(format!("injected failure of {method}"))),
            Fault::Panic => panic_injected(method),
        }
    }
}

/// A fault injected with [`MemoryStore::inject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The call fails with [`StoreError::Backend`] without touching any state.
    Error,
    /// The call panics without touching any state, like a bug in the caller's task would.
    Panic,
}

#[expect(
    clippy::panic,
    reason = "simulates a panicking task; only reachable through an injected test fault"
)]
fn panic_injected(method: &str) -> ! {
    panic!("injected panic in {method}")
}

impl State {
    /// Rejects a write whose epoch is not the current epoch of the leader lease.
    fn fence(&self, presented: LeaseEpoch) -> Result<(), StoreError> {
        let current = self.leases.get(LEADER_LEASE).map(|lease| lease.epoch);
        if current == Some(presented) {
            Ok(())
        } else {
            Err(StoreError::Fenced { presented, current })
        }
    }

    /// The addresses covered by enabled targets. Listing rows outside it are orphans.
    fn coverage(&self) -> TargetSet {
        coalesce(
            self.targets
                .values()
                .filter(|target| target.enabled)
                .map(|target| target.cidr),
        )
    }

    /// Deletes orphaned listing rows last checked before `cutoff` (or never checked).
    fn prune_orphans(&mut self, cutoff: Timestamp) -> u64 {
        let coverage = self.coverage();
        let before = self.listings.len();
        self.listings.retain(|(ip, _), row| {
            coverage.contains(*ip) || row.last_checked_at.is_some_and(|checked| checked >= cutoff)
        });
        count(before - self.listings.len())
    }

    /// Inserts an event unless its id exists. Returns whether it was inserted.
    fn insert_event(&mut self, event: Event) -> bool {
        let id = event.id();
        if self.events.contains_key(&id) {
            return false;
        }
        self.events.insert(id, event);
        true
    }

    /// Whether a notification with this `(channel_id, dedupe_key)` exists.
    fn has_dedupe_key(&self, channel_id: ChannelId, dedupe_key: &str) -> bool {
        self.notifications
            .values()
            .any(|row| row.channel_id == channel_id && row.dedupe_key == dedupe_key)
    }

    /// Inserts an outbox row with the skipping rules of
    /// [`WriteBatch::notifications`](crate::storage::WriteBatch::notifications). Returns
    /// whether it was inserted.
    fn insert_notification(&mut self, new: NewNotification) -> bool {
        if !self.channels.contains_key(&new.channel_id)
            || self.notifications.contains_key(&new.id)
            || self.has_dedupe_key(new.channel_id, &new.dedupe_key)
        {
            return false;
        }
        let status = if new.suppressed {
            NotificationStatus::Suppressed
        } else {
            NotificationStatus::Pending
        };
        self.notifications.insert(
            new.id,
            Notification {
                id: new.id,
                channel_id: new.channel_id,
                dedupe_key: new.dedupe_key,
                payload: new.payload,
                status,
                attempts: 0,
                next_attempt_at: new.created_at,
                locked_until: None,
                last_error: None,
                last_http_status: None,
                created_at: new.created_at,
                delivered_at: None,
            },
        );
        true
    }
}

/// `usize` to `u64` for row counts.
fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `now + duration`, saturating at the end of time.
fn plus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_add(duration).unwrap_or(Timestamp::MAX)
}

/// `now - duration`, saturating at the beginning of time.
fn minus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_sub(duration).unwrap_or(Timestamp::MIN)
}

/// Keyset pagination over rows tagged with their sort key: sorts by key, skips everything up
/// to and including the cursor's key, takes one page and emits the key of its last row as the
/// next cursor if more rows follow.
///
/// Keys must be unique per row and are used ascending; wrap them in
/// [`Reverse`](std::cmp::Reverse) for descending listings.
fn paginate<K, T>(mut rows: Vec<(K, T)>, page: &PageRequest) -> Result<Page<T>, StoreError>
where
    K: Ord + Serialize + DeserializeOwned,
{
    let after = page.cursor.as_ref().map(Cursor::decode::<K>).transpose()?;
    rows.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut rest = rows
        .into_iter()
        .filter(|(key, _)| after.as_ref().is_none_or(|after| key > after));
    let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
    let taken: Vec<(K, T)> = rest.by_ref().take(limit).collect();
    let next_cursor = match taken.last() {
        Some((key, _)) if rest.next().is_some() => Some(Cursor::encode(key)?),
        _ => None,
    };
    Ok(Page {
        items: taken.into_iter().map(|(_, row)| row).collect(),
        next_cursor,
    })
}

impl LeaseRepo for MemoryStore {
    async fn try_acquire_lease(
        &self,
        name: &str,
        holder_id: &str,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Option<Lease>, StoreError> {
        let mut state = self.enter()?;
        let expires_at = plus(now, ttl);
        let epoch = match state.leases.get(name) {
            None => LeaseEpoch(1),
            Some(lease) if lease.expires_at <= now => lease.epoch.next(),
            Some(lease) if lease.holder_id == holder_id => lease.epoch,
            Some(_) => return Ok(None),
        };
        let lease = Lease {
            name: name.to_owned(),
            holder_id: holder_id.to_owned(),
            epoch,
            expires_at,
        };
        state.leases.insert(name.to_owned(), lease.clone());
        Ok(Some(lease))
    }

    async fn renew_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
        ttl: Duration,
    ) -> Result<Lease, StoreError> {
        let mut state = self.enter()?;
        let current = state.leases.get(name).map(|lease| lease.epoch);
        match state.leases.get_mut(name) {
            Some(lease)
                if lease.holder_id == holder_id
                    && lease.epoch == epoch
                    && now < lease.expires_at =>
            {
                lease.expires_at = plus(now, ttl);
                Ok(lease.clone())
            }
            _ => Err(StoreError::Fenced {
                presented: epoch,
                current,
            }),
        }
    }

    async fn release_lease(
        &self,
        name: &str,
        holder_id: &str,
        epoch: LeaseEpoch,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        if let Some(lease) = state.leases.get_mut(name)
            && lease.holder_id == holder_id
            && lease.epoch == epoch
        {
            lease.expires_at = now;
        }
        Ok(())
    }

    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError> {
        let state = self.enter()?;
        Ok(state.leases.get(name).cloned())
    }
}

impl MaintenanceRepo for MemoryStore {
    async fn migrate(&self) -> Result<(), StoreError> {
        self.enter().map(drop)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        self.enter().map(drop)
    }

    async fn apply_retention(
        &self,
        policy: &RetentionPolicy,
        now: Timestamp,
    ) -> Result<RetentionReport, StoreError> {
        let mut state = self.enter()?;
        let state = &mut *state;
        let mut report = RetentionReport::default();

        let cutoff = minus(now, policy.events);
        let before = state.events.len();
        state
            .events
            .retain(|_, event| event.occurred_at() >= cutoff);
        report.events = count(before - state.events.len());

        let cutoff = minus(now, policy.probes);
        let before = state.probes.len();
        state.probes.retain(|(_, probe)| probe.at >= cutoff);
        report.probes = count(before - state.probes.len());

        let cutoff = minus(now, policy.scan_runs);
        let before = state.runs.len();
        state
            .runs
            .retain(|_, run| run.finished_at.is_none_or(|finished| finished >= cutoff));
        report.scan_runs = count(before - state.runs.len());

        let cutoff = minus(now, policy.notifications);
        let dead_cutoff = minus(now, policy.dead_notifications);
        let before = state.notifications.len();
        state.notifications.retain(|_, row| match row.status {
            NotificationStatus::Delivered | NotificationStatus::Suppressed => {
                row.created_at >= cutoff
            }
            // The last attempt of a dead row was due at `next_attempt_at`.
            NotificationStatus::Dead => row.next_attempt_at >= dead_cutoff,
            NotificationStatus::Pending | NotificationStatus::Sending => true,
        });
        report.notifications = count(before - state.notifications.len());

        // Attempts go with their notification, and on their own once they are old enough.
        let cutoff = minus(now, policy.delivery_attempts);
        let before = state.attempts.len();
        let notifications = &state.notifications;
        state.attempts.retain(|attempt| {
            notifications.contains_key(&attempt.notification_id) && attempt.started_at >= cutoff
        });
        report.delivery_attempts = count(before - state.attempts.len());

        let cutoff = minus(now, policy.audit_log);
        let before = state.audit.len();
        state.audit.retain(|_, entry| entry.at >= cutoff);
        report.audit_entries = count(before - state.audit.len());

        report.orphaned_states = state.prune_orphans(minus(now, policy.orphaned_states));
        Ok(report)
    }
}
