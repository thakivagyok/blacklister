//! Listing state, scan runs, the scan write path and events.

use std::net::IpAddr;

use blacklister_core::{
    domain::{
        Event, EventBody, EventId, EventType, ListingStatus, PairState, PendingChange, RblId,
        ScanCounters, ScanRunId, ScanStatus, ScanTrigger, Severity,
    },
    storage::{
        BatchOutcome, EventFilter, EventRepo, FinalizeRun, LeaseEpoch, ListingCount, ListingFilter,
        ListingSort, ListingState, ListingStats, NewNotification, NewScanRun, Page, PageRequest,
        ScanFilter, ScanRepo, ScanRun, StateRepo, StoreError, WriteBatch,
    },
};
use jiff::Timestamp;
use sqlx::SqliteConnection;

use crate::{
    SqliteStore,
    catalog::write_rbl_health,
    codec::{
        Ts, after, db, enum_text, fence, fetch_limit, from_json, from_json_opt, from_ts_opt, int,
        into_page, ip_from_key, ip_key, ip_key_opt, is_unique_violation, parse, parse_enum,
        parse_opt, to_json, ts_opt, uint,
    },
};

// ---------------------------------------------------------------------------------------------
// Listing state
// ---------------------------------------------------------------------------------------------

struct ListingRow {
    family: i64,
    ip: Vec<u8>,
    rbl_id: String,
    status: String,
    since: Option<Ts>,
    pending_status: Option<String>,
    pending_count: Option<i64>,
    pending_since: Option<Ts>,
    consecutive_errors: i64,
    severity: Option<String>,
    last_checked_at: Option<Ts>,
    last_success_at: Option<Ts>,
    last_answer: Option<String>,
    last_error: Option<String>,
    last_scan_id: Option<String>,
}

impl TryFrom<ListingRow> for ListingState {
    type Error = StoreError;

    fn try_from(row: ListingRow) -> Result<Self, StoreError> {
        let pending = match (row.pending_status, row.pending_count, row.pending_since) {
            (Some(status), Some(count), Some(since)) => Some(PendingChange {
                status: parse_enum(&status)?,
                count: uint(count)?,
                since: since.into(),
            }),
            _ => None,
        };
        Ok(Self {
            ip: ip_from_key(row.family, &row.ip)?,
            rbl_id: parse(&row.rbl_id)?,
            state: PairState {
                status: parse_enum(&row.status)?,
                since: from_ts_opt(row.since),
                pending,
                consecutive_errors: uint(row.consecutive_errors)?,
            },
            severity: row.severity.as_deref().map(parse_enum).transpose()?,
            last_checked_at: from_ts_opt(row.last_checked_at),
            last_success_at: from_ts_opt(row.last_success_at),
            last_answer: from_json_opt(row.last_answer.as_deref())?,
            last_error: from_json_opt(row.last_error.as_deref())?,
            last_scan_id: parse_opt(row.last_scan_id.as_deref())?,
        })
    }
}

/// `SELECT` of full listing rows from `listing_state AS s`; the arguments continue the
/// statement after the `FROM` clause.
macro_rules! select_listings {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            ListingRow,
            r#"SELECT s.family, s.ip, s.rbl_id, s.status, s.since AS "since: Ts",
                      s.pending_status, s.pending_count, s.pending_since AS "pending_since: Ts",
                      s.consecutive_errors, s.severity,
                      s.last_checked_at AS "last_checked_at: Ts",
                      s.last_success_at AS "last_success_at: Ts",
                      s.last_answer, s.last_error, s.last_scan_id
               FROM listing_state AS s "# + $($rest)*
        )
    };
}

fn into_states(rows: Vec<ListingRow>) -> Result<Vec<ListingState>, StoreError> {
    rows.into_iter().map(ListingState::try_from).collect()
}

/// Upserts one listing row unless its RBL no longer exists. Returns whether it was written.
async fn upsert_state(conn: &mut SqliteConnection, row: &ListingState) -> Result<bool, StoreError> {
    let (family, ip) = ip_key(row.ip);
    let rbl_id = row.rbl_id.to_string();
    let status = row.state.status.as_str();
    let since = ts_opt(row.state.since);
    let pending_status = row.state.pending.map(|pending| pending.status.as_str());
    let pending_count = row.state.pending.map(|pending| i64::from(pending.count));
    let pending_since = row.state.pending.map(|pending| Ts(pending.since));
    let consecutive_errors = i64::from(row.state.consecutive_errors);
    let severity = row.severity.map(Severity::as_str);
    let last_checked_at = ts_opt(row.last_checked_at);
    let last_success_at = ts_opt(row.last_success_at);
    let last_answer = row.last_answer.as_ref().map(to_json).transpose()?;
    let last_error = row.last_error.as_ref().map(to_json).transpose()?;
    let last_scan_id = row.last_scan_id.map(|id| id.to_string());
    let written = sqlx::query!(
        "INSERT INTO listing_state
             (family, ip, rbl_id, status, since, pending_status, pending_count, pending_since,
              consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
              last_error, last_scan_id)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
         WHERE EXISTS (SELECT 1 FROM rbls WHERE id = ?3)
         ON CONFLICT (family, ip, rbl_id) DO UPDATE SET
             status = excluded.status,
             since = excluded.since,
             pending_status = excluded.pending_status,
             pending_count = excluded.pending_count,
             pending_since = excluded.pending_since,
             consecutive_errors = excluded.consecutive_errors,
             severity = excluded.severity,
             last_checked_at = excluded.last_checked_at,
             last_success_at = excluded.last_success_at,
             last_answer = excluded.last_answer,
             last_error = excluded.last_error,
             last_scan_id = excluded.last_scan_id",
        family,
        ip,
        rbl_id,
        status,
        since,
        pending_status,
        pending_count,
        pending_since,
        consecutive_errors,
        severity,
        last_checked_at,
        last_success_at,
        last_answer,
        last_error,
        last_scan_id,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(written.rows_affected() == 1)
}

/// Deletes orphaned listing rows (not covered by an enabled target) last checked before
/// `cutoff` or never checked. Returns how many were deleted.
pub(crate) async fn prune_orphans(
    conn: &mut SqliteConnection,
    cutoff: Timestamp,
) -> Result<u64, StoreError> {
    let cutoff = Ts(cutoff);
    let deleted = sqlx::query!(
        "DELETE FROM listing_state
         WHERE NOT EXISTS (
                 SELECT 1 FROM targets t
                 WHERE t.enabled = 1 AND t.family = listing_state.family
                   AND t.net_start <= listing_state.ip AND t.net_end >= listing_state.ip)
           AND (last_checked_at IS NULL OR last_checked_at < ?1)",
        cutoff
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(deleted.rows_affected())
}

/// The bound parameters of a listing query, shared by both sort orders.
struct ListingParams {
    status: Option<&'static str>,
    rbl_id: Option<String>,
    severities: Option<String>,
    ip_family: Option<i64>,
    ip: Option<Vec<u8>>,
    changed_since: Option<Ts>,
    include_orphans: bool,
    target_id: Option<String>,
    label: Option<String>,
    limit: i64,
}

impl ListingParams {
    fn new(filter: &ListingFilter, page: &PageRequest) -> Result<Self, StoreError> {
        let severities = filter
            .min_severity
            .map(|min| {
                let allowed: Vec<&str> = Severity::ALL
                    .into_iter()
                    .filter(|severity| *severity >= min)
                    .map(Severity::as_str)
                    .collect();
                to_json(&allowed)
            })
            .transpose()?;
        let (ip_family, ip) = ip_key_opt(filter.ip);
        Ok(Self {
            status: filter.status.map(ListingStatus::as_str),
            rbl_id: filter.rbl_id.map(|id| id.to_string()),
            severities,
            ip_family,
            ip,
            changed_since: ts_opt(filter.changed_since),
            include_orphans: filter.include_orphans,
            target_id: filter.target_id.map(|id| id.to_string()),
            label: filter.label.clone(),
            limit: fetch_limit(page),
        })
    }
}

impl SqliteStore {
    async fn list_listings_by_ip(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        let params = ListingParams::new(filter, page)?;
        let (after_family, after_ip, after_rbl) = match after::<(IpAddr, RblId)>(page)? {
            Some((ip, rbl_id)) => {
                let (family, ip) = ip_key(ip);
                (Some(family), Some(ip), Some(rbl_id.to_string()))
            }
            None => (None, None, None),
        };
        let rows = select_listings!(
            "WHERE (?1 IS NULL OR s.status = ?1)
               AND (?2 IS NULL OR s.rbl_id = ?2)
               AND (?3 IS NULL OR s.severity IN (SELECT value FROM json_each(?3)))
               AND (?4 IS NULL OR (s.family = ?4 AND s.ip = ?5))
               AND (?6 IS NULL OR s.since >= ?6)
               AND (?7 OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))
               AND (?8 IS NULL OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.id = ?8 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))
               AND (?9 IS NULL OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip
                         AND EXISTS (SELECT 1 FROM json_each(t.labels) WHERE value = ?9)))
               AND (?10 IS NULL OR (s.family, s.ip, s.rbl_id) > (?10, ?11, ?12))
             ORDER BY s.family, s.ip, s.rbl_id
             LIMIT ?13",
            params.status,
            params.rbl_id,
            params.severities,
            params.ip_family,
            params.ip,
            params.changed_since,
            params.include_orphans,
            params.target_id,
            params.label,
            after_family,
            after_ip,
            after_rbl,
            params.limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        into_page(into_states(rows)?, page, |row| (row.ip, row.rbl_id))
    }

    async fn list_listings_recent(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        let params = ListingParams::new(filter, page)?;
        let after = after::<(Option<Timestamp>, IpAddr, RblId)>(page)?;
        let continued = after.is_some();
        let (after_since, after_family, after_ip, after_rbl) = match after {
            Some((since, ip, rbl_id)) => {
                let (family, ip) = ip_key(ip);
                (
                    ts_opt(since),
                    Some(family),
                    Some(ip),
                    Some(rbl_id.to_string()),
                )
            }
            None => (None, None, None, None),
        };
        // Order: `since` descending with rows that never changed last, then address and RBL.
        // After a row with a `since`, come rows with an earlier `since`, all rows without one,
        // and rows with the same `since` and a greater (address, RBL); after a row without a
        // `since`, only rows without one and a greater (address, RBL).
        let rows = select_listings!(
            "WHERE (?1 IS NULL OR s.status = ?1)
               AND (?2 IS NULL OR s.rbl_id = ?2)
               AND (?3 IS NULL OR s.severity IN (SELECT value FROM json_each(?3)))
               AND (?4 IS NULL OR (s.family = ?4 AND s.ip = ?5))
               AND (?6 IS NULL OR s.since >= ?6)
               AND (?7 OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))
               AND (?8 IS NULL OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.id = ?8 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))
               AND (?9 IS NULL OR EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip
                         AND EXISTS (SELECT 1 FROM json_each(t.labels) WHERE value = ?9)))
               AND (NOT ?10
                    OR (?11 IS NOT NULL
                        AND (s.since < ?11 OR s.since IS NULL
                             OR (s.since = ?11 AND (s.family, s.ip, s.rbl_id) > (?12, ?13, ?14))))
                    OR (?11 IS NULL
                        AND s.since IS NULL AND (s.family, s.ip, s.rbl_id) > (?12, ?13, ?14)))
             ORDER BY s.since DESC NULLS LAST, s.family, s.ip, s.rbl_id
             LIMIT ?15",
            params.status,
            params.rbl_id,
            params.severities,
            params.ip_family,
            params.ip,
            params.changed_since,
            params.include_orphans,
            params.target_id,
            params.label,
            continued,
            after_since,
            after_family,
            after_ip,
            after_rbl,
            params.limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        into_page(into_states(rows)?, page, |row| {
            (row.state.since, row.ip, row.rbl_id)
        })
    }
}

impl StateRepo for SqliteStore {
    async fn get_listing_state(
        &self,
        ip: IpAddr,
        rbl_id: RblId,
    ) -> Result<Option<ListingState>, StoreError> {
        let (family, ip) = ip_key(ip);
        let rbl_id = rbl_id.to_string();
        select_listings!(
            "WHERE s.family = ?1 AND s.ip = ?2 AND s.rbl_id = ?3",
            family,
            ip,
            rbl_id
        )
        .fetch_optional(&self.reader)
        .await
        .map_err(db)?
        .map(ListingState::try_from)
        .transpose()
    }

    async fn listing_states_for_ip(&self, ip: IpAddr) -> Result<Vec<ListingState>, StoreError> {
        let (family, ip) = ip_key(ip);
        let rows = select_listings!(
            "WHERE s.family = ?1 AND s.ip = ?2 ORDER BY s.rbl_id",
            family,
            ip
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        into_states(rows)
    }

    async fn listing_states_for_ips(
        &self,
        ips: &[IpAddr],
    ) -> Result<Vec<ListingState>, StoreError> {
        // One indexed lookup per distinct address, in a single snapshot.
        let mut keys: Vec<(i64, Vec<u8>)> = ips.iter().map(|ip| ip_key(*ip)).collect();
        keys.sort();
        keys.dedup();
        let mut tx = self.read().await?;
        let mut states = Vec::new();
        for (family, ip) in keys {
            let rows = select_listings!(
                "WHERE s.family = ?1 AND s.ip = ?2 ORDER BY s.rbl_id",
                family,
                ip
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            states.extend(into_states(rows)?);
        }
        Ok(states)
    }

    async fn list_listings(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        match filter.sort {
            ListingSort::Ip => self.list_listings_by_ip(filter, page).await,
            ListingSort::Recent => self.list_listings_recent(filter, page).await,
        }
    }

    async fn listing_stats(&self) -> Result<ListingStats, StoreError> {
        let mut tx = self.read().await?;
        let tracked = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!: i64" FROM (
                   SELECT DISTINCT s.family, s.ip FROM listing_state AS s
                   WHERE EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))"#
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let listed = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!: i64" FROM (
                   SELECT DISTINCT s.family, s.ip FROM listing_state AS s
                   WHERE s.status = 'listed' AND EXISTS (
                       SELECT 1 FROM targets t
                       WHERE t.enabled = 1 AND t.family = s.family
                         AND t.net_start <= s.ip AND t.net_end >= s.ip))"#
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let groups = sqlx::query!(
            r#"SELECT s.rbl_id, s.severity, COUNT(*) AS "count!: i64"
               FROM listing_state AS s
               WHERE s.status = 'listed' AND EXISTS (
                   SELECT 1 FROM targets t
                   WHERE t.enabled = 1 AND t.family = s.family
                     AND t.net_start <= s.ip AND t.net_end >= s.ip)
               GROUP BY s.rbl_id, s.severity"#
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut by_rbl = groups
            .into_iter()
            .map(|group| {
                Ok(ListingCount {
                    rbl_id: parse(&group.rbl_id)?,
                    severity: group.severity.as_deref().map(parse_enum).transpose()?,
                    count: uint(group.count)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        // By RBL, then severity by rank with unknown severity first.
        by_rbl.sort_by_key(|count| (count.rbl_id, count.severity));
        Ok(ListingStats {
            tracked_ips: uint(tracked)?,
            listed_ips: uint(listed)?,
            listed_pairs: by_rbl.iter().map(|count| count.count).sum(),
            by_rbl,
        })
    }

    async fn listed_count(&self, rbl_id: RblId) -> Result<u64, StoreError> {
        let rbl_id = rbl_id.to_string();
        let count = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!: i64" FROM listing_state AS s
               WHERE s.rbl_id = ?1 AND s.status = 'listed' AND EXISTS (
                   SELECT 1 FROM targets t
                   WHERE t.enabled = 1 AND t.family = s.family
                     AND t.net_start <= s.ip AND t.net_end >= s.ip)"#,
            rbl_id
        )
        .fetch_one(&self.reader)
        .await
        .map_err(db)?;
        uint(count)
    }

    async fn prune_orphaned_states(&self, checked_before: Timestamp) -> Result<u64, StoreError> {
        let mut tx = self.write().await?;
        let deleted = prune_orphans(&mut tx, checked_before).await?;
        tx.commit().await.map_err(db)?;
        Ok(deleted)
    }
}

// ---------------------------------------------------------------------------------------------
// Scan runs and the write path
// ---------------------------------------------------------------------------------------------

struct ScanRunRow {
    id: String,
    trigger: String,
    status: String,
    notify: bool,
    requested_by: Option<String>,
    scope: String,
    lease_epoch: i64,
    started_at: Ts,
    finished_at: Option<Ts>,
    ips_total: i64,
    checks_total: i64,
    checks_done: i64,
    listed: i64,
    not_listed: i64,
    errors: i64,
    skipped: i64,
    transitions: i64,
    error: Option<String>,
}

impl TryFrom<ScanRunRow> for ScanRun {
    type Error = StoreError;

    fn try_from(row: ScanRunRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            trigger: parse_enum(&row.trigger)?,
            status: parse_enum(&row.status)?,
            notify: row.notify,
            requested_by: row.requested_by,
            scope: from_json(&row.scope)?,
            lease_epoch: LeaseEpoch(uint(row.lease_epoch)?),
            started_at: row.started_at.into(),
            finished_at: from_ts_opt(row.finished_at),
            counters: ScanCounters {
                ips_total: uint(row.ips_total)?,
                checks_total: uint(row.checks_total)?,
                checks_done: uint(row.checks_done)?,
                listed: uint(row.listed)?,
                not_listed: uint(row.not_listed)?,
                errors: uint(row.errors)?,
                skipped: uint(row.skipped)?,
                transitions: uint(row.transitions)?,
            },
            error: row.error,
        })
    }
}

/// `SELECT` of full scan run rows; the arguments continue the statement after
/// `FROM scan_runs`.
macro_rules! select_runs {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            ScanRunRow,
            r#"SELECT id, trigger, status, notify AS "notify: bool", requested_by, scope,
                      lease_epoch, started_at AS "started_at: Ts",
                      finished_at AS "finished_at: Ts", ips_total, checks_total, checks_done,
                      listed, not_listed, errors, skipped, transitions, error
               FROM scan_runs "# + $($rest)*
        )
    };
}

async fn fetch_run(
    conn: &mut SqliteConnection,
    id: ScanRunId,
) -> Result<Option<ScanRun>, StoreError> {
    let key = id.to_string();
    select_runs!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(ScanRun::try_from)
        .transpose()
}

/// The counter columns of a run.
struct CounterColumns([i64; 8]);

impl CounterColumns {
    fn new(counters: &ScanCounters) -> Result<Self, StoreError> {
        Ok(Self([
            int(counters.ips_total)?,
            int(counters.checks_total)?,
            int(counters.checks_done)?,
            int(counters.listed)?,
            int(counters.not_listed)?,
            int(counters.errors)?,
            int(counters.skipped)?,
            int(counters.transitions)?,
        ]))
    }
}

/// Fails with [`StoreError::NotFound`] or [`StoreError::Conflict`] unless the run is running.
async fn require_running(conn: &mut SqliteConnection, id: ScanRunId) -> Result<(), StoreError> {
    let key = id.to_string();
    let status = sqlx::query_scalar!("SELECT status FROM scan_runs WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("scan run", id))?;
    if status == ScanStatus::Running.as_str() {
        Ok(())
    } else {
        Err(StoreError::Conflict(format!("scan {id} is not running")))
    }
}

/// Inserts an event unless its id exists. Returns whether it was inserted.
async fn insert_event(conn: &mut SqliteConnection, event: &Event) -> Result<bool, StoreError> {
    let id = event.id().to_string();
    let kind = event.kind().as_str();
    let occurred_at = Ts(event.occurred_at());
    let source = enum_text(&event.source)?;
    let (family, ip) = ip_key_opt(event.ip());
    let rbl_id = event.rbl_id().map(|id| id.to_string());
    let scan_id = event.scan_id.map(|id| id.to_string());
    let (from_state, to_state) = match &event.body {
        EventBody::ListingListed(change)
        | EventBody::ListingCleared(change)
        | EventBody::ListingChanged(change) => {
            (Some(change.from.as_str()), Some(change.to.as_str()))
        }
        EventBody::RblHealthChanged(change) => {
            (Some(change.from.as_str()), Some(change.to.as_str()))
        }
        EventBody::ScanFailed(_) => (None, None),
    };
    let severity = event.severity().map(Severity::as_str);
    let body = to_json(&event.body)?;
    let inserted = sqlx::query!(
        "INSERT INTO events
             (id, type, occurred_at, source, family, ip, rbl_id, scan_id, from_state, to_state,
              severity, body)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (id) DO NOTHING",
        id,
        kind,
        occurred_at,
        source,
        family,
        ip,
        rbl_id,
        scan_id,
        from_state,
        to_state,
        severity,
        body,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(inserted.rows_affected() == 1)
}

/// Inserts an outbox row unless its channel is gone or its id or `(channel_id, dedupe_key)`
/// exists (the skipping rules of [`WriteBatch::notifications`]). Returns whether it was
/// inserted.
pub(crate) async fn insert_notification(
    conn: &mut SqliteConnection,
    new: &NewNotification,
) -> Result<bool, StoreError> {
    let id = new.id.to_string();
    let channel_id = new.channel_id.to_string();
    let payload = to_json(&new.payload)?;
    let status = if new.suppressed {
        "suppressed"
    } else {
        "pending"
    };
    let created_at = Ts(new.created_at);
    let inserted = sqlx::query!(
        "INSERT INTO notifications
             (id, channel_id, dedupe_key, payload, status, attempts, next_attempt_at, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5, 0, ?6, ?6
         WHERE EXISTS (SELECT 1 FROM channels WHERE id = ?2)
         ON CONFLICT DO NOTHING",
        id,
        channel_id,
        new.dedupe_key,
        payload,
        status,
        created_at,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(inserted.rows_affected() == 1)
}

impl ScanRepo for SqliteStore {
    async fn start_run(
        &self,
        epoch: LeaseEpoch,
        new: NewScanRun,
        now: Timestamp,
    ) -> Result<ScanRun, StoreError> {
        let run = ScanRun {
            id: ScanRunId::generate(),
            trigger: new.trigger,
            status: ScanStatus::Running,
            notify: new.notify,
            requested_by: new.requested_by,
            scope: new.scope,
            lease_epoch: epoch,
            started_at: now,
            finished_at: None,
            counters: ScanCounters::default(),
            error: None,
        };
        let id = run.id.to_string();
        let trigger = run.trigger.as_str();
        let scope = to_json(&run.scope)?;
        let lease_epoch = int(epoch.0)?;
        let started_at = Ts(now);

        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        // The partial unique index `scan_runs_one_running` rejects a second running run.
        let inserted = sqlx::query!(
            "INSERT INTO scan_runs
                 (id, trigger, status, notify, requested_by, scope, lease_epoch, started_at)
             VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6, ?7)",
            id,
            trigger,
            run.notify,
            run.requested_by,
            scope,
            lease_epoch,
            started_at,
        )
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {
                tx.commit().await.map_err(db)?;
                Ok(run)
            }
            Err(error) if is_unique_violation(&error) => {
                let running =
                    sqlx::query_scalar!("SELECT id FROM scan_runs WHERE status = 'running'")
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(db)?;
                Err(StoreError::AlreadyRunning {
                    run_id: parse(&running)?,
                })
            }
            Err(error) => Err(db(error)),
        }
    }

    async fn update_progress(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        counters: ScanCounters,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let CounterColumns(
            [
                ips,
                checks,
                done,
                listed,
                not_listed,
                errors,
                skipped,
                transitions,
            ],
        ) = CounterColumns::new(&counters)?;
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        require_running(&mut tx, id).await?;
        sqlx::query!(
            "UPDATE scan_runs
             SET ips_total = ?2, checks_total = ?3, checks_done = ?4, listed = ?5,
                 not_listed = ?6, errors = ?7, skipped = ?8, transitions = ?9
             WHERE id = ?1",
            key,
            ips,
            checks,
            done,
            listed,
            not_listed,
            errors,
            skipped,
            transitions,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn apply_batch(
        &self,
        epoch: LeaseEpoch,
        batch: WriteBatch,
    ) -> Result<BatchOutcome, StoreError> {
        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        let mut outcome = BatchOutcome::default();
        for row in &batch.states {
            outcome.states_written += u64::from(upsert_state(&mut tx, row).await?);
        }
        for event in &batch.events {
            outcome.events_written += u64::from(insert_event(&mut tx, event).await?);
        }
        for new in &batch.notifications {
            outcome.notifications_enqueued += u64::from(insert_notification(&mut tx, new).await?);
        }
        for update in &batch.rbl_health {
            write_rbl_health(&mut tx, update).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(outcome)
    }

    async fn events_for_scan(&self, id: ScanRunId) -> Result<Vec<Event>, StoreError> {
        let key = id.to_string();
        sqlx::query_as!(
            EventRow,
            "SELECT scan_id, source, body FROM events WHERE scan_id = ?1 ORDER BY occurred_at, id",
            key
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(Event::try_from)
        .collect()
    }

    async fn finalize_run(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        finalize: FinalizeRun,
    ) -> Result<ScanRun, StoreError> {
        let key = id.to_string();
        let status = finalize.status.as_str();
        let CounterColumns(
            [
                ips,
                checks,
                done,
                listed,
                not_listed,
                errors,
                skipped,
                transitions,
            ],
        ) = CounterColumns::new(&finalize.counters)?;
        let finished_at = Ts(finalize.finished_at);

        let mut tx = self.write().await?;
        fence(&mut tx, epoch).await?;
        require_running(&mut tx, id).await?;
        if !finalize.status.is_terminal() {
            return Err(StoreError::Conflict(format!(
                "`{status}` is not a terminal scan status"
            )));
        }
        sqlx::query!(
            "UPDATE scan_runs
             SET status = ?2, ips_total = ?3, checks_total = ?4, checks_done = ?5, listed = ?6,
                 not_listed = ?7, errors = ?8, skipped = ?9, transitions = ?10, error = ?11,
                 finished_at = ?12
             WHERE id = ?1",
            key,
            status,
            ips,
            checks,
            done,
            listed,
            not_listed,
            errors,
            skipped,
            transitions,
            finalize.error,
            finished_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        for event in &finalize.events {
            insert_event(&mut tx, event).await?;
        }
        for new in &finalize.notifications {
            insert_notification(&mut tx, new).await?;
        }
        let run = fetch_run(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("scan run", id))?;
        tx.commit().await.map_err(db)?;
        Ok(run)
    }

    async fn list_runs(
        &self,
        filter: &ScanFilter,
        page: &PageRequest,
    ) -> Result<Page<ScanRun>, StoreError> {
        let status = filter.status.map(ScanStatus::as_str);
        let trigger = filter.trigger.map(ScanTrigger::as_str);
        let (after_at, after_id) = after::<(Timestamp, ScanRunId)>(page)?.unzip();
        let after_at = ts_opt(after_at);
        let after_id = after_id.map(|id| id.to_string());
        let limit = fetch_limit(page);
        let runs = select_runs!(
            "WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR trigger = ?2)
               AND (?3 IS NULL OR (started_at, id) < (?3, ?4))
             ORDER BY started_at DESC, id DESC
             LIMIT ?5",
            status,
            trigger,
            after_at,
            after_id,
            limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(ScanRun::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        into_page(runs, page, |run| (run.started_at, run.id))
    }

    async fn get_run(&self, id: ScanRunId) -> Result<ScanRun, StoreError> {
        let mut conn = self.reader.acquire().await.map_err(db)?;
        fetch_run(&mut conn, id)
            .await?
            .ok_or_else(|| StoreError::not_found("scan run", id))
    }

    async fn running_runs(&self) -> Result<Vec<ScanRun>, StoreError> {
        select_runs!("WHERE status = 'running' ORDER BY id")
            .fetch_all(&self.reader)
            .await
            .map_err(db)?
            .into_iter()
            .map(ScanRun::try_from)
            .collect()
    }

    async fn last_completed_run(&self) -> Result<Option<ScanRun>, StoreError> {
        select_runs!("WHERE status = 'completed' ORDER BY started_at DESC, id DESC LIMIT 1")
            .fetch_optional(&self.reader)
            .await
            .map_err(db)?
            .map(ScanRun::try_from)
            .transpose()
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

struct EventRow {
    scan_id: Option<String>,
    source: String,
    body: String,
}

impl TryFrom<EventRow> for Event {
    type Error = StoreError;

    fn try_from(row: EventRow) -> Result<Self, StoreError> {
        Ok(Self {
            scan_id: parse_opt(row.scan_id.as_deref())?,
            source: parse_enum(&row.source)?,
            body: from_json(&row.body)?,
        })
    }
}

impl EventRepo for SqliteStore {
    async fn list_events(
        &self,
        filter: &EventFilter,
        page: &PageRequest,
    ) -> Result<Page<Event>, StoreError> {
        let kind = filter.kind.map(EventType::as_str);
        let (family, ip) = ip_key_opt(filter.ip);
        let rbl_id = filter.rbl_id.map(|id| id.to_string());
        let scan_id = filter.scan_id.map(|id| id.to_string());
        let since = ts_opt(filter.since);
        let until = ts_opt(filter.until);
        let (after_at, after_id) = after::<(Timestamp, EventId)>(page)?.unzip();
        let after_at = ts_opt(after_at);
        let after_id = after_id.map(|id| id.to_string());
        let limit = fetch_limit(page);
        let events = sqlx::query_as!(
            EventRow,
            "SELECT scan_id, source, body FROM events
             WHERE (?1 IS NULL OR type = ?1)
               AND (?2 IS NULL OR (family = ?2 AND ip = ?3))
               AND (?4 IS NULL OR rbl_id = ?4)
               AND (?5 IS NULL OR scan_id = ?5)
               AND (?6 IS NULL OR occurred_at >= ?6)
               AND (?7 IS NULL OR occurred_at < ?7)
               AND (?8 IS NULL OR (occurred_at, id) < (?8, ?9))
             ORDER BY occurred_at DESC, id DESC
             LIMIT ?10",
            kind,
            family,
            ip,
            rbl_id,
            scan_id,
            since,
            until,
            after_at,
            after_id,
            limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(Event::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        into_page(events, page, |event| (event.occurred_at(), event.id()))
    }
}
