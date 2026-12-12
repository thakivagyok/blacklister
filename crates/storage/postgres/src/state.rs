//! Listing state: reads, the batch upsert of the scan write path, stats and orphan pruning.
//!
//! A row is an *orphan* when no enabled target covers its address:
//! `NOT EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip)` (served by the
//! `GiST` index on `targets.cidr`).

use std::{collections::HashMap, net::IpAddr};

use blacklister_core::{
    domain::{ListingStatus, PairState, PendingChange, RblId, ScanRunId},
    storage::{
        ListingCount, ListingFilter, ListingSort, ListingState, ListingStats, Page, PageRequest,
        StateRepo, StoreError,
    },
};
use ipnet::IpNet;
use jiff::Timestamp;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    PgStore,
    catalog::lock_existing_rbls,
    convert::{
        Ts, after, db, fetch_limit, from_json, from_opt_ts, net, opt_ts, paginate, parse_enum,
        severity_from_rank, severity_rank, to_json, to_u32, to_u64, ts,
    },
};

struct ListingRow {
    ip: IpNet,
    rbl_id: Uuid,
    status: String,
    since: Option<Ts>,
    pending_status: Option<String>,
    pending_count: Option<i16>,
    pending_since: Option<Ts>,
    consecutive_errors: i64,
    severity: Option<i16>,
    last_checked_at: Option<Ts>,
    last_success_at: Option<Ts>,
    last_answer: Option<serde_json::Value>,
    last_error: Option<serde_json::Value>,
    last_scan_id: Option<Uuid>,
}

impl TryFrom<ListingRow> for ListingState {
    type Error = StoreError;

    fn try_from(row: ListingRow) -> Result<Self, StoreError> {
        let pending = match (row.pending_status, row.pending_count, row.pending_since) {
            (Some(status), Some(count), Some(since)) => Some(PendingChange {
                status: parse_enum(&status)?,
                count: u8::try_from(count)
                    .map_err(|_| StoreError::Backend(format!("invalid pending count {count}")))?,
                since: since.to_jiff(),
            }),
            _ => None,
        };
        Ok(Self {
            ip: row.ip.addr(),
            rbl_id: RblId::from_uuid(row.rbl_id),
            state: PairState {
                status: parse_enum(&row.status)?,
                since: from_opt_ts(row.since),
                pending,
                consecutive_errors: to_u32(row.consecutive_errors)?,
            },
            severity: row.severity.map(severity_from_rank).transpose()?,
            last_checked_at: from_opt_ts(row.last_checked_at),
            last_success_at: from_opt_ts(row.last_success_at),
            last_answer: row.last_answer.map(from_json).transpose()?,
            last_error: row.last_error.map(from_json).transpose()?,
            last_scan_id: row.last_scan_id.map(ScanRunId::from_uuid),
        })
    }
}

fn into_states(rows: Vec<ListingRow>) -> Result<Vec<ListingState>, StoreError> {
    rows.into_iter().map(ListingState::try_from).collect()
}

/// Upserts full listing rows, skipping rows of RBLs that do not exist. Returns the number of
/// input rows written; of several rows for one pair the last one wins.
pub(crate) async fn upsert_states(
    conn: &mut PgConnection,
    states: Vec<ListingState>,
) -> Result<u64, StoreError> {
    if states.is_empty() {
        return Ok(0);
    }
    let existing = lock_existing_rbls(conn, states.iter().map(|row| row.rbl_id)).await?;
    let mut written = 0;
    let mut latest: HashMap<(IpAddr, RblId), ListingState> = HashMap::new();
    for row in states {
        if existing.contains(&row.rbl_id) {
            written += 1;
            latest.insert((row.ip, row.rbl_id), row);
        }
    }
    if latest.is_empty() {
        return Ok(0);
    }

    let len = latest.len();
    let mut ips = Vec::with_capacity(len);
    let mut rbl_ids = Vec::with_capacity(len);
    let mut statuses = Vec::with_capacity(len);
    let mut since = Vec::with_capacity(len);
    let mut pending_statuses = Vec::with_capacity(len);
    let mut pending_counts = Vec::with_capacity(len);
    let mut pending_since = Vec::with_capacity(len);
    let mut errors = Vec::with_capacity(len);
    let mut severities = Vec::with_capacity(len);
    let mut checked = Vec::with_capacity(len);
    let mut succeeded = Vec::with_capacity(len);
    let mut answers = Vec::with_capacity(len);
    let mut last_errors = Vec::with_capacity(len);
    let mut scans = Vec::with_capacity(len);
    for row in latest.into_values() {
        ips.push(net(row.ip));
        rbl_ids.push(row.rbl_id.as_uuid());
        statuses.push(row.state.status.as_str().to_owned());
        since.push(opt_ts(row.state.since));
        pending_statuses.push(row.state.pending.map(|p| p.status.as_str().to_owned()));
        pending_counts.push(row.state.pending.map(|p| i16::from(p.count)));
        pending_since.push(row.state.pending.map(|p| ts(p.since)));
        errors.push(i64::from(row.state.consecutive_errors));
        severities.push(row.severity.map(severity_rank));
        checked.push(opt_ts(row.last_checked_at));
        succeeded.push(opt_ts(row.last_success_at));
        answers.push(row.last_answer.as_ref().map(to_json).transpose()?);
        last_errors.push(row.last_error.as_ref().map(to_json).transpose()?);
        scans.push(row.last_scan_id.map(|id| id.as_uuid()));
    }
    // Nullable columns are bound as arrays with NULL elements; the macros only type-check
    // arrays of non-null elements, hence the explicit casts.
    sqlx::query!(
        "INSERT INTO listing_state (ip, rbl_id, status, since, pending_status, pending_count,
                                    pending_since, consecutive_errors, severity, last_checked_at,
                                    last_success_at, last_answer, last_error, last_scan_id)
         SELECT * FROM UNNEST($1::inet[], $2::uuid[], $3::text[], $4::timestamptz[],
                              $5::text[], $6::smallint[], $7::timestamptz[], $8::bigint[],
                              $9::smallint[], $10::timestamptz[], $11::timestamptz[],
                              $12::jsonb[], $13::jsonb[], $14::uuid[])
         ON CONFLICT (ip, rbl_id) DO UPDATE SET
             status = EXCLUDED.status,
             since = EXCLUDED.since,
             pending_status = EXCLUDED.pending_status,
             pending_count = EXCLUDED.pending_count,
             pending_since = EXCLUDED.pending_since,
             consecutive_errors = EXCLUDED.consecutive_errors,
             severity = EXCLUDED.severity,
             last_checked_at = EXCLUDED.last_checked_at,
             last_success_at = EXCLUDED.last_success_at,
             last_answer = EXCLUDED.last_answer,
             last_error = EXCLUDED.last_error,
             last_scan_id = EXCLUDED.last_scan_id",
        &ips,
        &rbl_ids,
        &statuses,
        &since as &[Option<Ts>],
        &pending_statuses as &[Option<String>],
        &pending_counts as &[Option<i16>],
        &pending_since as &[Option<Ts>],
        &errors,
        &severities as &[Option<i16>],
        &checked as &[Option<Ts>],
        &succeeded as &[Option<Ts>],
        &answers as &[Option<serde_json::Value>],
        &last_errors as &[Option<serde_json::Value>],
        &scans as &[Option<Uuid>],
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(written)
}

/// Deletes orphaned rows last checked before `cutoff` (or never checked).
pub(crate) async fn prune_orphans(
    conn: &mut PgConnection,
    cutoff: Timestamp,
) -> Result<u64, StoreError> {
    let result = sqlx::query!(
        "DELETE FROM listing_state AS ls
         WHERE NOT EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip)
           AND (ls.last_checked_at IS NULL OR ls.last_checked_at < $1)",
        ts(cutoff),
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(result.rows_affected())
}

/// The filter of a listing, as query parameters.
struct FilterParams {
    status: Option<&'static str>,
    rbl_id: Option<Uuid>,
    min_severity: Option<i16>,
    target_id: Option<Uuid>,
    ip: Option<IpNet>,
    changed_since: Option<Ts>,
}

impl FilterParams {
    fn new(filter: &ListingFilter) -> Self {
        Self {
            status: filter.status.map(ListingStatus::as_str),
            rbl_id: filter.rbl_id.map(|id| id.as_uuid()),
            min_severity: filter.min_severity.map(severity_rank),
            target_id: filter.target_id.map(|id| id.as_uuid()),
            ip: filter.ip.map(net),
            changed_since: opt_ts(filter.changed_since),
        }
    }
}

impl PgStore {
    async fn list_listings_by_ip(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        let params = FilterParams::new(filter);
        let after: Option<(IpAddr, RblId)> = after(page)?;
        let rows = sqlx::query_as!(
            ListingRow,
            "SELECT ip, rbl_id, status, since, pending_status, pending_count, pending_since,
                    consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
                    last_error, last_scan_id
             FROM listing_state AS ls
             WHERE ($1::text IS NULL OR ls.status = $1)
               AND ($2::uuid IS NULL OR ls.rbl_id = $2)
               AND ($3::smallint IS NULL OR ls.severity >= $3)
               AND ($4::uuid IS NULL
                    OR EXISTS (SELECT FROM targets AS t WHERE t.id = $4 AND t.cidr >>= ls.ip))
               AND ($5::text IS NULL
                    OR EXISTS (SELECT FROM targets AS t
                               WHERE t.enabled AND $5 = ANY (t.labels) AND t.cidr >>= ls.ip))
               AND ($6::inet IS NULL OR ls.ip = $6)
               AND ($7::timestamptz IS NULL OR ls.since >= $7)
               AND ($8::boolean
                    OR EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip))
               AND ($9::inet IS NULL OR (ls.ip, ls.rbl_id) > ($9, $10::uuid))
             ORDER BY ls.ip, ls.rbl_id
             LIMIT $11",
            params.status,
            params.rbl_id,
            params.min_severity,
            params.target_id,
            filter.label.as_deref(),
            params.ip,
            params.changed_since,
            filter.include_orphans,
            after.map(|(ip, _)| net(ip)),
            after.map(|(_, rbl_id)| rbl_id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        paginate(into_states(rows)?, page, |row: &ListingState| {
            (row.ip, row.rbl_id)
        })
    }

    async fn list_listings_recent(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        let params = FilterParams::new(filter);
        // `since` descending with never-changed rows (NULL) last, then address and RBL.
        let after: Option<(Option<Timestamp>, IpAddr, RblId)> = after(page)?;
        let rows = sqlx::query_as!(
            ListingRow,
            "SELECT ip, rbl_id, status, since, pending_status, pending_count, pending_since,
                    consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
                    last_error, last_scan_id
             FROM listing_state AS ls
             WHERE ($1::text IS NULL OR ls.status = $1)
               AND ($2::uuid IS NULL OR ls.rbl_id = $2)
               AND ($3::smallint IS NULL OR ls.severity >= $3)
               AND ($4::uuid IS NULL
                    OR EXISTS (SELECT FROM targets AS t WHERE t.id = $4 AND t.cidr >>= ls.ip))
               AND ($5::text IS NULL
                    OR EXISTS (SELECT FROM targets AS t
                               WHERE t.enabled AND $5 = ANY (t.labels) AND t.cidr >>= ls.ip))
               AND ($6::inet IS NULL OR ls.ip = $6)
               AND ($7::timestamptz IS NULL OR ls.since >= $7)
               AND ($8::boolean
                    OR EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip))
               AND ($10::inet IS NULL OR CASE
                    WHEN $9::timestamptz IS NULL
                        THEN ls.since IS NULL AND (ls.ip, ls.rbl_id) > ($10, $11::uuid)
                    ELSE ls.since < $9
                        OR (ls.since = $9 AND (ls.ip, ls.rbl_id) > ($10, $11::uuid))
                        OR ls.since IS NULL
                    END)
             ORDER BY ls.since DESC NULLS LAST, ls.ip, ls.rbl_id
             LIMIT $12",
            params.status,
            params.rbl_id,
            params.min_severity,
            params.target_id,
            filter.label.as_deref(),
            params.ip,
            params.changed_since,
            filter.include_orphans,
            after.and_then(|(since, _, _)| opt_ts(since)),
            after.map(|(_, ip, _)| net(ip)),
            after.map(|(_, _, rbl_id)| rbl_id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        paginate(into_states(rows)?, page, |row: &ListingState| {
            (row.state.since, row.ip, row.rbl_id)
        })
    }
}

impl StateRepo for PgStore {
    async fn get_listing_state(
        &self,
        ip: IpAddr,
        rbl_id: RblId,
    ) -> Result<Option<ListingState>, StoreError> {
        sqlx::query_as!(
            ListingRow,
            "SELECT ip, rbl_id, status, since, pending_status, pending_count, pending_since,
                    consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
                    last_error, last_scan_id
             FROM listing_state WHERE ip = $1 AND rbl_id = $2",
            net(ip),
            rbl_id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(ListingState::try_from)
        .transpose()
    }

    async fn listing_states_for_ip(&self, ip: IpAddr) -> Result<Vec<ListingState>, StoreError> {
        let rows = sqlx::query_as!(
            ListingRow,
            "SELECT ip, rbl_id, status, since, pending_status, pending_count, pending_since,
                    consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
                    last_error, last_scan_id
             FROM listing_state WHERE ip = $1
             ORDER BY rbl_id",
            net(ip),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        into_states(rows)
    }

    async fn listing_states_for_ips(
        &self,
        ips: &[IpAddr],
    ) -> Result<Vec<ListingState>, StoreError> {
        if ips.is_empty() {
            return Ok(Vec::new());
        }
        let ips: Vec<IpNet> = ips.iter().copied().map(net).collect();
        let rows = sqlx::query_as!(
            ListingRow,
            "SELECT ip, rbl_id, status, since, pending_status, pending_count, pending_since,
                    consecutive_errors, severity, last_checked_at, last_success_at, last_answer,
                    last_error, last_scan_id
             FROM listing_state WHERE ip = ANY ($1)
             ORDER BY ip, rbl_id",
            &ips,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        into_states(rows)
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
        // One snapshot for both queries, so the numbers agree with each other.
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(db)?;
        let totals = sqlx::query!(
            r#"SELECT count(DISTINCT ls.ip) AS "tracked!",
                      count(DISTINCT ls.ip) FILTER (WHERE ls.status = 'listed') AS "listed!"
               FROM listing_state AS ls
               WHERE EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip)"#,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let groups = sqlx::query!(
            r#"SELECT ls.rbl_id, ls.severity, count(*) AS "count!"
               FROM listing_state AS ls
               WHERE ls.status = 'listed'
                 AND EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip)
               GROUP BY ls.rbl_id, ls.severity
               ORDER BY ls.rbl_id, ls.severity NULLS FIRST"#,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let mut by_rbl = Vec::with_capacity(groups.len());
        for group in groups {
            by_rbl.push(ListingCount {
                rbl_id: RblId::from_uuid(group.rbl_id),
                severity: group.severity.map(severity_from_rank).transpose()?,
                count: to_u64(group.count)?,
            });
        }
        Ok(ListingStats {
            tracked_ips: to_u64(totals.tracked)?,
            listed_ips: to_u64(totals.listed)?,
            listed_pairs: by_rbl.iter().map(|group| group.count).sum(),
            by_rbl,
        })
    }

    async fn listed_count(&self, rbl_id: RblId) -> Result<u64, StoreError> {
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!"
               FROM listing_state AS ls
               WHERE ls.rbl_id = $1 AND ls.status = 'listed'
                 AND EXISTS (SELECT FROM targets AS t WHERE t.enabled AND t.cidr >>= ls.ip)"#,
            rbl_id.as_uuid(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        to_u64(count)
    }

    async fn prune_orphaned_states(&self, checked_before: Timestamp) -> Result<u64, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(db)?;
        prune_orphans(&mut conn, checked_before).await
    }
}
