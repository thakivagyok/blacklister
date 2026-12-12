//! Scan runs, the scan write path and events.

use blacklister_core::{
    domain::{Event, EventBody, EventType, ScanCounters, ScanRunId, ScanStatus, ScanTrigger},
    storage::{
        BatchOutcome, EventFilter, EventRepo, FinalizeRun, LeaseEpoch, NewScanRun, Page,
        PageRequest, ScanFilter, ScanRepo, ScanRun, StoreError, WriteBatch,
    },
};
use jiff::Timestamp;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    PgStore,
    catalog::update_rbl_health,
    convert::{
        Ts, after, db, enum_name, epoch_from, epoch_value, fence, fetch_limit, from_json,
        from_opt_ts, from_ts, is_unique_violation, net, opt_ts, paginate, parse_enum, to_i64,
        to_json, to_u64, ts,
    },
    outbox::insert_notifications,
    state::upsert_states,
};

/// How often `start_run` retries when the run that blocked it finished in the meantime.
const START_ATTEMPTS: usize = 3;

struct RunRow {
    id: Uuid,
    trigger: String,
    status: String,
    notify: bool,
    requested_by: Option<String>,
    scope: serde_json::Value,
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

impl TryFrom<RunRow> for ScanRun {
    type Error = StoreError;

    fn try_from(row: RunRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: ScanRunId::from_uuid(row.id),
            trigger: parse_enum(&row.trigger)?,
            status: parse_enum(&row.status)?,
            notify: row.notify,
            requested_by: row.requested_by,
            scope: from_json(row.scope)?,
            lease_epoch: epoch_from(row.lease_epoch)?,
            started_at: from_ts(row.started_at),
            finished_at: from_opt_ts(row.finished_at),
            counters: ScanCounters {
                ips_total: to_u64(row.ips_total)?,
                checks_total: to_u64(row.checks_total)?,
                checks_done: to_u64(row.checks_done)?,
                listed: to_u64(row.listed)?,
                not_listed: to_u64(row.not_listed)?,
                errors: to_u64(row.errors)?,
                skipped: to_u64(row.skipped)?,
                transitions: to_u64(row.transitions)?,
            },
            error: row.error,
        })
    }
}

fn into_runs(rows: Vec<RunRow>) -> Result<Vec<ScanRun>, StoreError> {
    rows.into_iter().map(ScanRun::try_from).collect()
}

/// Counters as `bigint` column values, in declaration order.
struct CounterValues([i64; 8]);

impl CounterValues {
    fn new(counters: &ScanCounters) -> Result<Self, StoreError> {
        Ok(Self([
            to_i64(counters.ips_total)?,
            to_i64(counters.checks_total)?,
            to_i64(counters.checks_done)?,
            to_i64(counters.listed)?,
            to_i64(counters.not_listed)?,
            to_i64(counters.errors)?,
            to_i64(counters.skipped)?,
            to_i64(counters.transitions)?,
        ]))
    }
}

/// Locks a run and returns it, or [`StoreError::Conflict`] if it is not running.
async fn lock_running_run(conn: &mut PgConnection, id: ScanRunId) -> Result<(), StoreError> {
    let status = sqlx::query_scalar!(
        "SELECT status FROM scan_runs WHERE id = $1 FOR UPDATE",
        id.as_uuid(),
    )
    .fetch_optional(conn)
    .await
    .map_err(db)?
    .ok_or_else(|| StoreError::not_found("scan run", id))?;
    if status == ScanStatus::Running.as_str() {
        Ok(())
    } else {
        Err(StoreError::Conflict(format!("scan {id} is not running")))
    }
}

/// The `from_state` and `to_state` columns of an event.
fn transition_columns(body: &EventBody) -> (Option<String>, Option<String>) {
    match body {
        EventBody::ListingListed(change)
        | EventBody::ListingCleared(change)
        | EventBody::ListingChanged(change) => (
            Some(change.from.as_str().to_owned()),
            Some(change.to.as_str().to_owned()),
        ),
        EventBody::RblHealthChanged(change) => (
            Some(change.from.as_str().to_owned()),
            Some(change.to.as_str().to_owned()),
        ),
        EventBody::ScanFailed(_) => (None, None),
    }
}

/// Inserts events, skipping those whose id already exists (in the table or earlier in the
/// input). Returns the number inserted.
pub(crate) async fn insert_events(
    conn: &mut PgConnection,
    events: &[Event],
) -> Result<u64, StoreError> {
    if events.is_empty() {
        return Ok(0);
    }
    let len = events.len();
    let mut ids = Vec::with_capacity(len);
    let mut times = Vec::with_capacity(len);
    let mut kinds = Vec::with_capacity(len);
    let mut ips = Vec::with_capacity(len);
    let mut rbl_ids = Vec::with_capacity(len);
    let mut scan_ids = Vec::with_capacity(len);
    let mut sources = Vec::with_capacity(len);
    let mut from_states = Vec::with_capacity(len);
    let mut to_states = Vec::with_capacity(len);
    let mut bodies = Vec::with_capacity(len);
    for event in events {
        let (from, to) = transition_columns(&event.body);
        ids.push(event.id().as_uuid());
        times.push(ts(event.occurred_at()));
        kinds.push(event.kind().as_str().to_owned());
        ips.push(event.ip().map(net));
        rbl_ids.push(event.rbl_id().map(|id| id.as_uuid()));
        scan_ids.push(event.scan_id.map(|id| id.as_uuid()));
        sources.push(enum_name(&event.source)?);
        from_states.push(from);
        to_states.push(to);
        bodies.push(to_json(event)?);
    }
    let result = sqlx::query!(
        "INSERT INTO events (id, occurred_at, type, ip, rbl_id, scan_id, source, from_state,
                             to_state, body)
         SELECT id, occurred_at, type, ip, rbl_id, scan_id, source, from_state, to_state, body
         FROM UNNEST($1::uuid[], $2::timestamptz[], $3::text[], $4::inet[], $5::uuid[],
                     $6::uuid[], $7::text[], $8::text[], $9::text[], $10::jsonb[])
              WITH ORDINALITY
              AS input (id, occurred_at, type, ip, rbl_id, scan_id, source, from_state,
                        to_state, body, ord)
         ORDER BY ord
         ON CONFLICT (id) DO NOTHING",
        &ids,
        &times,
        &kinds,
        &ips as &[Option<ipnet::IpNet>],
        &rbl_ids as &[Option<Uuid>],
        &scan_ids as &[Option<Uuid>],
        &sources,
        &from_states as &[Option<String>],
        &to_states as &[Option<String>],
        &bodies,
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(result.rows_affected())
}

fn into_events(bodies: Vec<serde_json::Value>) -> Result<Vec<Event>, StoreError> {
    bodies.into_iter().map(from_json).collect()
}

impl PgStore {
    /// One attempt of [`ScanRepo::start_run`]: `Ok(None)` if the insert hit the single-running
    /// index but the blocking run finished before it could be named.
    async fn try_start_run(
        &self,
        epoch: LeaseEpoch,
        new: &NewScanRun,
        now: Timestamp,
    ) -> Result<Option<ScanRun>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        let inserted = sqlx::query_as!(
            RunRow,
            "INSERT INTO scan_runs (id, trigger, status, notify, requested_by, scope, lease_epoch,
                                    started_at, ips_total, checks_total, checks_done, listed,
                                    not_listed, errors, skipped, transitions)
             VALUES ($1, $2, 'running', $3, $4, $5, $6, $7, 0, 0, 0, 0, 0, 0, 0, 0)
             RETURNING id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                       finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                       errors, skipped, transitions, error",
            ScanRunId::generate().as_uuid(),
            new.trigger.as_str(),
            new.notify,
            new.requested_by.as_deref(),
            to_json(&new.scope)?,
            epoch_value(epoch)?,
            ts(now),
        )
        .fetch_one(&mut *tx)
        .await;
        match inserted {
            Ok(row) => {
                tx.commit().await.map_err(db)?;
                row.try_into().map(Some)
            }
            Err(error) if is_unique_violation(&error, "scan_runs_one_running") => {
                tx.rollback().await.map_err(db)?;
                let running =
                    sqlx::query_scalar!("SELECT id FROM scan_runs WHERE status = 'running'")
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(db)?;
                match running {
                    Some(id) => Err(StoreError::AlreadyRunning {
                        run_id: ScanRunId::from_uuid(id),
                    }),
                    None => Ok(None),
                }
            }
            Err(error) => Err(db(error)),
        }
    }
}

impl ScanRepo for PgStore {
    async fn start_run(
        &self,
        epoch: LeaseEpoch,
        new: NewScanRun,
        now: Timestamp,
    ) -> Result<ScanRun, StoreError> {
        // The partial unique index `scan_runs_one_running` decides; there is no
        // check-then-insert window.
        for _ in 0..START_ATTEMPTS {
            if let Some(run) = self.try_start_run(epoch, &new, now).await? {
                return Ok(run);
            }
        }
        Err(StoreError::Conflict(
            "another scan kept starting concurrently".to_owned(),
        ))
    }

    async fn update_progress(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        counters: ScanCounters,
    ) -> Result<(), StoreError> {
        let values = CounterValues::new(&counters)?.0;
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        lock_running_run(&mut tx, id).await?;
        sqlx::query!(
            "UPDATE scan_runs
             SET ips_total = $2, checks_total = $3, checks_done = $4, listed = $5,
                 not_listed = $6, errors = $7, skipped = $8, transitions = $9
             WHERE id = $1",
            id.as_uuid(),
            values[0],
            values[1],
            values[2],
            values[3],
            values[4],
            values[5],
            values[6],
            values[7],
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
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        let outcome = BatchOutcome {
            states_written: upsert_states(&mut tx, batch.states).await?,
            events_written: insert_events(&mut tx, &batch.events).await?,
            notifications_enqueued: insert_notifications(&mut tx, batch.notifications).await?,
        };
        for update in &batch.rbl_health {
            // Updates of RBLs that no longer exist are skipped.
            update_rbl_health(&mut tx, update).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(outcome)
    }

    async fn events_for_scan(&self, id: ScanRunId) -> Result<Vec<Event>, StoreError> {
        let bodies = sqlx::query_scalar!(
            "SELECT body FROM events WHERE scan_id = $1 ORDER BY occurred_at, id",
            id.as_uuid(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        into_events(bodies)
    }

    async fn finalize_run(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        finalize: FinalizeRun,
    ) -> Result<ScanRun, StoreError> {
        let values = CounterValues::new(&finalize.counters)?.0;
        let mut tx = self.pool.begin().await.map_err(db)?;
        fence(&mut tx, epoch).await?;
        lock_running_run(&mut tx, id).await?;
        if !finalize.status.is_terminal() {
            return Err(StoreError::Conflict(format!(
                "`{}` is not a terminal scan status",
                finalize.status.as_str()
            )));
        }
        let row = sqlx::query_as!(
            RunRow,
            "UPDATE scan_runs
             SET status = $2, ips_total = $3, checks_total = $4, checks_done = $5, listed = $6,
                 not_listed = $7, errors = $8, skipped = $9, transitions = $10, error = $11,
                 finished_at = $12
             WHERE id = $1
             RETURNING id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                       finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                       errors, skipped, transitions, error",
            id.as_uuid(),
            finalize.status.as_str(),
            values[0],
            values[1],
            values[2],
            values[3],
            values[4],
            values[5],
            values[6],
            values[7],
            finalize.error.as_deref(),
            ts(finalize.finished_at),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        insert_events(&mut tx, &finalize.events).await?;
        insert_notifications(&mut tx, finalize.notifications).await?;
        tx.commit().await.map_err(db)?;
        row.try_into()
    }

    async fn list_runs(
        &self,
        filter: &ScanFilter,
        page: &PageRequest,
    ) -> Result<Page<ScanRun>, StoreError> {
        let after: Option<(Timestamp, ScanRunId)> = after(page)?;
        let rows = sqlx::query_as!(
            RunRow,
            "SELECT id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                    finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                    errors, skipped, transitions, error
             FROM scan_runs
             WHERE ($1::text IS NULL OR status = $1)
               AND ($2::text IS NULL OR trigger = $2)
               AND ($3::timestamptz IS NULL OR (started_at, id) < ($3, $4::uuid))
             ORDER BY started_at DESC, id DESC
             LIMIT $5",
            filter.status.map(ScanStatus::as_str),
            filter.trigger.map(ScanTrigger::as_str),
            after.map(|(at, _)| ts(at)),
            after.map(|(_, id)| id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        paginate(into_runs(rows)?, page, |run: &ScanRun| {
            (run.started_at, run.id)
        })
    }

    async fn get_run(&self, id: ScanRunId) -> Result<ScanRun, StoreError> {
        sqlx::query_as!(
            RunRow,
            "SELECT id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                    finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                    errors, skipped, transitions, error
             FROM scan_runs WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("scan run", id))?
        .try_into()
    }

    async fn running_runs(&self) -> Result<Vec<ScanRun>, StoreError> {
        let rows = sqlx::query_as!(
            RunRow,
            "SELECT id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                    finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                    errors, skipped, transitions, error
             FROM scan_runs WHERE status = 'running'
             ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        into_runs(rows)
    }

    async fn last_completed_run(&self) -> Result<Option<ScanRun>, StoreError> {
        sqlx::query_as!(
            RunRow,
            "SELECT id, trigger, status, notify, requested_by, scope, lease_epoch, started_at,
                    finished_at, ips_total, checks_total, checks_done, listed, not_listed,
                    errors, skipped, transitions, error
             FROM scan_runs WHERE status = 'completed'
             ORDER BY started_at DESC, id DESC
             LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(ScanRun::try_from)
        .transpose()
    }
}

impl EventRepo for PgStore {
    async fn list_events(
        &self,
        filter: &EventFilter,
        page: &PageRequest,
    ) -> Result<Page<Event>, StoreError> {
        let after: Option<(Timestamp, Uuid)> = after(page)?;
        let bodies = sqlx::query_scalar!(
            "SELECT body FROM events
             WHERE ($1::text IS NULL OR type = $1)
               AND ($2::inet IS NULL OR ip = $2)
               AND ($3::uuid IS NULL OR rbl_id = $3)
               AND ($4::uuid IS NULL OR scan_id = $4)
               AND ($5::timestamptz IS NULL OR occurred_at >= $5)
               AND ($6::timestamptz IS NULL OR occurred_at < $6)
               AND ($7::timestamptz IS NULL OR (occurred_at, id) < ($7, $8::uuid))
             ORDER BY occurred_at DESC, id DESC
             LIMIT $9",
            filter.kind.map(EventType::as_str),
            filter.ip.map(net),
            filter.rbl_id.map(|id| id.as_uuid()),
            filter.scan_id.map(|id| id.as_uuid()),
            opt_ts(filter.since),
            opt_ts(filter.until),
            after.map(|(at, _)| ts(at)),
            after.map(|(_, id)| id),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        paginate(into_events(bodies)?, page, |event: &Event| {
            (event.occurred_at(), event.id().as_uuid())
        })
    }
}
