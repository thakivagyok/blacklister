//! Targets and the RBL catalog with its probe history.

use std::{collections::HashSet, net::IpAddr};

use blacklister_core::{
    domain::{Cidr, RblHealthStatus, RblId, RblZone, TargetId, canonical_ip},
    storage::{
        ImportOutcome, NewRbl, NewTarget, Page, PageRequest, ProbeRecord, Rbl, RblFilter,
        RblHealthUpdate, RblRepo, RblUpdate, StoreError, Target, TargetFilter, TargetPatch,
        TargetRepo,
    },
};
use ipnet::IpNet;
use jiff::Timestamp;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    PgStore,
    convert::{
        Ts, after, db, enum_name, fetch_limit, from_json, from_opt_ts, from_ts,
        is_unique_violation, net, opt_ts, paginate, parse_enum, to_i64, to_json, to_u64, ts,
    },
};

// ---------------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------------

struct TargetRow {
    id: Uuid,
    cidr: IpNet,
    labels: Vec<String>,
    description: Option<String>,
    enabled: bool,
    created_at: Ts,
    updated_at: Ts,
}

impl From<TargetRow> for Target {
    fn from(row: TargetRow) -> Self {
        Self {
            id: TargetId::from_uuid(row.id),
            cidr: Cidr::from_net(row.cidr),
            labels: row.labels,
            description: row.description,
            enabled: row.enabled,
            created_at: from_ts(row.created_at),
            updated_at: from_ts(row.updated_at),
        }
    }
}

fn duplicate_cidr(cidr: Cidr) -> StoreError {
    StoreError::Conflict(format!("target {cidr} already exists"))
}

/// Maps a unique violation of the target block to [`StoreError::Conflict`].
fn target_write_error(error: sqlx::Error, cidr: Cidr) -> StoreError {
    if is_unique_violation(&error, "targets_cidr_key") {
        duplicate_cidr(cidr)
    } else {
        db(error)
    }
}

/// Inserts a target unless its block exists. Returns whether it was inserted.
async fn insert_target(
    conn: &mut PgConnection,
    new: &NewTarget,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query!(
        "INSERT INTO targets (id, cidr, labels, description, enabled, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $6)
         ON CONFLICT (cidr) DO NOTHING",
        TargetId::generate().as_uuid(),
        new.cidr.as_net(),
        &new.labels,
        new.description.as_deref(),
        new.enabled,
        ts(now),
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(result.rows_affected() > 0)
}

impl TargetRepo for PgStore {
    async fn list_targets(
        &self,
        filter: &TargetFilter,
        page: &PageRequest,
    ) -> Result<Page<Target>, StoreError> {
        let after: Option<Uuid> = after(page)?;
        let rows = sqlx::query_as!(
            TargetRow,
            r#"SELECT id, cidr, labels, description, enabled, created_at, updated_at
               FROM targets
               WHERE ($1::text IS NULL OR $1 = ANY (labels))
                 AND ($2::boolean IS NULL OR enabled = $2)
                 AND ($3::inet IS NULL OR cidr >>= $3)
                 AND ($4::text IS NULL
                      OR strpos(lower(cidr::text), lower($4)) > 0
                      OR strpos(lower(description), lower($4)) > 0
                      OR EXISTS (SELECT FROM unnest(labels) AS label
                                 WHERE strpos(lower(label), lower($4)) > 0))
                 AND ($5::uuid IS NULL OR id > $5)
               ORDER BY id
               LIMIT $6"#,
            filter.label.as_deref(),
            filter.enabled,
            filter.contains_ip.map(|ip| net(canonical_ip(ip))),
            filter.q.as_deref(),
            after,
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let targets = rows.into_iter().map(Target::from).collect();
        paginate(targets, page, |target: &Target| target.id)
    }

    async fn get_target(&self, id: TargetId) -> Result<Target, StoreError> {
        sqlx::query_as!(
            TargetRow,
            "SELECT id, cidr, labels, description, enabled, created_at, updated_at
             FROM targets WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(Target::from)
        .ok_or_else(|| StoreError::not_found("target", id))
    }

    async fn create_target(&self, new: NewTarget, now: Timestamp) -> Result<Target, StoreError> {
        sqlx::query_as!(
            TargetRow,
            "INSERT INTO targets (id, cidr, labels, description, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $6)
             RETURNING id, cidr, labels, description, enabled, created_at, updated_at",
            TargetId::generate().as_uuid(),
            new.cidr.as_net(),
            &new.labels,
            new.description.as_deref(),
            new.enabled,
            ts(now),
        )
        .fetch_one(&self.pool)
        .await
        .map(Target::from)
        .map_err(|error| target_write_error(error, new.cidr))
    }

    async fn update_target(
        &self,
        id: TargetId,
        patch: TargetPatch,
        now: Timestamp,
    ) -> Result<Target, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let mut target: Target = sqlx::query_as!(
            TargetRow,
            "SELECT id, cidr, labels, description, enabled, created_at, updated_at
             FROM targets WHERE id = $1 FOR UPDATE",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .map(Target::from)
        .ok_or_else(|| StoreError::not_found("target", id))?;
        if let Some(cidr) = patch.cidr {
            target.cidr = cidr;
        }
        if let Some(labels) = patch.labels {
            target.labels = labels;
        }
        if let Some(description) = patch.description {
            target.description = description;
        }
        if let Some(enabled) = patch.enabled {
            target.enabled = enabled;
        }
        target.updated_at = now;
        sqlx::query!(
            "UPDATE targets
             SET cidr = $2, labels = $3, description = $4, enabled = $5, updated_at = $6
             WHERE id = $1",
            id.as_uuid(),
            target.cidr.as_net(),
            &target.labels,
            target.description.as_deref(),
            target.enabled,
            ts(now),
        )
        .execute(&mut *tx)
        .await
        .map_err(|error| target_write_error(error, target.cidr))?;
        tx.commit().await.map_err(db)?;
        Ok(target)
    }

    async fn delete_target(&self, id: TargetId) -> Result<(), StoreError> {
        let result = sqlx::query!("DELETE FROM targets WHERE id = $1", id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(db)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::not_found("target", id));
        }
        Ok(())
    }

    async fn import_targets(
        &self,
        targets: Vec<NewTarget>,
        now: Timestamp,
    ) -> Result<ImportOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let mut outcome = ImportOutcome::default();
        for new in &targets {
            if insert_target(&mut tx, new, now).await? {
                outcome.created += 1;
            } else {
                outcome.existing += 1;
            }
        }
        tx.commit().await.map_err(db)?;
        Ok(outcome)
    }

    async fn enabled_target_cidrs(
        &self,
        only: Option<&[TargetId]>,
    ) -> Result<Vec<Cidr>, StoreError> {
        let only: Option<Vec<Uuid>> = only.map(|ids| ids.iter().map(TargetId::as_uuid).collect());
        let rows = sqlx::query_scalar!(
            "SELECT cidr FROM targets
             WHERE enabled AND ($1::uuid[] IS NULL OR id = ANY ($1))
             ORDER BY id",
            only.as_deref(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows.into_iter().map(Cidr::from_net).collect())
    }

    async fn targets_covering(&self, ip: IpAddr) -> Result<Vec<Target>, StoreError> {
        let rows = sqlx::query_as!(
            TargetRow,
            "SELECT id, cidr, labels, description, enabled, created_at, updated_at
             FROM targets WHERE enabled AND cidr >>= $1
             ORDER BY id",
            net(canonical_ip(ip)),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows.into_iter().map(Target::from).collect())
    }
}

// ---------------------------------------------------------------------------------------------
// RBLs
// ---------------------------------------------------------------------------------------------

struct RblRow {
    id: Uuid,
    definition: serde_json::Value,
    enabled: bool,
    source: String,
    health: String,
    health_reason: Option<String>,
    health_checked_at: Option<Ts>,
    created_at: Ts,
    updated_at: Ts,
}

impl TryFrom<RblRow> for Rbl {
    type Error = StoreError;

    fn try_from(row: RblRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: RblId::from_uuid(row.id),
            definition: from_json(row.definition)?,
            enabled: row.enabled,
            source: parse_enum(&row.source)?,
            health: parse_enum(&row.health)?,
            health_reason: row.health_reason,
            health_checked_at: from_opt_ts(row.health_checked_at),
            created_at: from_ts(row.created_at),
            updated_at: from_ts(row.updated_at),
        })
    }
}

fn duplicate_zone(zone: &RblZone) -> StoreError {
    StoreError::Conflict(format!("RBL zone {zone} already exists"))
}

/// Maps a unique violation of the zone to [`StoreError::Conflict`].
fn rbl_write_error(error: sqlx::Error, zone: &RblZone) -> StoreError {
    if is_unique_violation(&error, "rbls_zone_key") {
        duplicate_zone(zone)
    } else {
        db(error)
    }
}

/// Of the given RBL ids, the ones that exist. Locks those rows `FOR KEY SHARE` until the end
/// of the transaction, so they cannot be deleted before rows referring to them are inserted
/// (this is the lock a foreign key check takes anyway).
pub(crate) async fn lock_existing_rbls(
    conn: &mut PgConnection,
    ids: impl IntoIterator<Item = RblId>,
) -> Result<HashSet<RblId>, StoreError> {
    let mut ids: Vec<Uuid> = ids.into_iter().map(|id| id.as_uuid()).collect();
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    ids.sort_unstable();
    ids.dedup();
    let rows = sqlx::query_scalar!(
        "SELECT id FROM rbls WHERE id = ANY ($1) ORDER BY id FOR KEY SHARE",
        &ids,
    )
    .fetch_all(conn)
    .await
    .map_err(db)?;
    Ok(rows.into_iter().map(RblId::from_uuid).collect())
}

/// Applies a health update to an existing RBL and returns the previous health, or `None` if
/// the RBL does not exist.
pub(crate) async fn update_rbl_health(
    conn: &mut PgConnection,
    update: &RblHealthUpdate,
) -> Result<Option<RblHealthStatus>, StoreError> {
    let previous = sqlx::query_scalar!(
        r#"UPDATE rbls AS r
           SET health = $2, health_reason = $3, health_checked_at = $4
           FROM (SELECT id, health FROM rbls WHERE id = $1 FOR NO KEY UPDATE) AS old
           WHERE r.id = old.id
           RETURNING old.health AS "previous!""#,
        update.rbl_id.as_uuid(),
        update.status.as_str(),
        update.reason.as_deref(),
        ts(update.checked_at),
    )
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    previous.as_deref().map(parse_enum).transpose()
}

/// Inserts an RBL unless its zone exists. Returns whether it was inserted.
async fn insert_rbl(
    conn: &mut PgConnection,
    new: &NewRbl,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query!(
        "INSERT INTO rbls (id, zone, definition, enabled, source, health, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, 'unknown', $6, $6)
         ON CONFLICT (zone) DO NOTHING",
        RblId::generate().as_uuid(),
        new.definition.zone.as_str(),
        to_json(&new.definition)?,
        new.enabled,
        enum_name(&new.source)?,
        ts(now),
    )
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(result.rows_affected() > 0)
}

impl RblRepo for PgStore {
    async fn list_rbls(&self, filter: &RblFilter) -> Result<Vec<Rbl>, StoreError> {
        let source = filter.source.as_ref().map(enum_name).transpose()?;
        sqlx::query_as!(
            RblRow,
            "SELECT id, definition, enabled, source, health, health_reason, health_checked_at,
                    created_at, updated_at
             FROM rbls
             WHERE ($1::boolean IS NULL OR enabled = $1)
               AND ($2::text IS NULL OR source = $2)
             ORDER BY zone",
            filter.enabled,
            source,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?
        .into_iter()
        .map(Rbl::try_from)
        .collect()
    }

    async fn get_rbl(&self, id: RblId) -> Result<Rbl, StoreError> {
        sqlx::query_as!(
            RblRow,
            "SELECT id, definition, enabled, source, health, health_reason, health_checked_at,
                    created_at, updated_at
             FROM rbls WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("rbl", id))?
        .try_into()
    }

    async fn get_rbl_by_zone(&self, zone: &RblZone) -> Result<Option<Rbl>, StoreError> {
        sqlx::query_as!(
            RblRow,
            "SELECT id, definition, enabled, source, health, health_reason, health_checked_at,
                    created_at, updated_at
             FROM rbls WHERE zone = $1",
            zone.as_str(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(Rbl::try_from)
        .transpose()
    }

    async fn create_rbl(&self, new: NewRbl, now: Timestamp) -> Result<Rbl, StoreError> {
        sqlx::query_as!(
            RblRow,
            "INSERT INTO rbls (id, zone, definition, enabled, source, health, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 'unknown', $6, $6)
             RETURNING id, definition, enabled, source, health, health_reason, health_checked_at,
                       created_at, updated_at",
            RblId::generate().as_uuid(),
            new.definition.zone.as_str(),
            to_json(&new.definition)?,
            new.enabled,
            enum_name(&new.source)?,
            ts(now),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| rbl_write_error(error, &new.definition.zone))?
        .try_into()
    }

    async fn update_rbl(
        &self,
        id: RblId,
        update: RblUpdate,
        now: Timestamp,
    ) -> Result<Rbl, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let mut rbl: Rbl = sqlx::query_as!(
            RblRow,
            "SELECT id, definition, enabled, source, health, health_reason, health_checked_at,
                    created_at, updated_at
             FROM rbls WHERE id = $1 FOR UPDATE",
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("rbl", id))?
        .try_into()?;
        if let Some(definition) = update.definition {
            rbl.definition = definition;
            rbl.health = RblHealthStatus::Unknown;
            rbl.health_reason = None;
            rbl.health_checked_at = None;
        }
        if let Some(enabled) = update.enabled {
            rbl.enabled = enabled;
        }
        rbl.updated_at = now;
        sqlx::query!(
            "UPDATE rbls
             SET zone = $2, definition = $3, enabled = $4, health = $5, health_reason = $6,
                 health_checked_at = $7, updated_at = $8
             WHERE id = $1",
            id.as_uuid(),
            rbl.definition.zone.as_str(),
            to_json(&rbl.definition)?,
            rbl.enabled,
            rbl.health.as_str(),
            rbl.health_reason.as_deref(),
            opt_ts(rbl.health_checked_at),
            ts(now),
        )
        .execute(&mut *tx)
        .await
        .map_err(|error| rbl_write_error(error, &rbl.definition.zone))?;
        tx.commit().await.map_err(db)?;
        Ok(rbl)
    }

    async fn delete_rbl(&self, id: RblId) -> Result<(), StoreError> {
        // Listing rows and probe records go with it (`ON DELETE CASCADE`); events keep their
        // snapshot of the zone.
        let result = sqlx::query!("DELETE FROM rbls WHERE id = $1", id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(db)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::not_found("rbl", id));
        }
        Ok(())
    }

    async fn seed_rbls(&self, entries: Vec<NewRbl>, now: Timestamp) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let mut inserted = 0;
        for new in &entries {
            inserted += u64::from(insert_rbl(&mut tx, new, now).await?);
        }
        tx.commit().await.map_err(db)?;
        Ok(inserted)
    }

    async fn set_rbl_health(&self, update: RblHealthUpdate) -> Result<RblHealthStatus, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(db)?;
        update_rbl_health(&mut conn, &update)
            .await?
            .ok_or_else(|| StoreError::not_found("rbl", update.rbl_id))
    }

    async fn record_probes(&self, probes: Vec<ProbeRecord>) -> Result<(), StoreError> {
        if probes.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        let existing = lock_existing_rbls(&mut tx, probes.iter().map(|probe| probe.rbl_id)).await?;
        let probes: Vec<&ProbeRecord> = probes
            .iter()
            .filter(|probe| existing.contains(&probe.rbl_id))
            .collect();
        let mut rbl_ids = Vec::with_capacity(probes.len());
        let mut kinds = Vec::with_capacity(probes.len());
        let mut ips = Vec::with_capacity(probes.len());
        let mut outcomes = Vec::with_capacity(probes.len());
        let mut passed = Vec::with_capacity(probes.len());
        let mut details = Vec::with_capacity(probes.len());
        let mut durations = Vec::with_capacity(probes.len());
        let mut times = Vec::with_capacity(probes.len());
        for probe in probes {
            rbl_ids.push(probe.rbl_id.as_uuid());
            kinds.push(enum_name(&probe.probe.kind)?);
            ips.push(net(probe.probe.ip));
            outcomes.push(to_json(&probe.outcome)?);
            passed.push(probe.passed);
            details.push(probe.detail.clone());
            durations.push(to_i64(probe.duration_ms)?);
            times.push(ts(probe.at));
        }
        // `WITH ORDINALITY` + `ORDER BY`: identity values follow the input order, which breaks
        // ties between probes recorded at the same instant.
        sqlx::query!(
            "INSERT INTO rbl_probes (rbl_id, kind, ip, outcome, passed, detail, duration_ms, at)
             SELECT rbl_id, kind, ip, outcome, passed, detail, duration_ms, at
             FROM UNNEST($1::uuid[], $2::text[], $3::inet[], $4::jsonb[], $5::boolean[],
                         $6::text[], $7::bigint[], $8::timestamptz[])
                  WITH ORDINALITY
                  AS input (rbl_id, kind, ip, outcome, passed, detail, duration_ms, at, ord)
             ORDER BY ord",
            &rbl_ids,
            &kinds,
            &ips,
            &outcomes,
            &passed,
            &details as &[Option<String>],
            &durations,
            &times,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn list_probes(
        &self,
        rbl_id: RblId,
        page: &PageRequest,
    ) -> Result<Page<ProbeRecord>, StoreError> {
        let after: Option<(Timestamp, i64)> = after(page)?;
        let rows = sqlx::query!(
            "SELECT id, rbl_id, kind, ip, outcome, passed, detail, duration_ms, at
             FROM rbl_probes
             WHERE rbl_id = $1
               AND ($2::timestamptz IS NULL OR (at, id) < ($2, $3::bigint))
             ORDER BY at DESC, id DESC
             LIMIT $4",
            rbl_id.as_uuid(),
            after.map(|(at, _)| ts(at)),
            after.map(|(_, id)| id),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let record = ProbeRecord {
                rbl_id: RblId::from_uuid(row.rbl_id),
                probe: blacklister_core::domain::Probe {
                    kind: parse_enum(&row.kind)?,
                    ip: row.ip.addr(),
                },
                outcome: from_json(row.outcome)?,
                passed: row.passed,
                detail: row.detail,
                duration_ms: to_u64(row.duration_ms)?,
                at: from_ts(row.at),
            };
            items.push((row.id, record));
        }
        let page = paginate(items, page, |(id, record): &(i64, ProbeRecord)| {
            (record.at, *id)
        })?;
        Ok(page.map(|(_, record)| record))
    }
}
