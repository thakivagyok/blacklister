//! Targets, the RBL catalog, channels, API keys and the audit log.

use std::{
    net::IpAddr,
    num::{NonZeroU8, NonZeroU32},
};

use blacklister_core::{
    domain::{
        ApiKeyId, AuditId, ChannelId, Cidr, ProbeKind, RblDefinition, RblHealthStatus, RblId,
        RblZone, TargetId,
    },
    storage::{
        ApiKey, ApiKeyPatch, AuditEntry, AuditFilter, AuditRepo, Channel, ChannelPatch,
        ChannelRepo, ImportOutcome, KeyRepo, NewApiKey, NewAuditEntry, NewChannel, NewRbl,
        NewTarget, Page, PageRequest, ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblRepo,
        RblUpdate, SecretEnvelope, StoreError, Target, TargetFilter, TargetPatch, TargetRepo,
    },
};
use jiff::Timestamp;
use sqlx::SqliteConnection;

use crate::{
    SqliteStore,
    codec::{
        Ts, after, cidr_range, corrupt, db, enum_text, fetch_limit, from_json, from_json_opt,
        from_ts_opt, int, into_page, ip_key_opt, is_unique_violation, parse, parse_enum, parse_opt,
        to_json, ts_opt, uint,
    },
};

// ---------------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------------

struct TargetRow {
    id: String,
    cidr: String,
    labels: String,
    description: Option<String>,
    enabled: bool,
    created_at: Ts,
    updated_at: Ts,
}

impl TryFrom<TargetRow> for Target {
    type Error = StoreError;

    fn try_from(row: TargetRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            cidr: parse(&row.cidr)?,
            labels: from_json(&row.labels)?,
            description: row.description,
            enabled: row.enabled,
            created_at: row.created_at.into(),
            updated_at: row.updated_at.into(),
        })
    }
}

/// `SELECT` of full target rows; the arguments continue the statement after `FROM targets`.
macro_rules! select_targets {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            TargetRow,
            r#"SELECT id, cidr, labels, description, enabled AS "enabled: bool",
                      created_at AS "created_at: Ts", updated_at AS "updated_at: Ts"
               FROM targets "# + $($rest)*
        )
    };
}

fn target_conflict(cidr: Cidr) -> StoreError {
    StoreError::Conflict(format!("target {cidr} already exists"))
}

/// Inserts a target unless its block exists. Returns whether it was inserted.
async fn insert_target(conn: &mut SqliteConnection, target: &Target) -> Result<bool, StoreError> {
    let id = target.id.to_string();
    let cidr = target.cidr.to_string();
    let (family, net_start, net_end) = cidr_range(target.cidr);
    let labels = to_json(&target.labels)?;
    let (created_at, updated_at) = (Ts(target.created_at), Ts(target.updated_at));
    let inserted = sqlx::query!(
        "INSERT INTO targets
             (id, cidr, family, net_start, net_end, labels, description, enabled,
              created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT (cidr) DO NOTHING",
        id,
        cidr,
        family,
        net_start,
        net_end,
        labels,
        target.description,
        target.enabled,
        created_at,
        updated_at,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(inserted.rows_affected() == 1)
}

fn build_target(new: NewTarget, now: Timestamp) -> Target {
    Target {
        id: TargetId::generate(),
        cidr: new.cidr,
        labels: new.labels,
        description: new.description,
        enabled: new.enabled,
        created_at: now,
        updated_at: now,
    }
}

async fn fetch_target(
    conn: &mut SqliteConnection,
    id: TargetId,
) -> Result<Option<Target>, StoreError> {
    let key = id.to_string();
    select_targets!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(Target::try_from)
        .transpose()
}

impl TargetRepo for SqliteStore {
    async fn list_targets(
        &self,
        filter: &TargetFilter,
        page: &PageRequest,
    ) -> Result<Page<Target>, StoreError> {
        let after = after::<TargetId>(page)?.map(|id| id.to_string());
        let (family, ip) = ip_key_opt(filter.contains_ip);
        let needle = filter.q.as_deref().map(str::to_lowercase);
        let limit = fetch_limit(page);
        let rows = select_targets!(
            "WHERE (?1 IS NULL OR EXISTS (SELECT 1 FROM json_each(targets.labels) WHERE value = ?1))
               AND (?2 IS NULL OR enabled = ?2)
               AND (?3 IS NULL OR (family = ?3 AND net_start <= ?4 AND net_end >= ?4))
               AND (?5 IS NULL
                    OR instr(lower(cidr), ?5) > 0
                    OR instr(lower(coalesce(description, '')), ?5) > 0
                    OR EXISTS (SELECT 1 FROM json_each(targets.labels)
                               WHERE instr(lower(value), ?5) > 0))
               AND (?6 IS NULL OR id > ?6)
             ORDER BY id
             LIMIT ?7",
            filter.label,
            filter.enabled,
            family,
            ip,
            needle,
            after,
            limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        let targets = rows
            .into_iter()
            .map(Target::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        into_page(targets, page, |target| target.id)
    }

    async fn get_target(&self, id: TargetId) -> Result<Target, StoreError> {
        let mut conn = self.reader.acquire().await.map_err(db)?;
        fetch_target(&mut conn, id)
            .await?
            .ok_or_else(|| StoreError::not_found("target", id))
    }

    async fn create_target(&self, new: NewTarget, now: Timestamp) -> Result<Target, StoreError> {
        let target = build_target(new, now);
        let mut tx = self.write().await?;
        if !insert_target(&mut tx, &target).await? {
            return Err(target_conflict(target.cidr));
        }
        tx.commit().await.map_err(db)?;
        Ok(target)
    }

    async fn update_target(
        &self,
        id: TargetId,
        patch: TargetPatch,
        now: Timestamp,
    ) -> Result<Target, StoreError> {
        let mut tx = self.write().await?;
        let mut target = fetch_target(&mut tx, id)
            .await?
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

        let key = id.to_string();
        let cidr = target.cidr.to_string();
        let (family, net_start, net_end) = cidr_range(target.cidr);
        let labels = to_json(&target.labels)?;
        let updated_at = Ts(now);
        let result = sqlx::query!(
            "UPDATE targets
             SET cidr = ?2, family = ?3, net_start = ?4, net_end = ?5, labels = ?6,
                 description = ?7, enabled = ?8, updated_at = ?9
             WHERE id = ?1",
            key,
            cidr,
            family,
            net_start,
            net_end,
            labels,
            target.description,
            target.enabled,
            updated_at,
        )
        .execute(&mut *tx)
        .await;
        match result {
            Err(error) if is_unique_violation(&error) => Err(target_conflict(target.cidr)),
            Err(error) => Err(db(error)),
            Ok(_) => {
                tx.commit().await.map_err(db)?;
                Ok(target)
            }
        }
    }

    async fn delete_target(&self, id: TargetId) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = self.write().await?;
        let deleted = sqlx::query!("DELETE FROM targets WHERE id = ?1", key)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if deleted.rows_affected() == 0 {
            return Err(StoreError::not_found("target", id));
        }
        tx.commit().await.map_err(db)
    }

    async fn import_targets(
        &self,
        targets: Vec<NewTarget>,
        now: Timestamp,
    ) -> Result<ImportOutcome, StoreError> {
        let mut tx = self.write().await?;
        let mut outcome = ImportOutcome::default();
        for new in targets {
            if insert_target(&mut tx, &build_target(new, now)).await? {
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
        let only = only
            .map(|ids| to_json(&ids.iter().map(ToString::to_string).collect::<Vec<_>>()))
            .transpose()?;
        let rows = sqlx::query_scalar!(
            "SELECT cidr FROM targets
             WHERE enabled = 1 AND (?1 IS NULL OR id IN (SELECT value FROM json_each(?1)))
             ORDER BY id",
            only
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        rows.iter().map(|cidr| parse(cidr)).collect()
    }

    async fn targets_covering(&self, ip: IpAddr) -> Result<Vec<Target>, StoreError> {
        let (family, ip) = ip_key_opt(Some(ip));
        select_targets!(
            "WHERE enabled = 1 AND family = ?1 AND net_start <= ?2 AND net_end >= ?2
             ORDER BY id",
            family,
            ip
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(Target::try_from)
        .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// RBLs
// ---------------------------------------------------------------------------------------------

struct RblRow {
    id: String,
    zone: String,
    name: String,
    families: String,
    listed_codes: String,
    error_codes: String,
    ignored_codes: String,
    fetch_txt: bool,
    confirm_listed: i64,
    confirm_cleared: i64,
    max_qps: i64,
    max_concurrency: i64,
    health_overrides: String,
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
        let definition = RblDefinition {
            zone: parse(&row.zone)?,
            name: row.name,
            families: from_json(&row.families)?,
            listed_codes: from_json(&row.listed_codes)?,
            error_codes: from_json(&row.error_codes)?,
            ignored_codes: from_json(&row.ignored_codes)?,
            fetch_txt: row.fetch_txt,
            confirm_listed: NonZeroU8::new(uint(row.confirm_listed)?)
                .ok_or_else(|| corrupt("confirm_listed = 0"))?,
            confirm_cleared: NonZeroU8::new(uint(row.confirm_cleared)?)
                .ok_or_else(|| corrupt("confirm_cleared = 0"))?,
            max_qps: NonZeroU32::new(uint(row.max_qps)?).ok_or_else(|| corrupt("max_qps = 0"))?,
            max_concurrency: NonZeroU32::new(uint(row.max_concurrency)?)
                .ok_or_else(|| corrupt("max_concurrency = 0"))?,
            health_overrides: from_json(&row.health_overrides)?,
        };
        Ok(Self {
            id: parse(&row.id)?,
            definition,
            enabled: row.enabled,
            source: parse_enum(&row.source)?,
            health: parse_enum(&row.health)?,
            health_reason: row.health_reason,
            health_checked_at: from_ts_opt(row.health_checked_at),
            created_at: row.created_at.into(),
            updated_at: row.updated_at.into(),
        })
    }
}

/// `SELECT` of full RBL rows; the arguments continue the statement after `FROM rbls`.
macro_rules! select_rbls {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            RblRow,
            r#"SELECT id, zone, name, families, listed_codes, error_codes, ignored_codes,
                      fetch_txt AS "fetch_txt: bool", confirm_listed, confirm_cleared, max_qps,
                      max_concurrency, health_overrides, enabled AS "enabled: bool", source,
                      health, health_reason, health_checked_at AS "health_checked_at: Ts",
                      created_at AS "created_at: Ts", updated_at AS "updated_at: Ts"
               FROM rbls "# + $($rest)*
        )
    };
}

/// The definition columns of an RBL.
struct DefinitionColumns {
    zone: String,
    name: String,
    families: String,
    listed_codes: String,
    error_codes: String,
    ignored_codes: String,
    fetch_txt: bool,
    confirm_listed: i64,
    confirm_cleared: i64,
    max_qps: i64,
    max_concurrency: i64,
    health_overrides: String,
}

impl DefinitionColumns {
    fn new(definition: &RblDefinition) -> Result<Self, StoreError> {
        Ok(Self {
            zone: definition.zone.to_string(),
            name: definition.name.clone(),
            families: to_json(&definition.families)?,
            listed_codes: to_json(&definition.listed_codes)?,
            error_codes: to_json(&definition.error_codes)?,
            ignored_codes: to_json(&definition.ignored_codes)?,
            fetch_txt: definition.fetch_txt,
            confirm_listed: i64::from(definition.confirm_listed.get()),
            confirm_cleared: i64::from(definition.confirm_cleared.get()),
            max_qps: i64::from(definition.max_qps.get()),
            max_concurrency: i64::from(definition.max_concurrency.get()),
            health_overrides: to_json(&definition.health_overrides)?,
        })
    }
}

fn build_rbl(new: NewRbl, now: Timestamp) -> Rbl {
    Rbl {
        id: RblId::generate(),
        definition: new.definition,
        enabled: new.enabled,
        source: new.source,
        health: RblHealthStatus::Unknown,
        health_reason: None,
        health_checked_at: None,
        created_at: now,
        updated_at: now,
    }
}

fn zone_conflict(zone: &RblZone) -> StoreError {
    StoreError::Conflict(format!("RBL zone {zone} already exists"))
}

/// Inserts an RBL unless its zone exists. Returns whether it was inserted.
async fn insert_rbl(conn: &mut SqliteConnection, rbl: &Rbl) -> Result<bool, StoreError> {
    let columns = DefinitionColumns::new(&rbl.definition)?;
    let id = rbl.id.to_string();
    let source = enum_text(&rbl.source)?;
    let health = rbl.health.as_str();
    let health_checked_at = ts_opt(rbl.health_checked_at);
    let (created_at, updated_at) = (Ts(rbl.created_at), Ts(rbl.updated_at));
    let inserted = sqlx::query!(
        "INSERT INTO rbls
             (id, zone, name, families, listed_codes, error_codes, ignored_codes, fetch_txt,
              confirm_listed, confirm_cleared, max_qps, max_concurrency, health_overrides,
              enabled, source, health, health_reason, health_checked_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                 ?18, ?19, ?20)
         ON CONFLICT (zone) DO NOTHING",
        id,
        columns.zone,
        columns.name,
        columns.families,
        columns.listed_codes,
        columns.error_codes,
        columns.ignored_codes,
        columns.fetch_txt,
        columns.confirm_listed,
        columns.confirm_cleared,
        columns.max_qps,
        columns.max_concurrency,
        columns.health_overrides,
        rbl.enabled,
        source,
        health,
        rbl.health_reason,
        health_checked_at,
        created_at,
        updated_at,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(inserted.rows_affected() == 1)
}

async fn fetch_rbl(conn: &mut SqliteConnection, id: RblId) -> Result<Option<Rbl>, StoreError> {
    let key = id.to_string();
    select_rbls!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(Rbl::try_from)
        .transpose()
}

/// Sets the health of an RBL. Returns the previous health, or `None` if the RBL does not
/// exist.
pub(crate) async fn write_rbl_health(
    conn: &mut SqliteConnection,
    update: &RblHealthUpdate,
) -> Result<Option<RblHealthStatus>, StoreError> {
    let id = update.rbl_id.to_string();
    let status = update.status.as_str();
    let checked_at = Ts(update.checked_at);
    let previous = sqlx::query_scalar!("SELECT health FROM rbls WHERE id = ?1", id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    let Some(previous) = previous else {
        return Ok(None);
    };
    sqlx::query!(
        "UPDATE rbls SET health = ?2, health_reason = ?3, health_checked_at = ?4 WHERE id = ?1",
        id,
        status,
        update.reason,
        checked_at,
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    parse_enum(&previous).map(Some)
}

struct ProbeRow {
    seq: i64,
    rbl_id: String,
    kind: String,
    address: String,
    outcome: String,
    passed: bool,
    detail: Option<String>,
    duration_ms: i64,
    at: Ts,
}

impl ProbeRow {
    fn into_record(self) -> Result<(i64, ProbeRecord), StoreError> {
        let kind: ProbeKind = parse_enum(&self.kind)?;
        Ok((
            self.seq,
            ProbeRecord {
                rbl_id: parse(&self.rbl_id)?,
                probe: blacklister_core::domain::Probe {
                    kind,
                    ip: parse(&self.address)?,
                },
                outcome: from_json(&self.outcome)?,
                passed: self.passed,
                detail: self.detail,
                duration_ms: uint(self.duration_ms)?,
                at: self.at.into(),
            },
        ))
    }
}

impl RblRepo for SqliteStore {
    async fn list_rbls(&self, filter: &RblFilter) -> Result<Vec<Rbl>, StoreError> {
        let source = filter.source.as_ref().map(enum_text).transpose()?;
        select_rbls!(
            "WHERE (?1 IS NULL OR enabled = ?1) AND (?2 IS NULL OR source = ?2) ORDER BY zone",
            filter.enabled,
            source
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(Rbl::try_from)
        .collect()
    }

    async fn get_rbl(&self, id: RblId) -> Result<Rbl, StoreError> {
        let mut conn = self.reader.acquire().await.map_err(db)?;
        fetch_rbl(&mut conn, id)
            .await?
            .ok_or_else(|| StoreError::not_found("rbl", id))
    }

    async fn get_rbl_by_zone(&self, zone: &RblZone) -> Result<Option<Rbl>, StoreError> {
        let zone = zone.to_string();
        select_rbls!("WHERE zone = ?1", zone)
            .fetch_optional(&self.reader)
            .await
            .map_err(db)?
            .map(Rbl::try_from)
            .transpose()
    }

    async fn create_rbl(&self, new: NewRbl, now: Timestamp) -> Result<Rbl, StoreError> {
        let rbl = build_rbl(new, now);
        let mut tx = self.write().await?;
        if !insert_rbl(&mut tx, &rbl).await? {
            return Err(zone_conflict(&rbl.definition.zone));
        }
        tx.commit().await.map_err(db)?;
        Ok(rbl)
    }

    async fn update_rbl(
        &self,
        id: RblId,
        update: RblUpdate,
        now: Timestamp,
    ) -> Result<Rbl, StoreError> {
        let mut tx = self.write().await?;
        let mut rbl = fetch_rbl(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("rbl", id))?;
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

        let columns = DefinitionColumns::new(&rbl.definition)?;
        let key = id.to_string();
        let health = rbl.health.as_str();
        let health_checked_at = ts_opt(rbl.health_checked_at);
        let updated_at = Ts(now);
        let result = sqlx::query!(
            "UPDATE rbls
             SET zone = ?2, name = ?3, families = ?4, listed_codes = ?5, error_codes = ?6,
                 ignored_codes = ?7, fetch_txt = ?8, confirm_listed = ?9, confirm_cleared = ?10,
                 max_qps = ?11, max_concurrency = ?12, health_overrides = ?13, enabled = ?14,
                 health = ?15, health_reason = ?16, health_checked_at = ?17, updated_at = ?18
             WHERE id = ?1",
            key,
            columns.zone,
            columns.name,
            columns.families,
            columns.listed_codes,
            columns.error_codes,
            columns.ignored_codes,
            columns.fetch_txt,
            columns.confirm_listed,
            columns.confirm_cleared,
            columns.max_qps,
            columns.max_concurrency,
            columns.health_overrides,
            rbl.enabled,
            health,
            rbl.health_reason,
            health_checked_at,
            updated_at,
        )
        .execute(&mut *tx)
        .await;
        match result {
            Err(error) if is_unique_violation(&error) => Err(zone_conflict(&rbl.definition.zone)),
            Err(error) => Err(db(error)),
            Ok(_) => {
                tx.commit().await.map_err(db)?;
                Ok(rbl)
            }
        }
    }

    async fn delete_rbl(&self, id: RblId) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = self.write().await?;
        // Listing rows and probes go with it (`ON DELETE CASCADE`); events keep their snapshot.
        let deleted = sqlx::query!("DELETE FROM rbls WHERE id = ?1", key)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if deleted.rows_affected() == 0 {
            return Err(StoreError::not_found("rbl", id));
        }
        tx.commit().await.map_err(db)
    }

    async fn seed_rbls(&self, entries: Vec<NewRbl>, now: Timestamp) -> Result<u64, StoreError> {
        let mut tx = self.write().await?;
        let mut inserted = 0;
        for new in entries {
            inserted += u64::from(insert_rbl(&mut tx, &build_rbl(new, now)).await?);
        }
        tx.commit().await.map_err(db)?;
        Ok(inserted)
    }

    async fn set_rbl_health(&self, update: RblHealthUpdate) -> Result<RblHealthStatus, StoreError> {
        let mut tx = self.write().await?;
        let previous = write_rbl_health(&mut tx, &update)
            .await?
            .ok_or_else(|| StoreError::not_found("rbl", update.rbl_id))?;
        tx.commit().await.map_err(db)?;
        Ok(previous)
    }

    async fn record_probes(&self, probes: Vec<ProbeRecord>) -> Result<(), StoreError> {
        let mut tx = self.write().await?;
        for probe in probes {
            let rbl_id = probe.rbl_id.to_string();
            let kind = enum_text(&probe.probe.kind)?;
            let address = probe.probe.ip.to_string();
            let outcome = to_json(&probe.outcome)?;
            let duration_ms = int(probe.duration_ms)?;
            let at = Ts(probe.at);
            // Probes of unknown RBLs are skipped.
            sqlx::query!(
                "INSERT INTO rbl_probes (rbl_id, kind, address, outcome, passed, detail,
                                         duration_ms, at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
                 WHERE EXISTS (SELECT 1 FROM rbls WHERE id = ?1)",
                rbl_id,
                kind,
                address,
                outcome,
                probe.passed,
                probe.detail,
                duration_ms,
                at,
            )
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }

    async fn list_probes(
        &self,
        rbl_id: RblId,
        page: &PageRequest,
    ) -> Result<Page<ProbeRecord>, StoreError> {
        let key = rbl_id.to_string();
        let (after_at, after_seq) = after::<(Timestamp, i64)>(page)?.unzip();
        let after_at = ts_opt(after_at);
        let limit = fetch_limit(page);
        let rows = sqlx::query_as!(
            ProbeRow,
            r#"SELECT seq, rbl_id, kind, address, outcome, passed AS "passed: bool", detail,
                      duration_ms, at AS "at: Ts"
               FROM rbl_probes
               WHERE rbl_id = ?1 AND (?2 IS NULL OR (at, seq) < (?2, ?3))
               ORDER BY at DESC, seq DESC
               LIMIT ?4"#,
            key,
            after_at,
            after_seq,
            limit,
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?;
        let records = rows
            .into_iter()
            .map(ProbeRow::into_record)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(into_page(records, page, |(seq, record)| (record.at, *seq))?.map(|(_, record)| record))
    }
}

// ---------------------------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------------------------

struct ChannelRow {
    id: String,
    name: String,
    config: String,
    secret: Option<Vec<u8>>,
    filter: String,
    digest: bool,
    enabled: bool,
    created_at: Ts,
    updated_at: Ts,
}

impl TryFrom<ChannelRow> for Channel {
    type Error = StoreError;

    fn try_from(row: ChannelRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            name: row.name,
            config: from_json(&row.config)?,
            secret: row.secret.map(SecretEnvelope::new),
            filter: from_json(&row.filter)?,
            digest: row.digest,
            enabled: row.enabled,
            created_at: row.created_at.into(),
            updated_at: row.updated_at.into(),
        })
    }
}

/// `SELECT` of full channel rows; the arguments continue the statement after `FROM channels`.
macro_rules! select_channels {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            ChannelRow,
            r#"SELECT id, name, config, secret, filter, digest AS "digest: bool",
                      enabled AS "enabled: bool", created_at AS "created_at: Ts",
                      updated_at AS "updated_at: Ts"
               FROM channels "# + $($rest)*
        )
    };
}

async fn fetch_channel(
    conn: &mut SqliteConnection,
    id: ChannelId,
) -> Result<Option<Channel>, StoreError> {
    let key = id.to_string();
    select_channels!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(Channel::try_from)
        .transpose()
}

impl ChannelRepo for SqliteStore {
    async fn list_channels(&self, enabled: Option<bool>) -> Result<Vec<Channel>, StoreError> {
        select_channels!("WHERE ?1 IS NULL OR enabled = ?1 ORDER BY id", enabled)
            .fetch_all(&self.reader)
            .await
            .map_err(db)?
            .into_iter()
            .map(Channel::try_from)
            .collect()
    }

    async fn get_channel(&self, id: ChannelId) -> Result<Channel, StoreError> {
        let mut conn = self.reader.acquire().await.map_err(db)?;
        fetch_channel(&mut conn, id)
            .await?
            .ok_or_else(|| StoreError::not_found("channel", id))
    }

    async fn create_channel(&self, new: NewChannel, now: Timestamp) -> Result<Channel, StoreError> {
        let channel = Channel {
            id: new.id,
            name: new.name,
            config: new.config,
            secret: new.secret,
            filter: new.filter,
            digest: new.digest,
            enabled: new.enabled,
            created_at: now,
            updated_at: now,
        };
        let id = channel.id.to_string();
        let kind = enum_text(&channel.config.kind())?;
        let config = to_json(&channel.config)?;
        let secret = channel.secret.as_ref().map(SecretEnvelope::as_bytes);
        let filter = to_json(&channel.filter)?;
        let created_at = Ts(now);
        let mut tx = self.write().await?;
        let inserted = sqlx::query!(
            "INSERT INTO channels
                 (id, name, kind, config, secret, filter, digest, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT (id) DO NOTHING",
            id,
            channel.name,
            kind,
            config,
            secret,
            filter,
            channel.digest,
            channel.enabled,
            created_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Conflict(format!(
                "channel {} already exists",
                channel.id
            )));
        }
        tx.commit().await.map_err(db)?;
        Ok(channel)
    }

    async fn update_channel(
        &self,
        id: ChannelId,
        patch: ChannelPatch,
        now: Timestamp,
    ) -> Result<Channel, StoreError> {
        let mut tx = self.write().await?;
        let mut channel = fetch_channel(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("channel", id))?;
        if let Some(config) = &patch.config
            && config.kind() != channel.config.kind()
        {
            return Err(StoreError::Conflict(
                "the kind of a channel cannot change".to_owned(),
            ));
        }
        if let Some(name) = patch.name {
            channel.name = name;
        }
        if let Some(config) = patch.config {
            channel.config = config;
        }
        if let Some(secret) = patch.secret {
            channel.secret = secret;
        }
        if let Some(filter) = patch.filter {
            channel.filter = filter;
        }
        if let Some(digest) = patch.digest {
            channel.digest = digest;
        }
        if let Some(enabled) = patch.enabled {
            channel.enabled = enabled;
        }
        channel.updated_at = now;

        let key = id.to_string();
        let config = to_json(&channel.config)?;
        let secret = channel.secret.as_ref().map(SecretEnvelope::as_bytes);
        let filter = to_json(&channel.filter)?;
        let updated_at = Ts(now);
        sqlx::query!(
            "UPDATE channels
             SET name = ?2, config = ?3, secret = ?4, filter = ?5, digest = ?6, enabled = ?7,
                 updated_at = ?8
             WHERE id = ?1",
            key,
            channel.name,
            config,
            secret,
            filter,
            channel.digest,
            channel.enabled,
            updated_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(channel)
    }

    async fn delete_channel(&self, id: ChannelId) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = self.write().await?;
        // Notifications and their attempts go with it (`ON DELETE CASCADE`).
        let deleted = sqlx::query!("DELETE FROM channels WHERE id = ?1", key)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if deleted.rows_affected() == 0 {
            return Err(StoreError::not_found("channel", id));
        }
        tx.commit().await.map_err(db)
    }
}

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

struct ApiKeyRow {
    id: String,
    key_id: String,
    hash: Vec<u8>,
    pepper_id: String,
    scopes: String,
    name: String,
    expires_at: Option<Ts>,
    revoked_at: Option<Ts>,
    last_used_at: Option<Ts>,
    created_at: Ts,
}

impl TryFrom<ApiKeyRow> for ApiKey {
    type Error = StoreError;

    fn try_from(row: ApiKeyRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            key_id: row.key_id,
            hash: row.hash,
            pepper_id: row.pepper_id,
            scopes: from_json(&row.scopes)?,
            name: row.name,
            expires_at: from_ts_opt(row.expires_at),
            revoked_at: from_ts_opt(row.revoked_at),
            last_used_at: from_ts_opt(row.last_used_at),
            created_at: row.created_at.into(),
        })
    }
}

/// `SELECT` of full API key rows; the arguments continue the statement after `FROM api_keys`.
macro_rules! select_api_keys {
    ($($rest:tt)*) => {
        sqlx::query_as!(
            ApiKeyRow,
            r#"SELECT id, key_id, hash, pepper_id, scopes, name,
                      expires_at AS "expires_at: Ts", revoked_at AS "revoked_at: Ts",
                      last_used_at AS "last_used_at: Ts", created_at AS "created_at: Ts"
               FROM api_keys "# + $($rest)*
        )
    };
}

async fn fetch_api_key(
    conn: &mut SqliteConnection,
    id: ApiKeyId,
) -> Result<Option<ApiKey>, StoreError> {
    let key = id.to_string();
    select_api_keys!("WHERE id = ?1", key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(ApiKey::try_from)
        .transpose()
}

impl KeyRepo for SqliteStore {
    async fn create_api_key(&self, new: NewApiKey, now: Timestamp) -> Result<ApiKey, StoreError> {
        let key = ApiKey {
            id: ApiKeyId::generate(),
            key_id: new.key_id,
            hash: new.hash,
            pepper_id: new.pepper_id,
            scopes: new.scopes,
            name: new.name,
            expires_at: new.expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        };
        let id = key.id.to_string();
        let scopes = to_json(&key.scopes)?;
        let expires_at = ts_opt(key.expires_at);
        let created_at = Ts(now);
        let mut tx = self.write().await?;
        let inserted = sqlx::query!(
            "INSERT INTO api_keys (id, key_id, hash, pepper_id, scopes, name, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (key_id) DO NOTHING",
            id,
            key.key_id,
            key.hash,
            key.pepper_id,
            scopes,
            key.name,
            expires_at,
            created_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Conflict(format!(
                "API key {} already exists",
                key.key_id
            )));
        }
        tx.commit().await.map_err(db)?;
        Ok(key)
    }

    async fn find_api_key(&self, key_id: &str) -> Result<Option<ApiKey>, StoreError> {
        select_api_keys!("WHERE key_id = ?1", key_id)
            .fetch_optional(&self.reader)
            .await
            .map_err(db)?
            .map(ApiKey::try_from)
            .transpose()
    }

    async fn list_api_keys(&self, page: &PageRequest) -> Result<Page<ApiKey>, StoreError> {
        let after = after::<ApiKeyId>(page)?.map(|id| id.to_string());
        let limit = fetch_limit(page);
        let keys = select_api_keys!(
            "WHERE ?1 IS NULL OR id > ?1 ORDER BY id LIMIT ?2",
            after,
            limit
        )
        .fetch_all(&self.reader)
        .await
        .map_err(db)?
        .into_iter()
        .map(ApiKey::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        into_page(keys, page, |key| key.id)
    }

    async fn get_api_key(&self, id: ApiKeyId) -> Result<ApiKey, StoreError> {
        let mut conn = self.reader.acquire().await.map_err(db)?;
        fetch_api_key(&mut conn, id)
            .await?
            .ok_or_else(|| StoreError::not_found("api key", id))
    }

    async fn update_api_key(&self, id: ApiKeyId, patch: ApiKeyPatch) -> Result<ApiKey, StoreError> {
        let mut tx = self.write().await?;
        let mut key = fetch_api_key(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("api key", id))?;
        if let Some(name) = patch.name {
            key.name = name;
        }
        if let Some(scopes) = patch.scopes {
            key.scopes = scopes;
        }
        if let Some(expires_at) = patch.expires_at {
            key.expires_at = expires_at;
        }
        let row_id = id.to_string();
        let scopes = to_json(&key.scopes)?;
        let expires_at = ts_opt(key.expires_at);
        sqlx::query!(
            "UPDATE api_keys SET name = ?2, scopes = ?3, expires_at = ?4 WHERE id = ?1",
            row_id,
            key.name,
            scopes,
            expires_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(key)
    }

    async fn revoke_api_key(&self, id: ApiKeyId, now: Timestamp) -> Result<ApiKey, StoreError> {
        let row_id = id.to_string();
        let now = Ts(now);
        let mut tx = self.write().await?;
        sqlx::query!(
            "UPDATE api_keys SET revoked_at = coalesce(revoked_at, ?2) WHERE id = ?1",
            row_id,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let key = fetch_api_key(&mut tx, id)
            .await?
            .ok_or_else(|| StoreError::not_found("api key", id))?;
        tx.commit().await.map_err(db)?;
        Ok(key)
    }

    async fn touch_api_keys(&self, uses: &[(ApiKeyId, Timestamp)]) -> Result<(), StoreError> {
        let mut tx = self.write().await?;
        for (id, used_at) in uses {
            let row_id = id.to_string();
            let used_at = Ts(*used_at);
            // Only forward; unknown ids match nothing.
            sqlx::query!(
                "UPDATE api_keys SET last_used_at = ?2
                 WHERE id = ?1 AND (last_used_at IS NULL OR last_used_at < ?2)",
                row_id,
                used_at
            )
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }
}

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

struct AuditRow {
    id: String,
    actor_key_id: Option<String>,
    action: String,
    resource: String,
    resource_id: Option<String>,
    diff: Option<String>,
    at: Ts,
}

impl TryFrom<AuditRow> for AuditEntry {
    type Error = StoreError;

    fn try_from(row: AuditRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&row.id)?,
            actor_key_id: parse_opt(row.actor_key_id.as_deref())?,
            action: row.action,
            resource: row.resource,
            resource_id: row.resource_id,
            diff: from_json_opt(row.diff.as_deref())?,
            at: row.at.into(),
        })
    }
}

impl AuditRepo for SqliteStore {
    async fn append_audit(
        &self,
        entry: NewAuditEntry,
        now: Timestamp,
    ) -> Result<AuditEntry, StoreError> {
        let entry = AuditEntry {
            id: AuditId::generate(),
            actor_key_id: entry.actor_key_id,
            action: entry.action,
            resource: entry.resource,
            resource_id: entry.resource_id,
            diff: entry.diff,
            at: now,
        };
        let id = entry.id.to_string();
        let actor = entry.actor_key_id.map(|id| id.to_string());
        let diff = entry.diff.as_ref().map(to_json).transpose()?;
        let at = Ts(now);
        let mut tx = self.write().await?;
        sqlx::query!(
            "INSERT INTO audit_log (id, actor_key_id, action, resource, resource_id, diff, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            id,
            actor,
            entry.action,
            entry.resource,
            entry.resource_id,
            diff,
            at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(entry)
    }

    async fn list_audit(
        &self,
        filter: &AuditFilter,
        page: &PageRequest,
    ) -> Result<Page<AuditEntry>, StoreError> {
        let actor = filter.actor_key_id.map(|id| id.to_string());
        let since = ts_opt(filter.since);
        let until = ts_opt(filter.until);
        let (after_at, after_id) = after::<(Timestamp, AuditId)>(page)?.unzip();
        let after_at = ts_opt(after_at);
        let after_id = after_id.map(|id| id.to_string());
        let limit = fetch_limit(page);
        let entries = sqlx::query_as!(
            AuditRow,
            r#"SELECT id, actor_key_id, action, resource, resource_id, diff, at AS "at: Ts"
               FROM audit_log
               WHERE (?1 IS NULL OR actor_key_id = ?1)
                 AND (?2 IS NULL OR resource = ?2)
                 AND (?3 IS NULL OR resource_id = ?3)
                 AND (?4 IS NULL OR at >= ?4)
                 AND (?5 IS NULL OR at < ?5)
                 AND (?6 IS NULL OR (at, id) < (?6, ?7))
               ORDER BY at DESC, id DESC
               LIMIT ?8"#,
            actor,
            filter.resource,
            filter.resource_id,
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
        .map(AuditEntry::try_from)
        .collect::<Result<Vec<_>, _>>()?;
        into_page(entries, page, |entry| (entry.at, entry.id))
    }
}
