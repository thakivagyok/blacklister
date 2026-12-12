//! API keys and the audit log.

use std::collections::BTreeSet;

use blacklister_core::{
    domain::{ApiKeyId, AuditId},
    storage::{
        ApiKey, ApiKeyPatch, AuditEntry, AuditFilter, AuditRepo, KeyRepo, NewApiKey, NewAuditEntry,
        Page, PageRequest, Scope, StoreError,
    },
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    PgStore,
    convert::{
        Ts, after, db, fetch_limit, from_opt_ts, from_ts, is_unique_violation, opt_ts, paginate,
        parse_enum, ts,
    },
};

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

struct KeyRow {
    id: Uuid,
    key_id: String,
    hash: Vec<u8>,
    pepper_id: String,
    scopes: Vec<String>,
    name: String,
    expires_at: Option<Ts>,
    revoked_at: Option<Ts>,
    last_used_at: Option<Ts>,
    created_at: Ts,
}

impl TryFrom<KeyRow> for ApiKey {
    type Error = StoreError;

    fn try_from(row: KeyRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: ApiKeyId::from_uuid(row.id),
            key_id: row.key_id,
            hash: row.hash,
            pepper_id: row.pepper_id,
            scopes: row
                .scopes
                .iter()
                .map(|scope| parse_enum(scope))
                .collect::<Result<_, _>>()?,
            name: row.name,
            expires_at: from_opt_ts(row.expires_at),
            revoked_at: from_opt_ts(row.revoked_at),
            last_used_at: from_opt_ts(row.last_used_at),
            created_at: from_ts(row.created_at),
        })
    }
}

fn scope_names(scopes: &BTreeSet<Scope>) -> Vec<String> {
    scopes
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect()
}

impl KeyRepo for PgStore {
    async fn create_api_key(&self, new: NewApiKey, now: Timestamp) -> Result<ApiKey, StoreError> {
        sqlx::query_as!(
            KeyRow,
            "INSERT INTO api_keys (id, key_id, hash, pepper_id, scopes, name, expires_at,
                                   created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                       last_used_at, created_at",
            ApiKeyId::generate().as_uuid(),
            new.key_id,
            new.hash,
            new.pepper_id,
            &scope_names(&new.scopes),
            new.name,
            opt_ts(new.expires_at),
            ts(now),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| {
            if is_unique_violation(&error, "api_keys_key_id_key") {
                StoreError::Conflict(format!("API key {} already exists", new.key_id))
            } else {
                db(error)
            }
        })?
        .try_into()
    }

    async fn find_api_key(&self, key_id: &str) -> Result<Option<ApiKey>, StoreError> {
        sqlx::query_as!(
            KeyRow,
            "SELECT id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                    last_used_at, created_at
             FROM api_keys WHERE key_id = $1",
            key_id,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .map(ApiKey::try_from)
        .transpose()
    }

    async fn list_api_keys(&self, page: &PageRequest) -> Result<Page<ApiKey>, StoreError> {
        let after: Option<ApiKeyId> = after(page)?;
        let rows = sqlx::query_as!(
            KeyRow,
            "SELECT id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                    last_used_at, created_at
             FROM api_keys
             WHERE ($1::uuid IS NULL OR id > $1)
             ORDER BY id
             LIMIT $2",
            after.map(|id| id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let keys = rows
            .into_iter()
            .map(ApiKey::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        paginate(keys, page, |key: &ApiKey| key.id)
    }

    async fn get_api_key(&self, id: ApiKeyId) -> Result<ApiKey, StoreError> {
        sqlx::query_as!(
            KeyRow,
            "SELECT id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                    last_used_at, created_at
             FROM api_keys WHERE id = $1",
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("api key", id))?
        .try_into()
    }

    async fn update_api_key(&self, id: ApiKeyId, patch: ApiKeyPatch) -> Result<ApiKey, StoreError> {
        // `$5` says whether the expiry is part of the patch, because `$4 = NULL` also means
        // "remove the expiry".
        let scopes = patch.scopes.as_ref().map(scope_names);
        sqlx::query_as!(
            KeyRow,
            "UPDATE api_keys
             SET name = COALESCE($2, name),
                 scopes = COALESCE($3, scopes),
                 expires_at = CASE WHEN $5 THEN $4 ELSE expires_at END
             WHERE id = $1
             RETURNING id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                       last_used_at, created_at",
            id.as_uuid(),
            patch.name,
            scopes.as_deref(),
            patch.expires_at.and_then(opt_ts),
            patch.expires_at.is_some(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("api key", id))?
        .try_into()
    }

    async fn revoke_api_key(&self, id: ApiKeyId, now: Timestamp) -> Result<ApiKey, StoreError> {
        sqlx::query_as!(
            KeyRow,
            "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, $2)
             WHERE id = $1
             RETURNING id, key_id, hash, pepper_id, scopes, name, expires_at, revoked_at,
                       last_used_at, created_at",
            id.as_uuid(),
            ts(now),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| StoreError::not_found("api key", id))?
        .try_into()
    }

    async fn touch_api_keys(&self, uses: &[(ApiKeyId, Timestamp)]) -> Result<(), StoreError> {
        if uses.is_empty() {
            return Ok(());
        }
        let ids: Vec<Uuid> = uses.iter().map(|(id, _)| id.as_uuid()).collect();
        let times: Vec<Ts> = uses.iter().map(|(_, at)| ts(*at)).collect();
        sqlx::query!(
            "UPDATE api_keys AS k
             SET last_used_at = u.used_at
             FROM (SELECT id, max(used_at) AS used_at
                   FROM UNNEST($1::uuid[], $2::timestamptz[]) AS input (id, used_at)
                   GROUP BY id) AS u
             WHERE k.id = u.id AND (k.last_used_at IS NULL OR k.last_used_at < u.used_at)",
            &ids,
            &times,
        )
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

struct AuditRow {
    id: Uuid,
    actor_key_id: Option<Uuid>,
    action: String,
    resource: String,
    resource_id: Option<String>,
    diff: Option<serde_json::Value>,
    at: Ts,
}

impl From<AuditRow> for AuditEntry {
    fn from(row: AuditRow) -> Self {
        Self {
            id: AuditId::from_uuid(row.id),
            actor_key_id: row.actor_key_id.map(ApiKeyId::from_uuid),
            action: row.action,
            resource: row.resource,
            resource_id: row.resource_id,
            diff: row.diff,
            at: from_ts(row.at),
        }
    }
}

impl AuditRepo for PgStore {
    async fn append_audit(
        &self,
        entry: NewAuditEntry,
        now: Timestamp,
    ) -> Result<AuditEntry, StoreError> {
        sqlx::query_as!(
            AuditRow,
            "INSERT INTO audit_log (id, actor_key_id, action, resource, resource_id, diff, at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING id, actor_key_id, action, resource, resource_id, diff, at",
            AuditId::generate().as_uuid(),
            entry.actor_key_id.map(|id| id.as_uuid()),
            entry.action,
            entry.resource,
            entry.resource_id,
            entry.diff,
            ts(now),
        )
        .fetch_one(&self.pool)
        .await
        .map(AuditEntry::from)
        .map_err(db)
    }

    async fn list_audit(
        &self,
        filter: &AuditFilter,
        page: &PageRequest,
    ) -> Result<Page<AuditEntry>, StoreError> {
        let after: Option<(Timestamp, AuditId)> = after(page)?;
        let rows = sqlx::query_as!(
            AuditRow,
            "SELECT id, actor_key_id, action, resource, resource_id, diff, at
             FROM audit_log
             WHERE ($1::uuid IS NULL OR actor_key_id = $1)
               AND ($2::text IS NULL OR resource = $2)
               AND ($3::text IS NULL OR resource_id = $3)
               AND ($4::timestamptz IS NULL OR at >= $4)
               AND ($5::timestamptz IS NULL OR at < $5)
               AND ($6::timestamptz IS NULL OR (at, id) < ($6, $7::uuid))
             ORDER BY at DESC, id DESC
             LIMIT $8",
            filter.actor_key_id.map(|id| id.as_uuid()),
            filter.resource.as_deref(),
            filter.resource_id.as_deref(),
            opt_ts(filter.since),
            opt_ts(filter.until),
            after.map(|(at, _)| ts(at)),
            after.map(|(_, id)| id.as_uuid()),
            fetch_limit(page),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let entries = rows.into_iter().map(AuditEntry::from).collect();
        paginate(entries, page, |entry: &AuditEntry| (entry.at, entry.id))
    }
}
