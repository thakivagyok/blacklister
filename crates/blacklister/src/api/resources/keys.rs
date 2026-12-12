//! `/api/v1/api-keys`: API key management (admin scope).
//!
//! The token is returned exactly once, by `POST /api-keys`; storage keeps only
//! `HMAC-SHA256(pepper, secret)`. Deleting a key revokes it (the record stays for the audit
//! trail).

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{OriginalUri, State},
    http::StatusCode,
    response::Response,
};
use blacklister_core::{
    domain::ApiKeyId,
    ports::Deps,
    storage::{ApiKey, ApiKeyPatch, KeyRepo, Scope as DomainScope},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{audit, created};
use crate::{
    api::{
        auth::{Auth, RequireAdmin},
        error::{ApiError, FieldError, Problem},
        extract::{ApiJson, ApiPath, ApiQuery, Patch},
        pagination::{PageBody, PageParams, Paginated},
        schemas::Scope,
        state::AppState,
    },
    crypto::apikey,
};

/// Longest key name.
const MAX_NAME_LEN: usize = 100;

/// The API key routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_api_keys, create_api_key))
        .routes(routes!(get_api_key, update_api_key, delete_api_key))
}

/// An API key (without its secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ApiKeyDto {
    /// Record id.
    #[schema(value_type = uuid::Uuid)]
    pub(crate) id: ApiKeyId,
    /// Public identifier, the part after `blk_` in the token.
    #[schema(example = "Ab3dE6gH")]
    pub(crate) key_id: String,
    /// Display name.
    pub(crate) name: String,
    /// Granted scopes.
    pub(crate) scopes: Vec<Scope>,
    /// Id of the pepper the key's secret was hashed with (`security.active_pepper` when it
    /// was created). The key stops working once that pepper is no longer configured.
    #[schema(example = "p1")]
    pub(crate) pepper_id: String,
    /// Expiry; `null` if the key does not expire.
    #[schema(value_type = Option<String>, format = DateTime)]
    pub(crate) expires_at: Option<Timestamp>,
    /// Revocation time; `null` while the key is valid.
    #[schema(value_type = Option<String>, format = DateTime)]
    pub(crate) revoked_at: Option<Timestamp>,
    /// Last successful authentication (approximate: uses are recorded periodically).
    #[schema(value_type = Option<String>, format = DateTime)]
    pub(crate) last_used_at: Option<Timestamp>,
    /// Creation time.
    #[schema(value_type = String, format = DateTime)]
    pub(crate) created_at: Timestamp,
}

impl From<ApiKey> for ApiKeyDto {
    fn from(key: ApiKey) -> Self {
        Self {
            id: key.id,
            key_id: key.key_id,
            name: key.name,
            scopes: key.scopes.into_iter().map(Scope::from).collect(),
            pepper_id: key.pepper_id,
            expires_at: key.expires_at,
            revoked_at: key.revoked_at,
            last_used_at: key.last_used_at,
            created_at: key.created_at,
        }
    }
}

/// A newly created key with its token.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct CreatedApiKey {
    /// The key.
    #[serde(flatten)]
    key: ApiKeyDto,
    /// The bearer token. Shown only in this response; store it now.
    #[schema(example = "blk_Ab3dE6gH_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG_0aZ9xY")]
    token: String,
}

/// Lists API keys, revoked ones included, oldest first.
#[utoipa::path(
    get,
    path = "/api/v1/api-keys",
    tag = "api-keys",
    params(PageParams),
    security(("bearer" = ["admin"])),
    responses(
        (status = 200, description = "One page of keys", body = PageBody<ApiKeyDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_api_keys<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireAdmin>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<ApiKeyDto>, ApiError> {
    let page = state.store().list_api_keys(&page.to_request()?).await?;
    Ok(Paginated::new(page.map(ApiKeyDto::from), uri))
}

/// A key to create.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateApiKey {
    /// Display name (1 to 100 characters).
    #[schema(example = "monitoring")]
    name: String,
    /// Scopes to grant (at least one).
    scopes: Vec<Scope>,
    /// Optional expiry (must be in the future).
    #[serde(default)]
    #[schema(value_type = Option<String>, format = DateTime)]
    expires_at: Option<Timestamp>,
}

fn validate_name(name: &str, errors: &mut Vec<FieldError>) {
    let length = name.trim().chars().count();
    if length == 0 || length > MAX_NAME_LEN {
        errors.push(FieldError::body(
            "/name",
            format!("1 to {MAX_NAME_LEN} characters, not blank"),
        ));
    }
}

fn validate_scopes(scopes: &[Scope], errors: &mut Vec<FieldError>) -> BTreeSet<DomainScope> {
    if scopes.is_empty() {
        errors.push(FieldError::body("/scopes", "at least one scope"));
    }
    scopes.iter().copied().map(DomainScope::from).collect()
}

fn validate_expiry(expires_at: Option<Timestamp>, now: Timestamp, errors: &mut Vec<FieldError>) {
    if expires_at.is_some_and(|expires| expires <= now) {
        errors.push(FieldError::body("/expires_at", "must be in the future"));
    }
}

/// Creates an API key. The response carries the token, which is never shown again.
#[utoipa::path(
    post,
    path = "/api/v1/api-keys",
    tag = "api-keys",
    request_body = CreateApiKey,
    security(("bearer" = ["admin"])),
    responses(
        (status = 201, description = "Created; the body holds the token", body = CreatedApiKey,
            headers(("Location" = String, description = "URL of the new key"))),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn create_api_key<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiJson(input): ApiJson<CreateApiKey>,
) -> Result<Response, ApiError> {
    let mut errors = Vec::new();
    validate_name(&input.name, &mut errors);
    let scopes = validate_scopes(&input.scopes, &mut errors);
    validate_expiry(input.expires_at, state.now(), &mut errors);
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let generated = apikey::generate(state.secrets().peppers.active(), scopes);
    let new = generated.new_api_key(input.name.trim().to_owned(), input.expires_at);
    let key = ApiKeyDto::from(state.store().create_api_key(new, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "api_key.create",
        "api_key",
        Some(key.id.to_string()),
        serde_json::to_value(&key)
            .ok()
            .map(|after| serde_json::json!({ "after": after })),
    )
    .await;
    let location = format!("/api/v1/api-keys/{}", key.id);
    Ok(created(
        &location,
        CreatedApiKey {
            key,
            token: generated.token.expose().to_owned(),
        },
    ))
}

/// Returns one API key.
#[utoipa::path(
    get,
    path = "/api/v1/api-keys/{id}",
    tag = "api-keys",
    params(("id" = uuid::Uuid, Path, description = "Key record id")),
    security(("bearer" = ["admin"])),
    responses(
        (status = 200, description = "The key", body = ApiKeyDto),
        (status = 404, description = "No such key", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_api_key<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ApiKeyId>,
) -> Result<Json<ApiKeyDto>, ApiError> {
    Ok(Json(state.store().get_api_key(id).await?.into()))
}

/// A partial update; absent fields are unchanged.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateApiKey {
    /// New name.
    name: Option<String>,
    /// New scopes (replaces the set).
    scopes: Option<Vec<Scope>>,
    /// New expiry; `null` removes it.
    #[serde(default)]
    #[schema(value_type = Option<String>, format = DateTime)]
    expires_at: Patch<Timestamp>,
}

/// Renames a key, changes its scopes or its expiry. Revoked keys cannot be changed.
#[utoipa::path(
    patch,
    path = "/api/v1/api-keys/{id}",
    tag = "api-keys",
    params(("id" = uuid::Uuid, Path, description = "Key record id")),
    request_body = UpdateApiKey,
    security(("bearer" = ["admin"])),
    responses(
        (status = 200, description = "The updated key", body = ApiKeyDto),
        (status = 404, description = "No such key", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The key is revoked", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn update_api_key<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ApiKeyId>,
    ApiJson(input): ApiJson<UpdateApiKey>,
) -> Result<Json<ApiKeyDto>, ApiError> {
    let mut errors = Vec::new();
    if let Some(name) = &input.name {
        validate_name(name, &mut errors);
    }
    let scopes = input
        .scopes
        .as_deref()
        .map(|scopes| validate_scopes(scopes, &mut errors));
    validate_expiry(input.expires_at.value().copied(), state.now(), &mut errors);
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let current = state.store().get_api_key(id).await?;
    if current.revoked_at.is_some() {
        return Err(ApiError::Conflict("the key is revoked".to_owned()));
    }
    let before = ApiKeyDto::from(current);
    let patch = ApiKeyPatch {
        name: input.name.map(|name| name.trim().to_owned()),
        scopes,
        expires_at: input.expires_at.into_storage(),
    };
    let after = ApiKeyDto::from(state.store().update_api_key(id, patch).await?);
    audit(
        &state,
        auth.principal(),
        "api_key.update",
        "api_key",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before, "after": after })),
    )
    .await;
    Ok(Json(after))
}

/// Revokes a key. Idempotent; the record is kept.
#[utoipa::path(
    delete,
    path = "/api/v1/api-keys/{id}",
    tag = "api-keys",
    params(("id" = uuid::Uuid, Path, description = "Key record id")),
    security(("bearer" = ["admin"])),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such key", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn delete_api_key<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ApiKeyId>,
) -> Result<StatusCode, ApiError> {
    let before = state.store().get_api_key(id).await?;
    if before.revoked_at.is_none() {
        let after = ApiKeyDto::from(state.store().revoke_api_key(id, state.now()).await?);
        audit(
            &state,
            auth.principal(),
            "api_key.revoke",
            "api_key",
            Some(id.to_string()),
            Some(serde_json::json!({ "before": ApiKeyDto::from(before), "after": after })),
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
