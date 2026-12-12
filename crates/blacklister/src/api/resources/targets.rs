//! `/api/v1/targets`: monitored addresses and networks.

use std::net::IpAddr;

use axum::{
    Json,
    extract::{DefaultBodyLimit, OriginalUri, State},
    http::StatusCode,
    response::Response,
};
use blacklister_core::{
    domain::{Cidr, CidrError, TargetId},
    ports::Deps,
    storage::{NewTarget, Target, TargetFilter, TargetPatch, TargetRepo},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{audit, created};
use crate::api::{
    auth::{Auth, RequireRead, RequireWrite},
    error::{ApiError, FieldError, Problem},
    extract::{ApiJson, ApiPath, ApiQuery, Patch},
    pagination::{PageBody, PageParams, Paginated},
    schemas::IpFamily,
    state::{ApiConfig, AppState},
};

/// Most labels per target.
const MAX_LABELS: usize = 32;
/// Longest label.
const MAX_LABEL_LEN: usize = 64;
/// Longest description.
const MAX_DESCRIPTION_LEN: usize = 1024;
/// Most targets per import.
const MAX_IMPORT: usize = 10_000;
/// Most field errors reported for one import.
const MAX_REPORTED_ERRORS: usize = 100;

/// The target routes. The import route accepts larger bodies.
pub(super) fn routes<D: Deps>(config: &ApiConfig) -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_targets, create_target))
        .routes(routes!(get_target, update_target, delete_target))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(import_targets))
                .layer(DefaultBodyLimit::max(config.import_body_limit)),
        )
}

/// A monitored IP address or CIDR block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct TargetDto {
    /// Id.
    #[schema(value_type = uuid::Uuid)]
    id: TargetId,
    /// Canonical block (a single address is `/32` or `/128`).
    #[schema(example = "198.51.100.0/24")]
    cidr: String,
    /// Address family.
    family: IpFamily,
    /// Labels for filtering listings and routing notifications.
    labels: Vec<String>,
    /// Description.
    description: Option<String>,
    /// Disabled targets are not scanned.
    enabled: bool,
    /// Creation time.
    #[schema(value_type = String, format = DateTime)]
    created_at: Timestamp,
    /// Last modification time.
    #[schema(value_type = String, format = DateTime)]
    updated_at: Timestamp,
}

impl From<Target> for TargetDto {
    fn from(target: Target) -> Self {
        Self {
            id: target.id,
            cidr: target.cidr.to_string(),
            family: target.cidr.family().into(),
            labels: target.labels,
            description: target.description,
            enabled: target.enabled,
            created_at: target.created_at,
            updated_at: target.updated_at,
        }
    }
}

/// Filters of `GET /targets`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct TargetQuery {
    /// Only targets carrying this label.
    label: Option<String>,
    /// Only enabled (`true`) or disabled (`false`) targets.
    enabled: Option<bool>,
    /// Only targets whose block contains this address.
    #[param(value_type = Option<String>, example = "198.51.100.7")]
    contains_ip: Option<IpAddr>,
    /// Case-insensitive substring of the block, description or a label.
    q: Option<String>,
}

/// Lists targets.
#[utoipa::path(
    get,
    path = "/api/v1/targets",
    tag = "targets",
    params(TargetQuery, PageParams),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of targets, oldest first", body = PageBody<TargetDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_targets<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<TargetQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<TargetDto>, ApiError> {
    let filter = TargetFilter {
        label: query.label,
        enabled: query.enabled,
        contains_ip: query.contains_ip,
        q: query.q,
    };
    let page = state
        .store()
        .list_targets(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(TargetDto::from), uri))
}

/// A target to create.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateTarget {
    /// An IP address or CIDR block. Host bits are cleared; IPv4-mapped IPv6 becomes IPv4.
    #[schema(example = "198.51.100.0/24")]
    cidr: String,
    /// Labels (letters, digits, `.`, `_`, `:` and `-`; at most 32 of 64 characters).
    #[serde(default)]
    labels: Vec<String>,
    /// Description (at most 1024 characters).
    #[serde(default)]
    description: Option<String>,
    /// Whether the target is scanned (default `true`).
    #[serde(default = "default_true")]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

/// Validates a block: syntax, size cap and (unless allowed) the private-address guard.
fn validate_cidr(config: &ApiConfig, input: &str, pointer: &str) -> Result<Cidr, FieldError> {
    let cidr = Cidr::parse(input).map_err(|error| FieldError::body(pointer, error.to_string()))?;
    cidr.check_size(config.cidr_limits)
        .map_err(|error| FieldError::body(pointer, error.to_string()))?;
    if !config.allow_private_targets {
        cidr.check_global().map_err(|error| match error {
            CidrError::NotGlobal { scope, .. } => FieldError::body(
                pointer,
                format!(
                    "{cidr} overlaps non-global address space ({}); private, loopback, \
                     link-local and reserved targets would leak internal addresses to public \
                     RBLs",
                    serde_json::to_value(scope)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default()
                ),
            ),
            other => FieldError::body(pointer, other.to_string()),
        })?;
    }
    Ok(cidr)
}

fn validate_labels(labels: &[String], pointer: &str, errors: &mut Vec<FieldError>) {
    if labels.len() > MAX_LABELS {
        errors.push(FieldError::body(
            pointer,
            format!("at most {MAX_LABELS} labels are allowed"),
        ));
    }
    for (index, label) in labels.iter().enumerate() {
        let valid = !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'));
        if !valid {
            errors.push(FieldError::body(
                format!("{pointer}/{index}"),
                format!("labels are 1 to {MAX_LABEL_LEN} letters, digits, `.`, `_`, `:` or `-`"),
            ));
        }
    }
}

fn validate_description(description: Option<&str>, pointer: &str, errors: &mut Vec<FieldError>) {
    if description.is_some_and(|d| d.chars().count() > MAX_DESCRIPTION_LEN) {
        errors.push(FieldError::body(
            pointer,
            format!("at most {MAX_DESCRIPTION_LEN} characters"),
        ));
    }
}

impl CreateTarget {
    /// Validates the input; `base` is the JSON Pointer of this object in the request body.
    fn validate(
        self,
        config: &ApiConfig,
        base: &str,
        errors: &mut Vec<FieldError>,
    ) -> Option<NewTarget> {
        let cidr = validate_cidr(config, &self.cidr, &format!("{base}/cidr"))
            .map_err(|error| errors.push(error))
            .ok();
        let before = errors.len();
        validate_labels(&self.labels, &format!("{base}/labels"), errors);
        validate_description(
            self.description.as_deref(),
            &format!("{base}/description"),
            errors,
        );
        let cidr = cidr?;
        (errors.len() == before).then_some(NewTarget {
            cidr,
            labels: self.labels,
            description: self.description,
            enabled: self.enabled,
        })
    }
}

/// Creates a target.
///
/// Private, loopback, link-local and other non-global blocks are rejected (they would leak
/// internal addresses to public RBLs); blocks larger than the configured cap (IPv4 /20,
/// IPv6 /120 by default) too.
#[utoipa::path(
    post,
    path = "/api/v1/targets",
    tag = "targets",
    request_body = CreateTarget,
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 201, description = "Created", body = TargetDto,
            headers(("Location" = String, description = "URL of the new target"))),
        (status = 409, description = "A target with this block exists", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn create_target<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiJson(input): ApiJson<CreateTarget>,
) -> Result<Response, ApiError> {
    let mut errors = Vec::new();
    let new = input.validate(state.config(), "", &mut errors);
    let Some(new) = new.filter(|_| errors.is_empty()) else {
        return Err(ApiError::invalid_fields(errors));
    };
    let target = TargetDto::from(state.store().create_target(new, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "target.create",
        "target",
        Some(target.id.to_string()),
        serde_json::to_value(&target)
            .ok()
            .map(|after| serde_json::json!({ "after": after })),
    )
    .await;
    Ok(created(&format!("/api/v1/targets/{}", target.id), target))
}

/// Returns one target.
#[utoipa::path(
    get,
    path = "/api/v1/targets/{id}",
    tag = "targets",
    params(("id" = uuid::Uuid, Path, description = "Target id")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "The target", body = TargetDto),
        (status = 404, description = "No such target", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_target<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<TargetId>,
) -> Result<Json<TargetDto>, ApiError> {
    Ok(Json(state.store().get_target(id).await?.into()))
}

/// A partial update; absent fields are unchanged.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateTarget {
    /// New block.
    cidr: Option<String>,
    /// New labels (replaces the list).
    labels: Option<Vec<String>>,
    /// New description; `null` clears it.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    description: Patch<String>,
    /// New enabled flag.
    enabled: Option<bool>,
}

/// Updates a target.
#[utoipa::path(
    patch,
    path = "/api/v1/targets/{id}",
    tag = "targets",
    params(("id" = uuid::Uuid, Path, description = "Target id")),
    request_body = UpdateTarget,
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 200, description = "The updated target", body = TargetDto),
        (status = 404, description = "No such target", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another target has this block", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn update_target<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiPath(id): ApiPath<TargetId>,
    ApiJson(input): ApiJson<UpdateTarget>,
) -> Result<Json<TargetDto>, ApiError> {
    let mut errors = Vec::new();
    let cidr = match input.cidr.as_deref() {
        Some(cidr) => validate_cidr(state.config(), cidr, "/cidr")
            .map_err(|error| errors.push(error))
            .ok(),
        None => None,
    };
    if let Some(labels) = &input.labels {
        validate_labels(labels, "/labels", &mut errors);
    }
    validate_description(
        input.description.value().map(String::as_str),
        "/description",
        &mut errors,
    );
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let before = TargetDto::from(state.store().get_target(id).await?);
    let patch = TargetPatch {
        cidr,
        labels: input.labels,
        description: input.description.into_storage(),
        enabled: input.enabled,
    };
    let after = TargetDto::from(state.store().update_target(id, patch, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "target.update",
        "target",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before, "after": after })),
    )
    .await;
    Ok(Json(after))
}

/// Deletes a target. Its listing rows stop counting immediately (unless another enabled
/// target covers them) and are pruned by retention.
#[utoipa::path(
    delete,
    path = "/api/v1/targets/{id}",
    tag = "targets",
    params(("id" = uuid::Uuid, Path, description = "Target id")),
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such target", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn delete_target<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiPath(id): ApiPath<TargetId>,
) -> Result<StatusCode, ApiError> {
    let before = TargetDto::from(state.store().get_target(id).await?);
    state.store().delete_target(id).await?;
    audit(
        &state,
        auth.principal(),
        "target.delete",
        "target",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// A merge-only bulk import.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportTargets {
    /// Targets to create; blocks that already exist are left untouched (at most 10000).
    targets: Vec<CreateTarget>,
}

/// Result of an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ImportResult {
    /// Targets created.
    created: u64,
    /// Targets whose block already existed (including duplicates within the request).
    existing: u64,
}

/// Imports targets (JSON, merge only).
///
/// All entries are validated first; if any is invalid nothing is imported and every error
/// is reported with a JSON Pointer such as `/targets/3/cidr`. The import itself is atomic.
/// The body limit of this route is 10 MiB.
#[utoipa::path(
    post,
    path = "/api/v1/targets/import",
    tag = "targets",
    request_body = ImportTargets,
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 200, description = "Imported", body = ImportResult),
        (status = 413, description = "Body larger than 10 MiB", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid entries", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn import_targets<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiJson(input): ApiJson<ImportTargets>,
) -> Result<Json<ImportResult>, ApiError> {
    if input.targets.len() > MAX_IMPORT {
        return Err(ApiError::invalid_field(FieldError::body(
            "/targets",
            format!("at most {MAX_IMPORT} targets per import"),
        )));
    }
    let mut errors = Vec::new();
    let targets: Vec<NewTarget> = input
        .targets
        .into_iter()
        .enumerate()
        .filter_map(|(index, target)| {
            target.validate(state.config(), &format!("/targets/{index}"), &mut errors)
        })
        .collect();
    if !errors.is_empty() {
        errors.truncate(MAX_REPORTED_ERRORS);
        return Err(ApiError::invalid_fields(errors));
    }
    let outcome = state.store().import_targets(targets, state.now()).await?;
    let result = ImportResult {
        created: outcome.created,
        existing: outcome.existing,
    };
    audit(
        &state,
        auth.principal(),
        "target.import",
        "target",
        None,
        Some(serde_json::json!({ "created": result.created, "existing": result.existing })),
    )
    .await;
    Ok(Json(result))
}

#[cfg(test)]
mod tests;
