//! `/api/v1/audit-log`: the admin audit trail (admin scope).

use axum::extract::{OriginalUri, State};
use blacklister_core::{
    domain::{ApiKeyId, AuditId},
    ports::Deps,
    storage::{AuditEntry, AuditFilter, AuditRepo},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{
    auth::{Auth, RequireAdmin},
    error::{ApiError, FieldError, Problem},
    extract::ApiQuery,
    pagination::{PageBody, PageParams, Paginated},
    state::AppState,
};

/// The audit log routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(list_audit_log))
}

/// One audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct AuditEntryDto {
    /// Entry id.
    #[schema(value_type = uuid::Uuid)]
    id: AuditId,
    /// Record id of the acting API key; `null` for the CLI or the legacy key.
    #[schema(value_type = Option<uuid::Uuid>)]
    actor_key_id: Option<ApiKeyId>,
    /// What was done, such as `target.create` or `api_key.revoke`.
    #[schema(example = "target.create")]
    action: String,
    /// Kind of resource, such as `target`.
    resource: String,
    /// Id of the resource.
    resource_id: Option<String>,
    /// Before/after detail (never contains secrets).
    #[schema(value_type = Option<Object>)]
    diff: Option<serde_json::Value>,
    /// When.
    #[schema(value_type = String, format = DateTime)]
    at: Timestamp,
}

impl From<AuditEntry> for AuditEntryDto {
    fn from(entry: AuditEntry) -> Self {
        Self {
            id: entry.id,
            actor_key_id: entry.actor_key_id,
            action: entry.action,
            resource: entry.resource,
            resource_id: entry.resource_id,
            diff: entry.diff,
            at: entry.at,
        }
    }
}

/// Filters of the audit log.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct AuditQuery {
    /// Entries of this API key (record id).
    #[param(value_type = Option<uuid::Uuid>)]
    actor_key_id: Option<ApiKeyId>,
    /// Entries about this kind of resource, such as `target`.
    resource: Option<String>,
    /// Entries about this resource id.
    resource_id: Option<String>,
    /// Entries at or after this time (RFC 3339).
    #[param(value_type = Option<String>, format = DateTime)]
    since: Option<Timestamp>,
    /// Entries before this time (RFC 3339).
    #[param(value_type = Option<String>, format = DateTime)]
    until: Option<Timestamp>,
}

/// Lists audit log entries, newest first.
#[utoipa::path(
    get,
    path = "/api/v1/audit-log",
    tag = "audit",
    params(AuditQuery, PageParams),
    security(("bearer" = ["admin"]), ("api_key" = ["admin"])),
    responses(
        (status = 200, description = "One page of entries, newest first", body = PageBody<AuditEntryDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`since` is after `until`", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_audit_log<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireAdmin>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<AuditQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<AuditEntryDto>, ApiError> {
    if let (Some(since), Some(until)) = (query.since, query.until)
        && since > until
    {
        return Err(ApiError::invalid_field(FieldError::parameter(
            "since",
            "must not be after `until`",
        )));
    }
    let filter = AuditFilter {
        actor_key_id: query.actor_key_id,
        resource: query.resource,
        resource_id: query.resource_id,
        since: query.since,
        until: query.until,
    };
    let page = state
        .store()
        .list_audit(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(AuditEntryDto::from), uri))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::api::tests::TestApp;

    async fn seed(app: &TestApp) -> String {
        let target = app
            .post("/api/v1/targets")
            .token(&app.admin)
            .json(&json!({ "cidr": "198.41.0.4" }))
            .send()
            .await
            .json();
        let id = target["id"].as_str().unwrap().to_owned();
        app.delete(&format!("/api/v1/targets/{id}"))
            .token(&app.admin)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        app.post("/api/v1/api-keys")
            .token(&app.admin)
            .json(&json!({ "name": "x", "scopes": ["read"] }))
            .send()
            .await
            .assert_status(StatusCode::CREATED);
        id
    }

    #[tokio::test]
    async fn lists_newest_first_with_filters() {
        let app = TestApp::new().await;
        let target_id = seed(&app).await;
        let all = app.get("/api/v1/audit-log").token(&app.admin).send().await;
        all.assert_status(StatusCode::OK);
        let actions: Vec<_> = all.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["action"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            actions,
            ["api_key.create", "target.delete", "target.create"]
        );

        let targets = app
            .get(&format!(
                "/api/v1/audit-log?resource=target&resource_id={target_id}"
            ))
            .token(&app.admin)
            .send()
            .await
            .json();
        assert_eq!(targets["items"].as_array().unwrap().len(), 2);
        assert!(targets["items"][0]["actor_key_id"].is_string());

        let paged = app
            .get("/api/v1/audit-log?limit=1")
            .token(&app.admin)
            .send()
            .await;
        assert!(paged.header("link").unwrap().contains("rel=\"next\""));
    }

    #[tokio::test]
    async fn rejects_inverted_range_and_non_admins() {
        let app = TestApp::new().await;
        let problem = app
            .get("/api/v1/audit-log?since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z")
            .token(&app.admin)
            .send()
            .await
            .problem("validation-failed");
        assert_eq!(problem["errors"][0]["parameter"], "since");
        app.get("/api/v1/audit-log")
            .token(&app.write)
            .send()
            .await
            .problem("forbidden");
        app.get("/api/v1/audit-log?since=yesterday")
            .token(&app.admin)
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
}
