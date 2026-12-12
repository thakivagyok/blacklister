//! `/api/v1/me`: the calling key.

use axum::{Json, extract::State};
use blacklister_core::{domain::ApiKeyId, ports::Deps};
use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{
    auth::{Auth, Identity, RequireChecks},
    schemas::Scope,
    state::AppState,
};

/// The account routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(me))
}

/// The key that authenticated the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct MeDto {
    /// Record id; `null` for the legacy key.
    #[schema(value_type = Option<uuid::Uuid>)]
    id: Option<ApiKeyId>,
    /// Public key id (`legacy` for the legacy key).
    key_id: String,
    /// Display name.
    name: String,
    /// Granted scopes.
    scopes: Vec<Scope>,
    /// Expiry; `null` if the key does not expire.
    #[schema(value_type = Option<String>, format = DateTime)]
    expires_at: Option<Timestamp>,
    /// Whether this is the legacy raw key (`checks:run` only).
    legacy: bool,
}

/// Describes the calling key. Works with every scope, including the legacy key.
#[utoipa::path(
    get,
    path = "/api/v1/me",
    tag = "account",
    security(("bearer" = []), ("api_key" = [])),
    responses((status = 200, description = "The calling key", body = MeDto)),
)]
pub(crate) async fn me<D: Deps>(
    _state: State<AppState<D>>,
    auth: Auth<RequireChecks>,
) -> Json<MeDto> {
    let principal = auth.principal();
    let (id, key_id, legacy) = match &principal.identity {
        Identity::Key { id, key_id } => (Some(*id), key_id.clone(), false),
        Identity::Legacy => (None, principal.rate_limit_key(), true),
    };
    Json(MeDto {
        id,
        key_id,
        name: principal.name.clone(),
        scopes: principal.scopes.iter().copied().map(Scope::from).collect(),
        expires_at: principal.expires_at,
        legacy,
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::api::tests::{LEGACY_KEY, TestApp};

    #[tokio::test]
    async fn describes_the_calling_key() {
        let app = TestApp::new().await;
        let response = app.get("/api/v1/me").token(&app.write).send().await;
        response.assert_status(StatusCode::OK);
        let body = response.json();
        assert_eq!(body["name"], "writer");
        assert_eq!(body["scopes"], json!(["write"]));
        assert_eq!(body["legacy"], false);
        assert!(body["id"].is_string());
        assert_eq!(response.header("cache-control"), Some("no-store"));
    }

    #[tokio::test]
    async fn legacy_key_is_described() {
        let app = TestApp::new().await;
        let body = app
            .get("/api/v1/me")
            .header("x-api-key", LEGACY_KEY)
            .send()
            .await
            .json();
        assert_eq!(body["legacy"], true);
        assert_eq!(body["scopes"], json!(["checks:run"]));
        assert!(body["id"].is_null());
    }

    #[tokio::test]
    async fn requires_authentication() {
        let app = TestApp::new().await;
        app.get("/api/v1/me").send().await.problem("unauthorized");
    }
}
