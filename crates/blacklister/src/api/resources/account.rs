//! `/api/v1/me`: the calling key.

use axum::{Json, extract::State};
use blacklister_core::{domain::ApiKeyId, ports::Deps};
use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{
    auth::{Auth, RequireChecks},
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
    /// Record id.
    #[schema(value_type = uuid::Uuid)]
    id: ApiKeyId,
    /// Public key id.
    key_id: String,
    /// Display name.
    name: String,
    /// Granted scopes.
    scopes: Vec<Scope>,
    /// Expiry; `null` if the key does not expire.
    #[schema(value_type = Option<String>, format = DateTime)]
    expires_at: Option<Timestamp>,
}

/// Describes the calling key. Works with every scope, including `checks:run`.
#[utoipa::path(
    get,
    path = "/api/v1/me",
    tag = "account",
    security(("bearer" = [])),
    responses((status = 200, description = "The calling key", body = MeDto)),
)]
pub(crate) async fn me<D: Deps>(
    _state: State<AppState<D>>,
    auth: Auth<RequireChecks>,
) -> Json<MeDto> {
    let principal = auth.principal();
    Json(MeDto {
        id: principal.id,
        key_id: principal.key_id.clone(),
        name: principal.name.clone(),
        scopes: principal.scopes.iter().copied().map(Scope::from).collect(),
        expires_at: principal.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::api::tests::TestApp;

    #[tokio::test]
    async fn describes_the_calling_key() {
        let app = TestApp::new().await;
        let response = app.get("/api/v1/me").token(&app.write).send().await;
        response.assert_status(StatusCode::OK);
        let body = response.json();
        assert_eq!(body["name"], "writer");
        assert_eq!(body["scopes"], json!(["write"]));
        assert!(body["id"].is_string());
        assert_eq!(response.header("cache-control"), Some("no-store"));
    }

    #[tokio::test]
    async fn requires_authentication() {
        let app = TestApp::new().await;
        app.get("/api/v1/me").send().await.problem("unauthorized");
    }
}
