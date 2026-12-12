//! The `/api/v1` resources. Each module exposes `routes()` returning an `OpenApiRouter`
//! built with `utoipa_axum::routes!`, so every route is documented by construction.
//!
//! Conventions shared by all handlers:
//!
//! - scope requirements are declared with [`Auth`](super::auth::Auth) extractors and mirrored
//!   in the `security(..)` of `#[utoipa::path]`;
//! - inputs use [`ApiJson`](super::extract::ApiJson), [`ApiQuery`](super::extract::ApiQuery)
//!   and [`ApiPath`](super::extract::ApiPath) so every rejection is a problem document;
//! - listings take [`PageParams`](super::pagination::PageParams) and answer with
//!   [`Paginated`](super::pagination::Paginated);
//! - creations answer `201` with `Location`; deletions `204`;
//! - mutations of keys, RBLs, channels and targets are written to the audit log.

mod account;
mod audit;
mod channels;
mod checks;
mod events;
mod keys;
mod legacy;
mod listings;
mod notifications;
mod rbls;
mod scans;
mod stats;
mod targets;

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use blacklister_core::{
    domain::RblRef,
    ports::Deps,
    storage::{AuditRepo, NewAuditEntry},
};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;

use super::{
    auth::Principal,
    state::{ApiConfig, AppState},
};

/// Routes that require authentication (all of `/api/v1` except the docs).
pub(super) fn protected_routes<D: Deps>(config: &ApiConfig) -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .merge(targets::routes::<D>(config))
        .merge(checks::routes::<D>())
        .merge(listings::routes::<D>())
        .merge(events::routes::<D>())
        .merge(scans::routes::<D>())
        .merge(rbls::routes::<D>())
        .merge(channels::routes::<D>())
        .merge(notifications::routes::<D>())
        .merge(keys::routes::<D>())
        .merge(account::routes::<D>())
        .merge(stats::routes::<D>())
        .merge(audit::routes::<D>())
        .merge(legacy::protected_routes::<D>())
}

/// Rate-limited routes without authentication (the legacy status page).
pub(super) fn public_routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    legacy::public_routes::<D>()
}

/// `201 Created` with a `Location` header and a JSON body.
pub(super) fn created<T: Serialize>(location: &str, body: T) -> Response {
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// Appends an audit log entry for a mutation made by `principal`.
///
/// The mutation has already been committed when this runs, so a failure to write the entry
/// is logged as an error instead of failing the request.
pub(super) async fn audit<D: Deps>(
    state: &AppState<D>,
    principal: &Principal,
    action: &str,
    resource: &str,
    resource_id: Option<String>,
    diff: Option<serde_json::Value>,
) {
    let entry = NewAuditEntry {
        actor_key_id: principal.actor(),
        action: action.to_owned(),
        resource: resource.to_owned(),
        resource_id,
        diff,
    };
    if let Err(error) = state.store().append_audit(entry, state.now()).await {
        tracing::error!(%error, action, resource, "could not write the audit log entry");
    }
}

/// A short reference to an RBL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct RblRefDto {
    /// RBL id.
    #[schema(value_type = uuid::Uuid)]
    pub(crate) id: blacklister_core::domain::RblId,
    /// DNS zone.
    #[schema(example = "zen.spamhaus.org")]
    pub(crate) zone: String,
    /// Display name.
    pub(crate) name: String,
}

impl From<RblRef> for RblRefDto {
    fn from(rbl: RblRef) -> Self {
        Self {
            id: rbl.id,
            zone: rbl.zone.to_string(),
            name: rbl.name,
        }
    }
}
