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
use std::net::IpAddr;

use blacklister_core::{
    domain::{Event, EventId, RblId, RblRef, ScanRunId},
    ports::Deps,
    storage::{AuditRepo, NewAuditEntry},
};
use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;

use super::{
    auth::Principal,
    schemas::{EventSource, EventType, Severity},
    state::{ApiConfig, AppState},
};

/// Routes that require authentication (all of `/api/v1` except the docs).
pub(super) fn protected_routes<D: Deps>(config: &ApiConfig) -> OpenApiRouter<AppState<D>> {
    let routes = OpenApiRouter::new()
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
        .merge(audit::routes::<D>());
    if config.legacy.enabled {
        routes.merge(legacy::protected_routes::<D>())
    } else {
        routes
    }
}

/// Rate-limited routes without authentication (the legacy status page, if enabled).
pub(super) fn public_routes<D: Deps>(config: &ApiConfig) -> OpenApiRouter<AppState<D>> {
    if config.legacy.enabled {
        legacy::public_routes::<D>()
    } else {
        OpenApiRouter::new()
    }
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
    pub(crate) id: RblId,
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

/// A recorded event (a listing transition, an RBL health change or a scan failure).
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct EventDto {
    /// Event id.
    #[schema(value_type = uuid::Uuid)]
    pub(crate) id: EventId,
    /// Kind of event.
    #[serde(rename = "type")]
    pub(crate) kind: EventType,
    /// When it happened.
    #[schema(value_type = String, format = DateTime)]
    pub(crate) occurred_at: Timestamp,
    /// What produced it.
    pub(crate) source: EventSource,
    /// The scan that recorded it, if any.
    #[schema(value_type = Option<uuid::Uuid>)]
    pub(crate) scan_id: Option<ScanRunId>,
    /// The address, for listing events.
    #[schema(value_type = Option<String>, example = "198.51.100.7")]
    pub(crate) ip: Option<IpAddr>,
    /// The RBL, for listing and health events.
    #[schema(value_type = Option<uuid::Uuid>)]
    pub(crate) rbl_id: Option<RblId>,
    /// Severity, for listing events.
    pub(crate) severity: Option<Severity>,
    /// The type-specific payload (the same `data` object webhooks carry).
    #[schema(value_type = Object)]
    pub(crate) data: serde_json::Value,
}

impl From<Event> for EventDto {
    fn from(event: Event) -> Self {
        let data = serde_json::to_value(&event.body)
            .ok()
            .and_then(|mut body| body.get_mut("data").map(serde_json::Value::take))
            .unwrap_or(serde_json::Value::Null);
        Self {
            id: event.id(),
            kind: event.kind().into(),
            occurred_at: event.occurred_at(),
            source: event.source.into(),
            scan_id: event.scan_id,
            ip: event.ip(),
            rbl_id: event.rbl_id(),
            severity: event.severity().map(Into::into),
            data,
        }
    }
}
